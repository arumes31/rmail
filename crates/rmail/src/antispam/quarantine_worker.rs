//! Bounded delivery worker for released quarantine jobs.
//!
//! The worker runs on a dedicated migrator connection, claims at most
//! `max_jobs` released jobs with `FOR UPDATE SKIP LOCKED`, streams each sealed
//! payload to its own [`AsyncWrite`] sink opened by a caller-supplied factory,
//! shuts that sink down (ending the message), verifies the byte count and
//! SHA-256, then marks the job deleted and erases the retained chunks in the
//! same transaction. It does not choose a destination: the factory opens a
//! maildir/LMTP/SMTP writer per message (keyed by job id), and that sink must
//! stage or deduplicate because a failed COMMIT can cause a retry.
//!
//! No message content is logged; errors and the summary contain only counts.

use std::future::Future;
use std::time::Duration;

use sha2::{Digest, Sha256};
use sqlx::postgres::PgRow;
use sqlx::{ConnectOptions, Connection, PgConnection, Row, postgres::PgConnectOptions};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::time::{Instant, timeout, timeout_at};

#[derive(Clone, Copy, Debug)]
pub struct DeliveryLimits {
    pub max_jobs: u32,
    pub max_chunks: u32,
    pub max_chunk_bytes: usize,
    pub max_total_bytes: u64,
    pub transaction_timeout: Duration,
}

impl Default for DeliveryLimits {
    fn default() -> Self {
        Self {
            max_jobs: 16,
            max_chunks: 65_536,
            max_chunk_bytes: 65_536,
            max_total_bytes: 64 * 1024 * 1024,
            transaction_timeout: Duration::from_secs(30),
        }
    }
}

impl DeliveryLimits {
    pub fn validate(self) -> Result<(), DeliveryError> {
        if !(1..=128).contains(&self.max_jobs)
            || !(1..=65_536).contains(&self.max_chunks)
            || !(1..=65_536).contains(&self.max_chunk_bytes)
            || !(65_536..=64 * 1024 * 1024).contains(&self.max_total_bytes)
            || self.transaction_timeout.is_zero()
            || self.transaction_timeout > Duration::from_secs(60)
        {
            return Err(DeliveryError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeliverySummary {
    pub jobs_claimed: u64,
    pub jobs_delivered: u64,
    pub bytes_delivered: u64,
    /// End-of-call observation; later releases can change it.
    pub more_released: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryError {
    InvalidLimits,
    InvalidConfiguration,
    Forbidden,
    StorageContractMismatch,
    Integrity,
    Database,
    Io,
    Timeout,
    CommitOutcomeUnknown,
}

impl std::fmt::Display for DeliveryError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid quarantine delivery limits",
            Self::InvalidConfiguration => "invalid quarantine delivery configuration",
            Self::Forbidden => "quarantine delivery role required",
            Self::StorageContractMismatch => "quarantine delivery storage contract mismatch",
            Self::Integrity => "quarantine payload integrity mismatch",
            Self::Database => "quarantine delivery database operation failed",
            Self::Io => "quarantine delivery sink failed",
            Self::Timeout => "quarantine delivery timed out",
            Self::CommitOutcomeUnknown => "quarantine delivery commit outcome unknown",
        })
    }
}

impl std::error::Error for DeliveryError {}

/// Deliver one bounded batch of released jobs, one sink per message.
///
/// `open_sink(job_id)` is called once per claimed job; the returned sink
/// receives exactly that message and is shut down before the next job, so a
/// one-message sink (LMTP DATA, maildir file) never merges messages.
pub async fn deliver_released<W, F, Fut>(
    url: &str,
    mut open_sink: F,
    limits: DeliveryLimits,
) -> Result<DeliverySummary, DeliveryError>
where
    W: AsyncWrite + Unpin,
    F: FnMut(i64) -> Fut,
    Fut: Future<Output = std::io::Result<W>>,
{
    limits.validate()?;
    let options = url
        .parse::<PgConnectOptions>()
        .map_err(|_| DeliveryError::InvalidConfiguration)?
        .options([
            ("search_path", "pg_catalog"),
            ("statement_timeout", "30000"),
            ("lock_timeout", "5000"),
        ])
        .disable_statement_logging();
    let mut connection = timeout(Duration::from_secs(5), PgConnection::connect_with(&options))
        .await
        .map_err(|_| DeliveryError::Timeout)?
        .map_err(|_| DeliveryError::Database)?;
    let deadline = Instant::now()
        .checked_add(limits.transaction_timeout)
        .ok_or(DeliveryError::InvalidLimits)?;

    let before_commit = timeout_at(deadline, async {
        let mut transaction = crate::authority_guard::begin_writer(&mut connection)
            .await
            .map_err(|_| DeliveryError::Database)?;
        crate::migration::validate_history(&mut transaction)
            .await
            .map_err(|_| DeliveryError::StorageContractMismatch)?;
        let rows = sqlx::query("SELECT * FROM rmail.antispam_quarantine_claim($1)")
            .bind(i32::try_from(limits.max_jobs).map_err(|_| DeliveryError::InvalidLimits)?)
            .fetch_all(&mut *transaction)
            .await
            .map_err(map_database_error)?;
        let mut summary = DeliverySummary::default();
        for row in rows {
            summary.jobs_claimed = summary.jobs_claimed.saturating_add(1);
            let job_id = row
                .try_get::<i64, _>("job_id")
                .map_err(|_| DeliveryError::StorageContractMismatch)?;
            let payload_bytes = row
                .try_get::<i64, _>("payload_bytes")
                .map_err(|_| DeliveryError::StorageContractMismatch)?;
            let payload_chunks = row
                .try_get::<i32, _>("payload_chunks")
                .map_err(|_| DeliveryError::StorageContractMismatch)?;
            if job_id < 1
                || payload_bytes < 0
                || u64::try_from(payload_bytes).map_or(true, |bytes| bytes > limits.max_total_bytes)
                || payload_chunks < 0
                || u32::try_from(payload_chunks).map_or(true, |chunks| chunks > limits.max_chunks)
            {
                return Err(DeliveryError::StorageContractMismatch);
            }
            let expected = decode_hash(&row, "payload_sha256")?;
            let mut sink = timeout_at(deadline, open_sink(job_id))
                .await
                .map_err(|_| DeliveryError::Timeout)?
                .map_err(|_| DeliveryError::Io)?;
            let mut hasher = Sha256::new();
            let mut written = 0u64;
            for sequence in 0..payload_chunks {
                let data: Vec<u8> =
                    sqlx::query_scalar("SELECT rmail.antispam_quarantine_read_chunk($1,$2)")
                        .bind(job_id)
                        .bind(sequence)
                        .fetch_one(&mut *transaction)
                        .await
                        .map_err(map_database_error)?;
                let next = written.saturating_add(data.len() as u64);
                if data.len() > limits.max_chunk_bytes || next > limits.max_total_bytes {
                    return Err(DeliveryError::StorageContractMismatch);
                }
                timeout_at(deadline, sink.write_all(&data))
                    .await
                    .map_err(|_| DeliveryError::Timeout)?
                    .map_err(|_| DeliveryError::Io)?;
                hasher.update(&data);
                written = next;
            }
            // Verify before shutdown so a corrupt payload is dropped unfinished
            // instead of being committed by the sink.
            if written != u64::try_from(payload_bytes).unwrap_or(u64::MAX)
                || hasher.finalize().as_slice() != expected.as_slice()
            {
                return Err(DeliveryError::Integrity);
            }
            timeout_at(deadline, sink.shutdown())
                .await
                .map_err(|_| DeliveryError::Timeout)?
                .map_err(|_| DeliveryError::Io)?;
            let completed: bool =
                sqlx::query_scalar("SELECT rmail.antispam_quarantine_complete($1)")
                    .bind(job_id)
                    .fetch_one(&mut *transaction)
                    .await
                    .map_err(map_database_error)?;
            if !completed {
                return Err(DeliveryError::StorageContractMismatch);
            }
            summary.jobs_delivered = summary.jobs_delivered.saturating_add(1);
            summary.bytes_delivered = summary.bytes_delivered.saturating_add(written);
        }
        summary.more_released = sqlx::query_scalar(
            "SELECT EXISTS(
                SELECT 1 FROM rmail.antispam_quarantine_jobs j
                JOIN rmail.queue_payload_preparations p ON p.id=j.preparation_id
                WHERE j.state='released' AND p.state='sealed'
                    AND p.raw_sha256=j.payload_sha256
                    AND j.expires_at>clock_timestamp())",
        )
        .fetch_one(&mut *transaction)
        .await
        .map_err(map_database_error)?;
        Ok((transaction, summary))
    })
    .await;

    let (transaction, summary) = match before_commit {
        Ok(result) => result?,
        Err(_) => return Err(DeliveryError::Timeout),
    };
    if Instant::now() >= deadline {
        drop(transaction);
        return Err(DeliveryError::Timeout);
    }
    // Dedicated connection drops on every exit, including unknown COMMIT.
    match timeout_at(deadline, transaction.commit()).await {
        Ok(Ok(())) => Ok(summary),
        _ => Err(DeliveryError::CommitOutcomeUnknown),
    }
}

fn map_database_error(error: sqlx::Error) -> DeliveryError {
    let Some(database) = error.as_database_error() else {
        return DeliveryError::Database;
    };
    match database.code().as_deref() {
        Some("42501") => DeliveryError::Forbidden,
        Some("22023") => DeliveryError::StorageContractMismatch,
        Some("23514") => DeliveryError::Integrity,
        _ => DeliveryError::Database,
    }
}

fn decode_hash(row: &PgRow, column: &str) -> Result<[u8; 32], DeliveryError> {
    let bytes: Vec<u8> = row
        .try_get(column)
        .map_err(|_| DeliveryError::StorageContractMismatch)?;
    bytes
        .try_into()
        .map_err(|_| DeliveryError::StorageContractMismatch)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivery_limits_are_bounded() {
        assert!(DeliveryLimits::default().validate().is_ok());
        for limits in [
            DeliveryLimits {
                max_jobs: 0,
                ..DeliveryLimits::default()
            },
            DeliveryLimits {
                max_jobs: 129,
                ..DeliveryLimits::default()
            },
            DeliveryLimits {
                max_chunk_bytes: 0,
                ..DeliveryLimits::default()
            },
            DeliveryLimits {
                max_chunk_bytes: 65_537,
                ..DeliveryLimits::default()
            },
            DeliveryLimits {
                max_total_bytes: 65_535,
                ..DeliveryLimits::default()
            },
            DeliveryLimits {
                transaction_timeout: Duration::ZERO,
                ..DeliveryLimits::default()
            },
            DeliveryLimits {
                transaction_timeout: Duration::from_secs(61),
                ..DeliveryLimits::default()
            },
        ] {
            assert_eq!(limits.validate(), Err(DeliveryError::InvalidLimits));
        }
    }
}
