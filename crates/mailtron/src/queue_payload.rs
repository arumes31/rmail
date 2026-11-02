//! Bounded, unpublished PostgreSQL payload preparation from the actual owner.
//! Queueformat1 preserves CRLF and stored dot stuffing, without an ending Dot.
//! No envelope, authorization, publication, delivery job or SMTP receipt exists here.
mod maintenance;
use crate::{
    message_stream::{LineEndings, ReplayOptions},
    submission::SenderMessageInput,
};
pub use maintenance::{ReapError, ReapLimits, ReapSummary, reap_expired};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::{Instant, timeout_at},
};
use zeroize::Zeroizing;

pub const PAYLOAD_FORMAT: u32 = 1;
const MAX_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CHUNKS: u32 = 65_536;
const MAX_CHUNK_BYTES: usize = 65_536;

#[derive(Clone, Copy, Debug)]
pub struct PayloadLimits {
    pub max_bytes: u64,
    pub max_chunks: u32,
    pub chunk_bytes: usize,
    pub operation_timeout: Duration,
}
impl Default for PayloadLimits {
    fn default() -> Self {
        Self {
            max_bytes: MAX_BYTES,
            max_chunks: MAX_CHUNKS,
            chunk_bytes: MAX_CHUNK_BYTES,
            operation_timeout: Duration::from_secs(30),
        }
    }
}
impl PayloadLimits {
    fn deadline(self) -> Result<Instant, PayloadError> {
        if self.max_bytes == 0
            || self.max_bytes > MAX_BYTES
            || self.max_chunks == 0
            || self.max_chunks > MAX_CHUNKS
            || self.chunk_bytes == 0
            || self.chunk_bytes > MAX_CHUNK_BYTES
            || self.operation_timeout.is_zero()
        {
            return Err(PayloadError::InvalidLimits);
        }
        Instant::now()
            .checked_add(self.operation_timeout)
            .ok_or(PayloadError::InvalidLimits)
    }
}

/// Fixed categories never include SQL, DSNs, capabilities or message bytes.
/// Any failed/abandoned operation can leave expiring unpublished preparation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadError {
    InvalidLimits,
    Resource,
    Source,
    LimitExceeded,
    BudgetExceeded,
    Rejected,
    PreparationOutcomeUnknown,
    Database,
    Integrity,
    Io,
    Timeout,
}
impl std::fmt::Display for PayloadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "unpublished payload preparation: {self:?}")
    }
}
impl std::error::Error for PayloadError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PayloadSummary {
    pub bytes: u64,
    pub chunks: u32,
    /// SHA256 of the complete representation, measured by the Rust replay.
    pub sha256: [u8; 32],
    /// Versioned ordered chunk commitment; NOT SHA256 of the complete payload.
    pub chunk_chain: [u8; 32],
}

/// Not cloneable/serializable. The actual message remains exclusively borrowed
/// while this handle exists. This does not prove accepted envelope or epochs.
/// Drop performs no database I/O; explicit abort or later privileged expiry
/// cleanup is required. The database enforces logical aggregate limits; a
/// publication-linkage gate and unattended maintenance integration remain open.
pub struct PreparedPayload<'a> {
    _owner: &'a mut SenderMessageInput,
    id: i64,
    capability: Zeroizing<[u8; 32]>,
    summary: PayloadSummary,
    limits: PayloadLimits,
}
impl PreparedPayload<'_> {
    pub fn summary(&self) -> PayloadSummary {
        self.summary
    }

    /// Bounded replay recomputes both commitments. Destination may contain a
    /// partial/unverified prefix on failure; this is not a delivery operation.
    pub async fn replay_to<W: AsyncWrite + Unpin>(
        &self,
        pool: &PgPool,
        destination: &mut W,
    ) -> Result<(), PayloadError> {
        let deadline = self.limits.deadline()?;
        timeout_at(deadline, async {
            // Also validates empty payloads, for which there is no read query.
            // An exact structural-seal retry cannot change sealed metadata.
            let valid: bool =
                sqlx::query_scalar("SELECT mailtron.queue_payload_seal($1,$2,$3,$4,$5,$6)")
                    .bind(self.id)
                    .bind(&self.capability[..])
                    .bind(self.summary.bytes as i64)
                    .bind(self.summary.chunks as i32)
                    .bind(&self.summary.sha256[..])
                    .bind(&self.summary.chunk_chain[..])
                    .fetch_one(pool)
                    .await
                    .map_err(|_| PayloadError::Database)?;
            if !valid {
                return Err(PayloadError::Integrity);
            }
            let mut hash = Sha256::new();
            let mut chain = initial_chain();
            let mut bytes = 0u64;
            for sequence in 0..self.summary.chunks {
                let data = Zeroizing::new(
                    sqlx::query_scalar::<_, Vec<u8>>(
                        "SELECT mailtron.queue_payload_read($1,$2,$3)",
                    )
                    .bind(self.id)
                    .bind(&self.capability[..])
                    .bind(sequence as i32)
                    .fetch_one(pool)
                    .await
                    .map_err(|_| PayloadError::Database)?,
                );
                if data.is_empty() || data.len() > self.limits.chunk_bytes {
                    return Err(PayloadError::Integrity);
                }
                chain = next_chain(chain, bytes, &data);
                bytes = bytes
                    .checked_add(data.len() as u64)
                    .filter(|n| *n <= self.summary.bytes)
                    .ok_or(PayloadError::Integrity)?;
                hash.update(&*data);
                destination
                    .write_all(&data)
                    .await
                    .map_err(|_| PayloadError::Io)?;
            }
            let digest: [u8; 32] = hash.finalize().into();
            if bytes != self.summary.bytes
                || digest != self.summary.sha256
                || chain != self.summary.chunk_chain
            {
                return Err(PayloadError::Integrity);
            }
            destination.flush().await.map_err(|_| PayloadError::Io)?;
            if Instant::now() >= deadline {
                return Err(PayloadError::Timeout);
            }
            Ok(())
        })
        .await
        .map_err(|_| PayloadError::Timeout)?
    }

    /// Only removes this private unpublished preparation; preserves a tombstone.
    /// An expired capability is rejected; no published message is representable.
    pub async fn abort(self, pool: &PgPool) -> Result<(), PayloadError> {
        let deadline = self.limits.deadline()?;
        let result = timeout_at(
            deadline,
            sqlx::query_scalar::<_, bool>("SELECT mailtron.queue_payload_abort($1,$2)")
                .bind(self.id)
                .bind(&self.capability[..])
                .fetch_one(pool),
        )
        .await
        .map_err(|_| PayloadError::Timeout)?
        .map_err(mutation_error)?;
        if Instant::now() >= deadline {
            return Err(PayloadError::Timeout);
        }
        if result {
            Ok(())
        } else {
            Err(PayloadError::Rejected)
        }
    }
}

/// Uploads the same finished owner using the captured outbound replay profile.
/// The bounded pipe applies backpressure; no whole-message Vec is constructed.
/// Both producer success and consumer EOF/count agreement precede structural
/// seal. Autocommitted preparation writes are not durable queue publication.
/// Errors/timeout/cancellation may leave private expiring rows, never a receipt.
pub async fn prepare_message<'a>(
    pool: &PgPool,
    owner: &'a mut SenderMessageInput,
    limits: PayloadLimits,
) -> Result<PreparedPayload<'a>, PayloadError> {
    let deadline = limits.deadline()?;
    let mut capability = Zeroizing::new([0u8; 32]);
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut capability[..])
        .map_err(|_| PayloadError::Resource)?;
    let (id, summary) = timeout_at(deadline, async {
        let id: i64 = sqlx::query_scalar("SELECT mailtron.queue_payload_begin($1,$2,$3)")
            .bind(&capability[..])
            .bind(limits.max_bytes as i64)
            .bind(limits.max_chunks as i32)
            .fetch_one(pool)
            .await
            .map_err(mutation_error)?;
        let (mut writer, mut reader) = tokio::io::duplex(limits.chunk_bytes);
        let producer = async {
            let result = owner
                .replay_stream_to(
                    ReplayOptions {
                        line_endings: LineEndings::CrLf,
                        dot_stuffed: Some(false),
                        dot_stuffing: None,
                        ending_dot: false,
                        clamd_style: false,
                        skip_headers: false,
                    },
                    &mut writer,
                )
                .await
                .map_err(|_| PayloadError::Source)?;
            writer.shutdown().await.map_err(|_| PayloadError::Io)?;
            Ok::<_, PayloadError>(result)
        };
        let consumer = async {
            let mut data = Zeroizing::new(vec![0u8; limits.chunk_bytes]);
            let mut bytes = 0u64;
            let mut chunks = 0u32;
            let mut hash = Sha256::new();
            let mut chain = initial_chain();
            loop {
                let mut filled = 0;
                while filled < data.len() {
                    let read = reader
                        .read(&mut data[filled..])
                        .await
                        .map_err(|_| PayloadError::Io)?;
                    if read == 0 {
                        break;
                    }
                    filled += read;
                }
                if filled == 0 {
                    break;
                }
                let next_bytes = bytes
                    .checked_add(filled as u64)
                    .filter(|n| *n <= limits.max_bytes)
                    .ok_or(PayloadError::LimitExceeded)?;
                if chunks >= limits.max_chunks {
                    return Err(PayloadError::LimitExceeded);
                }
                let next = next_chain(chain, bytes, &data[..filled]);
                let stored: Vec<u8> =
                    sqlx::query_scalar("SELECT mailtron.queue_payload_append($1,$2,$3,$4)")
                        .bind(id)
                        .bind(&capability[..])
                        .bind(bytes as i64)
                        .bind(&data[..filled])
                        .fetch_one(pool)
                        .await
                        .map_err(mutation_error)?;
                if stored.as_slice() != next {
                    return Err(PayloadError::Integrity);
                }
                hash.update(&data[..filled]);
                bytes = next_bytes;
                chunks += 1;
                chain = next;
            }
            Ok::<_, PayloadError>(PayloadSummary {
                bytes,
                chunks,
                sha256: hash.finalize().into(),
                chunk_chain: chain,
            })
        };
        let (replay, summary) = tokio::try_join!(producer, consumer)?;
        if replay.bytes_written != summary.bytes {
            return Err(PayloadError::Integrity);
        }
        let sealed: bool =
            sqlx::query_scalar("SELECT mailtron.queue_payload_seal($1,$2,$3,$4,$5,$6)")
                .bind(id)
                .bind(&capability[..])
                .bind(summary.bytes as i64)
                .bind(summary.chunks as i32)
                .bind(&summary.sha256[..])
                .bind(&summary.chunk_chain[..])
                .fetch_one(pool)
                .await
                .map_err(mutation_error)?;
        if Instant::now() >= deadline {
            return Err(PayloadError::Timeout);
        }
        if !sealed {
            return Err(PayloadError::Rejected);
        }
        Ok((id, summary))
    })
    .await
    .map_err(|_| PayloadError::Timeout)??;
    Ok(PreparedPayload {
        _owner: owner,
        id,
        capability,
        summary,
        limits,
    })
}

fn initial_chain() -> [u8; 32] {
    Sha256::digest(b"mailtron-payload-v1").into()
}
fn next_chain(previous: [u8; 32], offset: u64, bytes: &[u8]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(previous);
    digest.update((offset as i64).to_be_bytes());
    digest.update((bytes.len() as i32).to_be_bytes());
    digest.update(Sha256::digest(bytes));
    digest.finalize().into()
}
fn mutation_error(error: sqlx::Error) -> PayloadError {
    let code = error.as_database_error().and_then(|e| e.code());
    let message = error.as_database_error().map(|e| e.message());
    mutation_outcome(code.as_deref(), message)
}
fn mutation_outcome(code: Option<&str>, message: Option<&str>) -> PayloadError {
    match (code, message) {
        (Some("54000"), Some("payload preparation budget exhausted")) => {
            PayloadError::BudgetExceeded
        }
        // Only our bounded validation/ACL rejection is a definite refusal.
        (Some("22023" | "42501"), _) => PayloadError::Rejected,
        // Includes transaction_resolution_unknown/statement_completion_unknown,
        // connection/shutdown and transport/decode failures. Never infer rollback.
        _ => PayloadError::PreparationOutcomeUnknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_sql_completion_and_connection_errors_never_certify_rejection() {
        for code in [
            None,
            Some("08007"),
            Some("40003"),
            Some("08006"),
            Some("57P01"),
            Some("57014"),
            Some("40001"),
        ] {
            assert_eq!(
                mutation_outcome(code, None),
                PayloadError::PreparationOutcomeUnknown
            );
        }
        for code in ["22023", "42501"] {
            assert_eq!(mutation_outcome(Some(code), None), PayloadError::Rejected);
        }
        assert_eq!(
            mutation_outcome(Some("54000"), Some("payload preparation budget exhausted")),
            PayloadError::BudgetExceeded
        );
        assert_eq!(
            mutation_outcome(Some("54000"), None),
            PayloadError::PreparationOutcomeUnknown
        );
        assert_eq!(
            mutation_outcome(Some("54000"), Some("other failure")),
            PayloadError::PreparationOutcomeUnknown
        );
    }

    #[test]
    fn invalid_preparation_limits_are_rejected_before_database_or_owner_io() {
        let base = PayloadLimits::default();
        assert!(base.deadline().is_ok());
        for limits in [
            PayloadLimits {
                max_bytes: 0,
                ..base
            },
            PayloadLimits {
                max_bytes: MAX_BYTES + 1,
                ..base
            },
            PayloadLimits {
                max_chunks: 0,
                ..base
            },
            PayloadLimits {
                max_chunks: MAX_CHUNKS + 1,
                ..base
            },
            PayloadLimits {
                chunk_bytes: 0,
                ..base
            },
            PayloadLimits {
                chunk_bytes: MAX_CHUNK_BYTES + 1,
                ..base
            },
            PayloadLimits {
                operation_timeout: Duration::ZERO,
                ..base
            },
            PayloadLimits {
                operation_timeout: Duration::MAX,
                ..base
            },
        ] {
            assert_eq!(limits.deadline(), Err(PayloadError::InvalidLimits));
        }
    }
}
