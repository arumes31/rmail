//! One explicit bounded maintenance batch, never an app-pool or implicit migration.
use sqlx::{ConnectOptions, Connection, PgConnection, Row, postgres::PgConnectOptions};
use std::time::Duration;
use tokio::time::{Instant, timeout, timeout_at};

#[derive(Clone, Copy, Debug)]
pub struct ReapLimits {
    pub max_parents: u32,
    pub max_chunks: u32,
    pub max_bytes: u64,
    pub transaction_timeout: Duration,
}
impl Default for ReapLimits {
    fn default() -> Self {
        Self {
            max_parents: 16,
            max_chunks: 1024,
            max_bytes: 8 * 1024 * 1024,
            transaction_timeout: Duration::from_secs(30),
        }
    }
}
impl ReapLimits {
    pub fn validate(self) -> Result<(), ReapError> {
        if !(1..=128).contains(&self.max_parents)
            || !(1..=4096).contains(&self.max_chunks)
            || !(65_536..=64 * 1024 * 1024).contains(&self.max_bytes)
            || self.transaction_timeout.is_zero()
            || self.transaction_timeout > Duration::from_secs(60)
        {
            return Err(ReapError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReapSummary {
    pub parents_deleted: u64,
    pub chunks_deleted: u64,
    pub bytes_deleted: u64,
    pub parents_started: u64,
    /// End-of-call observation; later expiry/allocation can change it.
    pub more_expired: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReapError {
    InvalidLimits,
    InvalidConfiguration,
    StorageContractMismatch,
    Database,
    Timeout,
    CommitOutcomeUnknown,
}
impl std::fmt::Display for ReapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidLimits => "invalid payload reaping limits",
            Self::InvalidConfiguration => "invalid payload maintenance database configuration",
            Self::StorageContractMismatch => "payload maintenance schema contract mismatch",
            Self::Database => "payload maintenance database operation failed",
            Self::Timeout => "payload maintenance timed out",
            Self::CommitOutcomeUnknown => "payload maintenance commit outcome unknown",
        })
    }
}
impl std::error::Error for ReapError {}

/// One batch on a dedicated migrator connection. No implicit migration, app
/// credential fallback, background task or retry loop. Common authority entry
/// precedes history; SQL then owns budget->parent->chunks. Only known successful
/// COMMIT returns counts. Ambiguous COMMIT never means0 deleted.
pub async fn reap_expired(url: &str, limits: ReapLimits) -> Result<ReapSummary, ReapError> {
    limits.validate()?;
    let options = url
        .parse::<PgConnectOptions>()
        .map_err(|_| ReapError::InvalidConfiguration)?
        .options([
            ("search_path", "pg_catalog"),
            ("statement_timeout", "30000"),
            ("lock_timeout", "5000"),
        ])
        .disable_statement_logging();
    let mut connection = timeout(Duration::from_secs(5), PgConnection::connect_with(&options))
        .await
        .map_err(|_| ReapError::Timeout)?
        .map_err(|_| ReapError::Database)?;
    let deadline = Instant::now() + limits.transaction_timeout;
    let before_commit = timeout_at(deadline, async {
        let mut transaction = crate::authority_guard::begin_writer(&mut connection)
            .await
            .map_err(|_| ReapError::Database)?;
        crate::migration::validate_history(&mut transaction)
            .await
            .map_err(|_| ReapError::StorageContractMismatch)?;
        let row = sqlx::query("SELECT * FROM mailtron.queue_payload_reap($1,$2,$3)")
            .bind(limits.max_parents as i32)
            .bind(limits.max_chunks as i32)
            .bind(limits.max_bytes as i64)
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| ReapError::Database)?;
        let count = |key| {
            row.try_get::<i64, _>(key)
                .ok()
                .and_then(|n| u64::try_from(n).ok())
                .ok_or(ReapError::Database)
        };
        let summary = ReapSummary {
            parents_deleted: count("parents_deleted")?,
            chunks_deleted: count("chunks_deleted")?,
            bytes_deleted: count("bytes_deleted")?,
            parents_started: count("parents_started")?,
            more_expired: row
                .try_get("more_expired")
                .map_err(|_| ReapError::Database)?,
        };
        if summary.parents_deleted > limits.max_parents as u64
            || summary.parents_started > limits.max_parents as u64
            || summary.chunks_deleted > limits.max_chunks as u64
            || summary.bytes_deleted > limits.max_bytes
        {
            return Err(ReapError::StorageContractMismatch);
        }
        Ok((transaction, summary))
    })
    .await;
    let (transaction, summary) = match before_commit {
        Ok(result) => result?,
        Err(_) => return Err(ReapError::Timeout),
    };
    if Instant::now() >= deadline {
        drop(transaction);
        return Err(ReapError::Timeout);
    }
    // Dedicated connection drops on every exit, including an outstanding
    // rollback. Never pool/reuse it after an unknown COMMIT.
    match timeout_at(deadline, transaction.commit()).await {
        Ok(Ok(())) => Ok(summary),
        _ => Err(ReapError::CommitOutcomeUnknown),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_reaping_limits_allow_one_largest_chunk_and_reject_unbounded_work() {
        let base = ReapLimits::default();
        assert!(base.validate().is_ok());
        for limits in [
            ReapLimits {
                max_parents: 0,
                ..base
            },
            ReapLimits {
                max_parents: 129,
                ..base
            },
            ReapLimits {
                max_chunks: 0,
                ..base
            },
            ReapLimits {
                max_chunks: 4097,
                ..base
            },
            ReapLimits {
                max_bytes: 65_535,
                ..base
            },
            ReapLimits {
                max_bytes: 64 * 1024 * 1024 + 1,
                ..base
            },
            ReapLimits {
                transaction_timeout: Duration::ZERO,
                ..base
            },
            ReapLimits {
                transaction_timeout: Duration::from_secs(61),
                ..base
            },
        ] {
            assert_eq!(limits.validate(), Err(ReapError::InvalidLimits));
        }
        assert!(
            ReapLimits {
                max_parents: 1,
                max_chunks: 1,
                max_bytes: 65_536,
                ..base
            }
            .validate()
            .is_ok()
        );
    }
}
