//! Bounded retention maintenance for antispam quarantine jobs.
//!
//! One call runs one bounded expire batch and one bounded tombstone-purge batch
//! on a dedicated migrator connection, inside one transaction, under the same
//! authority writer lock as the other maintenance paths. It does not deliver
//! messages and does not remove a preparation that is still referenced by a
//! quarantine job; only deleted tombstones older than the configured age are
//! purged.

use std::time::Duration;

use sqlx::{ConnectOptions, Connection, PgConnection, Row, postgres::PgConnectOptions};
use tokio::time::{Instant, timeout, timeout_at};

/// Shortest accepted tombstone age.
pub const MIN_TOMBSTONE_AGE: Duration = Duration::from_secs(60 * 60);
/// Longest accepted tombstone age.
pub const MAX_TOMBSTONE_AGE: Duration = Duration::from_secs(365 * 24 * 60 * 60);

#[derive(Clone, Copy, Debug)]
pub struct RetentionLimits {
    pub max_expire: u32,
    pub max_purge: u32,
    pub tombstone_age: Duration,
    pub transaction_timeout: Duration,
}

impl Default for RetentionLimits {
    fn default() -> Self {
        Self {
            max_expire: 32,
            max_purge: 32,
            tombstone_age: Duration::from_secs(7 * 24 * 60 * 60),
            transaction_timeout: Duration::from_secs(30),
        }
    }
}

impl RetentionLimits {
    pub fn validate(self) -> Result<(), RetentionError> {
        if !(1..=128).contains(&self.max_expire)
            || !(1..=128).contains(&self.max_purge)
            || self.tombstone_age < MIN_TOMBSTONE_AGE
            || self.tombstone_age > MAX_TOMBSTONE_AGE
            || self.transaction_timeout.is_zero()
            || self.transaction_timeout > Duration::from_secs(60)
        {
            return Err(RetentionError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RetentionSummary {
    pub expired_jobs: u64,
    pub chunks_deleted: u64,
    pub bytes_deleted: u64,
    pub purged_tombstones: u64,
    /// End-of-call observation; later expiry can change it.
    pub more_expired: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetentionError {
    InvalidLimits,
    InvalidConfiguration,
    StorageContractMismatch,
    Database,
    Timeout,
    CommitOutcomeUnknown,
}

impl std::fmt::Display for RetentionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid quarantine retention limits",
            Self::InvalidConfiguration => "invalid quarantine retention configuration",
            Self::StorageContractMismatch => "quarantine retention storage contract mismatch",
            Self::Database => "quarantine retention database operation failed",
            Self::Timeout => "quarantine retention timed out",
            Self::CommitOutcomeUnknown => "quarantine retention commit outcome unknown",
        })
    }
}

impl std::error::Error for RetentionError {}

/// Run one bounded expire/purge batch.
pub async fn retain(
    url: &str,
    limits: RetentionLimits,
) -> Result<RetentionSummary, RetentionError> {
    limits.validate()?;
    let options = url
        .parse::<PgConnectOptions>()
        .map_err(|_| RetentionError::InvalidConfiguration)?
        .options([
            ("search_path", "pg_catalog"),
            ("statement_timeout", "30000"),
            ("lock_timeout", "5000"),
        ])
        .disable_statement_logging();
    let mut connection = timeout(Duration::from_secs(5), PgConnection::connect_with(&options))
        .await
        .map_err(|_| RetentionError::Timeout)?
        .map_err(|_| RetentionError::Database)?;
    let deadline = Instant::now()
        .checked_add(limits.transaction_timeout)
        .ok_or(RetentionError::InvalidLimits)?;

    let before_commit = timeout_at(deadline, async {
        let mut transaction = crate::authority_guard::begin_writer(&mut connection)
            .await
            .map_err(|_| RetentionError::Database)?;
        crate::migration::validate_history(&mut transaction)
            .await
            .map_err(|_| RetentionError::StorageContractMismatch)?;
        let row = sqlx::query("SELECT * FROM rmail.antispam_quarantine_expire($1)")
            .bind(i32::try_from(limits.max_expire).map_err(|_| RetentionError::InvalidLimits)?)
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| RetentionError::Database)?;
        let summary = RetentionSummary {
            expired_jobs: row
                .try_get::<i64, _>("expired_jobs")
                .ok()
                .and_then(|value| u64::try_from(value).ok())
                .ok_or(RetentionError::StorageContractMismatch)?,
            chunks_deleted: row
                .try_get::<i64, _>("chunks_deleted")
                .ok()
                .and_then(|value| u64::try_from(value).ok())
                .ok_or(RetentionError::StorageContractMismatch)?,
            bytes_deleted: row
                .try_get::<i64, _>("bytes_deleted")
                .ok()
                .and_then(|value| u64::try_from(value).ok())
                .ok_or(RetentionError::StorageContractMismatch)?,
            purged_tombstones: 0,
            more_expired: row
                .try_get("more_expired")
                .map_err(|_| RetentionError::StorageContractMismatch)?,
        };
        if summary.expired_jobs > u64::from(limits.max_expire) {
            return Err(RetentionError::StorageContractMismatch);
        }
        let purged: i64 = sqlx::query_scalar(
            "SELECT rmail.antispam_quarantine_purge($1,
                pg_catalog.make_interval(secs => $2))",
        )
        .bind(i32::try_from(limits.max_purge).map_err(|_| RetentionError::InvalidLimits)?)
        .bind(limits.tombstone_age.as_secs_f64())
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| RetentionError::Database)?;
        let purged_tombstones =
            u64::try_from(purged).map_err(|_| RetentionError::StorageContractMismatch)?;
        if purged_tombstones > u64::from(limits.max_purge) {
            return Err(RetentionError::StorageContractMismatch);
        }
        Ok((
            transaction,
            RetentionSummary {
                purged_tombstones,
                ..summary
            },
        ))
    })
    .await;

    let (transaction, summary) = match before_commit {
        Ok(result) => result?,
        Err(_) => return Err(RetentionError::Timeout),
    };
    if Instant::now() >= deadline {
        drop(transaction);
        return Err(RetentionError::Timeout);
    }
    match timeout_at(deadline, transaction.commit()).await {
        Ok(Ok(())) => Ok(summary),
        _ => Err(RetentionError::CommitOutcomeUnknown),
    }
}

/// Run the retention loop until `stop` fires. Uses the caller-supplied dedicated
/// migrator URL for every batch; errors are logged without the URL.
pub async fn run(
    url: String,
    interval: Duration,
    limits: RetentionLimits,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(), &'static str> {
    if interval < Duration::from_secs(60) || interval > Duration::from_secs(86_400) {
        return Err("invalid quarantine retention interval");
    }
    limits
        .validate()
        .map_err(|_| "invalid quarantine retention limits")?;
    loop {
        if *stop.borrow() {
            return Ok(());
        }
        match retain(&url, limits).await {
            Ok(summary) if summary.expired_jobs > 0 || summary.purged_tombstones > 0 => {
                eprintln!(
                    "quarantine retention: expired={} purged={} more={}",
                    summary.expired_jobs, summary.purged_tombstones, summary.more_expired
                );
            }
            Ok(_) => {}
            Err(error) => eprintln!("quarantine retention failed: {error}"),
        }
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retention_limits_are_bounded() {
        assert!(RetentionLimits::default().validate().is_ok());
        for limits in [
            RetentionLimits {
                max_expire: 0,
                ..RetentionLimits::default()
            },
            RetentionLimits {
                max_expire: 129,
                ..RetentionLimits::default()
            },
            RetentionLimits {
                max_purge: 0,
                ..RetentionLimits::default()
            },
            RetentionLimits {
                max_purge: 129,
                ..RetentionLimits::default()
            },
            RetentionLimits {
                tombstone_age: Duration::from_secs(59 * 60),
                ..RetentionLimits::default()
            },
            RetentionLimits {
                tombstone_age: MAX_TOMBSTONE_AGE + Duration::from_secs(1),
                ..RetentionLimits::default()
            },
            RetentionLimits {
                transaction_timeout: Duration::ZERO,
                ..RetentionLimits::default()
            },
            RetentionLimits {
                transaction_timeout: Duration::from_secs(61),
                ..RetentionLimits::default()
            },
        ] {
            assert_eq!(limits.validate(), Err(RetentionError::InvalidLimits));
        }
    }

    #[tokio::test]
    async fn run_returns_immediately_when_already_stopped() {
        let (_stop, receiver) = tokio::sync::watch::channel(true);
        tokio::time::timeout(
            Duration::from_secs(1),
            run(
                "postgresql://unused".into(),
                Duration::from_secs(60),
                RetentionLimits::default(),
                receiver,
            ),
        )
        .await
        .expect("run stops")
        .expect("clean stop");
    }
}
