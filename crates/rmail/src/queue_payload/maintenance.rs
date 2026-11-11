//! One explicit bounded maintenance batch, never an app-pool or implicit migration.
//! [`reap_loop`] is the opt-in supervised wrapper around repeated batches.
use sqlx::{ConnectOptions, Connection, PgConnection, Row, postgres::PgConnectOptions};
use std::future::Future;
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::{Instant, timeout, timeout_at};

pub const MIN_REAP_INTERVAL: Duration = Duration::from_secs(1);
pub const MAX_REAP_INTERVAL: Duration = Duration::from_secs(86_400);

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
    InvalidInterval,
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
            Self::InvalidInterval => "invalid payload reaping interval",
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
        let row = sqlx::query("SELECT * FROM rmail.queue_payload_reap($1,$2,$3)")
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

/// Bounds for `PAYLOAD_REAP_INTERVAL_SECS`.
pub fn validate_reap_interval(interval: Duration) -> Result<(), ReapError> {
    if !(MIN_REAP_INTERVAL..=MAX_REAP_INTERVAL).contains(&interval) {
        return Err(ReapError::InvalidInterval);
    }
    Ok(())
}

struct ReapBatch {
    url: String,
    limits: ReapLimits,
}

impl ReapBatch {
    async fn run(&self) -> Result<ReapSummary, ReapError> {
        reap_expired(&self.url, self.limits).await
    }
}

/// Run one bounded batch immediately, then once per interval until `stop`.
///
/// Deterministic configuration errors (invalid URL/limits/interval) stop the
/// loop so the supervisor can fail startup. Transient database/timeout errors
/// are logged and retried on the next interval; an ambiguous commit is never
/// treated as success.
pub async fn reap_loop(
    url: String,
    limits: ReapLimits,
    interval: Duration,
    stop: watch::Receiver<bool>,
) -> Result<(), ReapError> {
    validate_reap_interval(interval)?;
    let batch = ReapBatch { url, limits };
    loop_impl(interval, stop, || batch.run()).await
}

async fn loop_impl<F, Fut>(
    interval: Duration,
    mut stop: watch::Receiver<bool>,
    mut batch: F,
) -> Result<(), ReapError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<ReapSummary, ReapError>>,
{
    loop {
        if *stop.borrow() {
            break;
        }
        match batch().await {
            Ok(summary) => eprintln!(
                "payload reaper: parents={} chunks={} bytes={} more={}",
                summary.parents_deleted,
                summary.chunks_deleted,
                summary.bytes_deleted,
                summary.more_expired
            ),
            Err(error @ (ReapError::InvalidLimits | ReapError::InvalidInterval)) => {
                return Err(error);
            }
            Err(ReapError::InvalidConfiguration) => return Err(ReapError::InvalidConfiguration),
            Err(error) => eprintln!("payload reaper failed: {error}"),
        }
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    break;
                }
            }
            _ = tokio::time::sleep(interval) => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn summary() -> ReapSummary {
        ReapSummary {
            parents_deleted: 1,
            chunks_deleted: 2,
            bytes_deleted: 3,
            parents_started: 1,
            more_expired: false,
        }
    }

    #[tokio::test]
    async fn loop_runs_a_batch_immediately_and_stops() {
        let calls = Arc::new(AtomicUsize::new(0));
        let (stop_tx, stop_rx) = watch::channel(false);
        let counter = calls.clone();
        let handle = tokio::spawn(loop_impl(MIN_REAP_INTERVAL, stop_rx, move || {
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, Ordering::Relaxed);
                Ok(summary())
            }
        }));
        for _ in 0..100 {
            if calls.load(Ordering::Relaxed) >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(calls.load(Ordering::Relaxed) >= 1);
        stop_tx.send_replace(true);
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn transient_failures_are_retried_but_configuration_errors_stop() {
        let calls = Arc::new(AtomicUsize::new(0));
        let (stop_tx, stop_rx) = watch::channel(false);
        let counter = calls.clone();
        let handle = tokio::spawn(loop_impl(MIN_REAP_INTERVAL, stop_rx, move || {
            let counter = counter.clone();
            async move {
                let call = counter.fetch_add(1, Ordering::Relaxed);
                if call == 0 {
                    Err(ReapError::Database)
                } else {
                    Ok(summary())
                }
            }
        }));
        for _ in 0..200 {
            if calls.load(Ordering::Relaxed) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(calls.load(Ordering::Relaxed) >= 2);
        stop_tx.send_replace(true);
        handle.await.unwrap().unwrap();

        let (_stop_tx, stop_rx) = watch::channel(false);
        let handle = tokio::spawn(loop_impl(MIN_REAP_INTERVAL, stop_rx, || async {
            Err(ReapError::InvalidConfiguration)
        }));
        assert_eq!(handle.await.unwrap(), Err(ReapError::InvalidConfiguration));
    }

    #[tokio::test]
    async fn already_stopped_and_invalid_inputs_do_not_touch_the_database() {
        let (_tx, rx) = watch::channel(true);
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        loop_impl(MIN_REAP_INTERVAL, rx, move || {
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, Ordering::Relaxed);
                Ok(summary())
            }
        })
        .await
        .unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 0);

        for interval in [
            Duration::ZERO,
            Duration::from_millis(999),
            MAX_REAP_INTERVAL + Duration::from_secs(1),
        ] {
            assert_eq!(
                validate_reap_interval(interval),
                Err(ReapError::InvalidInterval)
            );
        }
        assert!(validate_reap_interval(MIN_REAP_INTERVAL).is_ok());
        assert!(validate_reap_interval(MAX_REAP_INTERVAL).is_ok());

        let (_tx, rx) = watch::channel(false);
        assert_eq!(
            reap_loop(
                "not a connection string".into(),
                ReapLimits::default(),
                MIN_REAP_INTERVAL,
                rx
            )
            .await,
            Err(ReapError::InvalidConfiguration)
        );
    }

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
