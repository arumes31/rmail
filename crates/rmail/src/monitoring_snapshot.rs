//! Bounded monitoring snapshot: durable queue section and daily counters.
//!
//! [`queue_section`] lists the [`QueueSpool`] within an entry bound and derives
//! per-state counts plus the age of the oldest still-active message.
//! [`counters_section`] turns [`DailyStats`] into an ordered, complete table of
//! day buckets. The HTTP endpoint itself stays a thin consumer; no I/O happens
//! here beyond the spool's bounded directory listing.

use std::fmt;

use crate::queue_spool::{QueueError, QueueJob, QueuePolicy, QueueSpool, QueueState};
use crate::stats::{Counter, DailyStats, StatsError};

pub const MAX_JOBS: usize = 100_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotLimits {
    pub max_jobs: usize,
}

impl Default for SnapshotLimits {
    fn default() -> Self {
        Self { max_jobs: 10_000 }
    }
}

impl SnapshotLimits {
    pub fn validate(self) -> Result<(), SnapshotError> {
        if !(1..=MAX_JOBS).contains(&self.max_jobs) {
            return Err(SnapshotError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QueueSection {
    /// Jobs present in the listed spool window (all states).
    pub messages: usize,
    /// Recipients across those jobs.
    pub recipients: usize,
    pub pending: usize,
    pub deferred: usize,
    pub delivered: usize,
    pub failed: usize,
    /// Pending + deferred jobs (still eligible for a delivery attempt).
    pub active: usize,
    /// Age in seconds of the oldest active job, if any.
    pub oldest_age_seconds: Option<u64>,
    /// The listing hit `max_jobs`; counts describe only the listed window.
    pub truncated: bool,
    /// Non-job entries or symlinks skipped by the spool listing.
    pub skipped: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DailyCounters {
    pub day: u32,
    /// Every known counter in a fixed order, including zeros.
    pub values: Vec<(String, u64)>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MonitoringSnapshot {
    pub queue: QueueSection,
    pub daily: Vec<DailyCounters>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotError {
    InvalidLimits,
    Queue(QueueError),
    Stats(StatsError),
}

impl fmt::Display for SnapshotError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits => formatter.write_str("invalid monitoring snapshot limits"),
            Self::Queue(error) => write!(formatter, "monitoring queue snapshot: {error}"),
            Self::Stats(error) => write!(formatter, "monitoring counter snapshot: {error}"),
        }
    }
}

impl std::error::Error for SnapshotError {}

impl From<QueueError> for SnapshotError {
    fn from(error: QueueError) -> Self {
        Self::Queue(error)
    }
}

impl From<StatsError> for SnapshotError {
    fn from(error: StatsError) -> Self {
        Self::Stats(error)
    }
}

/// Derive the queue section from one bounded spool listing.
pub fn queue_section(
    spool: &QueueSpool,
    policy: QueuePolicy,
    now: u64,
    limits: SnapshotLimits,
) -> Result<QueueSection, SnapshotError> {
    limits.validate()?;
    policy
        .validate()
        .map_err(|_| SnapshotError::Queue(QueueError::InvalidPolicy))?;
    // Heads only: the counts never need a message payload.
    let listing = spool.list_heads(limits.max_jobs, |_| true)?;
    let mut section = QueueSection {
        messages: listing.jobs.len(),
        truncated: listing.truncated,
        skipped: listing.skipped,
        ..QueueSection::default()
    };
    let mut oldest_created: Option<u64> = None;
    for (_, job) in &listing.jobs {
        section.recipients = section.recipients.saturating_add(job.recipients.len());
        match job.state(now, policy) {
            QueueState::Pending => section.pending += 1,
            QueueState::Deferred => section.deferred += 1,
            QueueState::Delivered => section.delivered += 1,
            QueueState::Failed => section.failed += 1,
        }
        if is_active(job, now, policy) {
            section.active += 1;
            oldest_created = Some(match oldest_created {
                Some(created) => created.min(job.created_at),
                None => job.created_at,
            });
        }
    }
    section.oldest_age_seconds = oldest_created.map(|created| now.saturating_sub(created));
    Ok(section)
}

fn is_active(job: &QueueJob, now: u64, policy: QueuePolicy) -> bool {
    matches!(
        job.state(now, policy),
        QueueState::Pending | QueueState::Deferred
    )
}

/// Ordered UTC-day counter buckets, oldest first, with every counter present.
pub fn counters_section(stats: &DailyStats) -> Result<Vec<DailyCounters>, StatsError> {
    let days = stats.days()?;
    let mut out = Vec::with_capacity(days.len());
    for day in days {
        let mut values = Vec::with_capacity(Counter::ALL.len());
        for counter in Counter::ALL {
            values.push((
                counter.as_str().to_owned(),
                stats.get(day, counter)?.unwrap_or(0),
            ));
        }
        out.push(DailyCounters { day, values });
    }
    Ok(out)
}

/// One call for a monitoring handler: queue window plus daily counters.
pub fn snapshot(
    spool: &QueueSpool,
    stats: &DailyStats,
    policy: QueuePolicy,
    now: u64,
    limits: SnapshotLimits,
) -> Result<MonitoringSnapshot, SnapshotError> {
    Ok(MonitoringSnapshot {
        queue: queue_section(spool, policy, now, limits)?,
        daily: counters_section(stats)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::queue_spool::{RecipientOutcome, RecipientState};
    use crate::stats::Counter;

    fn policy() -> QueuePolicy {
        QueuePolicy {
            base_retry_secs: 10,
            max_retry_secs: 40,
            max_attempts: 3,
            expiry_secs: 100,
        }
    }

    fn spool() -> (tempfile::TempDir, QueueSpool) {
        let root = tempfile::tempdir().unwrap();
        let spool = QueueSpool::create(root.path().join("queue")).unwrap();
        (root, spool)
    }

    fn job(id: &str, created: u64) -> QueueJob {
        QueueJob::new(
            id,
            "sender@example.org",
            vec![RecipientState::new("alice@example.test").unwrap()],
            format!("Subject: {id}\r\n\r\nbody\r\n").into_bytes(),
            created,
            policy(),
        )
        .unwrap()
    }

    #[test]
    fn queue_section_derives_counts_and_oldest_active_age() {
        let (_root, spool) = spool();

        let pending = job("a-pending", 100);
        spool.publish(&pending).unwrap();

        let mut deferred = job("b-deferred", 90);
        deferred.attempts = 1;
        deferred.next_attempt_at = 150;
        spool.publish(&deferred).unwrap();

        let mut delivered = job("c-delivered", 80);
        delivered
            .record_outcome(0, RecipientOutcome::Delivered, Some("2.0.0 ok"))
            .unwrap();
        spool.publish(&delivered).unwrap();

        let mut failed = job("d-failed", 90);
        failed.attempts = 3;
        spool.publish(&failed).unwrap();

        let mut oldest = job("e-oldest", 50);
        oldest.attempts = 1;
        spool.publish(&oldest).unwrap();

        let section = queue_section(&spool, policy(), 110, SnapshotLimits::default()).unwrap();
        assert_eq!(
            section,
            QueueSection {
                messages: 5,
                recipients: 5,
                pending: 1,
                deferred: 2,
                delivered: 1,
                failed: 1,
                active: 3,
                oldest_age_seconds: Some(60),
                truncated: false,
                skipped: 0,
            }
        );
    }

    #[test]
    fn no_active_jobs_leave_the_age_empty() {
        let (_root, spool) = spool();
        let mut delivered = job("delivered", 10);
        delivered
            .record_outcome(0, RecipientOutcome::Delivered, None)
            .unwrap();
        spool.publish(&delivered).unwrap();
        let mut failed = job("failed", 10);
        failed.attempts = 3;
        spool.publish(&failed).unwrap();

        let section = queue_section(&spool, policy(), 500, SnapshotLimits::default()).unwrap();
        assert_eq!(section.active, 0);
        assert_eq!(section.oldest_age_seconds, None);
        assert_eq!(section.delivered, 1);
        assert_eq!(section.failed, 1);
    }

    #[test]
    fn listing_window_is_bounded_and_reports_truncation() {
        let (_root, spool) = spool();
        for id in ["d", "a", "c", "b"] {
            spool.publish(&job(id, 0)).unwrap();
        }
        let section = queue_section(&spool, policy(), 10, SnapshotLimits { max_jobs: 2 }).unwrap();
        assert_eq!(section.messages, 2);
        assert!(section.truncated);
        assert_eq!(section.active, 2);
        assert_eq!(section.oldest_age_seconds, Some(10));

        let complete =
            queue_section(&spool, policy(), 10, SnapshotLimits { max_jobs: 10 }).unwrap();
        assert_eq!(complete.messages, 4);
        assert!(!complete.truncated);
    }

    #[test]
    fn corrupt_jobs_are_skipped_and_invalid_limits_fail_closed() {
        let (_root, spool) = spool();
        spool.publish(&job("job", 0)).unwrap();
        let path = spool.root().join("jobs").join("job.job");
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.push(b'x');
        std::fs::write(&path, bytes).unwrap();
        let section = queue_section(&spool, policy(), 0, SnapshotLimits::default()).unwrap();
        assert_eq!(section.messages, 0);

        for max_jobs in [0, MAX_JOBS + 1] {
            assert_eq!(
                SnapshotLimits { max_jobs }.validate(),
                Err(SnapshotError::InvalidLimits)
            );
            assert_eq!(
                queue_section(&spool, policy(), 0, SnapshotLimits { max_jobs }),
                Err(SnapshotError::InvalidLimits)
            );
        }
    }

    #[test]
    fn daily_counters_are_ordered_complete_and_zero_filled() {
        let stats = DailyStats::new(3).unwrap();
        stats.record(20_001, Counter::Delivered, 2).unwrap();
        stats.record(20_000, Counter::SmtpMessages, 5).unwrap();
        stats.record(20_001, Counter::Deferred, 1).unwrap();

        let section = counters_section(&stats).unwrap();
        assert_eq!(section.len(), 2);
        assert_eq!(section[0].day, 20_000);
        assert_eq!(section[1].day, 20_001);
        assert_eq!(section[0].values.len(), Counter::ALL.len());

        let value = |day: usize, name: &str| {
            section[day]
                .values
                .iter()
                .find(|(counter, _)| counter == name)
                .map(|(_, value)| *value)
                .unwrap()
        };
        assert_eq!(value(0, "smtp_messages"), 5);
        assert_eq!(value(0, "delivered"), 0);
        assert_eq!(value(1, "delivered"), 2);
        assert_eq!(value(1, "deferred"), 1);
    }

    #[test]
    fn a_combined_snapshot_contains_both_sections() {
        let (_root, spool) = spool();
        spool.publish(&job("job", 100)).unwrap();
        let stats = DailyStats::new(2).unwrap();
        stats.record(20_000, Counter::SmtpMessages, 1).unwrap();

        let snapshot = snapshot(&spool, &stats, policy(), 110, SnapshotLimits::default()).unwrap();
        assert_eq!(snapshot.queue.messages, 1);
        assert_eq!(snapshot.queue.oldest_age_seconds, Some(10));
        assert_eq!(snapshot.daily.len(), 1);
        assert_eq!(snapshot.daily[0].day, 20_000);
    }
}
