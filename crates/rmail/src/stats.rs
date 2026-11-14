//! Bounded local statistics counters.
//!
//! Fixed counter dimensions only: no labels, message content or unbounded maps.
//! [`StatsRegistry`] is the process-lifetime counter set; [`DailyStats`] keeps a
//! bounded number of UTC-day buckets for later Redis/monitoring export. This
//! module performs no I/O and makes no delivery or acceptance claim.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_DAILY_DAYS: usize = 31;
pub const DEFAULT_DAILY_DAYS: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Counter {
    SmtpConnections,
    SmtpMessages,
    SmtpRecipients,
    SmtpRejected,
    SmtpSpam,
    Delivered,
    Deferred,
    Bounced,
    Quarantined,
    AuthSuccess,
    AuthFailure,
    TlsSessions,
}

impl Counter {
    pub const ALL: [Self; 12] = [
        Self::SmtpConnections,
        Self::SmtpMessages,
        Self::SmtpRecipients,
        Self::SmtpRejected,
        Self::SmtpSpam,
        Self::Delivered,
        Self::Deferred,
        Self::Bounced,
        Self::Quarantined,
        Self::AuthSuccess,
        Self::AuthFailure,
        Self::TlsSessions,
    ];

    pub const fn index(self) -> usize {
        match self {
            Self::SmtpConnections => 0,
            Self::SmtpMessages => 1,
            Self::SmtpRecipients => 2,
            Self::SmtpRejected => 3,
            Self::SmtpSpam => 4,
            Self::Delivered => 5,
            Self::Deferred => 6,
            Self::Bounced => 7,
            Self::Quarantined => 8,
            Self::AuthSuccess => 9,
            Self::AuthFailure => 10,
            Self::TlsSessions => 11,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SmtpConnections => "smtp_connections",
            Self::SmtpMessages => "smtp_messages",
            Self::SmtpRecipients => "smtp_recipients",
            Self::SmtpRejected => "smtp_rejected",
            Self::SmtpSpam => "smtp_spam",
            Self::Delivered => "delivered",
            Self::Deferred => "deferred",
            Self::Bounced => "bounced",
            Self::Quarantined => "quarantined",
            Self::AuthSuccess => "auth_success",
            Self::AuthFailure => "auth_failure",
            Self::TlsSessions => "tls_sessions",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|counter| counter.as_str() == value)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatsSnapshot {
    values: [u64; Counter::ALL.len()],
}

impl StatsSnapshot {
    pub fn get(&self, counter: Counter) -> u64 {
        self.values[counter.index()]
    }

    pub fn values(&self) -> &[u64; Counter::ALL.len()] {
        &self.values
    }
}

/// Process-lifetime counters. Increment is atomic and saturating.
#[derive(Debug, Default)]
pub struct StatsRegistry {
    values: [AtomicU64; Counter::ALL.len()],
}

impl StatsRegistry {
    pub fn new() -> Self {
        Self {
            values: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    /// Add `amount` and return the new value. Overflow saturates at `u64::MAX`.
    pub fn increment(&self, counter: Counter, amount: u64) -> u64 {
        let cell = &self.values[counter.index()];
        let mut current = cell.load(Ordering::Relaxed);
        loop {
            let next = current.saturating_add(amount);
            match cell.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return next,
                Err(observed) => current = observed,
            }
        }
    }

    pub fn snapshot(&self) -> StatsSnapshot {
        let mut values = [0u64; Counter::ALL.len()];
        for (slot, cell) in values.iter_mut().zip(&self.values) {
            *slot = cell.load(Ordering::Relaxed);
        }
        StatsSnapshot { values }
    }

    pub fn reset(&self) {
        for cell in &self.values {
            cell.store(0, Ordering::Relaxed);
        }
    }
}

/// Bounded UTC-day counters. At most `max_days` buckets are retained; a new day
/// evicts the oldest bucket. No labels or per-user keys exist here.
/// Process counters plus the UTC-day buckets the admin dashboard reads.
#[derive(Clone, Debug)]
pub struct StatsRecorder {
    registry: std::sync::Arc<StatsRegistry>,
    daily: std::sync::Arc<DailyStats>,
}

impl StatsRecorder {
    pub fn new(registry: std::sync::Arc<StatsRegistry>, daily: std::sync::Arc<DailyStats>) -> Self {
        Self { registry, daily }
    }

    pub fn add(&self, counter: Counter, amount: u64) {
        if amount == 0 {
            return;
        }
        self.registry.increment(counter, amount);
        // A poisoned bucket lock only loses the daily view, never the counter.
        let _ = self
            .daily
            .record(utc_day(SystemTime::now()), counter, amount);
    }
}

#[derive(Debug)]
pub struct DailyStats {
    max_days: usize,
    days: Mutex<BTreeMap<u32, [u64; Counter::ALL.len()]>>,
}

impl DailyStats {
    pub fn new(max_days: usize) -> Option<Self> {
        if !(1..=MAX_DAILY_DAYS).contains(&max_days) {
            return None;
        }
        Some(Self {
            max_days,
            days: Mutex::new(BTreeMap::new()),
        })
    }

    pub fn record(&self, day: u32, counter: Counter, amount: u64) -> Result<u64, StatsError> {
        let mut days = self.days.lock().map_err(|_| StatsError::Poisoned)?;
        if !days.contains_key(&day) {
            if days.len() >= self.max_days {
                let oldest = days.keys().next().copied().ok_or(StatsError::Poisoned)?;
                days.remove(&oldest);
            }
            days.insert(day, [0; Counter::ALL.len()]);
        }
        let slot = days.get_mut(&day).ok_or(StatsError::Poisoned)?;
        let value = slot[counter.index()].saturating_add(amount);
        slot[counter.index()] = value;
        Ok(value)
    }

    pub fn get(&self, day: u32, counter: Counter) -> Result<Option<u64>, StatsError> {
        let days = self.days.lock().map_err(|_| StatsError::Poisoned)?;
        Ok(days.get(&day).map(|values| values[counter.index()]))
    }

    pub fn days(&self) -> Result<Vec<u32>, StatsError> {
        let days = self.days.lock().map_err(|_| StatsError::Poisoned)?;
        Ok(days.keys().copied().collect())
    }
}

impl Default for DailyStats {
    fn default() -> Self {
        Self::new(DEFAULT_DAILY_DAYS).expect("default day bound is valid")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatsError {
    Poisoned,
}

impl std::fmt::Display for StatsError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("statistics state is unavailable")
    }
}

impl std::error::Error for StatsError {}

/// Days since the Unix epoch in UTC, independent of the process timezone.
pub fn utc_day(timestamp: SystemTime) -> u32 {
    let seconds = timestamp
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    u32::try_from(seconds / 86_400).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn counter_names_round_trip_and_are_unique() {
        for counter in Counter::ALL {
            assert_eq!(Counter::parse(counter.as_str()), Some(counter));
            assert_eq!(Counter::ALL[counter.index()], counter);
        }
        assert_eq!(Counter::parse("unknown"), None);
        let mut names: Vec<_> = Counter::ALL.iter().map(|c| c.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), Counter::ALL.len());
    }

    #[test]
    fn registry_increments_and_snapshots_without_labels() {
        let registry = StatsRegistry::new();
        assert_eq!(registry.increment(Counter::SmtpConnections, 2), 2);
        assert_eq!(registry.increment(Counter::SmtpConnections, 3), 5);
        assert_eq!(registry.increment(Counter::Delivered, 1), 1);
        let snapshot = registry.snapshot();
        assert_eq!(snapshot.get(Counter::SmtpConnections), 5);
        assert_eq!(snapshot.get(Counter::Delivered), 1);
        assert_eq!(snapshot.get(Counter::Bounced), 0);
        assert_eq!(snapshot.values().len(), Counter::ALL.len());
        registry.reset();
        assert_eq!(registry.snapshot().get(Counter::SmtpConnections), 0);
    }

    #[test]
    fn daily_stats_are_bounded_and_drop_the_oldest_day() {
        let stats = DailyStats::new(2).unwrap();
        assert_eq!(stats.record(10, Counter::SmtpMessages, 1).unwrap(), 1);
        assert_eq!(stats.record(10, Counter::SmtpMessages, 4).unwrap(), 5);
        assert_eq!(stats.record(11, Counter::Delivered, 2).unwrap(), 2);
        assert_eq!(stats.days().unwrap(), vec![10, 11]);
        assert_eq!(stats.record(12, Counter::Bounced, 3).unwrap(), 3);
        assert_eq!(stats.days().unwrap(), vec![11, 12]);
        assert_eq!(stats.get(10, Counter::SmtpMessages).unwrap(), None);
        assert_eq!(stats.get(11, Counter::Delivered).unwrap(), Some(2));
        assert_eq!(stats.get(12, Counter::Bounced).unwrap(), Some(3));
    }

    #[test]
    fn daily_stats_reject_invalid_bounds() {
        assert!(DailyStats::new(0).is_none());
        assert!(DailyStats::new(MAX_DAILY_DAYS + 1).is_none());
    }

    #[test]
    fn utc_day_ignores_timezone_and_handles_pre_epoch() {
        assert_eq!(utc_day(UNIX_EPOCH), 0);
        assert_eq!(utc_day(UNIX_EPOCH + Duration::from_secs(86_399)), 0);
        assert_eq!(utc_day(UNIX_EPOCH + Duration::from_secs(86_400)), 1);
        assert_eq!(utc_day(UNIX_EPOCH - Duration::from_secs(1)), 0);
    }
}
