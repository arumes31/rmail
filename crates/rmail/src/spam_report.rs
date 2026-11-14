//! Bounded spam/ham report pipeline.
//!
//! A user moving a message into Junk should train "spam" once; moving it out
//! should train "ham". This module validates the report, de-duplicates identical
//! messages per direction within a TTL, rate-limits each user and forwards the
//! bytes to a caller-supplied trainer seam. It does not run `sa-learn`, contact
//! Rspamd or touch a mailbox.
//!
//! Passwords/credentials are not involved; only the message digest, user
//! address and bounded bytes are handled.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use sha2::{Digest, Sha256};

pub const MAX_MESSAGE_BYTES: usize = 50 * 1024 * 1024;
pub const MAX_REPORTS_PER_WINDOW: u32 = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReportKind {
    Spam,
    Ham,
}

impl ReportKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Spam => "spam",
            Self::Ham => "ham",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReportLimits {
    pub max_message_bytes: usize,
    pub max_reports_per_window: u32,
    pub window_secs: u64,
    /// How long an identical (digest, kind) report is considered a duplicate.
    pub dedupe_secs: u64,
    pub max_tracked_digests: usize,
}

impl Default for ReportLimits {
    fn default() -> Self {
        Self {
            max_message_bytes: MAX_MESSAGE_BYTES,
            max_reports_per_window: MAX_REPORTS_PER_WINDOW,
            window_secs: 60,
            dedupe_secs: 24 * 60 * 60,
            max_tracked_digests: 100_000,
        }
    }
}

impl ReportLimits {
    pub fn validate(self) -> Result<(), ReportError> {
        if !(1..=1024 * 1024 * 1024).contains(&self.max_message_bytes)
            || !(1..=10_000).contains(&self.max_reports_per_window)
            || self.window_secs == 0
            || self.window_secs > 86_400
            || self.dedupe_secs == 0
            || self.dedupe_secs > 30 * 24 * 60 * 60
            || !(1..=1_000_000).contains(&self.max_tracked_digests)
        {
            return Err(ReportError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportOutcome {
    Trained,
    /// The same message was already trained in this direction inside the TTL.
    Duplicate,
    RateLimited,
    TooLarge,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportError {
    InvalidLimits,
    InvalidUser,
    EmptyMessage,
    Trainer,
}

impl fmt::Display for ReportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid spam report limits",
            Self::InvalidUser => "invalid spam report user",
            Self::EmptyMessage => "empty spam report message",
            Self::Trainer => "spam trainer failed",
        })
    }
}

impl std::error::Error for ReportError {}

/// Seam implemented by a real trainer (sa-learn/Rspamd). Must be idempotent
/// enough for retries; this module already suppresses duplicates.
pub trait SpamTrainer {
    fn train(&mut self, kind: ReportKind, message: &[u8]) -> Result<(), TrainFailure>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrainFailure;

impl fmt::Display for TrainFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("spam trainer failed")
    }
}

impl std::error::Error for TrainFailure {}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReportCounters {
    pub spam_trained: u64,
    pub ham_trained: u64,
    pub duplicates: u64,
    pub rate_limited: u64,
    pub failed: u64,
}

#[derive(Default)]
struct UserWindow {
    window_start: u64,
    reports: u32,
}

pub struct SpamReporter<T: SpamTrainer> {
    limits: ReportLimits,
    trainer: T,
    windows: BTreeMap<String, UserWindow>,
    digests: BTreeSet<(u64, [u8; 32], ReportKind)>,
    counters: ReportCounters,
}

impl<T: SpamTrainer> SpamReporter<T> {
    pub fn new(limits: ReportLimits, trainer: T) -> Result<Self, ReportError> {
        limits.validate()?;
        Ok(Self {
            limits,
            trainer,
            windows: BTreeMap::new(),
            digests: BTreeSet::new(),
            counters: ReportCounters::default(),
        })
    }

    pub fn counters(&self) -> ReportCounters {
        self.counters
    }

    pub fn train(
        &mut self,
        user: &str,
        kind: ReportKind,
        message: &[u8],
        now: u64,
    ) -> Result<ReportOutcome, ReportError> {
        let user = normalize_user(user)?;
        if message.is_empty() {
            return Err(ReportError::EmptyMessage);
        }
        if message.len() > self.limits.max_message_bytes {
            self.counters.failed = self.counters.failed.saturating_add(1);
            return Ok(ReportOutcome::TooLarge);
        }
        self.prune(now);

        let hashed = Sha256::digest(message);
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&hashed);
        let bucket = now / self.limits.dedupe_secs;
        let key = (bucket, digest, kind);
        if self.digests.contains(&key) {
            self.counters.duplicates = self.counters.duplicates.saturating_add(1);
            return Ok(ReportOutcome::Duplicate);
        }

        let window = self.windows.entry(user.clone()).or_insert(UserWindow {
            window_start: now,
            reports: 0,
        });
        if now.saturating_sub(window.window_start) >= self.limits.window_secs {
            window.window_start = now;
            window.reports = 0;
        }
        if window.reports >= self.limits.max_reports_per_window {
            self.counters.rate_limited = self.counters.rate_limited.saturating_add(1);
            return Ok(ReportOutcome::RateLimited);
        }

        if self.trainer.train(kind, message).is_err() {
            self.counters.failed = self.counters.failed.saturating_add(1);
            return Err(ReportError::Trainer);
        }
        if let Some(window) = self.windows.get_mut(&user) {
            window.reports = window.reports.saturating_add(1);
        }
        if self.digests.len() >= self.limits.max_tracked_digests {
            // Ordered by bucket first, so this drops the oldest bucket.
            if let Some(oldest) = self.digests.iter().next().copied() {
                self.digests.remove(&oldest);
            }
        }
        self.digests.insert(key);
        match kind {
            ReportKind::Spam => {
                self.counters.spam_trained = self.counters.spam_trained.saturating_add(1)
            }
            ReportKind::Ham => {
                self.counters.ham_trained = self.counters.ham_trained.saturating_add(1)
            }
        }
        Ok(ReportOutcome::Trained)
    }

    fn prune(&mut self, now: u64) {
        let buckets = self.limits.dedupe_secs;
        self.digests
            .retain(|(bucket, _, _)| now.saturating_sub(bucket.saturating_mul(buckets)) < buckets);
        let window = self.limits.window_secs;
        self.windows
            .retain(|_, state| now.saturating_sub(state.window_start) < window);
    }
}

fn normalize_user(user: &str) -> Result<String, ReportError> {
    let user = user.trim();
    if user.is_empty()
        || user.len() > 320
        || !user.contains('@')
        || user
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err(ReportError::InvalidUser);
    }
    Ok(user.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct FakeTrainer {
        calls: Vec<(ReportKind, Vec<u8>)>,
        fail: bool,
    }

    impl SpamTrainer for FakeTrainer {
        fn train(&mut self, kind: ReportKind, message: &[u8]) -> Result<(), TrainFailure> {
            if self.fail {
                return Err(TrainFailure);
            }
            self.calls.push((kind, message.to_vec()));
            Ok(())
        }
    }

    fn limits() -> ReportLimits {
        ReportLimits {
            max_message_bytes: 32,
            max_reports_per_window: 3,
            window_secs: 10,
            dedupe_secs: 100,
            max_tracked_digests: 2,
        }
    }

    #[test]
    fn trains_spam_and_ham_once_per_message() {
        let mut reporter = SpamReporter::new(limits(), FakeTrainer::default()).unwrap();
        assert_eq!(
            reporter.train("alice@example.test", ReportKind::Spam, b"one", 0),
            Ok(ReportOutcome::Trained)
        );
        assert_eq!(
            reporter.train("alice@example.test", ReportKind::Spam, b"one", 1),
            Ok(ReportOutcome::Duplicate)
        );
        assert_eq!(
            reporter.train("alice@example.test", ReportKind::Ham, b"one", 2),
            Ok(ReportOutcome::Trained)
        );
        assert_eq!(
            reporter.train("bob@example.test", ReportKind::Spam, b"two", 3),
            Ok(ReportOutcome::Trained)
        );
        let counters = reporter.counters();
        assert_eq!(counters.spam_trained, 2);
        assert_eq!(counters.ham_trained, 1);
        assert_eq!(counters.duplicates, 1);
    }

    #[test]
    fn rate_limit_is_per_user_and_resets_after_the_window() {
        let mut reporter = SpamReporter::new(limits(), FakeTrainer::default()).unwrap();
        for index in 0..3 {
            assert_eq!(
                reporter.train("alice@example.test", ReportKind::Spam, &[index], 0),
                Ok(ReportOutcome::Trained)
            );
        }
        assert_eq!(
            reporter.train("alice@example.test", ReportKind::Spam, b"x", 5),
            Ok(ReportOutcome::RateLimited)
        );
        assert_eq!(
            reporter.train("bob@example.test", ReportKind::Spam, b"x", 5),
            Ok(ReportOutcome::Trained)
        );
        assert_eq!(
            reporter.train("alice@example.test", ReportKind::Spam, b"y", 10),
            Ok(ReportOutcome::Trained)
        );
        assert_eq!(reporter.counters().rate_limited, 1);
    }

    #[test]
    fn duplicate_ttl_is_bucketed() {
        let mut reporter = SpamReporter::new(limits(), FakeTrainer::default()).unwrap();
        assert_eq!(
            reporter.train("a@example.test", ReportKind::Spam, b"m", 0),
            Ok(ReportOutcome::Trained)
        );
        assert_eq!(
            reporter.train("a@example.test", ReportKind::Spam, b"m", 99),
            Ok(ReportOutcome::Duplicate)
        );
        assert_eq!(
            reporter.train("a@example.test", ReportKind::Spam, b"m", 100),
            Ok(ReportOutcome::Trained)
        );
    }

    #[test]
    fn oversized_invalid_and_failed_reports_are_handled() {
        let mut reporter = SpamReporter::new(limits(), FakeTrainer::default()).unwrap();
        assert_eq!(
            reporter.train("a@example.test", ReportKind::Spam, &[0u8; 33], 0),
            Ok(ReportOutcome::TooLarge)
        );
        assert_eq!(
            reporter.train("", ReportKind::Spam, b"x", 0),
            Err(ReportError::InvalidUser)
        );
        assert_eq!(
            reporter.train("a@example.test", ReportKind::Ham, b"", 0),
            Err(ReportError::EmptyMessage)
        );
        let mut failing = SpamReporter::new(
            limits(),
            FakeTrainer {
                calls: Vec::new(),
                fail: true,
            },
        )
        .unwrap();
        assert_eq!(
            failing.train("a@example.test", ReportKind::Spam, b"x", 0),
            Err(ReportError::Trainer)
        );
        assert_eq!(failing.counters().failed, 1);
    }

    #[test]
    fn limits_and_digest_bound_are_enforced() {
        for bad in [
            ReportLimits {
                max_message_bytes: 0,
                ..limits()
            },
            ReportLimits {
                max_reports_per_window: 0,
                ..limits()
            },
            ReportLimits {
                window_secs: 0,
                ..limits()
            },
            ReportLimits {
                dedupe_secs: 0,
                ..limits()
            },
            ReportLimits {
                max_tracked_digests: 0,
                ..limits()
            },
        ] {
            assert_eq!(bad.validate(), Err(ReportError::InvalidLimits));
        }
        let mut reporter = SpamReporter::new(limits(), FakeTrainer::default()).unwrap();
        for index in 0..3u8 {
            assert_eq!(
                reporter.train("a@example.test", ReportKind::Spam, &[index], 0),
                Ok(ReportOutcome::Trained)
            );
        }
        assert_eq!(
            reporter.train("a@example.test", ReportKind::Spam, b"new", 0),
            Ok(ReportOutcome::RateLimited)
        );
    }
}
