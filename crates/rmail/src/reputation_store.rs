//! Bounded reputation state: karma, known senders and guard counters.
//!
//! State is in-memory and caller-owned (karma and known senders can be
//! snapshotted to a file under the data directory); time is an explicit `u64` second
//! value so decay, TTL expiry and notice windows are deterministic. The MX
//! session uses karma (via connection checks) and known senders (replies to
//! our users skip greylisting); nothing here delivers mail.
//!
//! - [`KarmaStore`] keeps one integer score per key with half-life decay and a
//!   hard TTL; expired entries are dropped and the map is capped.
//! - [`KnownSenders`] is a bounded, expiring, case-insensitive address set.
//! - [`GuardCounters`] counts hits in a fixed window and de-duplicates one
//!   notice per key and window.

use std::collections::HashMap;
use std::fmt;

pub const MAX_ENTRIES_CEILING: usize = 100_000;
pub const MAX_TTL_SECS: u64 = 365 * 24 * 60 * 60;

/// Seconds since the Unix epoch, the clock these stores are fed with.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
pub const MAX_KEY_BYTES: usize = 320;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReputationLimits {
    pub max_entries: usize,
    pub ttl_secs: u64,
    pub half_life_secs: u64,
}

impl Default for ReputationLimits {
    fn default() -> Self {
        Self {
            max_entries: 10_000,
            ttl_secs: 24 * 60 * 60,
            half_life_secs: 6 * 60 * 60,
        }
    }
}

impl ReputationLimits {
    pub fn validate(self) -> Result<(), ReputationError> {
        if !(1..=MAX_ENTRIES_CEILING).contains(&self.max_entries)
            || self.ttl_secs == 0
            || self.ttl_secs > MAX_TTL_SECS
            || self.half_life_secs == 0
            || self.half_life_secs > self.ttl_secs
        {
            return Err(ReputationError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReputationError {
    InvalidLimits,
    InvalidKey,
}

impl fmt::Display for ReputationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid reputation limits",
            Self::InvalidKey => "invalid reputation key",
        })
    }
}

impl std::error::Error for ReputationError {}

#[derive(Clone, Copy, Debug)]
struct KarmaEntry {
    score: i64,
    updated: u64,
}

/// Bounded decaying karma scores.
#[derive(Debug)]
pub struct KarmaStore {
    limits: ReputationLimits,
    entries: HashMap<String, KarmaEntry>,
}

impl KarmaStore {
    pub fn new(limits: ReputationLimits) -> Result<Self, ReputationError> {
        limits.validate()?;
        Ok(Self {
            limits,
            entries: HashMap::new(),
        })
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Add `delta` at `now` and return the new raw (undecayed) score.
    pub fn record(&mut self, key: &str, delta: i64, now: u64) -> Result<i64, ReputationError> {
        validate_key(key)?;
        self.prune(now);
        if !self.entries.contains_key(key)
            && self.entries.len() >= self.limits.max_entries
            && let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.updated)
                .map(|(key, _)| key.clone())
        {
            self.entries.remove(&oldest);
        }
        let entry = self.entries.entry(key.to_owned()).or_insert(KarmaEntry {
            score: 0,
            updated: now,
        });
        // Apply the decay accrued since the last update before restarting the
        // clock; otherwise every new hit would restore the undecayed score.
        let age = now.saturating_sub(entry.updated);
        entry.score = decay(entry.score, age, self.limits.half_life_secs).saturating_add(delta);
        entry.updated = now;
        Ok(entry.score)
    }

    /// Decayed score at `now` (`None` when absent or expired).
    pub fn score(&self, key: &str, now: u64) -> Option<i64> {
        let entry = self.entries.get(key)?;
        let age = now.saturating_sub(entry.updated);
        if age >= self.limits.ttl_secs {
            return None;
        }
        Some(decay(entry.score, age, self.limits.half_life_secs))
    }

    /// Remove entries whose TTL has elapsed.
    pub fn prune(&mut self, now: u64) {
        let ttl = self.limits.ttl_secs;
        self.entries
            .retain(|_, entry| now.saturating_sub(entry.updated) < ttl);
    }

    /// Every entry as `(key, raw score, last update)`, for a snapshot.
    pub fn entries(&self) -> Vec<(String, i64, u64)> {
        self.entries
            .iter()
            .map(|(key, entry)| (key.clone(), entry.score, entry.updated))
            .collect()
    }

    /// Load snapshot entries. Invalid keys, expired entries and entries past
    /// the size limit are skipped, so a damaged snapshot cannot grow the table.
    pub fn restore(&mut self, entries: impl IntoIterator<Item = (String, i64, u64)>, now: u64) {
        for (key, score, updated) in entries {
            if validate_key(&key).is_err()
                || now.saturating_sub(updated) >= self.limits.ttl_secs
                || updated > now
                || self.entries.len() >= self.limits.max_entries
            {
                continue;
            }
            self.entries.insert(key, KarmaEntry { score, updated });
        }
    }

    /// Live (unexpired) decayed scores, lowest first, at most `limit`.
    pub fn live_entries(&self, now: u64, limit: usize) -> Vec<(String, i64)> {
        let mut live: Vec<(String, i64)> = self
            .entries
            .keys()
            .filter_map(|key| Some((key.clone(), self.score(key, now)?)))
            .collect();
        live.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        live.truncate(limit);
        live
    }

    /// Forget `key`; `true` when it had an entry.
    pub fn remove(&mut self, key: &str) -> bool {
        self.entries.remove(key).is_some()
    }
}

fn decay(score: i64, age: u64, half_life: u64) -> i64 {
    let halvings = age / half_life;
    if halvings == 0 {
        return score;
    }
    if halvings >= 32 {
        return 0;
    }
    score / (1i64 << halvings)
}

/// Bounded, expiring set of known sender addresses.
#[derive(Debug)]
pub struct KnownSenders {
    max_entries: usize,
    ttl_secs: u64,
    entries: HashMap<String, u64>,
}

impl KnownSenders {
    pub fn new(max_entries: usize, ttl_secs: u64) -> Result<Self, ReputationError> {
        if !(1..=MAX_ENTRIES_CEILING).contains(&max_entries)
            || ttl_secs == 0
            || ttl_secs > MAX_TTL_SECS
        {
            return Err(ReputationError::InvalidLimits);
        }
        Ok(Self {
            max_entries,
            ttl_secs,
            entries: HashMap::new(),
        })
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Record `address` as known; addresses are case-insensitive.
    pub fn add(&mut self, address: &str, now: u64) -> Result<(), ReputationError> {
        let address = normalize_address(address)?;
        self.prune(now);
        if !self.entries.contains_key(&address)
            && self.entries.len() >= self.max_entries
            && let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, seen)| **seen)
                .map(|(address, _)| address.clone())
        {
            self.entries.remove(&oldest);
        }
        self.entries.insert(address, now);
        Ok(())
    }

    pub fn is_known(&self, address: &str, now: u64) -> bool {
        let Ok(address) = normalize_address(address) else {
            return false;
        };
        self.entries
            .get(&address)
            .is_some_and(|seen| now.saturating_sub(*seen) < self.ttl_secs)
    }

    pub fn prune(&mut self, now: u64) {
        let ttl = self.ttl_secs;
        self.entries
            .retain(|_, seen| now.saturating_sub(*seen) < ttl);
    }

    /// One `address seen` line per entry.
    pub fn snapshot(&self) -> String {
        self.entries
            .iter()
            .map(|(address, seen)| {
                format!(
                    "{address} {seen}
"
                )
            })
            .collect()
    }

    /// Replace the set with a [`Self::snapshot`]. Any malformed line rejects
    /// the whole snapshot (the set stays unchanged); expired and future
    /// entries are dropped and only the newest `max_entries` are kept.
    pub fn restore(&mut self, snapshot: &str, now: u64) -> Result<usize, ReputationError> {
        let mut entries = Vec::new();
        for line in snapshot.lines() {
            let mut fields = line.split(' ');
            let (Some(address), Some(seen), None) = (fields.next(), fields.next(), fields.next())
            else {
                return Err(ReputationError::InvalidKey);
            };
            let address = normalize_address(address)?;
            let seen: u64 = seen.parse().map_err(|_| ReputationError::InvalidKey)?;
            if seen <= now && now - seen < self.ttl_secs {
                entries.push((address, seen));
            }
        }
        entries.sort_unstable_by_key(|(_, seen)| std::cmp::Reverse(*seen));
        entries.truncate(self.max_entries);
        self.entries = entries.into_iter().collect();
        Ok(self.entries.len())
    }
}

/// Write the known-senders set to `path`, replacing the file atomically.
pub fn save_known_senders(
    known: &std::sync::Mutex<KnownSenders>,
    path: &std::path::Path,
) -> std::io::Result<()> {
    let text = known
        .lock()
        .map_err(|_| std::io::Error::other("known senders lock poisoned"))?
        .snapshot();
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(tmp, path)
}

/// Load a file written by [`save_known_senders`]; a missing file is empty and
/// a damaged one is an error that leaves the set empty.
pub fn load_known_senders(
    known: &std::sync::Mutex<KnownSenders>,
    path: &std::path::Path,
) -> std::io::Result<usize> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error),
    };
    known
        .lock()
        .map_err(|_| std::io::Error::other("known senders lock poisoned"))?
        .restore(&text, unix_now())
        .map_err(std::io::Error::other)
}

/// Run `save` every five minutes and once more when `stop` fires.
pub async fn persist_loop(
    what: &'static str,
    mut stop: tokio::sync::watch::Receiver<bool>,
    save: impl Fn() -> std::io::Result<()>,
) -> Result<(), &'static str> {
    loop {
        let stopping = tokio::select! {
            changed = stop.changed() => changed.is_err() || *stop.borrow(),
            _ = tokio::time::sleep(std::time::Duration::from_secs(300)) => false,
        };
        if save().is_err() {
            eprintln!("{what} state could not be saved");
        }
        if stopping {
            return Ok(());
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct GuardEntry {
    window_start: u64,
    hits: u64,
    notified: bool,
}

/// Fixed-window hit counters with one notice per key and window.
#[derive(Debug)]
pub struct GuardCounters {
    max_entries: usize,
    window_secs: u64,
    entries: HashMap<String, GuardEntry>,
}

impl GuardCounters {
    pub fn new(max_entries: usize, window_secs: u64) -> Result<Self, ReputationError> {
        if !(1..=MAX_ENTRIES_CEILING).contains(&max_entries)
            || window_secs == 0
            || window_secs > MAX_TTL_SECS
        {
            return Err(ReputationError::InvalidLimits);
        }
        Ok(Self {
            max_entries,
            window_secs,
            entries: HashMap::new(),
        })
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Increment and return the hit count inside the current window.
    pub fn hit(&mut self, key: &str, now: u64) -> Result<u64, ReputationError> {
        validate_key(key)?;
        self.prune(now);
        if !self.entries.contains_key(key)
            && self.entries.len() >= self.max_entries
            && let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.window_start)
                .map(|(key, _)| key.clone())
        {
            self.entries.remove(&oldest);
        }
        let entry = self.entries.entry(key.to_owned()).or_insert(GuardEntry {
            window_start: now,
            hits: 0,
            notified: false,
        });
        if now.saturating_sub(entry.window_start) >= self.window_secs {
            entry.window_start = now;
            entry.hits = 0;
            entry.notified = false;
        }
        entry.hits = entry.hits.saturating_add(1);
        Ok(entry.hits)
    }

    /// True exactly once per key and window.
    pub fn notice_once(&mut self, key: &str, now: u64) -> Result<bool, ReputationError> {
        validate_key(key)?;
        self.prune(now);
        if !self.entries.contains_key(key)
            && self.entries.len() >= self.max_entries
            && let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.window_start)
                .map(|(key, _)| key.clone())
        {
            self.entries.remove(&oldest);
        }
        let entry = self.entries.entry(key.to_owned()).or_insert(GuardEntry {
            window_start: now,
            hits: 0,
            notified: false,
        });
        if now.saturating_sub(entry.window_start) >= self.window_secs {
            entry.window_start = now;
            entry.hits = 0;
            entry.notified = false;
        }
        if entry.notified {
            return Ok(false);
        }
        entry.notified = true;
        Ok(true)
    }

    pub fn prune(&mut self, now: u64) {
        let window = self.window_secs;
        self.entries
            .retain(|_, entry| now.saturating_sub(entry.window_start) < window);
    }
}

fn validate_key(key: &str) -> Result<(), ReputationError> {
    if key.is_empty()
        || key.len() > MAX_KEY_BYTES
        || key.chars().any(|character| character.is_control())
    {
        return Err(ReputationError::InvalidKey);
    }
    Ok(())
}

fn normalize_address(address: &str) -> Result<String, ReputationError> {
    let address = address.trim();
    if address.is_empty()
        || address.len() > MAX_KEY_BYTES
        || !address.contains('@')
        || address
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err(ReputationError::InvalidKey);
    }
    Ok(address.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> ReputationLimits {
        ReputationLimits {
            max_entries: 2,
            ttl_secs: 100,
            half_life_secs: 10,
        }
    }

    #[test]
    fn karma_decays_by_half_life_and_expires_at_ttl() {
        let mut karma = KarmaStore::new(limits()).unwrap();
        assert_eq!(karma.record("ip", 80, 1_000).unwrap(), 80);
        assert_eq!(karma.score("ip", 1_000), Some(80));
        assert_eq!(karma.score("ip", 1_010), Some(40));
        assert_eq!(karma.score("ip", 1_030), Some(10));
        assert_eq!(karma.score("ip", 1_099), Some(0));
        assert_eq!(karma.score("ip", 1_100), None);
        assert_eq!(karma.score("missing", 1_000), None);
        assert_eq!(karma.record("", 1, 0), Err(ReputationError::InvalidKey));
    }

    #[test]
    fn karma_record_keeps_accrued_decay() {
        let mut karma = KarmaStore::new(limits()).unwrap();
        karma.record("ip", 80, 0).unwrap();
        // Two half-lives later 80 has decayed to 20; a new hit adds to that.
        assert_eq!(karma.record("ip", 1, 20).unwrap(), 21);
        assert_eq!(karma.score("ip", 20), Some(21));
    }

    #[test]
    fn karma_saturates_and_evicts_the_oldest_entry() {
        let mut karma = KarmaStore::new(limits()).unwrap();
        assert_eq!(karma.record("a", i64::MAX, 0).unwrap(), i64::MAX);
        assert_eq!(karma.record("a", 10, 1).unwrap(), i64::MAX);
        karma.record("b", 5, 2).unwrap();
        karma.record("c", 5, 3).unwrap();
        assert_eq!(karma.len(), 2);
        assert!(karma.score("a", 3).is_none());
        assert!(karma.score("b", 3).is_some());
        assert!(karma.score("c", 3).is_some());
    }

    #[test]
    fn karma_entries_list_live_scores_and_remove_clears_one() {
        let mut karma = KarmaStore::new(limits()).unwrap();
        karma.record("a", -4, 0).unwrap();
        karma.record("b", 3, 50).unwrap();
        // "a" decayed to -1 by t=20 and expires at t=100.
        assert_eq!(
            karma.live_entries(20, 10),
            [("a".to_owned(), -1), ("b".to_owned(), 3)]
        );
        assert_eq!(karma.live_entries(20, 1), [("a".to_owned(), -1)]);
        assert_eq!(karma.live_entries(100, 10), [("b".to_owned(), 0)]);
        assert!(karma.remove("b"));
        assert!(!karma.remove("b"));
        assert_eq!(karma.score("b", 50), None);
    }

    #[test]
    fn known_senders_are_bounded_case_insensitive_and_expiring() {
        let mut senders = KnownSenders::new(2, 50).unwrap();
        senders.add("Alice@Example.Test", 10).unwrap();
        assert!(senders.is_known("alice@example.test", 20));
        assert!(!senders.is_known("alice@example.test", 60));
        senders.add("b@example.test", 20).unwrap();
        senders.add("c@example.test", 30).unwrap();
        assert_eq!(senders.len(), 2);
        assert!(!senders.is_known("alice@example.test", 30));
        assert!(senders.is_known("b@example.test", 30));
        assert!(senders.is_known("c@example.test", 30));
        for bad in ["", "no-at", "a b@example.test", "a\n@example.test"] {
            assert_eq!(senders.add(bad, 1), Err(ReputationError::InvalidKey));
        }
        assert!(!senders.is_known("", 1));
        assert_eq!(
            KnownSenders::new(0, 10).err(),
            Some(ReputationError::InvalidLimits)
        );
    }

    #[test]
    fn guard_counts_reset_per_window_and_notices_once() {
        let mut guard = GuardCounters::new(2, 10).unwrap();
        assert_eq!(guard.hit("user", 0).unwrap(), 1);
        assert_eq!(guard.hit("user", 5).unwrap(), 2);
        assert!(guard.notice_once("user", 5).unwrap());
        assert!(!guard.notice_once("user", 5).unwrap());
        assert_eq!(guard.hit("user", 10).unwrap(), 1);
        assert!(guard.notice_once("user", 10).unwrap());
        assert_eq!(guard.hit("b", 11).unwrap(), 1);
        assert_eq!(guard.hit("c", 12).unwrap(), 1);
        assert_eq!(guard.len(), 2);
        assert_eq!(guard.hit("user", 1_000).unwrap(), 1);
    }

    #[test]
    fn limits_are_validated() {
        assert!(limits().validate().is_ok());
        for bad in [
            ReputationLimits {
                max_entries: 0,
                ..limits()
            },
            ReputationLimits {
                ttl_secs: 0,
                ..limits()
            },
            ReputationLimits {
                half_life_secs: 0,
                ..limits()
            },
            ReputationLimits {
                half_life_secs: 101,
                ..limits()
            },
        ] {
            assert_eq!(bad.validate(), Err(ReputationError::InvalidLimits));
            assert_eq!(
                KarmaStore::new(bad).err(),
                Some(ReputationError::InvalidLimits)
            );
        }
        assert_eq!(
            GuardCounters::new(1, 0).err(),
            Some(ReputationError::InvalidLimits)
        );
    }

    #[test]
    fn known_senders_survive_a_save_and_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known_senders.state");
        let now = unix_now();
        let known = std::sync::Mutex::new(KnownSenders::new(16, 3600).unwrap());
        known.lock().unwrap().add("Bob@Example.org", now).unwrap();
        known.lock().unwrap().add("carol@example.net", now).unwrap();
        save_known_senders(&known, &path).unwrap();
        assert!(!path.with_extension("tmp").exists());

        let loaded = std::sync::Mutex::new(KnownSenders::new(16, 3600).unwrap());
        assert_eq!(load_known_senders(&loaded, &path).unwrap(), 2);
        assert!(loaded.lock().unwrap().is_known("bob@example.org", now));
        assert!(loaded.lock().unwrap().is_known("carol@example.net", now));
        // A missing file is simply empty.
        let empty = std::sync::Mutex::new(KnownSenders::new(16, 3600).unwrap());
        assert_eq!(
            load_known_senders(&empty, &dir.path().join("none")).unwrap(),
            0
        );
    }

    #[test]
    fn a_damaged_known_senders_file_loads_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known_senders.state");
        let now = unix_now();
        std::fs::write(
            &path,
            format!(
                "a@example.org {now}
not a line
"
            ),
        )
        .unwrap();
        let known = std::sync::Mutex::new(KnownSenders::new(16, 3600).unwrap());
        assert!(load_known_senders(&known, &path).is_err());
        assert!(known.lock().unwrap().is_empty());
        std::fs::write(&path, [0xff, 0xfe, 0x00]).unwrap();
        assert!(load_known_senders(&known, &path).is_err());
        assert!(known.lock().unwrap().is_empty());
    }

    #[test]
    fn known_senders_restore_keeps_the_newest_live_entries() {
        let mut known = KnownSenders::new(2, 200).unwrap();
        let snapshot = "old@x.org 900
expired@x.org 700
new@x.org 990
mid@x.org 950
future@x.org 2000
";
        assert_eq!(known.restore(snapshot, 1_000), Ok(2));
        assert!(known.is_known("new@x.org", 1_000));
        assert!(known.is_known("mid@x.org", 1_000));
        assert!(!known.is_known("old@x.org", 1_000));
        assert!(!known.is_known("expired@x.org", 1_000));
        assert!(!known.is_known("future@x.org", 1_000));
    }
}
