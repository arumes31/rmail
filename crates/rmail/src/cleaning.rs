//! Bounded log-retention cleaning.
//!
//! Only rotated/archived logs in the `log` root and old files under
//! `log/dmarc`, `log/junk` and `log/trash` are removed. Active files such as
//! `auth.log`, `delivery.log`, `debug.log` and `legacy.log` are never deleted
//! by age. Symlinks are never followed and directories are never removed.
//!
//! The walk is bounded by entry count, deletion count and depth; a truncated
//! run is reported and never claims completion. There is no vendor path and no
//! implicit destructive default: the worker only starts when
//! `CLEANING_ENABLED=true`.

use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CleaningPolicy {
    pub log_retention: Duration,
    pub rotated_retention: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CleaningLimits {
    pub max_entries: u64,
    pub max_deletions: u64,
    pub max_depth: u32,
}

impl Default for CleaningLimits {
    fn default() -> Self {
        Self {
            max_entries: 100_000,
            max_deletions: 10_000,
            max_depth: 8,
        }
    }
}

impl CleaningLimits {
    pub fn validate(self) -> Result<(), CleaningError> {
        if !(1..=1_000_000).contains(&self.max_entries)
            || !(1..=100_000).contains(&self.max_deletions)
            || !(1..=64).contains(&self.max_depth)
        {
            return Err(CleaningError::InvalidLimits);
        }
        Ok(())
    }
}

impl CleaningPolicy {
    pub fn validate(self) -> Result<(), CleaningError> {
        let minimum = Duration::from_secs(60 * 60);
        let maximum = Duration::from_secs(3650 * 24 * 60 * 60);
        if self.log_retention < minimum
            || self.log_retention > maximum
            || self.rotated_retention < minimum
            || self.rotated_retention > maximum
        {
            return Err(CleaningError::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CleaningSummary {
    pub entries_scanned: u64,
    pub files_deleted: u64,
    pub bytes_deleted: u64,
    pub symlinks_skipped: u64,
    pub errors: u64,
    pub truncated: bool,
    pub completed: bool,
}

/// Active log files eligible for size/age rotation. Only these exact names are
/// rotated; no arbitrary file in the log root is renamed.
pub const ACTIVE_LOGS: &[&str] = &[
    "auth.log",
    "delivery.log",
    "debug.log",
    "legacy.log",
    "mail.log",
    "smtp.log",
    "imap.log",
    "pop3.log",
    "dovecot.log",
    "rspamd.log",
    "clamav.log",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RotationPolicy {
    /// Rotate when the active file reaches this size; 0 disables size rotation.
    pub max_bytes: u64,
    /// Rotate when the active file reaches this age; 0 disables age rotation.
    pub max_age: Duration,
    /// Number of `.1`..`.N` generations retained.
    pub generations: u32,
}

impl RotationPolicy {
    pub fn validate(self) -> Result<(), CleaningError> {
        let maximum_age = Duration::from_secs(3650 * 24 * 60 * 60);
        if self.max_bytes > 1024 * 1024 * 1024
            || (self.max_age != Duration::ZERO
                && (self.max_age < Duration::from_secs(60 * 60) || self.max_age > maximum_age))
            || !(1..=20).contains(&self.generations)
        {
            return Err(CleaningError::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RotationSummary {
    pub entries_scanned: u64,
    pub files_rotated: u64,
    pub bytes_rotated: u64,
    pub symlinks_skipped: u64,
    pub errors: u64,
    pub truncated: bool,
    pub completed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CleaningError {
    InvalidPolicy,
    InvalidLimits,
    InvalidRoot,
}

impl std::fmt::Display for CleaningError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidPolicy => "invalid log-cleaning policy",
            Self::InvalidLimits => "invalid log-cleaning limits",
            Self::InvalidRoot => "invalid log-cleaning root",
        })
    }
}

impl std::error::Error for CleaningError {}

/// Run one bounded cleaning pass. `now` is injectable for tests.
pub fn clean_logs(
    root: &Path,
    policy: CleaningPolicy,
    limits: CleaningLimits,
    now: SystemTime,
) -> Result<CleaningSummary, CleaningError> {
    policy.validate()?;
    limits.validate()?;
    if !root.is_dir() {
        return Err(CleaningError::InvalidRoot);
    }
    let mut summary = CleaningSummary::default();
    let log_root = root.join("log");

    for directory in ["dmarc", "junk", "trash"] {
        walk_old_files(
            &log_root.join(directory),
            policy.log_retention,
            limits,
            now,
            &mut summary,
            0,
        );
        if summary.truncated {
            break;
        }
    }

    if !summary.truncated {
        clean_rotated(
            &log_root,
            policy.rotated_retention,
            limits,
            now,
            &mut summary,
        );
    }

    summary.completed = !summary.truncated && summary.errors == 0;
    Ok(summary)
}

fn walk_old_files(
    directory: &Path,
    retention: Duration,
    limits: CleaningLimits,
    now: SystemTime,
    summary: &mut CleaningSummary,
    depth: u32,
) {
    if summary.truncated {
        return;
    }
    let metadata = match fs::symlink_metadata(directory) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Err(_) => {
            summary.errors = summary.errors.saturating_add(1);
            return;
        }
    };
    if metadata.file_type().is_symlink() {
        summary.symlinks_skipped = summary.symlinks_skipped.saturating_add(1);
        return;
    }
    if !metadata.is_dir() {
        return;
    }
    if depth >= limits.max_depth {
        summary.truncated = true;
        return;
    }
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(_) => {
            summary.errors = summary.errors.saturating_add(1);
            return;
        }
    };
    for entry in entries {
        if summary.entries_scanned >= limits.max_entries
            || summary.files_deleted >= limits.max_deletions
        {
            summary.truncated = true;
            return;
        }
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => {
                summary.errors = summary.errors.saturating_add(1);
                continue;
            }
        };
        let path = entry.path();
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(_) => {
                summary.errors = summary.errors.saturating_add(1);
                continue;
            }
        };
        summary.entries_scanned = summary.entries_scanned.saturating_add(1);
        if metadata.file_type().is_symlink() {
            summary.symlinks_skipped = summary.symlinks_skipped.saturating_add(1);
            continue;
        }
        if metadata.is_dir() {
            walk_old_files(
                &path,
                retention,
                limits,
                now,
                summary,
                depth.saturating_add(1),
            );
            if summary.truncated {
                return;
            }
            continue;
        }
        if !metadata.is_file() {
            continue;
        }
        if !older_than(metadata.modified(), retention, now) {
            continue;
        }
        delete_file(&path, metadata.len(), limits, summary);
        if summary.truncated {
            return;
        }
    }
}

fn clean_rotated(
    log_root: &Path,
    retention: Duration,
    limits: CleaningLimits,
    now: SystemTime,
    summary: &mut CleaningSummary,
) {
    let entries = match fs::read_dir(log_root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Err(_) => {
            summary.errors = summary.errors.saturating_add(1);
            return;
        }
    };
    for entry in entries {
        if summary.entries_scanned >= limits.max_entries
            || summary.files_deleted >= limits.max_deletions
        {
            summary.truncated = true;
            return;
        }
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => {
                summary.errors = summary.errors.saturating_add(1);
                continue;
            }
        };
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            summary.errors = summary.errors.saturating_add(1);
            continue;
        };
        if !is_rotated_name(&name) {
            continue;
        }
        let path = entry.path();
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(_) => {
                summary.errors = summary.errors.saturating_add(1);
                continue;
            }
        };
        summary.entries_scanned = summary.entries_scanned.saturating_add(1);
        if metadata.file_type().is_symlink() {
            summary.symlinks_skipped = summary.symlinks_skipped.saturating_add(1);
            continue;
        }
        if !metadata.is_file() || !older_than(metadata.modified(), retention, now) {
            continue;
        }
        delete_file(&path, metadata.len(), limits, summary);
        if summary.truncated {
            return;
        }
    }
}

fn delete_file(path: &Path, size: u64, limits: CleaningLimits, summary: &mut CleaningSummary) {
    if summary.files_deleted >= limits.max_deletions {
        summary.truncated = true;
        return;
    }
    match fs::remove_file(path) {
        Ok(()) => {
            summary.files_deleted = summary.files_deleted.saturating_add(1);
            summary.bytes_deleted = summary.bytes_deleted.saturating_add(size);
            // Maildir message (<folder>/cur|new/<file>): drop its UID list entry.
            if let (Some(name), Some(folder)) = (
                path.file_name().and_then(|n| n.to_str()),
                path.parent()
                    .filter(|dir| dir.ends_with("cur") || dir.ends_with("new"))
                    .and_then(Path::parent),
            ) {
                let _ = crate::uidlist::forget(folder, &[name]);
            }
        }
        Err(_) => summary.errors = summary.errors.saturating_add(1),
    }
}

fn older_than(
    modified: Result<SystemTime, std::io::Error>,
    retention: Duration,
    now: SystemTime,
) -> bool {
    let Ok(modified) = modified else {
        return false;
    };
    now.duration_since(modified)
        .map(|age| age >= retention)
        .unwrap_or(false)
}

fn is_rotated_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if [".gz", ".bz2", ".xz", ".zip", ".zst"]
        .iter()
        .any(|extension| lower.ends_with(extension))
    {
        return true;
    }
    name.rsplit_once('.').is_some_and(|(_, suffix)| {
        !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
    })
}

/// Rotate known active logs to `name.1`, shifting older generations up to the
/// configured bound. The active path is recreated empty with the previous mode.
/// Only exact [`ACTIVE_LOGS`] names are considered and symlinks are refused.
pub fn rotate_logs(
    log_root: &Path,
    policy: RotationPolicy,
    limits: CleaningLimits,
    now: SystemTime,
) -> Result<RotationSummary, CleaningError> {
    policy.validate()?;
    limits.validate()?;
    if !log_root.is_dir() {
        return Err(CleaningError::InvalidRoot);
    }
    let mut summary = RotationSummary::default();
    for name in ACTIVE_LOGS {
        if summary.entries_scanned >= limits.max_entries {
            summary.truncated = true;
            break;
        }
        let path = log_root.join(name);
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                summary.errors = summary.errors.saturating_add(1);
                continue;
            }
        };
        summary.entries_scanned = summary.entries_scanned.saturating_add(1);
        if metadata.file_type().is_symlink() {
            summary.symlinks_skipped = summary.symlinks_skipped.saturating_add(1);
            continue;
        }
        if !metadata.is_file() {
            continue;
        }
        // Age counts from when the active file was started (birth time, which
        // rotation resets by recreating the file); mtime keeps moving while the
        // log is written. Fall back to mtime where the filesystem has no btime.
        let started = metadata.created().or_else(|_| metadata.modified());
        if !should_rotate(metadata.len(), started, policy, now) {
            continue;
        }
        match rotate_one(&path, name, policy) {
            Ok(bytes) => {
                summary.files_rotated = summary.files_rotated.saturating_add(1);
                summary.bytes_rotated = summary.bytes_rotated.saturating_add(bytes);
            }
            Err(_) => summary.errors = summary.errors.saturating_add(1),
        }
    }
    summary.completed = !summary.truncated && summary.errors == 0;
    Ok(summary)
}

fn should_rotate(
    size: u64,
    started: Result<SystemTime, std::io::Error>,
    policy: RotationPolicy,
    now: SystemTime,
) -> bool {
    if policy.max_bytes > 0 && size >= policy.max_bytes {
        return true;
    }
    if policy.max_age == Duration::ZERO {
        return false;
    }
    let Ok(started) = started else {
        return false;
    };
    now.duration_since(started)
        .map(|age| age >= policy.max_age)
        .unwrap_or(false)
}

fn rotate_one(path: &Path, name: &str, policy: RotationPolicy) -> std::io::Result<u64> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(std::io::Error::other("not a regular active log"));
    }
    let size = metadata.len();
    let permissions = metadata.permissions();
    let parent = path
        .parent()
        .ok_or_else(|| std::io::Error::other("no parent"))?;

    let oldest = parent.join(format!("{name}.{}", policy.generations));
    match fs::symlink_metadata(&oldest) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(std::io::Error::other("rotated generation is a symlink"));
        }
        Ok(_) => fs::remove_file(&oldest)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    for generation in (1..policy.generations).rev() {
        let source = parent.join(format!("{name}.{generation}"));
        let target = parent.join(format!("{name}.{}", generation + 1));
        match fs::symlink_metadata(&source) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(std::io::Error::other("rotated generation is a symlink"));
            }
            Ok(_) => fs::rename(&source, &target)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    fs::rename(path, parent.join(format!("{name}.1")))?;
    let replacement = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    replacement.set_permissions(permissions)?;
    Ok(size)
}

/// Run the cleaning loop until `stop` fires. Only starts when configured.
pub async fn run(
    root: std::path::PathBuf,
    interval: Duration,
    policy: CleaningPolicy,
    rotation: RotationPolicy,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(), &'static str> {
    if interval < Duration::from_secs(60) || interval > Duration::from_secs(86_400) {
        return Err("invalid cleaning interval");
    }
    policy.validate().map_err(|_| "invalid cleaning policy")?;
    rotation
        .validate()
        .map_err(|_| "invalid cleaning rotation policy")?;
    let limits = CleaningLimits::default();
    loop {
        if *stop.borrow() {
            return Ok(());
        }
        let task_root = root.clone();
        let result = tokio::task::spawn_blocking(move || {
            let now = SystemTime::now();
            let rotation = rotate_logs(&task_root.join("log"), rotation, limits, now);
            let cleaning = clean_logs(&task_root, policy, limits, now);
            (rotation, cleaning)
        })
        .await
        .map_err(|_| "log cleaning task failed")?;
        if let Ok(rotation) = &result.0
            && (rotation.errors > 0 || rotation.truncated)
        {
            eprintln!(
                "log rotation incomplete: scanned={} rotated={} errors={} truncated={}",
                rotation.entries_scanned,
                rotation.files_rotated,
                rotation.errors,
                rotation.truncated
            );
        }
        match result.1 {
            Ok(summary) if summary.errors > 0 || summary.truncated => eprintln!(
                "log cleaning incomplete: scanned={} deleted={} errors={} truncated={}",
                summary.entries_scanned, summary.files_deleted, summary.errors, summary.truncated
            ),
            Ok(_) => {}
            Err(_) => eprintln!("log cleaning failed: invalid configuration"),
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
