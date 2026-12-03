//! Backups of the data directory from the admin center and the CLI, built
//! on [`crate::backup`]. Backups go to `BACKUP_DIR`, which must lie outside
//! the data directory; without it the admin routes are not mounted.
//!
//! ```text
//! GET  /api/v1/admin/backups   {"running","last_error","backups":[{name,bytes,created}]}
//! POST /api/v1/admin/backups   start one now (202; one at a time)
//! rmail backup create <data-dir> <new-backup-dir>
//! rmail backup restore <backup-dir> <new-data-dir>
//! ```
//!
//! PostgreSQL is not part of these backups; dump it with `pg_dump`. Restore
//! writes a fresh directory only, with the services stopped (CLI).
//! After each successful backup only the newest `BACKUP_KEEP` (default 7)
//! complete `rmail-*` backups are kept, and `BACKUP_DIR/.last-ok` is touched.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;

use crate::admin_auth::AdminAuthorizer;
use crate::backup::{self, BackupLimits};

/// Top-level data entries worth keeping (queue and caches are not).
const INCLUDES: &[&str] = &[
    "mail",
    "domains",
    "dav",
    "sieve",
    "ssl",
    "quarantine",
    "dkim",
];

fn existing_includes(data: &Path) -> Vec<&'static str> {
    INCLUDES
        .iter()
        .copied()
        .filter(|name| data.join(name).is_dir())
        .collect()
}

/// Complete backups kept when `BACKUP_KEEP` is unset or invalid.
const DEFAULT_KEEP: usize = 7;

pub struct BackupWeb {
    data: PathBuf,
    target: PathBuf,
    keep: usize,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    running: AtomicBool,
    last_error: Mutex<Option<String>>,
}

impl BackupWeb {
    /// `None` when `target` is inside `data` (or the reverse).
    pub fn new(
        data: PathBuf,
        target: PathBuf,
        authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    ) -> Option<Self> {
        if !target.is_absolute() || target.starts_with(&data) || data.starts_with(&target) {
            return None;
        }
        let keep = std::env::var("BACKUP_KEEP")
            .ok()
            .and_then(|value| value.trim().parse().ok())
            .filter(|&keep| keep >= 1)
            .unwrap_or(DEFAULT_KEEP);
        Some(Self {
            data,
            target,
            keep,
            authorizer,
            running: AtomicBool::new(false),
            last_error: Mutex::new(None),
        })
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/backups", get(list).post(start))
            .with_state(self)
    }
}

/// `YYYYMMDD-HHMMSS` in UTC, so names sort by time.
fn utc_stamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let (y, m, d) = crate::util::civil_from_days((secs / 86_400) as i64);
    let s = secs % 86_400;
    format!(
        "{y:04}{m:02}{d:02}-{:02}{:02}{:02}",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

fn reply(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

fn directory_bytes(path: &Path) -> u64 {
    std::fs::read_dir(path)
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|entry| entry.metadata().ok())
                .filter(|meta| meta.is_file())
                .map(|meta| meta.len())
                .sum()
        })
        .unwrap_or(0)
}

async fn list(State(state): State<Arc<BackupWeb>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let target = state.target.clone();
    let backups = tokio::task::spawn_blocking(move || {
        let mut found: Vec<(String, u64)> = std::fs::read_dir(&target)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| entry.path().join("manifest").is_file())
            .filter_map(|entry| {
                Some((
                    entry.file_name().into_string().ok()?,
                    directory_bytes(&entry.path().join("objects")),
                ))
            })
            .collect();
        found.sort();
        found.reverse();
        found
    })
    .await
    .unwrap_or_default();
    let backups: Vec<serde_json::Value> = backups
        .into_iter()
        .map(|(name, bytes)| json!({ "name": name, "bytes": bytes }))
        .collect();
    let last_error = state.last_error.lock().ok().and_then(|e| e.clone());
    Json(json!({
        "running": state.running.load(Ordering::Acquire),
        "last_error": last_error,
        "includes": existing_includes(&state.data),
        "backups": backups,
    }))
    .into_response()
}

async fn start(State(state): State<Arc<BackupWeb>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if !state.clone().spawn_backup() {
        return reply(StatusCode::CONFLICT, "a backup is already running");
    }
    (StatusCode::ACCEPTED, Json(json!({ "started": true }))).into_response()
}

impl BackupWeb {
    /// Start one backup in the background; `false` when one is running.
    fn spawn_backup(self: Arc<Self>) -> bool {
        if self.running.swap(true, Ordering::AcqRel) {
            return false;
        }
        let name = format!("rmail-{}", utc_stamp());
        tokio::task::spawn_blocking(move || {
            // Clears `running` however the closure ends, a panic included;
            // otherwise every later backup would be skipped until restart.
            struct Running<'a>(&'a std::sync::atomic::AtomicBool);
            impl Drop for Running<'_> {
                fn drop(&mut self) {
                    self.0.store(false, Ordering::Release);
                }
            }
            let _running = Running(&self.running);
            let result = std::fs::create_dir_all(&self.target)
                .map_err(|_| "cannot create BACKUP_DIR".to_owned())
                .and_then(|()| {
                    let includes = existing_includes(&self.data);
                    backup::create(
                        &self.data,
                        &self.target.join(&name),
                        &includes,
                        BackupLimits::default(),
                    )
                    .map_err(|error| error.to_string())
                })
                .and_then(|_| {
                    prune(&self.target, self.keep)
                        .map(|_| ())
                        .map_err(|_| "backup done, but old backups could not be pruned".to_owned())
                });
            match &result {
                Ok(()) => {
                    eprintln!("rmail: file backup {name} done");
                    if stamp(&self.target, std::time::SystemTime::now()).is_err() {
                        eprintln!("rmail: cannot touch {STAMP} in BACKUP_DIR");
                    }
                }
                Err(error) => eprintln!("rmail: file backup {name} FAILED: {error}"),
            }
            if let Ok(mut last) = self.last_error.lock() {
                *last = result.err();
            }
        });
        true
    }

    /// `BACKUP_INTERVAL_HOURS`: back up whenever the newest complete backup
    /// is that old. Going by the newest backup (not by uptime) means a
    /// restart loop cannot rotate the good backups out.
    pub async fn schedule(
        self: Arc<Self>,
        interval: std::time::Duration,
        mut stop: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), &'static str> {
        let target = self.target.clone();
        let _ = tokio::task::spawn_blocking(move || seed_stamp(&target)).await;
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(600));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                () = async { let _ = stop.wait_for(|stop| *stop).await; } => return Ok(()),
                _ = tick.tick() => {}
            }
            let target = self.target.clone();
            let newest = tokio::task::spawn_blocking(move || newest_backup_age(&target))
                .await
                .ok()
                .flatten();
            if newest.is_none_or(|age| age >= interval) {
                self.clone().spawn_backup();
            }
        }
    }
}

/// Touched after each good backup; the compose healthcheck flags a stale one.
const STAMP: &str = ".last-ok";

fn stamp(target: &Path, at: std::time::SystemTime) -> std::io::Result<()> {
    std::fs::File::create(target.join(STAMP))?.set_modified(at)
}

/// Without a stamp (first start after an upgrade), date it to the newest
/// complete backup, so a fresh backup does not read as stale until the next run.
fn seed_stamp(target: &Path) {
    // Fresh install (no backup yet): stamp now, so the first backup gets the
    // same grace as every later one instead of reading as stale at once.
    if !target.join(STAMP).exists() {
        let at = newest_backup_time(target).unwrap_or_else(std::time::SystemTime::now);
        let _ = stamp(target, at);
    }
}

/// Age of the newest complete backup (by its manifest's mtime).
pub(crate) fn newest_backup_age(target: &Path) -> Option<std::time::Duration> {
    newest_backup_time(target).map(|newest| newest.elapsed().unwrap_or_default())
}

fn newest_backup_time(target: &Path) -> Option<std::time::SystemTime> {
    std::fs::read_dir(target)
        .ok()?
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("rmail-"))
        .filter_map(|entry| {
            entry
                .path()
                .join("manifest")
                .metadata()
                .ok()?
                .modified()
                .ok()
        })
        .max()
}

/// Remove all but the newest `keep` complete backups (`rmail-<stamp>` with a
/// manifest; names sort by time). Other entries are left alone.
fn prune(target: &Path, keep: usize) -> std::io::Result<usize> {
    let mut names: Vec<String> = std::fs::read_dir(target)?
        .flatten()
        .filter(|entry| entry.path().join("manifest").is_file())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| name.starts_with("rmail-"))
        .collect();
    names.sort_unstable_by(|a, b| b.cmp(a));
    let mut removed = 0;
    for name in names.iter().skip(keep.max(1)) {
        std::fs::remove_dir_all(target.join(name))?;
        removed += 1;
    }
    Ok(removed)
}

/// `rmail backup create|restore <from> <to>`.
pub fn run_cli(args: &[std::ffi::OsString]) -> Result<(), String> {
    let usage = "usage: rmail backup create <data-dir> <new-backup-dir> | rmail backup restore <backup-dir> <new-data-dir>";
    let [_, command, from, to] = args else {
        return Err(usage.into());
    };
    let (from, to) = (Path::new(from), Path::new(to));
    let summary = match command.to_str() {
        Some("create") => {
            backup::create(from, to, &existing_includes(from), BackupLimits::default())
        }
        Some("restore") => backup::restore(from, to, INCLUDES, BackupLimits::default()),
        _ => return Err(usage.into()),
    }
    .map_err(|error| error.to_string())?;
    println!(
        "{} files, {} directories, {} bytes",
        summary.files, summary.directories, summary.bytes
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prune_keeps_the_newest_complete_backups_only() {
        let root = tempfile::tempdir().unwrap();
        let target = root.path();
        for day in 1..=9 {
            let dir = target.join(format!("rmail-202611{day:02}-000000"));
            std::fs::create_dir_all(dir.join("objects")).unwrap();
            std::fs::write(dir.join("manifest"), b"rmail-backup 1\n").unwrap();
        }
        // Incomplete runs, staging directories and DB dumps are not touched.
        std::fs::create_dir_all(target.join("rmail-20250101-000000")).unwrap();
        std::fs::create_dir_all(target.join("db")).unwrap();
        assert_eq!(prune(target, 7).unwrap(), 2);
        let mut left: Vec<String> = std::fs::read_dir(target)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(left.len(), 9);
        assert_eq!(left[0], "db");
        assert_eq!(left[1], "rmail-20250101-000000");
        assert_eq!(left[2], "rmail-20261103-000000");
        assert_eq!(left[8], "rmail-20261109-000000");
        // keep 0 is treated as 1: the newest backup always stays.
        assert_eq!(prune(target, 0).unwrap(), 6);
        assert!(target.join("rmail-20261109-000000/manifest").is_file());
    }

    #[test]
    fn schedule_goes_by_the_newest_complete_backup() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(newest_backup_age(root.path()), None);
        // Incomplete runs (no manifest) do not count.
        std::fs::create_dir_all(root.path().join("rmail-20261101-000000")).unwrap();
        assert_eq!(newest_backup_age(root.path()), None);
        std::fs::write(root.path().join("rmail-20261101-000000/manifest"), b"x").unwrap();
        let age = newest_backup_age(root.path()).unwrap();
        assert!(age < std::time::Duration::from_secs(60));
    }

    #[test]
    fn stamp_is_seeded_from_the_newest_backup_only_when_missing() {
        let root = tempfile::tempdir().unwrap();
        let mtime = |p: &Path| p.metadata().unwrap().modified().unwrap();
        let stamp_path = root.path().join(STAMP);
        seed_stamp(root.path());
        assert!(
            stamp_path.exists(),
            "no backup yet: stamped now, a full grace period"
        );
        std::fs::remove_file(&stamp_path).unwrap();
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3 * 86_400);
        let dir = root.path().join("rmail-20261101-000000");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::File::create(dir.join("manifest"))
            .unwrap()
            .set_modified(old)
            .unwrap();
        seed_stamp(root.path());
        assert_eq!(mtime(&stamp_path), old);
        // An existing stamp is left alone; a good run moves it to now.
        stamp(root.path(), std::time::SystemTime::now()).unwrap();
        let now = mtime(&stamp_path);
        seed_stamp(root.path());
        assert_eq!(mtime(&stamp_path), now);
        assert!(now > old);
    }

    #[test]
    fn backup_dir_must_be_outside_the_data_dir_and_cli_round_trips() {
        let auth: Arc<dyn AdminAuthorizer + Send + Sync> =
            Arc::new(crate::admin_auth::StaticToken::new("0123456789abcdef0123").unwrap());
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        assert!(BackupWeb::new(data.clone(), data.join("backups"), auth.clone()).is_none());
        assert!(BackupWeb::new(data.clone(), root.path().join("backups"), auth).is_some());

        std::fs::create_dir_all(data.join("mail/example.test/ann")).unwrap();
        std::fs::write(data.join("mail/example.test/ann/msg"), b"hello").unwrap();
        std::fs::create_dir_all(data.join("queue")).unwrap();
        let backup = root.path().join("b1");
        let restored = root.path().join("r1");
        let os = |s: &Path| s.as_os_str().to_owned();
        run_cli(&["backup".into(), "create".into(), os(&data), os(&backup)]).unwrap();
        run_cli(&[
            "backup".into(),
            "restore".into(),
            os(&backup),
            os(&restored),
        ])
        .unwrap();
        assert_eq!(
            std::fs::read(restored.join("mail/example.test/ann/msg")).unwrap(),
            b"hello"
        );
        assert!(!restored.join("queue").exists(), "queue is not backed up");
        assert!(run_cli(&["backup".into(), "create".into()]).is_err());
    }
}
