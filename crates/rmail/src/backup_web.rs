//! Backups of the data directory from the admin center and the CLI, built
//! on [`crate::backup`]. Backups go to `BACKUP_DIR`, which must lie outside
//! the data directory; without it the admin routes are not mounted.
//!
//! ```text
//! GET  /api/v1/admin/backups   {"running","last_error","verify","store","last_restore","backups":[{name,format,bytes}]}
//! POST /api/v1/admin/backups   start one now (202; one job at a time, else 409)
//! POST /api/v1/admin/backups/{name}/verify      re-read and check every object (202)
//! GET  /api/v1/admin/backups/{name}/mailboxes   {"mailboxes":[{mailbox,label,messages}]}
//! GET  /api/v1/admin/backups/{name}/folders?mailbox=   {"folders":[{folder,name,messages}]}
//! GET  /api/v1/admin/backups/{name}/messages?mailbox=&folder=&q=&cursor=&limit=
//!      {"messages":[{name,bytes,date,from,subject}],"next":cursor|null,"total"}
//! POST /api/v1/admin/backups/{name}/restore {"mailbox","folder"?,"messages"?:[file names]} (202)
//! rmail backup create <data-dir> <new-backup-dir>
//! rmail backup restore <backup-dir> <new-data-dir>
//! rmail backup verify <backup-dir>
//! ```
//!
//! PostgreSQL is not part of these backups; dump it with `pg_dump`. A full
//! restore writes a fresh directory only, with the services stopped (CLI);
//! the admin center puts mailboxes, folders or messages back into the live
//! folders ([`crate::backup_restore`]). After each successful backup only the
//! newest `BACKUP_KEEP` (default 7) complete `rmail-*` backups are kept, the
//! object store is collected ([`backup::gc`]) and `BACKUP_DIR/.last-ok` is
//! touched. Once a week the newest backup is verified; the result is kept in
//! `BACKUP_DIR/.last-verify` and a failure mails `LIMIT_NOTICE_ADMIN`.
//! Browsing names senders and subjects of every mailbox, so it needs a full
//! admin (not a viewer); domain admins have no backup routes at all.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::{Path as UrlPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::admin_audit::reply;
use crate::admin_auth::AdminAuthorizer;
use crate::backup::{self, BackupLimits, Manifest};
use crate::backup_restore;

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

/// Whether a backup of `data` contains `dir`.
pub fn covers(data: &Path, dir: &Path) -> bool {
    dir.strip_prefix(data)
        .ok()
        .and_then(|rest| rest.components().next())
        .is_some_and(|top| INCLUDES.iter().any(|name| top.as_os_str() == *name))
}

/// Complete backups kept when `BACKUP_KEEP` is unset or invalid.
const DEFAULT_KEEP: usize = 7;
/// The newest backup is verified when the last verification is this old.
const VERIFY_EVERY: u64 = 7 * 86_400;
const MAX_PAGE: usize = 100;
const MAX_SELECTED: usize = 1000;

/// Where a failed verification is announced: every admin's notice address
/// (from `pool`) plus `to` (`LIMIT_NOTICE_ADMIN`), as the other critical alerts.
#[derive(Clone)]
pub struct BackupAlert {
    pub mailer: Arc<dyn crate::alias_forward::AliasForwarder + Send + Sync>,
    pub hostname: String,
    pub to: Option<String>,
    pub pool: Option<sqlx::PgPool>,
}

impl BackupAlert {
    async fn recipients(&self) -> Vec<String> {
        let admins = match &self.pool {
            Some(pool) => crate::ops_health::admin_notify_addresses(pool)
                .await
                .unwrap_or_default(),
            None => Vec::new(),
        };
        let mut recipients = crate::ops_health::notice_recipients(
            admins,
            |key| std::env::var(key).ok(),
            &self.hostname,
        );
        recipients.extend(self.to.clone());
        // One mail per mailbox: compare addresses case-insensitively.
        recipients.sort_by_key(|address| address.to_ascii_lowercase());
        recipients.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
        recipients
    }

    fn send(&self, recipients: &[String], subject: &str, body: &str) {
        for to in recipients {
            let message = crate::submit::notice_message(
                &self.hostname,
                to,
                subject,
                body,
                crate::util::unix_now(),
            );
            // Null sender: an alert never bounces back into a loop.
            if self
                .mailer
                .publish(None, std::slice::from_ref(to), &message)
                .is_err()
            {
                eprintln!("rmail: the backup alert mail could not be queued");
            }
        }
    }
}

pub struct BackupWeb {
    data: PathBuf,
    target: PathBuf,
    keep: usize,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    alert: Option<BackupAlert>,
    /// One backup, verification or restore at a time.
    running: AtomicBool,
    last_error: Mutex<Option<String>>,
    last_restore: Mutex<Option<Value>>,
    /// The object store as of the last collection.
    store: Mutex<Option<backup::GcSummary>>,
    /// The last manifest browsed: one click after another reads it once.
    manifest: Mutex<Option<(String, Arc<Manifest>)>>,
    instance_lock: tokio::sync::Mutex<Option<crate::instance_lock::InstanceLock>>,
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
            alert: None,
            running: AtomicBool::new(false),
            last_error: Mutex::new(None),
            last_restore: Mutex::new(None),
            store: Mutex::new(None),
            manifest: Mutex::new(None),
            instance_lock: tokio::sync::Mutex::new(None),
        })
    }

    pub async fn set_instance_lock(&self, lock: crate::instance_lock::InstanceLock) {
        *self.instance_lock.lock().await = Some(lock);
    }

    pub fn with_alert(mut self, alert: Option<BackupAlert>) -> Self {
        self.alert = alert;
        self
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/backups", get(list).post(start))
            .route("/api/v1/admin/backups/{name}/verify", post(start_verify))
            .route("/api/v1/admin/backups/{name}/mailboxes", get(mailboxes))
            .route("/api/v1/admin/backups/{name}/folders", get(folders))
            .route("/api/v1/admin/backups/{name}/messages", get(messages))
            .route("/api/v1/admin/backups/{name}/restore", post(start_restore))
            .with_state(self)
    }

    /// The one place a failed verification is announced (see [`BackupAlert`]).
    fn alert(&self, subject: &str, body: &str) {
        eprintln!("rmail: {subject}");
        let Some(alert) = self.alert.clone() else {
            return;
        };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            eprintln!("rmail: the backup alert mail could not be queued (no runtime)");
            return;
        };
        let (subject, body) = (subject.to_owned(), body.to_owned());
        runtime.spawn(async move {
            let recipients = alert.recipients().await;
            // Spool writes fsync: keep them off the async workers.
            let _ =
                tokio::task::spawn_blocking(move || alert.send(&recipients, &subject, &body)).await;
        });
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

/// A full admin: the authorizer without the read-only markers the API layer
/// sets on every GET, so viewer sessions and read-only tokens are refused.
fn full_admin(authorizer: &(dyn AdminAuthorizer + Send + Sync), headers: &HeaderMap) -> bool {
    let mut headers = headers.clone();
    headers.remove(crate::admin_session::READ_ONLY_MARKER);
    headers.remove(crate::admin_session::SAFE_METHOD_MARKER);
    authorizer.authorize(&headers)
}

/// Kept after each verification (`BACKUP_DIR/.last-verify`).
const VERIFY_STAMP: &str = ".last-verify";

fn last_verify(target: &Path) -> Option<Value> {
    serde_json::from_slice(&std::fs::read(target.join(VERIFY_STAMP)).ok()?).ok()
}

async fn list(State(state): State<Arc<BackupWeb>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let target = state.target.clone();
    let (backups, verify) = tokio::task::spawn_blocking(move || {
        let mut found: Vec<(String, u8, u64)> = std::fs::read_dir(&target)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| entry.path().join("manifest").is_file())
            .filter_map(|entry| {
                let (format, bytes) = backup::manifest_totals(&entry.path())?;
                Some((entry.file_name().into_string().ok()?, format, bytes))
            })
            .collect();
        found.sort();
        found.reverse();
        (found, last_verify(&target))
    })
    .await
    .unwrap_or_default();
    let backups: Vec<Value> = backups
        .into_iter()
        .map(|(name, format, bytes)| json!({ "name": name, "format": format, "bytes": bytes }))
        .collect();
    let last_error = state.last_error.lock().ok().and_then(|e| e.clone());
    let last_restore = state.last_restore.lock().ok().and_then(|r| r.clone());
    let store = state.store.lock().ok().and_then(|s| *s);
    Json(json!({
        "running": state.running.load(Ordering::Acquire),
        "last_error": last_error,
        "includes": existing_includes(&state.data),
        "verify": verify,
        "store": store.map(|s| json!({ "objects": s.kept, "bytes": s.bytes })),
        "last_restore": last_restore,
        "backups": backups,
    }))
    .into_response()
}

async fn start(State(state): State<Arc<BackupWeb>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if !state.clone().spawn_backup() {
        return reply(StatusCode::CONFLICT, "a backup job is already running");
    }
    (StatusCode::ACCEPTED, Json(json!({ "started": true }))).into_response()
}

/// A backup directory name as listed: one plain component.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name != backup::STORE
        && !name.contains(['/', '\\'])
        && !name.chars().any(char::is_control)
}

async fn start_verify(
    State(state): State<Arc<BackupWeb>>,
    UrlPath(name): UrlPath<String>,
    headers: HeaderMap,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if !valid_name(&name) || !state.target.join(&name).join("manifest").is_file() {
        return reply(StatusCode::NOT_FOUND, "no such backup");
    }
    if !state
        .clone()
        .spawn_job(move |state| state.run_verify(&name))
    {
        return reply(StatusCode::CONFLICT, "a backup job is already running");
    }
    (StatusCode::ACCEPTED, Json(json!({ "started": true }))).into_response()
}

impl BackupWeb {
    /// The manifest of backup `name` for browsing and restores.
    async fn manifest(self: &Arc<Self>, name: &str) -> Result<Arc<Manifest>, Box<Response>> {
        if !valid_name(name) {
            return Err(Box::new(reply(StatusCode::NOT_FOUND, "no such backup")));
        }
        if let Some((cached, manifest)) = self.manifest.lock().ok().and_then(|m| m.clone())
            && cached == name
        {
            return Ok(manifest);
        }
        let path = self.target.join(name);
        let manifest =
            tokio::task::spawn_blocking(move || {
                let manifest = Manifest::read(&path, BackupLimits::default())?;
                // As a full restore: nothing outside what backups include.
                if manifest.entries.iter().any(|entry| {
                    !INCLUDES.contains(&entry.path.split('/').next().unwrap_or_default())
                }) {
                    return Err(backup::BackupError::InvalidPath);
                }
                Ok(Arc::new(manifest))
            })
            .await
            .map_err(|_| {
                Box::new(reply(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "the backup could not be read",
                ))
            })?
            .map_err(|error| match error {
                backup::BackupError::Missing => {
                    Box::new(reply(StatusCode::NOT_FOUND, "no such backup"))
                }
                other => Box::new(reply(StatusCode::UNPROCESSABLE_ENTITY, &other.to_string())),
            })?;
        if let Ok(mut cache) = self.manifest.lock() {
            *cache = Some((name.to_owned(), manifest.clone()));
        }
        Ok(manifest)
    }
}

async fn mailboxes(
    State(state): State<Arc<BackupWeb>>,
    UrlPath(name): UrlPath<String>,
    headers: HeaderMap,
) -> Response {
    if !full_admin(state.authorizer.as_ref(), &headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let manifest = match state.manifest(&name).await {
        Ok(manifest) => manifest,
        Err(response) => return *response,
    };
    let list = tokio::task::spawn_blocking(move || {
        backup_restore::mailboxes(&manifest)
            .into_iter()
            .map(|(mailbox, messages)| {
                json!({ "mailbox": mailbox, "label": backup_restore::label(mailbox), "messages": messages })
            })
            .collect::<Vec<Value>>()
    })
    .await;
    match list {
        Ok(list) => Json(json!({ "mailboxes": list })).into_response(),
        Err(_) => reply(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the backup could not be read",
        ),
    }
}

#[derive(Deserialize)]
struct FolderQuery {
    mailbox: String,
}

async fn folders(
    State(state): State<Arc<BackupWeb>>,
    UrlPath(name): UrlPath<String>,
    Query(query): Query<FolderQuery>,
    headers: HeaderMap,
) -> Response {
    if !full_admin(state.authorizer.as_ref(), &headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let manifest = match state.manifest(&name).await {
        Ok(manifest) => manifest,
        Err(response) => return *response,
    };
    let list = tokio::task::spawn_blocking(move || {
        backup_restore::folders(&manifest, &query.mailbox)
            .into_iter()
            .map(|(folder, messages)| {
                json!({ "folder": folder, "name": backup_restore::folder_name(folder), "messages": messages })
            })
            .collect::<Vec<Value>>()
    })
    .await;
    match list {
        Ok(list) => Json(json!({ "folders": list })).into_response(),
        Err(_) => reply(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the backup could not be read",
        ),
    }
}

#[derive(Deserialize)]
struct MessageQuery {
    mailbox: String,
    #[serde(default)]
    folder: String,
    #[serde(default)]
    q: String,
    #[serde(default)]
    cursor: usize,
    limit: Option<usize>,
}

async fn messages(
    State(state): State<Arc<BackupWeb>>,
    UrlPath(name): UrlPath<String>,
    Query(query): Query<MessageQuery>,
    headers: HeaderMap,
) -> Response {
    if !full_admin(state.authorizer.as_ref(), &headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let manifest = match state.manifest(&name).await {
        Ok(manifest) => manifest,
        Err(response) => return *response,
    };
    let limit = query.limit.unwrap_or(50).clamp(1, MAX_PAGE);
    let page = tokio::task::spawn_blocking(move || {
        let total = backup_restore::folders(&manifest, &query.mailbox)
            .get(query.folder.as_str())
            .copied()
            .unwrap_or(0);
        let (messages, next) = backup_restore::page(
            &manifest,
            &query.mailbox,
            &query.folder,
            &query.q,
            query.cursor,
            limit,
        );
        json!({ "messages": messages, "next": next, "total": total })
    })
    .await;
    match page {
        Ok(page) => Json(page).into_response(),
        Err(_) => reply(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the backup could not be read",
        ),
    }
}

#[derive(Deserialize)]
struct RestoreRequest {
    mailbox: String,
    folder: Option<String>,
    messages: Option<Vec<String>>,
}

async fn start_restore(
    State(state): State<Arc<BackupWeb>>,
    UrlPath(name): UrlPath<String>,
    headers: HeaderMap,
    client: crate::admin_audit::Client,
    Json(request): Json<RestoreRequest>,
) -> Response {
    if !full_admin(state.authorizer.as_ref(), &headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if request.messages.is_some() && request.folder.is_none() {
        return reply(StatusCode::BAD_REQUEST, "messages need their folder");
    }
    if request
        .messages
        .as_ref()
        .is_some_and(|m| m.is_empty() || m.len() > MAX_SELECTED)
    {
        return reply(StatusCode::BAD_REQUEST, "select 1 to 1000 messages");
    }
    let manifest = match state.manifest(&name).await {
        Ok(manifest) => manifest,
        Err(response) => return *response,
    };
    let check_manifest = manifest.clone();
    let check_mailbox = request.mailbox.clone();
    let exists = tokio::task::spawn_blocking(move || {
        backup_restore::mailboxes(&check_manifest).contains_key(check_mailbox.as_str())
    })
    .await;
    match exists {
        Ok(true) => {}
        Ok(false) => return reply(StatusCode::NOT_FOUND, "no such mailbox in this backup"),
        Err(_) => {
            return reply(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the backup could not be read",
            );
        }
    }
    // Recorded from the job, so a client that goes away cannot skip it.
    let actor = crate::admin_audit::actor(&headers);
    let client_ip = crate::admin_audit::client_ip(client);
    let runtime = tokio::runtime::Handle::current();
    let started = state.clone().spawn_job(move |state| {
        // Held while objects are read, so another process's collection
        // cannot delete them mid-restore.
        let _lock = match backup::lock_store(&state.target.join(backup::STORE)) {
            Ok(lock) => lock,
            Err(error) => {
                eprintln!("rmail: restore from backup {name} not started: {error}");
                if let Ok(mut last) = state.last_restore.lock() {
                    *last = Some(json!({
                        "at": crate::util::unix_now(),
                        "backup": name,
                        "mailbox": backup_restore::label(&request.mailbox),
                        "error": error.to_string(),
                    }));
                }
                return;
            }
        };
        let names: Option<HashSet<String>> = request.messages.map(|m| m.into_iter().collect());
        let report = backup_restore::restore(
            &state.data,
            &manifest,
            &request.mailbox,
            request.folder.as_deref(),
            names.as_ref(),
        );
        let label = backup_restore::label(&request.mailbox);
        let folder = request.folder.as_deref().map(backup_restore::folder_name);
        let detail = json!({
            "backup": name,
            "mailbox": label,
            "folder": folder,
            "selected": names.as_ref().map(HashSet::len),
            "restored": report.restored,
            "skipped": report.skipped,
            "failed": report.failed,
        });
        eprintln!("rmail: restore from backup {name} into {label}: {report:?}");
        if let Ok(mut last) = state.last_restore.lock() {
            let mut entry = detail.clone();
            entry["at"] = json!(crate::util::unix_now());
            *last = Some(entry);
        }
        let target = match &folder {
            Some(folder) => format!("{label}/{folder}"),
            None => label,
        };
        runtime.spawn(async move {
            crate::admin_audit::record_as_global(
                &actor,
                client_ip,
                "backup.restore",
                &target,
                detail,
            )
            .await;
        });
    });
    if !started {
        return reply(StatusCode::CONFLICT, "a backup job is already running");
    }
    (StatusCode::ACCEPTED, Json(json!({ "started": true }))).into_response()
}

impl BackupWeb {
    /// Run `job` in the background; `false` when a job is running.
    fn spawn_job(self: Arc<Self>, job: impl FnOnce(&BackupWeb) + Send + 'static) -> bool {
        if self.running.swap(true, Ordering::AcqRel) {
            return false;
        }
        tokio::task::spawn_blocking(move || {
            // Clears `running` however the job ends, a panic included;
            // otherwise every later job would be skipped until restart.
            struct Running<'a>(&'a std::sync::atomic::AtomicBool);
            impl Drop for Running<'_> {
                fn drop(&mut self) {
                    self.0.store(false, Ordering::Release);
                }
            }
            let _running = Running(&self.running);
            job(&self);
        });
        true
    }

    /// Start one backup in the background; `false` when a job is running.
    fn spawn_backup(self: Arc<Self>) -> bool {
        let name = format!("rmail-{}", utc_stamp());
        self.spawn_job(move |state| state.run_backup(&name))
    }

    fn run_backup(&self, name: &str) {
        let store = self.target.join(backup::STORE);
        let result = std::fs::create_dir_all(&self.target)
            .map_err(|_| "cannot create BACKUP_DIR".to_owned())
            .and_then(|()| backup::lock_store(&store).map_err(|error| error.to_string()))
            .and_then(|lock| {
                let includes = existing_includes(&self.data);
                let created = backup::create(
                    &self.data,
                    &self.target.join(name),
                    &includes,
                    BackupLimits::default(),
                )
                .map_err(|error| error.to_string())?;
                prune(&self.target, self.keep)
                    .map_err(|_| "backup done, but old backups could not be pruned".to_owned())?;
                let collected = backup::gc(&store).map_err(|error| {
                    format!("backup done, but the object store was not collected: {error}")
                })?;
                drop(lock);
                if let Ok(mut summary) = self.store.lock() {
                    *summary = Some(collected);
                }
                Ok(created.skipped)
            });
        match &result {
            Ok(skipped) => {
                if *skipped > 0 {
                    eprintln!(
                        "rmail: file backup {name} done; {skipped} files changed during the run were skipped (next run)"
                    );
                } else {
                    eprintln!("rmail: file backup {name} done");
                }
                if stamp(&self.target, std::time::SystemTime::now()).is_err() {
                    eprintln!("rmail: cannot touch {STAMP} in BACKUP_DIR");
                }
            }
            Err(error) => eprintln!("rmail: file backup {name} FAILED: {error}"),
        }
        // Pruning may have removed the cached backup; free its memory too.
        if let Ok(mut cache) = self.manifest.lock() {
            *cache = None;
        }
        if let Ok(mut last) = self.last_error.lock() {
            *last = result.err();
        }
    }

    /// Verify backup `name`, keep the result and alert on a failure.
    fn run_verify(&self, name: &str) {
        let lock = match backup::lock_store(&self.target.join(backup::STORE)) {
            Ok(lock) => lock,
            Err(backup::BackupError::Busy) => {
                // Skip while backup/GC holds the store lock without updating .last-verify or alerting.
                return;
            }
            Err(_) => {
                eprintln!("rmail: backup {name} verification skipped: store lock unavailable");
                return;
            }
        };
        let result = backup::verify(&self.target.join(name), true);
        drop(lock);
        let mut record = json!({ "at": crate::util::unix_now(), "backup": name });
        match result {
            Ok(summary) => {
                record["ok"] = json!(summary.failed == 0);
                record["objects"] = json!(summary.objects);
                record["bytes"] = json!(summary.bytes);
                record["failed"] = json!(summary.failed);
            }
            Err(error) => {
                record["ok"] = json!(false);
                record["error"] = json!(error.to_string());
            }
        }
        if crate::util::write_atomic(
            &self.target.join(VERIFY_STAMP),
            record.to_string().as_bytes(),
            0o600,
        )
        .is_err()
        {
            eprintln!("rmail: cannot write {VERIFY_STAMP} in BACKUP_DIR");
        }
        if record["ok"] == json!(true) {
            eprintln!("rmail: backup {name} verified");
            return;
        }
        let host = self.alert.as_ref().map_or("rmail", |a| a.hostname.as_str());
        let detail = match (&record["failed"], &record["error"]) {
            (Value::Number(failed), _) => format!(
                "{failed} of {} objects are missing or do not match their SHA-256.",
                record["objects"]
            ),
            (_, Value::String(error)) => format!("The backup could not be read: {error}."),
            _ => String::new(),
        };
        self.alert(
            &format!("[rmail] CRITICAL: backup verification failed on {host}"),
            &format!(
                "Backup {name} in BACKUP_DIR failed its verification.\r\n{detail}\r\n\r\n\
                 Make a new backup and check the backup disk.\r\n\r\nSent by the rmail backup verification.\r\n"
            ),
        );
    }

    /// Back up whenever the newest complete backup is `interval` old
    /// (`BACKUP_INTERVAL_HOURS`; `None` backs up only on request), and verify
    /// the newest backup once a week. Going by the newest backup (not by
    /// uptime) means a restart loop cannot rotate the good backups out.
    pub async fn schedule(
        self: Arc<Self>,
        interval: Option<std::time::Duration>,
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
            let held = {
                let mut lock = self.instance_lock.lock().await;
                crate::instance_lock::try_acquire(&mut lock).await
            };
            if !held {
                continue;
            }
            let target = self.target.clone();
            let (newest, due) = tokio::task::spawn_blocking(move || {
                (
                    newest_backup_age(&target),
                    verify_due(&target, crate::util::unix_now()),
                )
            })
            .await
            .unwrap_or_default();
            if let Some(interval) = interval
                && newest.is_none_or(|age| age >= interval)
            {
                self.clone().spawn_backup();
            } else if let Some(name) = due {
                self.clone().spawn_job(move |state| state.run_verify(&name));
            }
        }
    }
}

/// The newest complete backup when the last verification is a week old.
fn verify_due(target: &Path, now: u64) -> Option<String> {
    let at = last_verify(target)
        .and_then(|record| record["at"].as_u64())
        .unwrap_or(0);
    if now.saturating_sub(at) < VERIFY_EVERY {
        return None;
    }
    complete_backups(target).ok()?.into_iter().next()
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

/// Complete backups (`rmail-<stamp>` with a manifest), newest first.
fn complete_backups(target: &Path) -> std::io::Result<Vec<String>> {
    let mut names: Vec<String> = std::fs::read_dir(target)?
        .flatten()
        .filter(|entry| entry.path().join("manifest").is_file())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| name.starts_with("rmail-"))
        .collect();
    names.sort_unstable_by(|a, b| b.cmp(a));
    Ok(names)
}

/// Remove all but the newest `keep` complete backups (names sort by time).
/// Other entries are left alone.
fn prune(target: &Path, keep: usize) -> std::io::Result<usize> {
    let mut removed = 0;
    for name in complete_backups(target)?.iter().skip(keep.max(1)) {
        std::fs::remove_dir_all(target.join(name))?;
        removed += 1;
    }
    Ok(removed)
}

/// `rmail backup create|restore|verify ...`.
pub fn run_cli(args: &[std::ffi::OsString]) -> Result<(), String> {
    let usage = "usage: rmail backup create <data-dir> <new-backup-dir> | rmail backup restore <backup-dir> <new-data-dir> | rmail backup verify <backup-dir>";
    if let [_, command, backup] = args
        && command == "verify"
    {
        let backup = Path::new(backup);
        let _lock = backup::store_for(backup)
            .ok()
            .filter(|store| store.is_dir())
            .map(|store| backup::lock_store(&store))
            .transpose()
            .map_err(|error| error.to_string())?;
        let summary = backup::verify(backup, false).map_err(|error| error.to_string())?;
        println!(
            "{} objects, {} bytes verified, {} failed",
            summary.objects, summary.bytes, summary.failed
        );
        return if summary.failed == 0 {
            Ok(())
        } else {
            Err("backup verification FAILED".into())
        };
    }
    let [_, command, from, to] = args else {
        return Err(usage.into());
    };
    let (from, to) = (Path::new(from), Path::new(to));
    let summary = match command.to_str() {
        Some("create") => backup::store_for(to)
            .and_then(|store| {
                // Checked before the lock creates the store next to `to`.
                if !to.is_absolute() || !to.parent().is_some_and(Path::is_dir) {
                    return Err(backup::BackupError::InvalidPath);
                }
                backup::lock_store(&store)
            })
            .and_then(|_lock| {
                backup::create(from, to, &existing_includes(from), BackupLimits::default())
            }),
        Some("restore") => {
            let _lock = backup::store_for(from)
                .ok()
                .filter(|store| store.is_dir())
                .map(|store| backup::lock_store(&store))
                .transpose()
                .map_err(|error| error.to_string())?;
            backup::restore(from, to, INCLUDES, BackupLimits::default())
        }
        _ => return Err(usage.into()),
    }
    .map_err(|error| error.to_string())?;
    println!(
        "{} files, {} directories, {} bytes, {} skipped (changed during the run)",
        summary.files, summary.directories, summary.bytes, summary.skipped
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_backup_covers_only_the_included_folders() {
        let data = Path::new("/data");
        assert!(covers(data, Path::new("/data/domains")));
        assert!(covers(data, Path::new("/data/mail")));
        assert!(!covers(data, Path::new("/data/vmail")));
        assert!(!covers(data, Path::new("/srv/mail")));
        assert!(!covers(data, data));
    }

    #[derive(Default)]
    struct Outbox(Mutex<Vec<Vec<String>>>);

    impl crate::alias_forward::AliasForwarder for Outbox {
        fn publish(
            &self,
            sender: Option<&str>,
            recipients: &[String],
            _message: &[u8],
        ) -> Result<(), crate::alias_forward::ForwardError> {
            assert!(sender.is_none(), "alerts use the null sender");
            self.0.lock().unwrap().push(recipients.to_vec());
            Ok(())
        }
    }

    #[tokio::test]
    async fn the_alert_goes_to_each_recipient_once() {
        let outbox = Arc::new(Outbox::default());
        let alert = BackupAlert {
            mailer: outbox.clone(),
            hostname: "mx.test".into(),
            to: Some("ops@x.test".into()),
            pool: None,
        };
        let recipients = alert.recipients().await;
        let twice = BackupAlert {
            to: Some("OPS@X.TEST".into()),
            ..alert.clone()
        };
        let mut both = recipients.clone();
        both.extend(twice.recipients().await);
        both.sort_by_key(|a| a.to_ascii_lowercase());
        both.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
        assert_eq!(both.len(), recipients.len(), "case-insensitive");
        assert!(recipients.contains(&"ops@x.test".to_owned()));
        let mut sorted = recipients.clone();
        sorted.dedup();
        assert_eq!(sorted, recipients, "deduplicated");
        alert.send(&recipients, "subject", "body");
        let sent = outbox.0.lock().unwrap().clone();
        assert_eq!(sent.len(), recipients.len());
        assert!(
            sent.iter().all(|one| one.len() == 1),
            "one mail per recipient"
        );
    }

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
        assert!(root.path().join("objects").is_dir(), "the shared store");
        run_cli(&["backup".into(), "verify".into(), os(&backup)]).unwrap();
        let manifest = Manifest::read(&backup, BackupLimits::default()).unwrap();
        let file = manifest.entries.iter().find(|e| !e.directory).unwrap();
        std::fs::write(manifest.object(file), b"HELLO").unwrap();
        assert!(run_cli(&["backup".into(), "verify".into(), os(&backup)]).is_err());
        assert!(
            run_cli(&["backup".into(), "create".into(), os(&data), "rel".into()]).is_err(),
            "a relative target is refused before any store is made"
        );
        assert!(!Path::new("objects").exists());
    }

    #[test]
    fn the_newest_backup_is_verified_weekly_and_failures_are_kept() {
        let auth: Arc<dyn AdminAuthorizer + Send + Sync> =
            Arc::new(crate::admin_auth::StaticToken::new("0123456789abcdef0123").unwrap());
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("backups");
        std::fs::create_dir_all(&target).unwrap();
        let now = 2_000_000_000;
        assert_eq!(verify_due(&target, now), None, "nothing to verify yet");
        let data = root.path().join("data");
        std::fs::create_dir_all(data.join("mail/example.test/ann")).unwrap();
        std::fs::write(data.join("mail/example.test/ann/msg"), b"hello").unwrap();
        let web = BackupWeb::new(data, target.clone(), auth).unwrap();
        web.run_backup("rmail-20261101-000000");
        web.run_backup("rmail-20261102-000000");
        assert_eq!(*web.last_error.lock().unwrap(), None);
        assert_eq!(web.store.lock().unwrap().unwrap().kept, 1);
        assert_eq!(
            verify_due(&target, now).as_deref(),
            Some("rmail-20261102-000000")
        );
        web.run_verify("rmail-20261102-000000");
        let record = last_verify(&target).unwrap();
        assert_eq!(record["ok"], json!(true));
        assert_eq!(record["objects"], json!(1));
        let at = record["at"].as_u64().unwrap();
        assert_eq!(verify_due(&target, at + 60), None);
        assert!(verify_due(&target, at + VERIFY_EVERY).is_some());

        let manifest = Manifest::read(
            &target.join("rmail-20261102-000000"),
            BackupLimits::default(),
        )
        .unwrap();
        let file = manifest.entries.iter().find(|e| !e.directory).unwrap();
        std::fs::write(manifest.object(file), b"HELLO").unwrap();
        web.run_verify("rmail-20261102-000000");
        let record = last_verify(&target).unwrap();
        assert_eq!(
            (record["ok"].clone(), record["failed"].clone()),
            (json!(false), json!(1))
        );
        assert!(!valid_name("objects") && !valid_name("../x") && !valid_name(".last-ok"));
        assert!(valid_name("rmail-20261102-000000"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn browsing_needs_a_full_admin_and_a_restore_drops_the_message() {
        use crate::admin_session::{Role, SessionAuthorizer, SessionStore};
        use axum::body::Body;
        use axum::http::{Request, header};
        use tower::ServiceExt;

        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let maildir = data.join("mail/example.test/ann/Maildir");
        for sub in ["cur", "new", "tmp"] {
            std::fs::create_dir_all(maildir.join(sub)).unwrap();
        }
        std::fs::write(
            maildir.join("cur/1700000001.a.host:2,S"),
            b"Subject: hi\r\n\r\nx\r\n",
        )
        .unwrap();
        let target = root.path().join("backups");
        let sessions = Arc::new(SessionStore::new(Default::default()).unwrap());
        let now = crate::failure_throttle::now_ms();
        let (admin, _, _) = sessions.grant(Role::Admin, None, now).unwrap();
        let (viewer, _, _) = sessions.grant(Role::Viewer, None, now).unwrap();
        let gate: Arc<dyn AdminAuthorizer + Send + Sync> =
            Arc::new(SessionAuthorizer::new(sessions.clone(), Role::Admin));
        let web = Arc::new(BackupWeb::new(data, target.clone(), gate.clone()).unwrap());
        web.run_backup("rmail-20261101-000000");
        std::fs::remove_file(maildir.join("cur/1700000001.a.host:2,S")).unwrap();
        let app = crate::admin_api::with_auth_scoped(web.clone().router(), gate, Some(sessions));
        let call = |method: &str, uri: &str, token: &str, body: &str| {
            let request = Request::builder()
                .method(method)
                .uri(uri)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(body.to_owned()))
                .unwrap();
            let app = app.clone();
            async move { app.oneshot(request).await.unwrap().status() }
        };
        let base = "/api/v1/admin/backups/rmail-20261101-000000";
        assert_eq!(
            call("GET", "/api/v1/admin/backups", &viewer, "").await,
            StatusCode::OK
        );
        assert_eq!(
            call("GET", &format!("{base}/mailboxes"), &viewer, "").await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call("GET", &format!("{base}/mailboxes"), &admin, "").await,
            StatusCode::OK
        );
        assert_eq!(
            call("GET", "/api/v1/admin/backups/rmail-1/mailboxes", &admin, "").await,
            StatusCode::NOT_FOUND
        );
        let mailbox = "mail/example.test/ann/Maildir";
        assert_eq!(
            call(
                "GET",
                &format!("{base}/messages?mailbox={mailbox}"),
                &admin,
                ""
            )
            .await,
            StatusCode::OK
        );
        let body = format!(
            r#"{{"mailbox":"{mailbox}","folder":"","messages":["1700000001.a.host:2,S"]}}"#
        );
        // A job holds the lock: 409.
        web.running.store(true, Ordering::Release);
        let restore = format!("{base}/restore");
        assert_eq!(
            call("POST", &restore, &admin, &body).await,
            StatusCode::CONFLICT
        );
        web.running.store(false, Ordering::Release);
        assert_eq!(
            call("POST", &restore, &viewer, &body).await,
            StatusCode::UNAUTHORIZED
        );
        // Another process holds the store: the restore does not start.
        let lock = backup::lock_store(&target.join(backup::STORE)).unwrap();
        assert_eq!(
            call("POST", &restore, &admin, &body).await,
            StatusCode::ACCEPTED
        );
        for _ in 0..100 {
            if web.last_restore.lock().unwrap().is_some() && !web.running.load(Ordering::Acquire) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let last = web.last_restore.lock().unwrap().take().unwrap();
        assert!(last["error"].is_string());
        drop(lock);
        assert_eq!(
            call("POST", &restore, &admin, &body).await,
            StatusCode::ACCEPTED
        );
        let restored = maildir.join("cur/1700000001.a.host:2,S");
        for _ in 0..100 {
            if restored.is_file() && !web.running.load(Ordering::Acquire) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(restored.is_file());
        let last = web.last_restore.lock().unwrap().clone().unwrap();
        assert_eq!(
            (last["restored"].clone(), last["mailbox"].clone()),
            (json!(1), json!("ann@example.test"))
        );
    }
}
