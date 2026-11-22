//! Quarantine for inbound spam held instead of delivered.
//!
//! Held messages reuse the durable queue job format in their own spool
//! (`/data/quarantine/held`): sender, recipients and payload are written
//! atomically, so a release can hand the message (or one recipient's share)
//! back to the delivery queue. Entries expire after the retention period.
//!
//! ```text
//! GET    /api/v1/admin/quarantine[?recipient=]        newest first
//! GET    /api/v1/admin/quarantine/{id}
//! POST   /api/v1/admin/quarantine/{id}/release[?recipient=]
//! DELETE /api/v1/admin/quarantine/{id}[?recipient=]
//! ```

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Path as UrlPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::admin_auth::AdminAuthorizer;
use crate::admin_scope::{address_allowed, domain_scope, outside};
use crate::alias_forward::AliasForwarder;
use crate::queue_spool::{QueueJob, QueuePolicy, QueueSpool, RecipientState};

/// Held messages are kept for 30 days unless released or deleted.
pub const RETENTION_SECS: u64 = 30 * 24 * 60 * 60;
// Small under test so the newest-first bound can be exercised quickly.
const MAX_LIST: usize = if cfg!(test) { 20 } else { 10_000 };

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuarantineError {
    NotFound,
    Invalid,
    Unavailable,
}

/// What an admin or user sees: never the full message.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HeldMessage {
    pub id: String,
    pub sender: String,
    pub recipients: Vec<String>,
    pub subject: String,
    pub score: Option<f64>,
    pub held_at: u64,
    pub expires_at: u64,
}

/// A held message with its envelope; `sender` is `None` for a bounce.
pub struct HeldMail {
    pub sender: Option<String>,
    pub recipients: Vec<String>,
    pub message: Vec<u8>,
}

pub struct QuarantineStore {
    spool: QueueSpool,
    queue: Arc<dyn AliasForwarder + Send + Sync>,
    policy: QueuePolicy,
    /// Release/delete read, change and rewrite one job; serialize them.
    lock: Mutex<()>,
    learner: std::sync::OnceLock<crate::spam_learn::Learner>,
}

impl QuarantineStore {
    pub fn open(
        root: &Path,
        queue: Arc<dyn AliasForwarder + Send + Sync>,
    ) -> Result<Self, QuarantineError> {
        let spool =
            QueueSpool::create(root.join("held")).map_err(|_| QuarantineError::Unavailable)?;
        Ok(Self {
            spool,
            queue,
            policy: QueuePolicy {
                expiry_secs: RETENTION_SECS,
                ..QueuePolicy::default()
            },
            lock: Mutex::new(()),
            learner: std::sync::OnceLock::new(),
        })
    }

    pub fn hold(
        &self,
        sender: Option<&str>,
        recipients: &[String],
        message: &[u8],
    ) -> Result<String, QuarantineError> {
        let recipients = recipients
            .iter()
            .map(|r| RecipientState::new(r.as_str()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| QuarantineError::Invalid)?;
        let id = crate::queue_publish::generate_job_id(SystemTime::now());
        let job = QueueJob::new(
            &id,
            sender.filter(|s| !s.is_empty()).unwrap_or("<>"),
            recipients,
            message.to_vec(),
            crate::util::unix_now(),
            self.policy,
        )
        .map_err(|_| QuarantineError::Invalid)?;
        self.spool
            .publish(&job)
            .map_err(|_| QuarantineError::Unavailable)?;
        Ok(id)
    }

    /// Newest first, at most `MAX_LIST`; `recipient` limits to messages held
    /// for that address.
    pub fn list(&self, recipient: Option<&str>) -> Result<Vec<HeldMessage>, QuarantineError> {
        let newest_first = |a: &HeldMessage, b: &HeldMessage| {
            b.held_at.cmp(&a.held_at).then_with(|| b.id.cmp(&a.id))
        };
        // Summarise each job's head while scanning and keep no job, so
        // payloads are never read whole; sort before the bound so the newest
        // entries win, not the lowest ids.
        let held = std::cell::RefCell::new(Vec::new());
        self.spool
            .list_heads(MAX_LIST, |job| {
                if recipient.is_none_or(|wanted| holds_for(job, wanted)) {
                    let mut held = held.borrow_mut();
                    held.push(summary(job));
                    if held.len() >= 2 * MAX_LIST {
                        held.sort_by(newest_first);
                        held.truncate(MAX_LIST);
                    }
                }
                false
            })
            .map_err(|_| QuarantineError::Unavailable)?;
        let mut held = held.into_inner();
        held.sort_by(newest_first);
        held.truncate(MAX_LIST);
        Ok(held)
    }

    pub fn get(&self, id: &str) -> Result<HeldMessage, QuarantineError> {
        self.load(id).map(|job| summary(&job))
    }

    /// Deliver to all recipients, or only `recipient`; the delivered share
    /// leaves the quarantine. A person's release trains it as ham.
    pub fn release(&self, id: &str, recipient: Option<&str>) -> Result<(), QuarantineError> {
        self.take(id, recipient, Some(b""), self.learner.get())
    }

    /// Deliver to every recipient with `prefix` (header lines) in front.
    pub fn release_prefixed(&self, id: &str, prefix: &[u8]) -> Result<(), QuarantineError> {
        self.take(id, None, Some(prefix), None)
    }

    pub fn delete(&self, id: &str, recipient: Option<&str>) -> Result<(), QuarantineError> {
        self.take(id, recipient, None, None)
    }

    /// rspamd training for [`Self::release`]; set once at startup.
    pub fn set_learner(&self, learner: Option<crate::spam_learn::Learner>) {
        if let Some(learner) = learner {
            let _ = self.learner.set(learner);
        }
    }

    /// The full held message with its envelope.
    pub fn message(&self, id: &str) -> Result<HeldMail, QuarantineError> {
        let job = self.load(id)?;
        Ok(HeldMail {
            sender: Some(job.sender.clone()).filter(|s| s != "<>"),
            recipients: job.recipients.iter().map(|r| r.address.clone()).collect(),
            message: job.payload,
        })
    }

    /// Remove expired entries; returns how many were dropped.
    pub fn expire(&self, at: u64) -> Result<usize, QuarantineError> {
        let _guard = self.lock.lock().map_err(|_| QuarantineError::Unavailable)?;
        let listing = self
            .spool
            .list_heads(MAX_LIST, |job| job.expires_at <= at)
            .map_err(|_| QuarantineError::Unavailable)?;
        for (_, job) in &listing.jobs {
            self.spool
                .remove(&job.id)
                .map_err(|_| QuarantineError::Unavailable)?;
        }
        Ok(listing.jobs.len())
    }

    fn load(&self, id: &str) -> Result<QueueJob, QuarantineError> {
        if !self.spool.contains(id) {
            return Err(QuarantineError::NotFound);
        }
        self.spool.load(id).map_err(|_| QuarantineError::NotFound)
    }

    /// `deliver`: `Some(prefix)` publishes `prefix` + message, `None` drops
    /// it; a delivered message is offered to `learn` as ham.
    fn take(
        &self,
        id: &str,
        recipient: Option<&str>,
        deliver: Option<&[u8]>,
        learn: Option<&crate::spam_learn::Learner>,
    ) -> Result<(), QuarantineError> {
        let _guard = self.lock.lock().map_err(|_| QuarantineError::Unavailable)?;
        let mut job = self.load(id)?;
        let (taken, kept): (Vec<RecipientState>, Vec<RecipientState>) = job
            .recipients
            .drain(..)
            .partition(|r| recipient.is_none_or(|wanted| r.address.eq_ignore_ascii_case(wanted)));
        if taken.is_empty() {
            return Err(QuarantineError::NotFound);
        }
        if let Some(prefix) = deliver {
            let targets: Vec<String> = taken.iter().map(|r| r.address.clone()).collect();
            let sender = Some(job.sender.as_str()).filter(|s| *s != "<>");
            let message = [prefix, job.payload.as_slice()].concat();
            self.queue
                .publish(sender, &targets, &message)
                .map_err(|_| QuarantineError::Unavailable)?;
            if let Some(learner) = learn {
                learner.offer(false, &job.payload);
            }
        }
        if kept.is_empty() {
            self.spool
                .remove(id)
                .map_err(|_| QuarantineError::Unavailable)
        } else {
            job.recipients = kept;
            self.spool
                .save(&job)
                .map_err(|_| QuarantineError::Unavailable)
        }
    }
}

/// Copy the legacy server's quarantine (`<legacy>/<YYYYMMDD>/<id>.1` holds the raw
/// message, `<id>.1.meta` the JSON envelope) into rmail's held spool under
/// `rmail_root`. The hold time is the file's modification time, so the
/// 30-day retention continues; entries already past it are skipped. Imported
/// ids are listed in `<rmail_root>/legacy-imported`, so a rerun skips them even
/// after they were released or deleted. Each message gets our
/// `Authentication-Results: <authserv_id>; none` (forged ones dropped), as
/// MX mail does, so a release is never taken for submitted mail.
/// Returns (imported, skipped).
pub fn import_legacy(
    legacy: &Path,
    rmail_root: &Path,
    authserv_id: &str,
    now: u64,
) -> Result<(usize, usize), String> {
    if authserv_id.is_empty() {
        return Err("MAIL_HOSTNAME is needed to import the quarantine".into());
    }
    #[derive(Deserialize)]
    struct Meta {
        from: Option<String>,
        #[serde(default)]
        to: Vec<String>,
    }
    let spool = QueueSpool::create(rmail_root.join("held"))
        .map_err(|_| format!("cannot open {}/held", rmail_root.display()))?;
    let policy = QueuePolicy {
        expiry_secs: RETENTION_SECS,
        ..QueuePolicy::default()
    };
    let ledger_path = rmail_root.join("legacy-imported");
    let mut done: std::collections::HashSet<String> = std::fs::read_to_string(&ledger_path)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect();
    let mut ledger = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&ledger_path)
        .map_err(|e| format!("cannot write {}: {e}", ledger_path.display()))?;
    let (mut imported, mut skipped) = (0, 0);
    for day in std::fs::read_dir(legacy)
        .map_err(|e| e.to_string())?
        .flatten()
    {
        let name = day.file_name().to_string_lossy().into_owned();
        if name.len() != 8 || !name.bytes().all(|b| b.is_ascii_digit()) {
            continue; // tmp/, held/ and anything else
        }
        for entry in std::fs::read_dir(day.path())
            .into_iter()
            .flatten()
            .flatten()
        {
            let path = entry.path();
            let Some(meta_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(txn) = meta_name.strip_suffix(".meta") else {
                continue;
            };
            let id = format!("legacy-{}", txn.to_ascii_lowercase());
            if done.contains(&id) {
                skipped += 1;
                continue;
            }
            let read = || -> Option<(Meta, Vec<u8>, u64)> {
                let meta: Meta = serde_json::from_slice(&std::fs::read(&path).ok()?).ok()?;
                let message_path = path.with_file_name(txn);
                let held_at = std::fs::metadata(&message_path)
                    .ok()?
                    .modified()
                    .ok()?
                    .duration_since(UNIX_EPOCH)
                    .ok()?
                    .as_secs();
                Some((meta, std::fs::read(&message_path).ok()?, held_at))
            };
            let Some((meta, message, held_at)) = read() else {
                skipped += 1;
                continue;
            };
            if spool.contains(&id) || held_at.saturating_add(RETENTION_SECS) <= now {
                skipped += 1;
                continue;
            }
            let job = meta
                .to
                .iter()
                .map(|r| RecipientState::new(r.as_str()))
                .collect::<Result<Vec<_>, _>>()
                .ok()
                .and_then(|recipients| {
                    QueueJob::new(
                        &id,
                        meta.from
                            .as_deref()
                            .filter(|s| !s.is_empty())
                            .unwrap_or("<>"),
                        recipients,
                        [
                            format!("Authentication-Results: {authserv_id}; none\r\n").as_bytes(),
                            &crate::mx::strip_own_authentication_results(
                                &crlf(&message),
                                authserv_id,
                            ),
                        ]
                        .concat(),
                        held_at,
                        policy,
                    )
                    .ok()
                });
            match job.map(|job| spool.publish(&job)) {
                Some(Ok(_)) => {
                    use std::io::Write as _;
                    writeln!(ledger, "{id}").map_err(|e| e.to_string())?;
                    done.insert(id);
                    imported += 1;
                }
                _ => skipped += 1,
            }
        }
    }
    Ok((imported, skipped))
}

/// Bare LF line ends to CRLF (the queue and the summary expect CRLF).
fn crlf(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(message.len() + message.len() / 32);
    for (i, &b) in message.iter().enumerate() {
        if b == b'\n' && (i == 0 || message[i - 1] != b'\r') {
            out.push(b'\r');
        }
        out.push(b);
    }
    out
}

fn holds_for(job: &QueueJob, recipient: &str) -> bool {
    job.recipients
        .iter()
        .any(|r| r.address.eq_ignore_ascii_case(recipient))
}

/// Works on a full job or a head-only one from `list_heads`.
fn summary(job: &QueueJob) -> HeldMessage {
    let fields = crate::mime::header_fields(crate::mime::split(&job.payload).0);
    let header = |name: &str| crate::mime::header(&fields, name).unwrap_or_default();
    let subject: String = crate::mime::decode_words(header("subject"))
        .chars()
        .take(200)
        .collect();
    let score = header("x-spam-score")
        .split_whitespace()
        .next()
        .and_then(|s| s.parse().ok());
    HeldMessage {
        id: job.id.clone(),
        sender: job.sender.clone(),
        recipients: job.recipients.iter().map(|r| r.address.clone()).collect(),
        subject,
        score,
        held_at: job.created_at,
        expires_at: job.expires_at,
    }
}

/// Hourly retention sweep until `stop` fires.
pub async fn expire_loop(
    store: Arc<QuarantineStore>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(), &'static str> {
    loop {
        let sweep = store.clone();
        if let Ok(Err(_)) =
            tokio::task::spawn_blocking(move || sweep.expire(crate::util::unix_now())).await
        {
            eprintln!("quarantine expiry sweep failed");
        }
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return Ok(());
                }
            }
            _ = tokio::time::sleep(std::time::Duration::from_secs(3600)) => {}
        }
    }
}

pub struct QuarantineAdminState {
    store: Arc<QuarantineStore>,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
}

impl QuarantineAdminState {
    pub fn new(
        store: Arc<QuarantineStore>,
        authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    ) -> Self {
        Self { store, authorizer }
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/quarantine", get(list))
            .route("/api/v1/admin/quarantine/{id}", get(show).delete(remove))
            .route("/api/v1/admin/quarantine/{id}/release", post(release))
            .with_state(self)
    }
}

#[derive(Deserialize)]
struct RecipientQuery {
    recipient: Option<String>,
}

fn error_response(error: QuarantineError) -> Response {
    let (status, message) = match error {
        QuarantineError::NotFound => (StatusCode::NOT_FOUND, "no such held message"),
        QuarantineError::Invalid => (StatusCode::BAD_REQUEST, "invalid request"),
        QuarantineError::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "quarantine unavailable"),
    };
    (status, Json(json!({ "error": message }))).into_response()
}

async fn run<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, QuarantineError> + Send + 'static,
) -> Result<T, QuarantineError> {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or(Err(QuarantineError::Unavailable))
}

macro_rules! authorize {
    ($state:expr, $headers:expr) => {
        if !$state.authorizer.authorize(&$headers) {
            return (StatusCode::UNAUTHORIZED, Json(json!({"error": "unauthorized"}))).into_response();
        }
    };
}

async fn list(
    State(state): State<Arc<QuarantineAdminState>>,
    headers: HeaderMap,
    Query(query): Query<RecipientQuery>,
) -> Response {
    authorize!(state, headers);
    let scope = domain_scope(&headers);
    if let (Some(scope), Some(recipient)) = (&scope, &query.recipient)
        && !address_allowed(scope, recipient)
    {
        return outside();
    }
    let store = state.store.clone();
    match run(move || store.list(query.recipient.as_deref())).await {
        Ok(held) => {
            let held: Vec<HeldMessage> = match &scope {
                Some(scope) => held
                    .into_iter()
                    .filter_map(|message| scoped(message, scope))
                    .collect(),
                None => held,
            };
            Json(json!({ "messages": held })).into_response()
        }
        Err(error) => error_response(error),
    }
}

/// A domain admin sees a held message only through its own recipients.
fn scoped(mut message: HeldMessage, scope: &[String]) -> Option<HeldMessage> {
    message
        .recipients
        .retain(|recipient| address_allowed(scope, recipient));
    (!message.recipients.is_empty()).then_some(message)
}

/// For a domain admin: refuse unless the message is held for its domains and
/// the action touches only them (`recipient` in scope, or every recipient
/// in scope when none is named).
async fn scope_check(
    state: &QuarantineAdminState,
    headers: &HeaderMap,
    id: &str,
    recipient: Option<&str>,
) -> Option<Response> {
    let scope = domain_scope(headers)?;
    if recipient.is_some_and(|recipient| !address_allowed(&scope, recipient)) {
        return Some(outside());
    }
    let store = state.store.clone();
    let id = id.to_owned();
    match run(move || store.get(&id)).await {
        Ok(held) => {
            let mine = held
                .recipients
                .iter()
                .filter(|r| address_allowed(&scope, r))
                .count();
            if mine == 0 {
                Some(error_response(QuarantineError::NotFound))
            } else if recipient.is_none() && mine != held.recipients.len() {
                Some(outside())
            } else {
                None
            }
        }
        Err(error) => Some(error_response(error)),
    }
}

async fn show(
    State(state): State<Arc<QuarantineAdminState>>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
) -> Response {
    authorize!(state, headers);
    let scope = domain_scope(&headers);
    let store = state.store.clone();
    match run(move || store.get(&id)).await {
        Ok(held) => match scope {
            Some(scope) => match scoped(held, &scope) {
                Some(held) => Json(held).into_response(),
                None => error_response(QuarantineError::NotFound),
            },
            None => Json(held).into_response(),
        },
        Err(error) => error_response(error),
    }
}

async fn release(
    State(state): State<Arc<QuarantineAdminState>>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
    Query(query): Query<RecipientQuery>,
) -> Response {
    authorize!(state, headers);
    if let Some(refused) = scope_check(&state, &headers, &id, query.recipient.as_deref()).await {
        return refused;
    }
    let store = state.store.clone();
    match run(move || store.release(&id, query.recipient.as_deref())).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => error_response(error),
    }
}

async fn remove(
    State(state): State<Arc<QuarantineAdminState>>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
    Query(query): Query<RecipientQuery>,
) -> Response {
    authorize!(state, headers);
    if let Some(refused) = scope_check(&state, &headers, &id, query.recipient.as_deref()).await {
        return refused;
    }
    let store = state.store.clone();
    match run(move || store.delete(&id, query.recipient.as_deref())).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => error_response(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Queue(
        Mutex<Vec<(Option<String>, Vec<String>)>>,
        Mutex<Vec<Vec<u8>>>,
    );
    impl AliasForwarder for Queue {
        fn publish(
            &self,
            sender: Option<&str>,
            recipients: &[String],
            message: &[u8],
        ) -> Result<(), crate::alias_forward::ForwardError> {
            self.0
                .lock()
                .unwrap()
                .push((sender.map(str::to_owned), recipients.to_vec()));
            self.1.lock().unwrap().push(message.to_vec());
            Ok(())
        }
    }

    #[test]
    fn prefixed_release_puts_headers_in_front_and_empties_the_hold() {
        let root = tempfile::tempdir().unwrap();
        let queue = Arc::new(Queue::default());
        let store = QuarantineStore::open(root.path(), queue.clone()).unwrap();
        let id = store
            .hold(
                Some("a@example.test"),
                &["b@example.test".into()],
                b"Subject: x\r\n\r\nbody\r\n",
            )
            .unwrap();
        let HeldMail {
            sender,
            recipients,
            message: payload,
        } = store.message(&id).unwrap();
        assert_eq!(sender.as_deref(), Some("a@example.test"));
        assert_eq!(recipients, ["b@example.test"]);
        assert_eq!(payload, b"Subject: x\r\n\r\nbody\r\n");
        let (learner, _worker) =
            crate::spam_learn::from_lookup(|key| (key == "RSPAMD_HOST").then(|| "rspamd".into()))
                .unwrap()
                .unwrap();
        store.set_learner(Some(learner.clone()));
        // The automatic scan release does not train; a person's release does.
        store.release_prefixed(&id, b"X-Test: 1\r\n").unwrap();
        assert_eq!(learner.queued(), 0);
        let again = store
            .hold(
                None,
                &["b@example.test".into()],
                b"Subject: y\r\n\r\nham\r\n",
            )
            .unwrap();
        store.release(&again, None).unwrap();
        assert_eq!(learner.queued(), 1);
        assert_eq!(
            queue.1.lock().unwrap()[0],
            b"X-Test: 1\r\nSubject: x\r\n\r\nbody\r\n"
        );
        assert_eq!(store.get(&id), Err(QuarantineError::NotFound));
    }

    #[test]
    fn imports_legacy_quarantine_keeping_hold_time_and_skipping_reruns() {
        let legacy = tempfile::tempdir().unwrap();
        let rmail = tempfile::tempdir().unwrap();
        let day = legacy.path().join("20261110");
        std::fs::create_dir_all(&day).unwrap();
        std::fs::create_dir_all(legacy.path().join("tmp")).unwrap();
        std::fs::write(
            day.join("35AA-C836.1"),
            "Authentication-Results:\n mx.example.com; dmarc=pass\nSubject: =?UTF-8?Q?Cheap_pills?=\nX-Spam-Score: 12.1\n\nbody\n",
        )
        .unwrap();
        std::fs::write(
            day.join("35AA-C836.1.meta"),
            r#"{"transaction":"35AA-C836.1","from":"spam@bad.example","to":["ann@example.com"],"ip":"192.0.2.9"}"#,
        )
        .unwrap();
        std::fs::write(day.join("broken.1.meta"), "not json").unwrap();
        let held_at = std::fs::metadata(day.join("35AA-C836.1"))
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let now = held_at + 60;
        assert!(import_legacy(legacy.path(), rmail.path(), "", now).is_err());
        assert_eq!(
            import_legacy(legacy.path(), rmail.path(), "mx.example.com", now).unwrap(),
            (1, 1)
        );
        let store = QuarantineStore::open(rmail.path(), Arc::new(Queue::default())).unwrap();
        // Stamped as MX mail, the planted verdict gone: never taken for submission.
        let raw = store.message("legacy-35aa-c836.1").unwrap().message;
        assert!(raw.starts_with(b"Authentication-Results: mx.example.com; none\r\nSubject:"));
        let held = store.list(Some("ann@example.com")).unwrap();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].id, "legacy-35aa-c836.1");
        assert_eq!(held[0].subject, "Cheap pills");
        assert_eq!(held[0].sender, "spam@bad.example");
        assert_eq!(held[0].score, Some(12.1));
        assert_eq!(held[0].held_at, held_at);
        // A rerun imports nothing new, even after a release removed the entry.
        store.release("legacy-35aa-c836.1", None).unwrap();
        assert_eq!(
            import_legacy(legacy.path(), rmail.path(), "mx.example.com", now).unwrap(),
            (0, 2)
        );
        assert!(store.list(None).unwrap().is_empty());
        // Entries past retention are skipped.
        let later = tempfile::tempdir().unwrap();
        let expired = held_at + RETENTION_SECS;
        assert_eq!(
            import_legacy(legacy.path(), later.path(), "mx.example.com", expired).unwrap(),
            (0, 2)
        );
    }

    #[tokio::test]
    async fn domain_admins_see_and_act_only_on_their_recipients() {
        use tower::ServiceExt;
        let dir = tempfile::tempdir().unwrap();
        let store =
            Arc::new(QuarantineStore::open(dir.path(), Arc::new(Queue::default())).unwrap());
        let shared = store
            .hold(
                None,
                &["a@own.test".into(), "b@other.test".into()],
                b"Subject: x\r\n\r\nx\r\n",
            )
            .unwrap();
        let foreign = store
            .hold(None, &["c@other.test".into()], b"Subject: y\r\n\r\ny\r\n")
            .unwrap();
        let token = "rmail-admin-token-0123456789";
        let app = Arc::new(QuarantineAdminState::new(
            store,
            Arc::new(crate::admin_auth::StaticToken::new(token).unwrap()),
        ))
        .router();
        // As set by `with_auth_scoped` for a domain admin of own.test.
        let call = |method: &str, uri: String| {
            let request = axum::http::Request::builder()
                .method(method)
                .uri(uri)
                .header("authorization", format!("Bearer {token}"))
                .header(crate::admin_scope::DOMAIN_MARKER, "own.test")
                .body(axum::body::Body::empty())
                .unwrap();
            let app = app.clone();
            async move {
                let response = app.oneshot(request).await.unwrap();
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(), 1 << 16)
                    .await
                    .unwrap();
                (
                    status,
                    serde_json::from_slice::<serde_json::Value>(&bytes).unwrap_or_default(),
                )
            }
        };
        let (status, list) = call("GET", "/api/v1/admin/quarantine".into()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(list["messages"].as_array().unwrap().len(), 1);
        assert_eq!(list["messages"][0]["recipients"], json!(["a@own.test"]));
        let (status, _) = call(
            "GET",
            "/api/v1/admin/quarantine?recipient=c@other.test".into(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = call("GET", format!("/api/v1/admin/quarantine/{foreign}")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = call("DELETE", format!("/api/v1/admin/quarantine/{foreign}")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // Releasing for everyone would reach another domain's recipient.
        let release = format!("/api/v1/admin/quarantine/{shared}/release");
        let (status, _) = call("POST", release.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = call("POST", format!("{release}?recipient=b@other.test")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = call("POST", format!("{release}?recipient=a@own.test")).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }

    #[test]
    fn hold_list_release_per_recipient_delete_and_expire() {
        let dir = tempfile::tempdir().unwrap();
        let queue = Arc::new(Queue::default());
        let store = QuarantineStore::open(dir.path(), queue.clone()).unwrap();
        let message = b"X-Spam-Score: 9.50 / 15.00\r\nSubject: Win now\r\n\r\nbody\r\n";
        let id = store
            .hold(
                Some("spam@bad.example"),
                &["a@example.test".into(), "b@example.test".into()],
                message,
            )
            .unwrap();
        let held = store.list(Some("A@example.test")).unwrap();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].subject, "Win now");
        assert_eq!(held[0].score, Some(9.5));
        assert!(store.list(Some("c@example.test")).unwrap().is_empty());

        // One recipient releases their copy; the other copy stays held.
        store.release(&id, Some("a@example.test")).unwrap();
        assert_eq!(
            queue.0.lock().unwrap()[0],
            (
                Some("spam@bad.example".to_owned()),
                vec!["a@example.test".to_owned()]
            )
        );
        assert_eq!(store.get(&id).unwrap().recipients, ["b@example.test"]);
        assert_eq!(
            store.release(&id, Some("a@example.test")),
            Err(QuarantineError::NotFound)
        );
        store.delete(&id, None).unwrap();
        assert_eq!(store.get(&id), Err(QuarantineError::NotFound));

        let old = store
            .hold(None, &["a@example.test".into()], message)
            .unwrap();
        assert_eq!(store.expire(crate::util::unix_now()).unwrap(), 0);
        assert_eq!(
            store
                .expire(crate::util::unix_now() + RETENTION_SECS + 1)
                .unwrap(),
            1
        );
        assert_eq!(store.get(&old), Err(QuarantineError::NotFound));
    }

    #[test]
    fn list_returns_the_newest_entries_when_over_the_bound() {
        let dir = tempfile::tempdir().unwrap();
        let store = QuarantineStore::open(dir.path(), Arc::new(Queue::default())).unwrap();
        // Ids sort opposite to hold time, so an id-order bound would keep the oldest.
        for i in 0..=MAX_LIST as u64 {
            let job = QueueJob::new(
                format!("job-{:05}", 99_999 - i),
                "<>",
                vec![RecipientState::new("a@example.test").unwrap()],
                format!("Subject: n{i}\r\n\r\nbody\r\n").into_bytes(),
                1_000 + i,
                store.policy,
            )
            .unwrap();
            store.spool.publish(&job).unwrap();
        }
        let held = store.list(None).unwrap();
        assert_eq!(held.len(), MAX_LIST);
        assert_eq!(held[0].held_at, 1_000 + MAX_LIST as u64);
        assert_eq!(held[0].subject, format!("n{MAX_LIST}"));
        assert_eq!(held[MAX_LIST - 1].held_at, 1_001);
    }
}
