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
use crate::alias_forward::AliasForwarder;
use crate::queue_spool::{QueueJob, QueuePolicy, QueueSpool, RecipientState};

/// Held messages are kept for 30 days unless released or deleted.
pub const RETENTION_SECS: u64 = 30 * 24 * 60 * 60;
const MAX_LIST: usize = 10_000;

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

pub struct QuarantineStore {
    spool: QueueSpool,
    queue: Arc<dyn AliasForwarder + Send + Sync>,
    policy: QueuePolicy,
    /// Release/delete read, change and rewrite one job; serialize them.
    lock: Mutex<()>,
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
            now(),
            self.policy,
        )
        .map_err(|_| QuarantineError::Invalid)?;
        self.spool
            .publish(&job)
            .map_err(|_| QuarantineError::Unavailable)?;
        Ok(id)
    }

    /// Newest first; `recipient` limits to messages held for that address.
    pub fn list(&self, recipient: Option<&str>) -> Result<Vec<HeldMessage>, QuarantineError> {
        let listing = self
            .spool
            .list_filtered(MAX_LIST, |job| {
                recipient.is_none_or(|wanted| holds_for(job, wanted))
            })
            .map_err(|_| QuarantineError::Unavailable)?;
        let mut held: Vec<HeldMessage> = listing.jobs.iter().map(|(_, job)| summary(job)).collect();
        held.sort_by(|a, b| b.held_at.cmp(&a.held_at).then_with(|| b.id.cmp(&a.id)));
        Ok(held)
    }

    pub fn get(&self, id: &str) -> Result<HeldMessage, QuarantineError> {
        self.load(id).map(|job| summary(&job))
    }

    /// Deliver to all recipients, or only `recipient`; the delivered share
    /// leaves the quarantine.
    pub fn release(&self, id: &str, recipient: Option<&str>) -> Result<(), QuarantineError> {
        self.take(id, recipient, true)
    }

    pub fn delete(&self, id: &str, recipient: Option<&str>) -> Result<(), QuarantineError> {
        self.take(id, recipient, false)
    }

    /// Remove expired entries; returns how many were dropped.
    pub fn expire(&self, at: u64) -> Result<usize, QuarantineError> {
        let _guard = self.lock.lock().map_err(|_| QuarantineError::Unavailable)?;
        let listing = self
            .spool
            .list_filtered(MAX_LIST, |job| job.expires_at <= at)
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

    fn take(
        &self,
        id: &str,
        recipient: Option<&str>,
        deliver: bool,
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
        if deliver {
            let targets: Vec<String> = taken.iter().map(|r| r.address.clone()).collect();
            let sender = Some(job.sender.as_str()).filter(|s| *s != "<>");
            self.queue
                .publish(sender, &targets, &job.payload)
                .map_err(|_| QuarantineError::Unavailable)?;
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

fn holds_for(job: &QueueJob, recipient: &str) -> bool {
    job.recipients
        .iter()
        .any(|r| r.address.eq_ignore_ascii_case(recipient))
}

fn summary(job: &QueueJob) -> HeldMessage {
    let head_end = job
        .payload
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(job.payload.len());
    let head = String::from_utf8_lossy(&job.payload[..head_end]);
    let header = |name: &str| {
        head.split("\r\n")
            .find_map(|line| {
                let (key, value) = line.split_once(':')?;
                key.trim()
                    .eq_ignore_ascii_case(name)
                    .then(|| value.trim().to_owned())
            })
            .unwrap_or_default()
    };
    let subject: String = header("subject").chars().take(200).collect();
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

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Hourly retention sweep until `stop` fires.
pub async fn expire_loop(
    store: Arc<QuarantineStore>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(), &'static str> {
    loop {
        let sweep = store.clone();
        if let Ok(Err(_)) = tokio::task::spawn_blocking(move || sweep.expire(now())).await {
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
    let store = state.store.clone();
    match run(move || store.list(query.recipient.as_deref())).await {
        Ok(held) => Json(json!({ "messages": held })).into_response(),
        Err(error) => error_response(error),
    }
}

async fn show(
    State(state): State<Arc<QuarantineAdminState>>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
) -> Response {
    authorize!(state, headers);
    let store = state.store.clone();
    match run(move || store.get(&id)).await {
        Ok(held) => Json(held).into_response(),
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
    struct Queue(Mutex<Vec<(Option<String>, Vec<String>)>>);
    impl AliasForwarder for Queue {
        fn publish(
            &self,
            sender: Option<&str>,
            recipients: &[String],
            _message: &[u8],
        ) -> Result<(), crate::alias_forward::ForwardError> {
            self.0
                .lock()
                .unwrap()
                .push((sender.map(str::to_owned), recipients.to_vec()));
            Ok(())
        }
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
        assert_eq!(store.expire(now()).unwrap(), 0);
        assert_eq!(store.expire(now() + RETENTION_SECS + 1).unwrap(), 1);
        assert_eq!(store.get(&old), Err(QuarantineError::NotFound));
    }
}
