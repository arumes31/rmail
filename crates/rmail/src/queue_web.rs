//! Authenticated admin HTTP API for the durable queue.
//!
//! Read-only listing/inspection plus two bounded actions: make a pending or
//! deferred job due immediately, and remove a job. Message payloads are never
//! returned, only their size; terminal jobs cannot be retried. Every endpoint
//! passes the injected [`AdminAuthorizer`] first.
//!
//! ```text
//! GET    /api/v1/admin/queue
//! GET    /api/v1/admin/queue/{id}
//! POST   /api/v1/admin/queue/{id}/retry
//! DELETE /api/v1/admin/queue/{id}
//! ```

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde_json::{Value, json};

use crate::admin_auth::AdminAuthorizer;
use crate::queue_spool::{QueueError, QueueJob, QueuePolicy, QueueSpool, QueueState};

pub const MAX_JOBS: usize = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueViewLimits {
    pub max_jobs: usize,
}

impl Default for QueueViewLimits {
    fn default() -> Self {
        Self { max_jobs: 500 }
    }
}

impl QueueViewLimits {
    pub fn validate(self) -> Result<(), QueueWebError> {
        if !(1..=MAX_JOBS).contains(&self.max_jobs) {
            return Err(QueueWebError::InvalidLimits);
        }
        Ok(())
    }
}

pub struct QueueWebState {
    spool: QueueSpool,
    policy: QueuePolicy,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    limits: QueueViewLimits,
}

impl QueueWebState {
    pub fn new(
        spool: QueueSpool,
        policy: QueuePolicy,
        authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
        limits: QueueViewLimits,
    ) -> Result<Self, QueueWebError> {
        limits.validate()?;
        policy.validate().map_err(QueueWebError::Queue)?;
        Ok(Self {
            spool,
            policy,
            authorizer,
            limits,
        })
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/queue", get(list))
            .route("/api/v1/admin/queue/{id}", get(show))
            .route("/api/v1/admin/queue/{id}/retry", post(retry))
            .route("/api/v1/admin/queue/retry-all", post(retry_all))
            .route("/api/v1/admin/queue/{id}", delete(remove))
            .layer(DefaultBodyLimit::max(16 * 1024))
            .with_state(self)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueWebError {
    InvalidLimits,
    NotFound,
    Terminal,
    Queue(QueueError),
}

impl std::fmt::Display for QueueWebError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid queue view limits",
            Self::NotFound => "queue job not found",
            Self::Terminal => "queue job is already terminal",
            Self::Queue(error) => match error {
                QueueError::InvalidPolicy => "invalid queue policy",
                QueueError::InvalidId => "invalid queue job id",
                QueueError::InvalidAddress => "invalid queue address",
                QueueError::InvalidStatus => "invalid queue status",
                QueueError::InvalidJob => "invalid queue job",
                QueueError::TooManyRecipients => "too many queue recipients",
                QueueError::TooLarge => "queue job exceeds the size limit",
                QueueError::Corrupt => "queue job file is corrupt",
                QueueError::Conflict => "queue job conflict",
                QueueError::InvalidRoot => "invalid queue root",
                QueueError::Io => "queue I/O failed",
            },
        })
    }
}

impl std::error::Error for QueueWebError {}

impl From<QueueError> for QueueWebError {
    fn from(error: QueueError) -> Self {
        Self::Queue(error)
    }
}

async fn list(State(state): State<Arc<QueueWebState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    let listing = match state.spool.list(state.limits.max_jobs) {
        Ok(listing) => listing,
        Err(error) => return error_response(error.into()),
    };
    let now = unix_now();
    let jobs: Vec<Value> = listing
        .jobs
        .iter()
        .map(|(_, job)| job_json(job, now, state.policy))
        .collect();
    Json(json!({
        "messages": listing.jobs.len(),
        "truncated": listing.truncated,
        "skipped": listing.skipped,
        "jobs": jobs,
    }))
    .into_response()
}

async fn show(
    State(state): State<Arc<QueueWebState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    match state.spool.load(&id) {
        Ok(job) => Json(job_json(&job, unix_now(), state.policy)).into_response(),
        Err(QueueError::Io) => error_response(QueueWebError::NotFound),
        Err(error) => error_response(error.into()),
    }
}

async fn retry(
    State(state): State<Arc<QueueWebState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    let now = unix_now();
    let policy = state.policy;
    // Only `next_attempt_at` changes, on a fresh copy under the spool's write
    // lock, so outcomes the worker saved meanwhile are kept.
    match state.spool.reschedule(&id, now, |job| {
        matches!(
            job.state(now, policy),
            QueueState::Pending | QueueState::Deferred
        )
    }) {
        Ok(Some(job)) => Json(job_json(&job, now, policy)).into_response(),
        Ok(None) => error_response(QueueWebError::Terminal),
        Err(QueueError::Io) => error_response(QueueWebError::NotFound),
        Err(error) => error_response(error.into()),
    }
}

/// Make every waiting (pending or deferred) job due now.
async fn retry_all(State(state): State<Arc<QueueWebState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    let now = unix_now();
    let policy = state.policy;
    let listing = match state
        .spool
        .list_filtered(crate::queue_spool::MAX_JOBS, |job| {
            matches!(
                job.state(now, policy),
                QueueState::Pending | QueueState::Deferred
            ) && job.next_attempt_at > now
        }) {
        Ok(listing) => listing,
        Err(error) => return error_response(error.into()),
    };
    let mut retried = 0usize;
    for (_, job) in listing.jobs {
        // A job delivered, removed or already due meanwhile is simply skipped.
        let rescheduled = state.spool.reschedule(&job.id, now, |fresh| {
            matches!(
                fresh.state(now, policy),
                QueueState::Pending | QueueState::Deferred
            ) && fresh.next_attempt_at > now
        });
        if matches!(rescheduled, Ok(Some(_))) {
            retried += 1;
        }
    }
    Json(json!({ "retried": retried })).into_response()
}

async fn remove(
    State(state): State<Arc<QueueWebState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    match state.spool.remove(&id) {
        Ok(()) => Json(json!({"removed": id})).into_response(),
        Err(QueueError::Io) => error_response(QueueWebError::NotFound),
        Err(error) => error_response(error.into()),
    }
}

fn job_json(job: &QueueJob, now: u64, policy: QueuePolicy) -> Value {
    json!({
        "id": job.id,
        "state": job.state(now, policy).as_str(),
        "attempts": job.attempts,
        "created_at": job.created_at,
        "expires_at": job.expires_at,
        "next_attempt_at": job.next_attempt_at,
        "sender": job.sender,
        "payload_bytes": job.payload.len(),
        "recipients": job.recipients.iter().map(|recipient| json!({
            "address": recipient.address,
            "outcome": recipient.outcome.as_str(),
            "status": recipient.status,
        })).collect::<Vec<_>>(),
    })
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error": "unauthorized"})),
    )
        .into_response()
}

fn error_response(error: QueueWebError) -> Response {
    let status = match error {
        QueueWebError::InvalidLimits => StatusCode::BAD_REQUEST,
        QueueWebError::NotFound => StatusCode::NOT_FOUND,
        QueueWebError::Terminal => StatusCode::CONFLICT,
        QueueWebError::Queue(QueueError::InvalidId | QueueError::InvalidAddress) => {
            StatusCode::BAD_REQUEST
        }
        QueueWebError::Queue(QueueError::Corrupt | QueueError::InvalidRoot) => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
        QueueWebError::Queue(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    let message = error.to_string();
    (status, Json(json!({"error": message}))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin_auth::StaticToken;
    use crate::queue_spool::RecipientState;
    use axum::body::Body;
    use axum::http::{Request, header};
    use tower::ServiceExt;

    const TOKEN: &str = "rmail-admin-token-0123456789";

    fn policy() -> QueuePolicy {
        QueuePolicy {
            base_retry_secs: 10,
            max_retry_secs: 40,
            max_attempts: 3,
            expiry_secs: 1_000,
        }
    }

    fn job(id: &str) -> QueueJob {
        QueueJob::new(
            id,
            "sender@example.org",
            vec![RecipientState::new("alice@example.test").unwrap()],
            format!("Subject: {id}\r\n\r\nbody\r\n").into_bytes(),
            unix_now().saturating_sub(10),
            policy(),
        )
        .unwrap()
    }

    fn state() -> (tempfile::TempDir, Arc<QueueWebState>, QueueSpool) {
        let root = tempfile::tempdir().unwrap();
        let spool = QueueSpool::create(root.path().join("queue")).unwrap();
        spool.publish(&job("pending")).unwrap();
        let mut deferred = job("deferred");
        deferred.attempts = 1;
        deferred.next_attempt_at = deferred.created_at.saturating_add(10_000);
        spool.publish(&deferred).unwrap();
        let mut delivered = job("delivered");
        delivered
            .record_outcome(
                0,
                crate::queue_spool::RecipientOutcome::Delivered,
                Some("2.0.0 ok"),
            )
            .unwrap();
        spool.publish(&delivered).unwrap();
        let mut failed = job("failed");
        failed.attempts = 3;
        spool.publish(&failed).unwrap();
        let authorizer = Arc::new(StaticToken::new(TOKEN).unwrap());
        let state = Arc::new(
            QueueWebState::new(
                spool.clone(),
                policy(),
                authorizer,
                QueueViewLimits::default(),
            )
            .unwrap(),
        );
        (root, state, spool)
    }

    fn request(method: &str, uri: &str, token: Option<&str>) -> Request<Body> {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        builder.body(Body::empty()).unwrap()
    }

    async fn call(router: &Router, request: Request<Body>) -> (StatusCode, Value) {
        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    #[tokio::test]
    async fn unauthorized_requests_are_rejected() {
        let (_root, state, _spool) = state();
        let router = state.router();
        for (method, uri) in [
            ("GET", "/api/v1/admin/queue"),
            ("GET", "/api/v1/admin/queue/pending"),
            ("POST", "/api/v1/admin/queue/pending/retry"),
            ("DELETE", "/api/v1/admin/queue/pending"),
        ] {
            let (status, value) = call(&router, request(method, uri, None)).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri}");
            assert_eq!(value["error"], "unauthorized");
        }
    }

    #[tokio::test]
    async fn lists_states_without_exposing_payloads() {
        let (_root, state, spool) = state();
        let router = state.router();
        let (status, value) =
            call(&router, request("GET", "/api/v1/admin/queue", Some(TOKEN))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["messages"], 4);
        assert_eq!(value["truncated"], false);
        let jobs = value["jobs"].as_array().unwrap();
        let ids: Vec<&str> = jobs.iter().map(|job| job["id"].as_str().unwrap()).collect();
        assert_eq!(ids, vec!["deferred", "delivered", "failed", "pending"]);
        let pending = jobs.iter().find(|job| job["id"] == "pending").unwrap();
        assert_eq!(pending["state"], "pending");
        assert_eq!(
            pending["payload_bytes"],
            spool.load("pending").unwrap().payload.len()
        );
        assert!(pending.get("payload").is_none());
        assert_eq!(pending["recipients"][0]["address"], "alice@example.test");
        let delivered = jobs.iter().find(|job| job["id"] == "delivered").unwrap();
        assert_eq!(delivered["state"], "delivered");
        let failed = jobs.iter().find(|job| job["id"] == "failed").unwrap();
        assert_eq!(failed["state"], "failed");
    }

    #[tokio::test]
    async fn show_and_unknown_ids() {
        let (_root, state, _spool) = state();
        let router = state.router();
        let (status, value) = call(
            &router,
            request("GET", "/api/v1/admin/queue/pending", Some(TOKEN)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["id"], "pending");
        let (status, _) = call(
            &router,
            request("GET", "/api/v1/admin/queue/missing", Some(TOKEN)),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = call(
            &router,
            request("GET", "/api/v1/admin/queue/bad%2Fid", Some(TOKEN)),
        )
        .await;
        assert!(status == StatusCode::BAD_REQUEST || status == StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn retry_all_makes_every_waiting_job_due() {
        let (_root, state, spool) = state();
        let mut later = spool.load("deferred").unwrap();
        later.next_attempt_at = unix_now() + 3600;
        spool.save(&later).unwrap();
        let router = state.router();
        let response = router
            .oneshot(
                Request::post("/api/v1/admin/queue/retry-all")
                    .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(spool.load("deferred").unwrap().next_attempt_at <= unix_now());
    }

    #[tokio::test]
    async fn retry_makes_deferred_due_and_refuses_terminal_jobs() {
        let (_root, state, spool) = state();
        let router = state.router();
        let (status, value) = call(
            &router,
            request("POST", "/api/v1/admin/queue/deferred/retry", Some(TOKEN)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value:?}");
        assert_eq!(value["state"], "deferred");
        let loaded = spool.load("deferred").unwrap();
        assert!(loaded.next_attempt_at <= unix_now());

        for id in ["delivered", "failed"] {
            let (status, value) = call(
                &router,
                request(
                    "POST",
                    &format!("/api/v1/admin/queue/{id}/retry"),
                    Some(TOKEN),
                ),
            )
            .await;
            assert_eq!(status, StatusCode::CONFLICT, "{id}: {value:?}");
        }
        let (status, _) = call(
            &router,
            request("POST", "/api/v1/admin/queue/missing/retry", Some(TOKEN)),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn remove_deletes_once() {
        let (_root, state, spool) = state();
        let router = state.router();
        let (status, value) = call(
            &router,
            request("DELETE", "/api/v1/admin/queue/pending", Some(TOKEN)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["removed"], "pending");
        assert!(spool.load("pending").is_err());
        let (status, _) = call(
            &router,
            request("DELETE", "/api/v1/admin/queue/pending", Some(TOKEN)),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[test]
    fn limits_are_validated() {
        let (_root, state, spool) = state();
        let authorizer = state.authorizer.clone();
        for max_jobs in [0, MAX_JOBS + 1] {
            assert_eq!(
                QueueWebState::new(
                    spool.clone(),
                    policy(),
                    authorizer.clone(),
                    QueueViewLimits { max_jobs }
                )
                .err(),
                Some(QueueWebError::InvalidLimits)
            );
        }
    }
}
