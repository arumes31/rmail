//! Authenticated admin HTTP API for the durable queue.
//!
//! Read-only listing/inspection plus two bounded actions: make a pending or
//! deferred job due immediately, and remove a job. Message payloads are never
//! returned, only their size; terminal jobs cannot be retried. Every endpoint
//! passes the injected [`AdminAuthorizer`] first.
//!
//! ```text
//! GET    /api/v1/admin/queue[?sender=&recipient=&domain=&state=&min_age=]
//! GET    /api/v1/admin/queue/{id}
//! POST   /api/v1/admin/queue/{id}/retry
//! POST   /api/v1/admin/queue/bulk            {"action":"retry"|"delete","ids":[..]}
//! DELETE /api/v1/admin/queue/{id}
//! ```

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::admin_audit::{Client, client_ip};
use crate::admin_auth::AdminAuthorizer;
use crate::queue_spool::{QueueError, QueueJob, QueuePolicy, QueueSpool, QueueState};

pub const MAX_JOBS: usize = 10_000;
/// Ids one bulk request may name.
pub const MAX_BULK: usize = 100;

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
            .route("/api/v1/admin/queue/bulk", post(bulk))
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

/// List filters, all optional and combined: text matches are
/// case-insensitive substrings, `domain` is a recipient domain.
#[derive(Deserialize, Default)]
struct QueueFilter {
    sender: Option<String>,
    recipient: Option<String>,
    domain: Option<String>,
    state: Option<String>,
    /// Only jobs at least this many seconds old.
    min_age: Option<u64>,
}

impl QueueFilter {
    fn keeps(&self, job: &QueueJob, now: u64, policy: QueuePolicy) -> bool {
        let has = |value: &str, wanted: &Option<String>| {
            wanted
                .as_deref()
                .map(|w| w.trim().to_ascii_lowercase())
                .filter(|w| !w.is_empty())
                .is_none_or(|w| value.to_ascii_lowercase().contains(&w))
        };
        let domain = self
            .domain
            .as_deref()
            .map(|d| d.trim().trim_start_matches('@').to_ascii_lowercase())
            .filter(|d| !d.is_empty());
        has(&job.sender, &self.sender)
            && job
                .recipients
                .iter()
                .any(|r| has(&r.address, &self.recipient))
            && domain.is_none_or(|d| {
                job.recipients.iter().any(|r| {
                    r.address
                        .rsplit_once('@')
                        .is_some_and(|(_, rd)| rd.eq_ignore_ascii_case(&d))
                })
            })
            && self
                .state
                .as_deref()
                .filter(|s| !s.is_empty())
                .is_none_or(|s| job.state(now, policy).as_str() == s)
            && self
                .min_age
                .is_none_or(|age| job.created_at.saturating_add(age) <= now)
    }
}

async fn list(
    State(state): State<Arc<QueueWebState>>,
    headers: HeaderMap,
    Query(filter): Query<QueueFilter>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    let now = crate::util::unix_now();
    let policy = state.policy;
    // Filter before the bound, so matches past the first window still show.
    // Heads only, off the async workers: a page of large deferred messages
    // must not be read into memory to show their sizes.
    let listed = {
        let state = state.clone();
        blocking(move || {
            let listing = state
                .spool
                .list_heads(state.limits.max_jobs, |job| filter.keeps(job, now, policy))?;
            let jobs: Vec<Value> = listing
                .jobs
                .iter()
                .map(|(_, job)| {
                    let bytes = state.spool.payload_bytes(&job.id);
                    job_json(job, bytes.unwrap_or(job.payload.len() as u64), now, policy)
                })
                .collect();
            Ok((listing.truncated, listing.skipped, jobs))
        })
        .await
    };
    match listed {
        Ok((truncated, skipped, jobs)) => Json(json!({
            "messages": jobs.len(),
            "truncated": truncated,
            "skipped": skipped,
            "jobs": jobs,
        }))
        .into_response(),
        Err(error) => error_response(error.into()),
    }
}

/// Spool work (directory listing, job files) off the async workers.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, QueueError> + Send + 'static,
) -> Result<T, QueueError> {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or(Err(QueueError::Io))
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
        Ok(job) => Json(job_json(
            &job,
            job.payload.len() as u64,
            crate::util::unix_now(),
            state.policy,
        ))
        .into_response(),
        Err(QueueError::Io) => error_response(QueueWebError::NotFound),
        Err(error) => error_response(error.into()),
    }
}

async fn retry(
    State(state): State<Arc<QueueWebState>>,
    headers: HeaderMap,
    client: Client,
    Path(id): Path<String>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    let now = crate::util::unix_now();
    let policy = state.policy;
    // Only `next_attempt_at` changes, on a fresh copy under the spool's write
    // lock, so outcomes the worker saved meanwhile are kept.
    match state.spool.reschedule(&id, now, |job| {
        matches!(
            job.state(now, policy),
            QueueState::Pending | QueueState::Deferred
        )
    }) {
        Ok(Some(job)) => {
            let ip = client_ip(client);
            crate::admin_audit::record_global(&headers, ip, "queue.retry", &id, json!({})).await;
            Json(job_json(&job, job.payload.len() as u64, now, policy)).into_response()
        }
        Ok(None) => error_response(QueueWebError::Terminal),
        Err(QueueError::Io) => error_response(QueueWebError::NotFound),
        Err(error) => error_response(error.into()),
    }
}

/// Make every waiting (pending or deferred) job due now.
async fn retry_all(
    State(state): State<Arc<QueueWebState>>,
    headers: HeaderMap,
    client: Client,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    let now = crate::util::unix_now();
    let policy = state.policy;
    let waiting = move |job: &QueueJob| {
        matches!(
            job.state(now, policy),
            QueueState::Pending | QueueState::Deferred
        ) && job.next_attempt_at > now
    };
    let spool = state.spool.clone();
    // Only ids are needed: list heads, one job in memory at a time.
    let retried = blocking(move || {
        let listing = spool.list_heads(crate::queue_spool::MAX_JOBS, waiting)?;
        Ok(listing
            .jobs
            .iter()
            // A job delivered, removed or already due meanwhile is simply skipped.
            .filter(|(_, job)| matches!(spool.reschedule(&job.id, now, waiting), Ok(Some(_))))
            .count())
    })
    .await;
    match retried {
        Ok(retried) => {
            crate::admin_audit::record_global(
                &headers,
                client_ip(client),
                "queue.retry",
                &format!("{retried} messages"),
                json!({ "all": true }),
            )
            .await;
            Json(json!({ "retried": retried })).into_response()
        }
        Err(error) => error_response(error.into()),
    }
}

#[derive(Deserialize)]
struct BulkRequest {
    action: String,
    ids: Vec<String>,
}

/// Retry or delete up to [`MAX_BULK`] jobs; each id is handled on its own and
/// the ones that could not be are returned in `failed`.
async fn bulk(
    State(state): State<Arc<QueueWebState>>,
    headers: HeaderMap,
    client: Client,
    Json(request): Json<BulkRequest>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    let delete = match request.action.as_str() {
        "retry" => false,
        "delete" => true,
        _ => return bad_request("action must be retry or delete"),
    };
    let mut ids = request.ids;
    ids.sort();
    ids.dedup();
    if ids.is_empty() || ids.len() > MAX_BULK {
        return bad_request("ids must name 1 to 100 messages");
    }
    let now = crate::util::unix_now();
    let policy = state.policy;
    let failed: Vec<&String> = ids
        .iter()
        .filter(|id| {
            let done = if delete {
                state.spool.remove(id).is_ok()
            } else {
                // A job delivered or removed meanwhile counts as failed.
                matches!(
                    state.spool.reschedule(id, now, |job| matches!(
                        job.state(now, policy),
                        QueueState::Pending | QueueState::Deferred
                    )),
                    Ok(Some(_))
                )
            };
            !done
        })
        .collect();
    let done = ids.len() - failed.len();
    crate::admin_audit::record_global(
        &headers,
        client_ip(client),
        if delete {
            "queue.delete"
        } else {
            "queue.retry"
        },
        &format!("{done} messages"),
        json!({ "ids": ids, "failed": failed }),
    )
    .await;
    Json(json!({ "done": done, "failed": failed })).into_response()
}

fn bad_request(message: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": message }))).into_response()
}

async fn remove(
    State(state): State<Arc<QueueWebState>>,
    headers: HeaderMap,
    client: Client,
    Path(id): Path<String>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    match state.spool.remove(&id) {
        Ok(()) => {
            let ip = client_ip(client);
            crate::admin_audit::record_global(&headers, ip, "queue.delete", &id, json!({})).await;
            Json(json!({"removed": id})).into_response()
        }
        Err(QueueError::Io) => error_response(QueueWebError::NotFound),
        Err(error) => error_response(error.into()),
    }
}

/// `payload_bytes` is passed in: a listed job holds only the head of its payload.
fn job_json(job: &QueueJob, payload_bytes: u64, now: u64, policy: QueuePolicy) -> Value {
    let fields = crate::mime::header_fields(crate::mime::split(&job.payload).0);
    json!({
        // Links the job to its delivery attempts in the message trace.
        "message_id": crate::mime::header(&fields, "message-id")
            .map(|id| crate::mime::decode_words(id).trim().to_owned()),
        "id": job.id,
        "state": job.state(now, policy).as_str(),
        "attempts": job.attempts,
        "created_at": job.created_at,
        "expires_at": job.expires_at,
        "next_attempt_at": job.next_attempt_at,
        "sender": job.sender,
        "payload_bytes": payload_bytes,
        "recipients": job.recipients.iter().map(|recipient| json!({
            "address": recipient.address,
            "outcome": recipient.outcome.as_str(),
            "status": recipient.status,
        })).collect::<Vec<_>>(),
    })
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
            crate::util::unix_now().saturating_sub(10),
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

        // The list reads job heads only, yet reports the whole payload size.
        let mut big = job("big");
        big.payload.resize(300 * 1024, b'x');
        spool.publish(&big).unwrap();
        let (_, value) = call(&router, request("GET", "/api/v1/admin/queue", Some(TOKEN))).await;
        let listed = value["jobs"].as_array().unwrap();
        let listed = listed.iter().find(|job| job["id"] == "big").unwrap();
        assert_eq!(listed["payload_bytes"], 300 * 1024);
        assert_eq!(spool.payload_bytes("../big"), None);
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
    async fn list_filters_by_state_address_domain_and_age() {
        let (_root, state, spool) = state();
        let mut other = job("other");
        other.sender = "news@list.example".into();
        other.recipients = vec![RecipientState::new("bob@elsewhere.test").unwrap()];
        spool.publish(&other).unwrap();
        let router = state.router();
        let ids = |value: Value| -> Vec<String> {
            value["jobs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|job| job["id"].as_str().unwrap().to_owned())
                .collect()
        };
        for (query, expected) in [
            ("state=deferred", vec!["deferred"]),
            ("state=failed", vec!["failed"]),
            ("sender=NEWS@", vec!["other"]),
            ("recipient=bob", vec!["other"]),
            ("domain=@elsewhere.test", vec!["other"]),
            ("domain=example.test&state=pending", vec!["pending"]),
            ("min_age=100000", vec![]),
        ] {
            let uri = format!("/api/v1/admin/queue?{query}");
            let (status, value) = call(&router, request("GET", &uri, Some(TOKEN))).await;
            assert_eq!(status, StatusCode::OK, "{query}");
            assert_eq!(ids(value), expected, "{query}");
        }
    }

    #[tokio::test]
    async fn bulk_retries_and_deletes_each_id_and_reports_failures() {
        let (_root, state, spool) = state();
        let router = state.router();
        let bulk = |body: Value| {
            Request::post("/api/v1/admin/queue/bulk")
                .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        };
        let (status, value) = call(
            &router,
            bulk(json!({"action": "retry", "ids": ["deferred", "delivered", "deferred"]})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value, json!({"done": 1, "failed": ["delivered"]}));
        assert!(spool.load("deferred").unwrap().next_attempt_at <= crate::util::unix_now());
        let (status, value) = call(
            &router,
            bulk(json!({"action": "delete", "ids": ["pending", "missing"]})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value, json!({"done": 1, "failed": ["missing"]}));
        assert!(!spool.contains("pending"));
        let too_many: Vec<String> = (0..=MAX_BULK).map(|i| format!("id{i}")).collect();
        for body in [
            json!({"action": "delete", "ids": too_many}),
            json!({"action": "delete", "ids": []}),
            json!({"action": "bounce", "ids": ["failed"]}),
        ] {
            let (status, _) = call(&router, bulk(body.clone())).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        }
        assert!(spool.contains("failed"));
        let mut anonymous = bulk(json!({"action": "delete", "ids": ["failed"]}));
        anonymous.headers_mut().remove(header::AUTHORIZATION);
        let (status, _) = call(&router, anonymous).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(spool.contains("failed"));
    }

    #[tokio::test]
    async fn retry_all_makes_every_waiting_job_due() {
        let (_root, state, spool) = state();
        let mut later = spool.load("deferred").unwrap();
        later.next_attempt_at = crate::util::unix_now() + 3600;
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
        assert!(spool.load("deferred").unwrap().next_attempt_at <= crate::util::unix_now());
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
        assert!(loaded.next_attempt_at <= crate::util::unix_now());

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
