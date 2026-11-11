//! Authenticated admin API for the durable quarantine.
//!
//! The existing `antispam::quarantine` functions are capability-scoped. This
//! module exposes migration-20 admin functions (`*_admin_list`, `*_admin_get`,
//! `*_admin_release`, `*_admin_delete`) behind the shared [`AdminAuthorizer`].
//! Message bytes and capabilities are never returned; list is keyset-paginated
//! and bounded.
//!
//! ```text
//! GET    /api/v1/admin/quarantine?limit=&before=
//! GET    /api/v1/admin/quarantine/{id}
//! POST   /api/v1/admin/quarantine/{id}/release
//! DELETE /api/v1/admin/quarantine/{id}
//! ```

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use sqlx::PgPool;
use tokio::time::{Instant, timeout_at};

use crate::admin_auth::AdminAuthorizer;
use crate::antispam::quarantine::{QuarantineError, QuarantineJob, QuarantineLimits, decode_job};

pub const DEFAULT_PAGE: usize = 100;
pub const MAX_PAGE: usize = 500;

pub type AdminFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, QuarantineAdminError>> + Send + 'a>>;

/// Storage seam so the router can be tested without PostgreSQL.
pub trait QuarantineAdmin: Send + Sync {
    fn list(&self, limit: usize, before: Option<i64>) -> AdminFuture<'_, Vec<QuarantineJob>>;
    fn get(&self, id: i64) -> AdminFuture<'_, Option<QuarantineJob>>;
    fn release(&self, id: i64) -> AdminFuture<'_, QuarantineJob>;
    fn delete(&self, id: i64) -> AdminFuture<'_, QuarantineJob>;
}

pub struct PgQuarantineAdmin {
    pool: PgPool,
    limits: QuarantineLimits,
}

impl PgQuarantineAdmin {
    pub fn new(pool: PgPool, limits: QuarantineLimits) -> Result<Self, QuarantineAdminError> {
        limits
            .validate()
            .map_err(|_| QuarantineAdminError::InvalidLimits)?;
        Ok(Self { pool, limits })
    }

    fn deadline(&self) -> Result<Instant, QuarantineAdminError> {
        Instant::now()
            .checked_add(self.limits.operation_timeout)
            .ok_or(QuarantineAdminError::InvalidLimits)
    }

    async fn query<T, F>(&self, future: F) -> Result<T, QuarantineAdminError>
    where
        F: Future<Output = Result<T, sqlx::Error>>,
    {
        timeout_at(self.deadline()?, future)
            .await
            .map_err(|_| QuarantineAdminError::Timeout)?
            .map_err(map_sql)
    }
}

impl QuarantineAdmin for PgQuarantineAdmin {
    fn list(&self, limit: usize, before: Option<i64>) -> AdminFuture<'_, Vec<QuarantineJob>> {
        Box::pin(async move {
            let limit = i32::try_from(limit).map_err(|_| QuarantineAdminError::InvalidRequest)?;
            let rows = self
                .query(
                    sqlx::query("SELECT * FROM rmail.antispam_quarantine_admin_list($1,$2)")
                        .bind(limit)
                        .bind(before)
                        .fetch_all(&self.pool),
                )
                .await?;
            rows.iter()
                .map(|row| decode_job(row).map_err(QuarantineAdminError::from))
                .collect()
        })
    }

    fn get(&self, id: i64) -> AdminFuture<'_, Option<QuarantineJob>> {
        Box::pin(async move {
            if id < 1 {
                return Err(QuarantineAdminError::InvalidRequest);
            }
            let row = self
                .query(
                    sqlx::query("SELECT * FROM rmail.antispam_quarantine_admin_get($1)")
                        .bind(id)
                        .fetch_optional(&self.pool),
                )
                .await?;
            row.as_ref()
                .map(|row| decode_job(row).map_err(QuarantineAdminError::from))
                .transpose()
        })
    }

    fn release(&self, id: i64) -> AdminFuture<'_, QuarantineJob> {
        self.mutate(id, "antispam_quarantine_admin_release")
    }

    fn delete(&self, id: i64) -> AdminFuture<'_, QuarantineJob> {
        self.mutate(id, "antispam_quarantine_admin_delete")
    }
}

impl PgQuarantineAdmin {
    fn mutate(&self, id: i64, function: &'static str) -> AdminFuture<'_, QuarantineJob> {
        Box::pin(async move {
            if id < 1 {
                return Err(QuarantineAdminError::InvalidRequest);
            }
            let sql = match function {
                "antispam_quarantine_admin_release" => {
                    "SELECT * FROM rmail.antispam_quarantine_admin_release($1)"
                }
                _ => "SELECT * FROM rmail.antispam_quarantine_admin_delete($1)",
            };
            let row = self
                .query(sqlx::query(sql).bind(id).fetch_optional(&self.pool))
                .await?
                .ok_or(QuarantineAdminError::NotFound)?;
            decode_job(&row).map_err(QuarantineAdminError::from)
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineAdminError {
    InvalidLimits,
    InvalidRequest,
    Forbidden,
    NotFound,
    Conflict,
    Budget,
    Database,
    Integrity,
    Timeout,
}

impl std::fmt::Display for QuarantineAdminError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid quarantine admin limits",
            Self::InvalidRequest => "invalid quarantine request",
            Self::Forbidden => "quarantine service role rejected",
            Self::NotFound => "quarantine job not found",
            Self::Conflict => "quarantine state conflict",
            Self::Budget => "quarantine budget exhausted",
            Self::Database => "quarantine database operation failed",
            Self::Integrity => "quarantine storage contract mismatch",
            Self::Timeout => "quarantine operation timed out",
        })
    }
}

impl std::error::Error for QuarantineAdminError {}

impl From<QuarantineError> for QuarantineAdminError {
    fn from(error: QuarantineError) -> Self {
        match error {
            QuarantineError::InvalidLimits => Self::InvalidLimits,
            QuarantineError::InvalidRequest
            | QuarantineError::NotQuarantinable
            | QuarantineError::InconsistentPublication => Self::InvalidRequest,
            QuarantineError::Forbidden => Self::Forbidden,
            QuarantineError::StateConflict => Self::Conflict,
            QuarantineError::BudgetExceeded => Self::Budget,
            QuarantineError::Database => Self::Database,
            QuarantineError::Integrity => Self::Integrity,
            QuarantineError::Timeout => Self::Timeout,
        }
    }
}

fn map_sql(error: sqlx::Error) -> QuarantineAdminError {
    match error
        .as_database_error()
        .and_then(|error| error.code())
        .as_deref()
    {
        Some("42501") => QuarantineAdminError::Forbidden,
        Some("22023") => QuarantineAdminError::NotFound,
        Some("54000") => QuarantineAdminError::Budget,
        Some("55000") => QuarantineAdminError::Conflict,
        Some("57014") => QuarantineAdminError::Timeout,
        _ => QuarantineAdminError::Database,
    }
}

pub struct QuarantineWebState {
    admin: Arc<dyn QuarantineAdmin>,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
}

impl QuarantineWebState {
    pub fn new(
        admin: Arc<dyn QuarantineAdmin>,
        authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    ) -> Self {
        Self { admin, authorizer }
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/quarantine", get(list))
            .route("/api/v1/admin/quarantine/{id}", get(show))
            .route("/api/v1/admin/quarantine/{id}/release", post(release))
            .route("/api/v1/admin/quarantine/{id}", delete(remove))
            .layer(DefaultBodyLimit::max(16 * 1024))
            .with_state(self)
    }
}

#[derive(Deserialize)]
struct ListQuery {
    limit: Option<usize>,
    before: Option<i64>,
}

async fn list(
    State(state): State<Arc<QuarantineWebState>>,
    headers: HeaderMap,
    Query(query): Query<ListQuery>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    let limit = query.limit.unwrap_or(DEFAULT_PAGE);
    if !(1..=MAX_PAGE).contains(&limit) {
        return error_response(QuarantineAdminError::InvalidRequest);
    }
    if let Some(before) = query.before
        && before < 1
    {
        return error_response(QuarantineAdminError::InvalidRequest);
    }
    match state.admin.list(limit, query.before).await {
        Ok(jobs) => {
            let next_before = if jobs.len() == limit {
                jobs.last().map(|job| job.id)
            } else {
                None
            };
            Json(json!({
                "jobs": jobs.iter().map(job_json).collect::<Vec<_>>(),
                "next_before": next_before,
            }))
            .into_response()
        }
        Err(error) => error_response(error),
    }
}

async fn show(
    State(state): State<Arc<QuarantineWebState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    match state.admin.get(id).await {
        Ok(Some(job)) => Json(job_json(&job)).into_response(),
        Ok(None) => error_response(QuarantineAdminError::NotFound),
        Err(error) => error_response(error),
    }
}

async fn release(
    State(state): State<Arc<QuarantineWebState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    match state.admin.release(id).await {
        Ok(job) => Json(job_json(&job)).into_response(),
        Err(error) => error_response(error),
    }
}

async fn remove(
    State(state): State<Arc<QuarantineWebState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    match state.admin.delete(id).await {
        Ok(job) => Json(job_json(&job)).into_response(),
        Err(error) => error_response(error),
    }
}

fn job_json(job: &QuarantineJob) -> serde_json::Value {
    json!({
        "id": job.id,
        "preparation_id": job.preparation_id,
        "payload_sha256": hex(&job.payload_sha256),
        "snapshot_digest": hex(&job.snapshot_digest),
        "reason": job.reason.as_str(),
        "flagged": job.flagged,
        "state": job.state.as_str(),
        "created_at": job.created_at_unix,
        "expires_at": job.expires_at_unix,
    })
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error": "unauthorized"})),
    )
        .into_response()
}

fn error_response(error: QuarantineAdminError) -> Response {
    let status = match error {
        QuarantineAdminError::InvalidLimits | QuarantineAdminError::InvalidRequest => {
            StatusCode::BAD_REQUEST
        }
        QuarantineAdminError::Forbidden => StatusCode::FORBIDDEN,
        QuarantineAdminError::NotFound => StatusCode::NOT_FOUND,
        QuarantineAdminError::Conflict => StatusCode::CONFLICT,
        QuarantineAdminError::Budget => StatusCode::TOO_MANY_REQUESTS,
        QuarantineAdminError::Timeout => StatusCode::GATEWAY_TIMEOUT,
        QuarantineAdminError::Database | QuarantineAdminError::Integrity => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
    };
    (status, Json(json!({"error": error.to_string()}))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin_auth::StaticToken;
    use crate::antispam::quarantine::{QuarantineReason, QuarantineState};
    use axum::body::Body;
    use axum::http::{Request, header};
    use std::sync::Mutex;
    use tower::ServiceExt;

    const TOKEN: &str = "rmail-admin-token-0123456789";

    fn job(id: i64, state: QuarantineState) -> QuarantineJob {
        QuarantineJob {
            id,
            preparation_id: id + 100,
            payload_sha256: [0xab; 32],
            snapshot_digest: [0xcd; 32],
            reason: QuarantineReason::Spam,
            flagged: true,
            state,
            created_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_600_000,
        }
    }

    struct Fake {
        jobs: Mutex<Vec<QuarantineJob>>,
        failure: Option<QuarantineAdminError>,
        calls: Mutex<Vec<(String, i64)>>,
    }

    impl Fake {
        fn new() -> Self {
            Self {
                jobs: Mutex::new(vec![
                    job(1, QuarantineState::Pending),
                    job(2, QuarantineState::Pending),
                ]),
                failure: None,
                calls: Mutex::new(Vec::new()),
            }
        }

        fn failing(error: QuarantineAdminError) -> Self {
            Self {
                jobs: Mutex::new(Vec::new()),
                failure: Some(error),
                calls: Mutex::new(Vec::new()),
            }
        }
    }

    impl QuarantineAdmin for Fake {
        fn list(&self, limit: usize, before: Option<i64>) -> AdminFuture<'_, Vec<QuarantineJob>> {
            self.calls
                .lock()
                .unwrap()
                .push((format!("list:{limit}:{before:?}"), 0));
            let result = match self.failure {
                Some(error) => Err(error),
                None => {
                    let jobs = self.jobs.lock().unwrap();
                    Ok(jobs
                        .iter()
                        .rev()
                        .filter(|job| before.is_none_or(|id| job.id < id))
                        .take(limit)
                        .cloned()
                        .collect())
                }
            };
            Box::pin(async move { result })
        }

        fn get(&self, id: i64) -> AdminFuture<'_, Option<QuarantineJob>> {
            let result = match self.failure {
                Some(error) => Err(error),
                None => Ok(self
                    .jobs
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|job| job.id == id)
                    .cloned()),
            };
            Box::pin(async move { result })
        }

        fn release(&self, id: i64) -> AdminFuture<'_, QuarantineJob> {
            self.calls.lock().unwrap().push(("release".into(), id));
            let result = match self.failure {
                Some(error) => Err(error),
                None => {
                    let mut jobs = self.jobs.lock().unwrap();
                    match jobs.iter_mut().find(|job| job.id == id) {
                        None => Err(QuarantineAdminError::NotFound),
                        Some(job) if job.state != QuarantineState::Pending => {
                            Err(QuarantineAdminError::Conflict)
                        }
                        Some(job) => {
                            job.state = QuarantineState::Released;
                            Ok(*job)
                        }
                    }
                }
            };
            Box::pin(async move { result })
        }

        fn delete(&self, id: i64) -> AdminFuture<'_, QuarantineJob> {
            self.calls.lock().unwrap().push(("delete".into(), id));
            let result = match self.failure {
                Some(error) => Err(error),
                None => {
                    let mut jobs = self.jobs.lock().unwrap();
                    match jobs.iter_mut().find(|job| job.id == id) {
                        None => Err(QuarantineAdminError::NotFound),
                        Some(job) => {
                            job.state = QuarantineState::Deleted;
                            Ok(*job)
                        }
                    }
                }
            };
            Box::pin(async move { result })
        }
    }

    fn state(admin: Arc<Fake>) -> Arc<QuarantineWebState> {
        Arc::new(QuarantineWebState::new(
            admin,
            Arc::new(StaticToken::new(TOKEN).unwrap()),
        ))
    }

    fn request(method: &str, uri: &str, token: Option<&str>) -> Request<Body> {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        builder.body(Body::empty()).unwrap()
    }

    async fn call(router: &Router, request: Request<Body>) -> (StatusCode, serde_json::Value) {
        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
        )
    }

    #[tokio::test]
    async fn unauthorized_requests_are_rejected() {
        let admin = Arc::new(Fake::new());
        let router = state(admin.clone()).router();
        for (method, uri) in [
            ("GET", "/api/v1/admin/quarantine"),
            ("GET", "/api/v1/admin/quarantine/1"),
            ("POST", "/api/v1/admin/quarantine/1/release"),
            ("DELETE", "/api/v1/admin/quarantine/1"),
        ] {
            let (status, value) = call(&router, request(method, uri, None)).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri}");
            assert_eq!(value["error"], "unauthorized");
        }
        assert!(admin.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn lists_pages_and_returns_no_message_content() {
        let admin = Arc::new(Fake::new());
        let router = state(admin.clone()).router();
        let (status, value) = call(
            &router,
            request("GET", "/api/v1/admin/quarantine?limit=1", Some(TOKEN)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value:?}");
        assert_eq!(value["jobs"].as_array().unwrap().len(), 1);
        assert_eq!(value["jobs"][0]["id"], 2);
        assert_eq!(value["next_before"], 2);
        assert_eq!(value["jobs"][0]["reason"], "spam");
        assert_eq!(value["jobs"][0]["state"], "pending");
        assert_eq!(value["jobs"][0]["payload_sha256"], "ab".repeat(32));
        assert!(value["jobs"][0].get("payload").is_none());
        assert!(value["jobs"][0].get("capability").is_none());

        let (status, value) = call(
            &router,
            request(
                "GET",
                "/api/v1/admin/quarantine?limit=1&before=2",
                Some(TOKEN),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["jobs"][0]["id"], 1);
        assert_eq!(value["next_before"], 1);

        let (status, value) = call(
            &router,
            request(
                "GET",
                "/api/v1/admin/quarantine?limit=1&before=1",
                Some(TOKEN),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(value["jobs"].as_array().unwrap().is_empty());
        assert!(value["next_before"].is_null());

        for uri in [
            "/api/v1/admin/quarantine?limit=0",
            "/api/v1/admin/quarantine?limit=501",
            "/api/v1/admin/quarantine?before=0",
        ] {
            let (status, _) = call(&router, request("GET", uri, Some(TOKEN))).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
        }
    }

    #[tokio::test]
    async fn shows_releases_and_deletes() {
        let admin = Arc::new(Fake::new());
        let router = state(admin).router();
        let (status, value) = call(
            &router,
            request("GET", "/api/v1/admin/quarantine/1", Some(TOKEN)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["id"], 1);
        let (status, _) = call(
            &router,
            request("GET", "/api/v1/admin/quarantine/99", Some(TOKEN)),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let (status, value) = call(
            &router,
            request("POST", "/api/v1/admin/quarantine/1/release", Some(TOKEN)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value:?}");
        assert_eq!(value["state"], "released");
        let (status, _) = call(
            &router,
            request("POST", "/api/v1/admin/quarantine/1/release", Some(TOKEN)),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);

        let (status, value) = call(
            &router,
            request("DELETE", "/api/v1/admin/quarantine/2", Some(TOKEN)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["state"], "deleted");
    }

    #[tokio::test]
    async fn merges_with_the_live_router_without_route_conflicts() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://rmail_app:unused@127.0.0.1:1/rmail")
            .unwrap();
        let admin = Arc::new(Fake::new());
        let router =
            crate::http_router(pool, crate::HttpSettings::default()).merge(state(admin).router());
        let (status, _) = call(&router, request("GET", "/api/v1/admin/quarantine", None)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _) = call(&router, request("GET", "/version", None)).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn storage_errors_map_to_stable_statuses() {
        for (error, expected) in [
            (QuarantineAdminError::Conflict, StatusCode::CONFLICT),
            (QuarantineAdminError::Budget, StatusCode::TOO_MANY_REQUESTS),
            (QuarantineAdminError::Forbidden, StatusCode::FORBIDDEN),
            (QuarantineAdminError::Timeout, StatusCode::GATEWAY_TIMEOUT),
            (
                QuarantineAdminError::Database,
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
        ] {
            let admin = Arc::new(Fake::failing(error));
            let router = state(admin).router();
            let (status, value) = call(
                &router,
                request("GET", "/api/v1/admin/quarantine", Some(TOKEN)),
            )
            .await;
            assert_eq!(status, expected, "{error:?}: {value:?}");
        }
    }
}
