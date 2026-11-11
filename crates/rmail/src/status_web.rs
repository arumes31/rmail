//! Authenticated admin server-status API.
//!
//! Serves one bounded snapshot of the durable queue, daily counters and the
//! live IMAP/POP3/LMTP/Sieve service counters. No message content is returned.
//! Every request passes the shared [`AdminAuthorizer`] first.
//!
//! ```text
//! GET /api/v1/admin/status
//! ```

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Map, Value, json};

use crate::admin_auth::AdminAuthorizer;
use crate::dovecot_stats::{Counter as ServiceCounter, DovecotStats, Service};
use crate::monitoring_snapshot::{
    MonitoringSnapshot, QueueSection, SnapshotError, SnapshotLimits, snapshot,
};
use crate::queue_spool::{QueuePolicy, QueueSpool};
use crate::stats::DailyStats;

pub struct StatusWebState {
    spool: QueueSpool,
    daily: Arc<DailyStats>,
    dovecot: Option<Arc<DovecotStats>>,
    policy: QueuePolicy,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    limits: SnapshotLimits,
}

impl StatusWebState {
    pub fn new(
        spool: QueueSpool,
        daily: Arc<DailyStats>,
        dovecot: Option<Arc<DovecotStats>>,
        policy: QueuePolicy,
        authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
        limits: SnapshotLimits,
    ) -> Result<Self, StatusWebError> {
        limits
            .validate()
            .map_err(|_| StatusWebError::InvalidLimits)?;
        policy.validate().map_err(StatusWebError::Queue)?;
        Ok(Self {
            spool,
            daily,
            dovecot,
            policy,
            authorizer,
            limits,
        })
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/status", get(status))
            .with_state(self)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusWebError {
    InvalidLimits,
    Queue(crate::queue_spool::QueueError),
    Snapshot,
    Unavailable,
}

impl std::fmt::Display for StatusWebError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid status snapshot limits",
            Self::Queue(error) => match error {
                crate::queue_spool::QueueError::InvalidPolicy => "invalid queue policy",
                crate::queue_spool::QueueError::InvalidId => "invalid queue job id",
                crate::queue_spool::QueueError::InvalidAddress => "invalid queue address",
                crate::queue_spool::QueueError::InvalidStatus => "invalid queue status",
                crate::queue_spool::QueueError::InvalidJob => "invalid queue job",
                crate::queue_spool::QueueError::TooManyRecipients => "too many queue recipients",
                crate::queue_spool::QueueError::TooLarge => "queue job exceeds the size limit",
                crate::queue_spool::QueueError::Corrupt => "queue job file is corrupt",
                crate::queue_spool::QueueError::Conflict => "queue job conflict",
                crate::queue_spool::QueueError::InvalidRoot => "invalid queue root",
                crate::queue_spool::QueueError::Io => "queue I/O failed",
            },
            Self::Snapshot => "monitoring snapshot failed",
            Self::Unavailable => "status snapshot task failed",
        })
    }
}

impl std::error::Error for StatusWebError {}

async fn status(State(state): State<Arc<StatusWebState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    let now = unix_now();
    let spool = state.spool.clone();
    let daily = state.daily.clone();
    let policy = state.policy;
    let limits = state.limits;
    let snapshot =
        tokio::task::spawn_blocking(move || snapshot(&spool, &daily, policy, now, limits))
            .await
            .map_err(|_| StatusWebError::Unavailable)
            .and_then(|result| {
                result.map_err(|error| match error {
                    SnapshotError::InvalidLimits => StatusWebError::InvalidLimits,
                    SnapshotError::Queue(error) => StatusWebError::Queue(error),
                    SnapshotError::Stats(_) => StatusWebError::Snapshot,
                })
            });
    match snapshot {
        Ok(snapshot) => {
            let dovecot = state.dovecot.as_ref().map(|stats| dovecot_json(stats));
            Json(json!({
                "timestamp": now,
                "queue": queue_json(&snapshot.queue),
                "daily": daily_json(&snapshot),
                "dovecot": dovecot,
            }))
            .into_response()
        }
        Err(error) => error_response(error),
    }
}

fn queue_json(queue: &QueueSection) -> Value {
    json!({
        "messages": queue.messages,
        "recipients": queue.recipients,
        "pending": queue.pending,
        "deferred": queue.deferred,
        "delivered": queue.delivered,
        "failed": queue.failed,
        "active": queue.active,
        "oldest_age_seconds": queue.oldest_age_seconds,
        "truncated": queue.truncated,
        "skipped": queue.skipped,
    })
}

fn daily_json(snapshot: &MonitoringSnapshot) -> Value {
    Value::Array(
        snapshot
            .daily
            .iter()
            .map(|bucket| {
                let mut values = Map::new();
                for (name, value) in &bucket.values {
                    values.insert(name.clone(), json!(value));
                }
                json!({"day": bucket.day, "values": values})
            })
            .collect(),
    )
}

fn dovecot_json(stats: &DovecotStats) -> Value {
    let mut services = Map::new();
    for service in Service::ALL {
        let mut counters = Map::new();
        for (name, counter) in [
            ("connections", ServiceCounter::Connections),
            ("logins", ServiceCounter::Logins),
            ("auth_success", ServiceCounter::AuthSuccess),
            ("auth_failure", ServiceCounter::AuthFailure),
            ("delivered", ServiceCounter::Delivered),
            ("deferred", ServiceCounter::Deferred),
            ("rejected", ServiceCounter::Rejected),
        ] {
            counters.insert(name.to_owned(), json!(stats.get(service, counter)));
        }
        services.insert(
            service.as_str().to_owned(),
            json!({
                "open": stats.open_connections(service),
                "peak": stats.peak_connections(service),
                "counters": counters,
            }),
        );
    }
    Value::Object(services)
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

fn error_response(error: StatusWebError) -> Response {
    let status = match error {
        StatusWebError::InvalidLimits => StatusCode::BAD_REQUEST,
        StatusWebError::Queue(
            crate::queue_spool::QueueError::InvalidPolicy
            | crate::queue_spool::QueueError::InvalidJob,
        ) => StatusCode::BAD_REQUEST,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    let message = error.to_string();
    (status, Json(json!({"error": message}))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin_auth::StaticToken;
    use crate::queue_spool::{QueueJob, RecipientState};
    use crate::stats::Counter as DailyCounter;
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
            b"Subject: x\r\n\r\nbody\r\n".to_vec(),
            unix_now().saturating_sub(10),
            policy(),
        )
        .unwrap()
    }

    fn state() -> (tempfile::TempDir, Arc<StatusWebState>) {
        let root = tempfile::tempdir().unwrap();
        let spool = QueueSpool::create(root.path().join("queue")).unwrap();
        spool.publish(&job("pending")).unwrap();
        let mut deferred = job("deferred");
        deferred.attempts = 1;
        deferred.next_attempt_at = deferred.created_at.saturating_add(10_000);
        spool.publish(&deferred).unwrap();
        let daily = Arc::new(DailyStats::new(2).unwrap());
        daily.record(20_000, DailyCounter::SmtpMessages, 5).unwrap();
        let dovecot = Arc::new(DovecotStats::new());
        dovecot.increment(Service::Imap, ServiceCounter::Connections, 3);
        dovecot.increment(Service::Imap, ServiceCounter::Logins, 2);
        let authorizer = Arc::new(StaticToken::new(TOKEN).unwrap());
        let state = Arc::new(
            StatusWebState::new(
                spool,
                daily,
                Some(dovecot),
                policy(),
                authorizer,
                SnapshotLimits::default(),
            )
            .unwrap(),
        );
        (root, state)
    }

    fn request(token: Option<&str>) -> Request<Body> {
        let mut builder = Request::builder().uri("/api/v1/admin/status");
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        builder.body(Body::empty()).unwrap()
    }

    async fn call(router: &Router, request: Request<Body>) -> (StatusCode, Value) {
        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 128 * 1024)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    #[tokio::test]
    async fn unauthorized_requests_are_rejected() {
        let (_root, state) = state();
        let router = state.router();
        let (status, value) = call(&router, request(None)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(value["error"], "unauthorized");
    }

    #[tokio::test]
    async fn returns_queue_daily_and_service_counters() {
        let (_root, state) = state();
        let router = state.router();
        let (status, value) = call(&router, request(Some(TOKEN))).await;
        assert_eq!(status, StatusCode::OK, "{value:?}");
        assert_eq!(value["queue"]["messages"], 2);
        assert_eq!(value["queue"]["pending"], 1);
        assert_eq!(value["queue"]["deferred"], 1);
        assert_eq!(value["queue"]["active"], 2);
        assert_eq!(value["queue"]["truncated"], false);
        assert!(value["queue"]["oldest_age_seconds"].as_u64().unwrap() >= 10);

        assert_eq!(value["daily"].as_array().unwrap().len(), 1);
        assert_eq!(value["daily"][0]["day"], 20_000);
        assert_eq!(value["daily"][0]["values"]["smtp_messages"], 5);
        assert_eq!(value["daily"][0]["values"]["delivered"], 0);

        assert_eq!(value["dovecot"]["imap"]["counters"]["connections"], 3);
        assert_eq!(value["dovecot"]["imap"]["counters"]["logins"], 2);
        assert_eq!(value["dovecot"]["imap"]["open"], 0);
        assert_eq!(value["dovecot"]["pop3"]["counters"]["connections"], 0);
        assert!(value.get("payload").is_none());
    }

    #[tokio::test]
    async fn corrupt_queue_state_is_an_error() {
        let (_root, state) = state();
        let path = state.spool.root().join("jobs").join("pending.job");
        let router = state.router();
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.push(b'x');
        std::fs::write(&path, bytes).unwrap();
        let (status, value) = call(&router, request(Some(TOKEN))).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(value["error"].as_str().unwrap().contains("corrupt"));
    }

    #[test]
    fn limits_and_policy_are_validated() {
        let (_root, state) = state();
        let spool = state.spool.clone();
        let authorizer = state.authorizer.clone();
        assert_eq!(
            StatusWebState::new(
                spool.clone(),
                state.daily.clone(),
                None,
                policy(),
                authorizer.clone(),
                SnapshotLimits { max_jobs: 0 }
            )
            .err(),
            Some(StatusWebError::InvalidLimits)
        );
        assert!(
            StatusWebState::new(
                spool,
                state.daily.clone(),
                None,
                QueuePolicy {
                    base_retry_secs: 0,
                    ..policy()
                },
                authorizer,
                SnapshotLimits::default()
            )
            .is_err()
        );
    }
}
