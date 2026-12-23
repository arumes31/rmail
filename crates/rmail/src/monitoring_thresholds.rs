//! Operator-facing thresholds for the monitoring snapshot.
//!
//! The legacy `/api/v1/monitoring/metrics` endpoint lives in the concurrently
//! owned HTTP module, so this module defines the policy and serves it from the
//! admin facade instead: queue depth/age, deferred/failed backlog, skipped
//! spool entries and today's SMTP rejections. Evaluation is pure; the route is
//! a thin consumer of [`monitoring_snapshot`].
//!
//! ```text
//! GET /api/v1/admin/status/thresholds
//! {"healthy":true,"incomplete":false,"breaches":[]}
//! ```

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;

use crate::admin_auth::AdminAuthorizer;
use crate::monitoring_snapshot::{MonitoringSnapshot, SnapshotError, SnapshotLimits, snapshot};
use crate::queue_spool::{QueuePolicy, QueueSpool};
use crate::stats::{Counter, DailyStats};

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Thresholds {
    pub max_active: u64,
    pub max_oldest_age_seconds: u64,
    pub max_failed: u64,
    pub max_deferred: u64,
    pub max_skipped: u64,
    pub max_rejected_today: u64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            max_active: 1_000,
            max_oldest_age_seconds: 24 * 60 * 60,
            max_failed: 100,
            max_deferred: 500,
            max_skipped: 0,
            max_rejected_today: 1_000,
        }
    }
}

impl Thresholds {
    pub fn validate(self) -> Result<(), ThresholdError> {
        if self.max_active > 1_000_000
            || self.max_oldest_age_seconds > 30 * 24 * 60 * 60
            || self.max_failed > 1_000_000
            || self.max_deferred > 1_000_000
            || self.max_skipped > 1_000_000
            || self.max_rejected_today > 1_000_000_000
        {
            return Err(ThresholdError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThresholdError {
    InvalidLimits,
    Snapshot,
}

impl std::fmt::Display for ThresholdError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid monitoring thresholds",
            Self::Snapshot => "monitoring snapshot unavailable",
        })
    }
}

impl std::error::Error for ThresholdError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Breach {
    pub metric: &'static str,
    pub observed: u64,
    pub limit: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub healthy: bool,
    /// The queue listing hit its bound, so counts are a lower bound.
    pub incomplete: bool,
    pub breaches: Vec<Breach>,
}

/// Compare one snapshot against the thresholds in a fixed order.
pub fn evaluate(
    snapshot: &MonitoringSnapshot,
    thresholds: Thresholds,
) -> Result<Report, ThresholdError> {
    evaluate_on(snapshot, thresholds, today_yyyymmdd())
}

pub fn evaluate_on(
    snapshot: &MonitoringSnapshot,
    thresholds: Thresholds,
    today: u32,
) -> Result<Report, ThresholdError> {
    thresholds.validate()?;
    let mut breaches = Vec::new();
    let queue = &snapshot.queue;
    check(
        &mut breaches,
        "queue_active",
        queue.active as u64,
        thresholds.max_active,
    );
    if let Some(age) = queue.oldest_age_seconds {
        check(
            &mut breaches,
            "queue_oldest_age_seconds",
            age,
            thresholds.max_oldest_age_seconds,
        );
    }
    check(
        &mut breaches,
        "queue_failed",
        queue.failed as u64,
        thresholds.max_failed,
    );
    check(
        &mut breaches,
        "queue_deferred",
        queue.deferred as u64,
        thresholds.max_deferred,
    );
    check(
        &mut breaches,
        "queue_skipped",
        queue.skipped,
        thresholds.max_skipped,
    );
    if let Some(latest) = snapshot.daily.iter().find(|bucket| bucket.day == today) {
        let rejected = latest
            .values
            .iter()
            .find(|(name, _)| name == Counter::SmtpRejected.as_str())
            .map(|(_, value)| *value)
            .unwrap_or(0);
        check(
            &mut breaches,
            "smtp_rejected_today",
            rejected,
            thresholds.max_rejected_today,
        );
    }
    Ok(Report {
        healthy: breaches.is_empty(),
        incomplete: queue.truncated,
        breaches,
    })
}

fn today_yyyymmdd() -> u32 {
    let days = (crate::util::unix_now() / 86_400) as i64;
    let (year, month, day) = crate::util::civil_from_days(days);
    (year as u32) * 10_000 + month * 100 + day
}

fn check(breaches: &mut Vec<Breach>, metric: &'static str, observed: u64, limit: u64) {
    if observed > limit {
        breaches.push(Breach {
            metric,
            observed,
            limit,
        });
    }
}

pub struct ThresholdsWebState {
    spool: QueueSpool,
    daily: Arc<DailyStats>,
    policy: QueuePolicy,
    limits: SnapshotLimits,
    thresholds: std::sync::RwLock<Thresholds>,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    /// `rmail.server_settings` (key `monitoring_thresholds`); `None` keeps
    /// changes in memory only.
    store: Option<sqlx::PgPool>,
}

/// Settings key of the operator's thresholds.
const SETTINGS_KEY: &str = "monitoring_thresholds";

impl ThresholdsWebState {
    pub fn new(
        spool: QueueSpool,
        daily: Arc<DailyStats>,
        policy: QueuePolicy,
        limits: SnapshotLimits,
        thresholds: Thresholds,
        authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    ) -> Result<Self, ThresholdError> {
        limits
            .validate()
            .map_err(|_| ThresholdError::InvalidLimits)?;
        thresholds.validate()?;
        Ok(Self {
            spool,
            daily,
            policy,
            limits,
            thresholds: std::sync::RwLock::new(thresholds),
            authorizer,
            store: None,
        })
    }

    /// Keep the operator's thresholds in `rmail.server_settings`.
    pub fn with_store(mut self, pool: sqlx::PgPool) -> Self {
        self.store = Some(pool);
        self
    }

    /// Replace the defaults with the stored thresholds, when valid.
    pub async fn load(&self) {
        let Some(pool) = &self.store else {
            return;
        };
        let value: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT value FROM rmail.server_settings WHERE key = $1")
                .bind(SETTINGS_KEY)
                .fetch_optional(pool)
                .await
                .ok()
                .flatten();
        if let Some(stored) = value.and_then(|v| serde_json::from_value::<Thresholds>(v).ok())
            && stored.validate().is_ok()
            && let Ok(mut current) = self.thresholds.write()
        {
            *current = stored;
        }
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/status/thresholds", get(status).put(update))
            .with_state(self)
    }

    fn current(&self) -> Thresholds {
        self.thresholds
            .read()
            .map_or_else(|e| *e.into_inner(), |t| *t)
    }

    fn report(&self, now: u64) -> Result<Report, ThresholdError> {
        let snapshot: MonitoringSnapshot =
            snapshot(&self.spool, &self.daily, self.policy, now, self.limits)
                .map_err(|_: SnapshotError| ThresholdError::Snapshot)?;
        evaluate(&snapshot, self.current())
    }
}

/// `PUT /api/v1/admin/status/thresholds`: replace the thresholds.
async fn update(
    State(state): State<Arc<ThresholdsWebState>>,
    headers: HeaderMap,
    client: crate::admin_audit::Client,
    body: Result<Json<Thresholds>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unauthorized"})),
        )
            .into_response();
    }
    let Ok(Json(thresholds)) = body else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid thresholds"})),
        )
            .into_response();
    };
    if thresholds.validate().is_err() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid thresholds"})),
        )
            .into_response();
    }
    if let Some(pool) = &state.store {
        let saved = sqlx::query(
            "INSERT INTO rmail.server_settings(key, value) VALUES($1, $2)
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value,
                revision = rmail.server_settings.revision + 1, updated_at = CURRENT_TIMESTAMP",
        )
        .bind(SETTINGS_KEY)
        .bind(json!(thresholds))
        .execute(pool)
        .await;
        if saved.is_err() {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"error": "could not save thresholds"})),
            )
                .into_response();
        }
    }
    if let Ok(mut current) = state.thresholds.write() {
        *current = thresholds;
    }
    crate::admin_audit::record_global(
        &headers,
        crate::admin_audit::client_ip(client),
        "monitoring.thresholds",
        SETTINGS_KEY,
        json!(thresholds),
    )
    .await;
    Json(json!({ "thresholds": thresholds })).into_response()
}

async fn status(State(state): State<Arc<ThresholdsWebState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unauthorized"})),
        )
            .into_response();
    }
    let thresholds = state.current();
    let now = crate::util::unix_now();
    let report = {
        let state = state.clone();
        tokio::task::spawn_blocking(move || state.report(now)).await
    };
    match report {
        Ok(Ok(report)) => Json(json!({
            "healthy": report.healthy,
            "incomplete": report.incomplete,
            "breaches": report.breaches.iter().map(|breach| json!({
                "metric": breach.metric,
                "observed": breach.observed,
                "limit": breach.limit,
            })).collect::<Vec<_>>(),
            "thresholds": {
                "max_active": thresholds.max_active,
                "max_oldest_age_seconds": thresholds.max_oldest_age_seconds,
                "max_failed": thresholds.max_failed,
                "max_deferred": thresholds.max_deferred,
                "max_skipped": thresholds.max_skipped,
                "max_rejected_today": thresholds.max_rejected_today,
            },
        }))
        .into_response(),
        Ok(Err(_)) | Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "monitoring thresholds unavailable"})),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitoring_snapshot::DailyCounters;
    use crate::queue_spool::QueueSpool;
    use crate::stats::Counter;

    const DAY: u32 = 20_261_110;

    fn bucket(rejected: u64) -> DailyCounters {
        DailyCounters {
            day: DAY,
            values: vec![(Counter::SmtpRejected.as_str().to_owned(), rejected)],
        }
    }

    fn snapshot(
        active: usize,
        oldest: Option<u64>,
        failed: usize,
        rejected: u64,
    ) -> MonitoringSnapshot {
        MonitoringSnapshot {
            queue: crate::monitoring_snapshot::QueueSection {
                active,
                oldest_age_seconds: oldest,
                failed,
                deferred: 2,
                skipped: 0,
                ..crate::monitoring_snapshot::QueueSection::default()
            },
            daily: vec![bucket(rejected)],
        }
    }

    #[test]
    fn breaches_are_ordered_and_value_exact() {
        let report = evaluate_on(
            &snapshot(5, Some(100), 3, 50),
            Thresholds {
                max_active: 4,
                max_oldest_age_seconds: 99,
                max_failed: 2,
                max_rejected_today: 10,
                ..Thresholds::default()
            },
            DAY,
        )
        .unwrap();
        assert!(!report.healthy);
        assert!(!report.incomplete);
        // Stale bucket from a previous day must not trigger smtp_rejected_today.
        let stale = evaluate_on(
            &snapshot(0, None, 0, 50),
            Thresholds {
                max_rejected_today: 10,
                ..Thresholds::default()
            },
            DAY + 1,
        )
        .unwrap();
        assert!(stale.healthy);
        assert_eq!(
            report.breaches,
            vec![
                Breach {
                    metric: "queue_active",
                    observed: 5,
                    limit: 4
                },
                Breach {
                    metric: "queue_oldest_age_seconds",
                    observed: 100,
                    limit: 99
                },
                Breach {
                    metric: "queue_failed",
                    observed: 3,
                    limit: 2
                },
                Breach {
                    metric: "smtp_rejected_today",
                    observed: 50,
                    limit: 10
                },
            ]
        );
    }

    #[test]
    fn healthy_at_exact_limits_and_without_optional_sections() {
        let report = evaluate_on(
            &snapshot(4, Some(99), 2, 10),
            Thresholds {
                max_active: 4,
                max_oldest_age_seconds: 99,
                max_failed: 2,
                max_rejected_today: 10,
                ..Thresholds::default()
            },
            DAY,
        )
        .unwrap();
        assert!(report.healthy, "{report:?}");

        let empty = MonitoringSnapshot::default();
        assert!(evaluate(&empty, Thresholds::default()).unwrap().healthy);
        assert!(
            evaluate(&empty, Thresholds::default())
                .unwrap()
                .breaches
                .is_empty()
        );
    }

    #[test]
    fn truncated_queue_is_reported_and_limits_are_bounded() {
        let mut snapshot = snapshot(0, None, 0, 0);
        snapshot.queue.truncated = true;
        let report = evaluate(&snapshot, Thresholds::default()).unwrap();
        assert!(report.incomplete);

        for thresholds in [
            Thresholds {
                max_active: 1_000_001,
                ..Thresholds::default()
            },
            Thresholds {
                max_oldest_age_seconds: 30 * 24 * 60 * 60 + 1,
                ..Thresholds::default()
            },
            Thresholds {
                max_rejected_today: 1_000_000_001,
                ..Thresholds::default()
            },
        ] {
            assert_eq!(
                evaluate(&snapshot, thresholds),
                Err(ThresholdError::InvalidLimits)
            );
        }
    }

    #[tokio::test]
    async fn route_is_authenticated_and_reports_the_thresholds() {
        use crate::admin_auth::StaticToken;
        use axum::body::Body;
        use axum::http::{Request, header};
        use tower::ServiceExt;

        let directory = tempfile::tempdir().unwrap();
        let spool = QueueSpool::create(directory.path().join("queue")).unwrap();
        let daily = Arc::new(DailyStats::new(2).unwrap());
        let state = Arc::new(
            ThresholdsWebState::new(
                spool,
                daily,
                QueuePolicy::default(),
                SnapshotLimits::default(),
                Thresholds::default(),
                Arc::new(StaticToken::new("rmail-admin-token-0123456789").unwrap()),
            )
            .unwrap(),
        );
        let router = state.router();
        let request = |token: Option<&str>| {
            let mut builder = Request::builder().uri("/api/v1/admin/status/thresholds");
            if let Some(token) = token {
                builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
            }
            builder.body(Body::empty()).unwrap()
        };
        let response = router.clone().oneshot(request(None)).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = router
            .oneshot(request(Some("rmail-admin-token-0123456789")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["healthy"], true);
        assert_eq!(value["incomplete"], false);
        assert_eq!(value["breaches"].as_array().unwrap().len(), 0);
        assert_eq!(value["thresholds"]["max_active"], 1_000);
    }

    #[tokio::test]
    async fn operators_can_change_the_thresholds() {
        use crate::admin_auth::StaticToken;
        use axum::body::Body;
        use axum::http::{Request, header};
        use tower::ServiceExt;

        let directory = tempfile::tempdir().unwrap();
        let state = Arc::new(
            ThresholdsWebState::new(
                QueueSpool::create(directory.path().join("queue")).unwrap(),
                Arc::new(DailyStats::new(2).unwrap()),
                QueuePolicy::default(),
                SnapshotLimits::default(),
                Thresholds::default(),
                Arc::new(StaticToken::new("rmail-admin-token-0123456789").unwrap()),
            )
            .unwrap(),
        );
        let router = state.clone().router();
        let put = |body: serde_json::Value| {
            Request::builder()
                .method("PUT")
                .uri("/api/v1/admin/status/thresholds")
                .header(header::AUTHORIZATION, "Bearer rmail-admin-token-0123456789")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        };
        let changed = Thresholds {
            max_active: 50,
            ..Thresholds::default()
        };
        let response = router.clone().oneshot(put(json!(changed))).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(state.current().max_active, 50);

        let too_big = json!(Thresholds {
            max_active: 2_000_000,
            ..Thresholds::default()
        });
        let response = router.oneshot(put(too_big)).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            state.current().max_active,
            50,
            "an invalid update changes nothing"
        );
    }
}
