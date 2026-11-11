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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
    if let Some(latest) = snapshot.daily.iter().max_by_key(|bucket| bucket.day) {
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
    thresholds: Thresholds,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
}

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
            thresholds,
            authorizer,
        })
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/status/thresholds", get(status))
            .with_state(self)
    }

    fn report(&self, now: u64) -> Result<Report, ThresholdError> {
        let snapshot: MonitoringSnapshot =
            snapshot(&self.spool, &self.daily, self.policy, now, self.limits)
                .map_err(|_: SnapshotError| ThresholdError::Snapshot)?;
        evaluate(&snapshot, self.thresholds)
    }
}

async fn status(State(state): State<Arc<ThresholdsWebState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unauthorized"})),
        )
            .into_response();
    }
    match state.report(unix_seconds()) {
        Ok(report) => Json(json!({
            "healthy": report.healthy,
            "incomplete": report.incomplete,
            "breaches": report.breaches.iter().map(|breach| json!({
                "metric": breach.metric,
                "observed": breach.observed,
                "limit": breach.limit,
            })).collect::<Vec<_>>(),
            "thresholds": {
                "max_active": state.thresholds.max_active,
                "max_oldest_age_seconds": state.thresholds.max_oldest_age_seconds,
                "max_failed": state.thresholds.max_failed,
                "max_deferred": state.thresholds.max_deferred,
                "max_skipped": state.thresholds.max_skipped,
                "max_rejected_today": state.thresholds.max_rejected_today,
            },
        }))
        .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "monitoring thresholds unavailable"})),
        )
            .into_response(),
    }
}

fn unix_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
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
        let report = evaluate(
            &snapshot(5, Some(100), 3, 50),
            Thresholds {
                max_active: 4,
                max_oldest_age_seconds: 99,
                max_failed: 2,
                max_rejected_today: 10,
                ..Thresholds::default()
            },
        )
        .unwrap();
        assert!(!report.healthy);
        assert!(!report.incomplete);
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
        let report = evaluate(
            &snapshot(4, Some(99), 2, 10),
            Thresholds {
                max_active: 4,
                max_oldest_age_seconds: 99,
                max_failed: 2,
                max_rejected_today: 10,
                ..Thresholds::default()
            },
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
}
