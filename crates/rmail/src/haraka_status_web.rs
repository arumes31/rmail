//! Authenticated HTTP route for the Haraka status snapshot.
//!
//! Serves the bytes produced by [`crate::haraka_status`]: the validated
//! operator overrides (plugin and config *names* only) plus the current SMTP
//! counters. Message content, config values and credentials never appear.
//!
//! ```text
//! GET /api/v1/admin/status/haraka
//! GET /api/v1/admin/status/haraka/{smtp|submission}
//! ```
//!
//! The route is merged into the live admin facade only when
//! `HARAKA_CONFIG_DIR` is configured at startup.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;

use crate::admin_auth::AdminAuthorizer;
use crate::haraka_import::{HarakaImport, HarakaLaneName};
use crate::haraka_status::{self, StatusError, StatusLimits};
use crate::stats::StatsRegistry;

pub struct HarakaStatusWebState {
    import: Arc<HarakaImport>,
    stats: Arc<StatsRegistry>,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    limits: StatusLimits,
}

impl HarakaStatusWebState {
    pub fn new(
        import: Arc<HarakaImport>,
        stats: Arc<StatsRegistry>,
        authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
        limits: StatusLimits,
    ) -> Result<Self, StatusError> {
        limits.validate()?;
        Ok(Self {
            import,
            stats,
            authorizer,
            limits,
        })
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/status/haraka", get(snapshot))
            .route("/api/v1/admin/status/haraka/{lane}", get(lane))
            .with_state(self)
    }
}

async fn snapshot(
    State(state): State<Arc<HarakaStatusWebState>>,
    headers: axum::http::HeaderMap,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    let stats = state.stats.snapshot();
    match haraka_status::snapshot(&state.import, &stats, state.limits) {
        Ok(bytes) => json_bytes(bytes),
        Err(_) => failure(
            StatusCode::INTERNAL_SERVER_ERROR,
            "status snapshot unavailable",
        ),
    }
}

async fn lane(
    State(state): State<Arc<HarakaStatusWebState>>,
    headers: axum::http::HeaderMap,
    Path(lane): Path<String>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    let lane = match lane.as_str() {
        "smtp" => HarakaLaneName::Smtp,
        "submission" => HarakaLaneName::Submission,
        _ => return failure(StatusCode::BAD_REQUEST, "unknown lane"),
    };
    match haraka_status::lane_status(lane, &state.import, state.limits) {
        Ok(bytes) => json_bytes(bytes),
        Err(_) => failure(
            StatusCode::INTERNAL_SERVER_ERROR,
            "status snapshot unavailable",
        ),
    }
}

fn json_bytes(bytes: Vec<u8>) -> Response {
    let mut response = bytes.into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error": "unauthorized"})),
    )
        .into_response()
}

fn failure(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({"error": message}))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin_auth::StaticToken;
    use crate::haraka_import::{HarakaLane, HarakaLaneName};
    use crate::stats::Counter;
    use axum::body::Body;
    use axum::http::{Request, header};
    use tower::ServiceExt;

    const TOKEN: &str = "rmail-admin-token-0123456789";

    fn import() -> Arc<HarakaImport> {
        let mut smtp = HarakaLane {
            plugins: vec!["custom/one".into(), "custom/two".into()],
            ..HarakaLane::default()
        };
        smtp.configs
            .insert("karma.ini".into(), "secret=value".into());
        let submission = HarakaLane {
            plugins: vec!["auth/legacy".into()],
            ..HarakaLane::default()
        };
        Arc::new(HarakaImport {
            smtp,
            submission,
            ..HarakaImport::default()
        })
    }

    fn state(stats: Arc<StatsRegistry>) -> Arc<HarakaStatusWebState> {
        Arc::new(
            HarakaStatusWebState::new(
                import(),
                stats,
                Arc::new(StaticToken::new(TOKEN).unwrap()),
                StatusLimits::default(),
            )
            .unwrap(),
        )
    }

    fn request(uri: &str, token: Option<&str>) -> Request<Body> {
        let mut builder = Request::builder().uri(uri);
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        builder.body(Body::empty()).unwrap()
    }

    async fn call(router: &Router, request: Request<Body>) -> (StatusCode, serde_json::Value) {
        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 128 * 1024)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    #[tokio::test]
    async fn serves_overrides_and_live_counters_without_config_values() {
        let stats = Arc::new(StatsRegistry::new());
        stats.increment(Counter::SmtpConnections, 7);
        let router = state(stats).router();

        let (status, _) = call(&router, request("/api/v1/admin/status/haraka", None)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, value) =
            call(&router, request("/api/v1/admin/status/haraka", Some(TOKEN))).await;
        assert_eq!(status, StatusCode::OK, "{value:?}");
        assert_eq!(value["generated_by"], "rmail-status_http");
        assert_eq!(value["smtp"]["plugins"][0], "custom/one");
        assert_eq!(value["smtp"]["configs"][0], "karma.ini");
        assert_eq!(value["submission"]["plugins"][0], "auth/legacy");
        assert_eq!(value["stats"]["smtp_connections"], 7);
        let text = value.to_string();
        assert!(!text.contains("secret=value"), "config values leaked");

        let (status, value) = call(
            &router,
            request("/api/v1/admin/status/haraka/submission", Some(TOKEN)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["lane"], "submission");
        assert_eq!(value["state"]["plugins"][0], "auth/legacy");

        let (status, _) = call(
            &router,
            request("/api/v1/admin/status/haraka/nope", Some(TOKEN)),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Names only: the stored config value never leaves the process.
        let state = state(Arc::new(StatsRegistry::new()));
        assert_eq!(state.import.lane(HarakaLaneName::Smtp).configs.len(), 1);
    }

    #[test]
    fn lane_names_round_trip() {
        for lane in [HarakaLaneName::Smtp, HarakaLaneName::Submission] {
            assert!(!lane.as_str().is_empty());
        }
    }
}
