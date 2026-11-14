//! Admin API for the spam score tiers (`rmail.antispam_settings`).
//!
//! ```text
//! GET /api/v1/admin/antispam   {"tag_score":4.0,"junk_score":6.0,"quarantine_score":null,"reject_score":15.0}
//! PUT /api/v1/admin/antispam   same body; tiers must be ordered and finite
//! ```

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;

use crate::admin_auth::AdminAuthorizer;
use crate::spam_policy::{SpamSettings, SpamThresholds};

pub struct SpamAdminState {
    settings: Arc<SpamSettings>,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    filter: Option<crate::mx::ContentFilter>,
}

impl SpamAdminState {
    pub fn new(
        settings: Arc<SpamSettings>,
        authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    ) -> Self {
        Self {
            settings,
            authorizer,
            filter: None,
        }
    }

    /// Report the scanners' live state at `GET /api/v1/admin/antispam/scanners`.
    pub fn with_filter(mut self, filter: crate::mx::ContentFilter) -> Self {
        self.filter = Some(filter);
        self
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/antispam", get(show).put(update))
            .route("/api/v1/admin/antispam/scanners", get(scanners))
            .route(
                "/api/v1/admin/antispam/domains",
                get(show_domains).put(update_domains),
            )
            .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
            .with_state(self)
    }
}

fn reply(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

async fn show(State(state): State<Arc<SpamAdminState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    match crate::spam_policy::load(state.settings.pool()).await {
        Ok(thresholds) => Json(thresholds).into_response(),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "settings unavailable"),
    }
}

/// Per-domain score tiers: `{"example.com": {tag_score, junk_score,
/// quarantine_score, reject_score}}`; domains left out use the base tiers.
async fn show_domains(State(state): State<Arc<SpamAdminState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    state.settings.invalidate();
    Json(json!({ "domains": state.settings.overrides().await })).into_response()
}

async fn update_domains(
    State(state): State<Arc<SpamAdminState>>,
    headers: HeaderMap,
    Json(request): Json<std::collections::HashMap<String, crate::spam_policy::SpamThresholds>>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if request.len() > 500 {
        return reply(StatusCode::BAD_REQUEST, "too many domains");
    }
    let mut domains = std::collections::HashMap::new();
    for (domain, tiers) in request {
        let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let domain_ok = !domain.is_empty()
            && domain.len() <= 253
            && domain.contains('.')
            && domain
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
        if !domain_ok || !tiers.is_valid() {
            return reply(StatusCode::BAD_REQUEST, "invalid domain or score tiers");
        }
        domains.insert(domain, tiers);
    }
    let Ok(value) = serde_json::to_value(&domains) else {
        return reply(StatusCode::BAD_REQUEST, "invalid score tiers");
    };
    let saved = sqlx::query(
        "INSERT INTO rmail.server_settings(key, value) VALUES($1, $2)
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value,
            revision = rmail.server_settings.revision + 1, updated_at = CURRENT_TIMESTAMP",
    )
    .bind(crate::spam_policy::DOMAIN_OVERRIDES_KEY)
    .bind(value)
    .execute(state.settings.pool())
    .await;
    match saved {
        Ok(_) => {
            state.settings.invalidate();
            Json(json!({ "domains": domains })).into_response()
        }
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "settings unavailable"),
    }
}

async fn scanners(State(state): State<Arc<SpamAdminState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    match &state.filter {
        Some(filter) => Json(filter.status().await).into_response(),
        None => Json(serde_json::json!({
            "rspamd": { "configured": false },
            "clamav": { "configured": false },
            "classifier": { "configured": false },
        }))
        .into_response(),
    }
}

async fn update(
    State(state): State<Arc<SpamAdminState>>,
    headers: HeaderMap,
    Json(thresholds): Json<SpamThresholds>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if !thresholds.is_valid() {
        return reply(
            StatusCode::BAD_REQUEST,
            "scores must be finite, between -100 and 1000, and tag <= junk <= quarantine <= reject",
        );
    }
    let result = sqlx::query(
        "UPDATE rmail.antispam_settings SET tag_score=$1, junk_score=$2, reject_score=$3, \
         quarantine_score=$4, updated_at=clock_timestamp() WHERE singleton",
    )
    .bind(thresholds.tag_score)
    .bind(thresholds.junk_score)
    .bind(thresholds.reject_score)
    .bind(thresholds.quarantine_score)
    .execute(state.settings.pool())
    .await;
    match result {
        Ok(_) => {
            state.settings.invalidate();
            Json(thresholds).into_response()
        }
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "settings unavailable"),
    }
}
