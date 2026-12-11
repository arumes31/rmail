//! Organization settings (`rmail.server_settings`, key `organization`):
//! display name, support contact, default language and time zone. The admin
//! center edits them; the web pages read the public part for branding.
//!
//! ```text
//! GET/PUT /api/v1/admin/organization     (admin)
//! GET     /api/v1/admin/system           version and database status (admin)
//! GET     /api/v1/branding               {"name","support"}   (public)
//! ```

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgPool;

use crate::admin_audit::{Client, client_ip};
use crate::admin_auth::AdminAuthorizer;

const KEY: &str = "organization";

/// `/api/v1/branding` is public and unthrottled: its answer is reused this
/// long, so a flood of requests does not queue on the small database pool.
const BRANDING_CACHE: std::time::Duration = std::time::Duration::from_secs(5);
static BRANDING: std::sync::Mutex<Option<(std::time::Instant, Organization)>> =
    std::sync::Mutex::new(None);
/// Bumped by every update, so a load that started before it is not cached.
static BRANDING_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct Organization {
    #[serde(default)]
    pub name: String,
    /// Shown to users who need help (address or URL).
    #[serde(default)]
    pub support: String,
    /// BCP 47 tag, e.g. `de-AT`.
    #[serde(default)]
    pub language: String,
    /// IANA zone, e.g. `Europe/Vienna`.
    #[serde(default)]
    pub timezone: String,
}

impl Organization {
    fn is_valid(&self) -> bool {
        let text =
            |value: &str, max: usize| value.len() <= max && !value.chars().any(char::is_control);
        text(&self.name, 120)
            && text(&self.support, 200)
            && self.language.len() <= 35
            && self
                .language
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
            && self.timezone.len() <= 64
            && self
                .timezone
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "/_+-".contains(c))
    }
}

pub async fn load(pool: &PgPool) -> Result<Organization, sqlx::Error> {
    let value: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT value FROM rmail.server_settings WHERE key = $1")
            .bind(KEY)
            .fetch_optional(pool)
            .await?;
    Ok(value
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default())
}

pub struct OrgState {
    pool: PgPool,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
}

impl OrgState {
    pub fn new(pool: PgPool, authorizer: Arc<dyn AdminAuthorizer + Send + Sync>) -> Self {
        Self { pool, authorizer }
    }

    /// Admin routes (mount behind the admin guard).
    pub fn admin_router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/organization", get(show).put(update))
            .route("/api/v1/admin/system", get(system))
            .layer(axum::extract::DefaultBodyLimit::max(8 * 1024))
            .with_state(self)
    }
}

/// Public branding (no authentication; name and support contact only).
pub fn public_router(pool: PgPool) -> Router {
    Router::new()
        .route("/api/v1/branding", get(branding))
        .with_state(pool)
}

fn reply(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

async fn show(State(state): State<Arc<OrgState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    match load(&state.pool).await {
        Ok(org) => Json(org).into_response(),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "settings unavailable"),
    }
}

/// Version of this server and the state of its PostgreSQL database.
async fn system(State(state): State<Arc<OrgState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let row: Result<(String, i64, i64, i64), _> = sqlx::query_as(
        "SELECT version(), pg_database_size(current_database()),
                (SELECT version FROM rmail.runtime_schema),
                (SELECT count(*) FROM pg_stat_activity WHERE datname = current_database())",
    )
    .fetch_one(&state.pool)
    .await;
    let database = match row {
        Ok((version, size, schema, connections)) => json!({
            "reachable": true, "version": version, "size_bytes": size,
            "schema_version": schema, "connections": connections,
        }),
        Err(_) => json!({ "reachable": false }),
    };
    Json(json!({ "version": crate::VERSION, "database": database })).into_response()
}

async fn update(
    State(state): State<Arc<OrgState>>,
    client: Client,
    headers: HeaderMap,
    Json(org): Json<Organization>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if !org.is_valid() {
        return reply(StatusCode::BAD_REQUEST, "invalid organization settings");
    }
    let value = match serde_json::to_value(&org) {
        Ok(value) => value,
        Err(_) => return reply(StatusCode::BAD_REQUEST, "invalid organization settings"),
    };
    match sqlx::query(
        "INSERT INTO rmail.server_settings(key, value) VALUES($1, $2)
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value,
            revision = rmail.server_settings.revision + 1, updated_at = CURRENT_TIMESTAMP",
    )
    .bind(KEY)
    .bind(&value)
    .execute(&state.pool)
    .await
    {
        Ok(_) => {
            if let Ok(mut cached) = BRANDING.lock() {
                BRANDING_GENERATION.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                *cached = None;
            }
            crate::admin_audit::record(
                &state.pool,
                &headers,
                client_ip(client),
                "organization.settings",
                KEY,
                value,
            )
            .await;
            Json(org).into_response()
        }
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "settings unavailable"),
    }
}

async fn branding(State(pool): State<PgPool>) -> Response {
    let cached = BRANDING.lock().ok().and_then(|cached| {
        cached
            .as_ref()
            .filter(|(at, _)| at.elapsed() < BRANDING_CACHE)
            .map(|(_, org)| org.clone())
    });
    let org = match cached {
        Some(org) => org,
        // A database error or timeout answers with empty branding, uncached;
        // so is a load that an update overtook (it may hold the old value).
        None => {
            let generation = BRANDING_GENERATION.load(std::sync::atomic::Ordering::SeqCst);
            match tokio::time::timeout(std::time::Duration::from_secs(2), load(&pool)).await {
                Ok(Ok(org)) => {
                    if let Ok(mut cached) = BRANDING.lock()
                        && BRANDING_GENERATION.load(std::sync::atomic::Ordering::SeqCst)
                            == generation
                    {
                        *cached = Some((std::time::Instant::now(), org.clone()));
                    }
                    org
                }
                _ => Organization::default(),
            }
        }
    };
    let mut response = Json(json!({ "name": org.name, "support": org.support })).into_response();
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("public, max-age=300"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_rejects_control_and_odd_values() {
        let mut org = Organization {
            name: "Exämple Örg".into(),
            support: "help@example.com".into(),
            language: "de-AT".into(),
            timezone: "Europe/Vienna".into(),
        };
        assert!(org.is_valid());
        org.name = "a\nb".into();
        assert!(!org.is_valid());
        org.name = "ok".into();
        org.timezone = "../etc".into();
        assert!(!org.is_valid());
        assert!(Organization::default().is_valid());
    }
}
