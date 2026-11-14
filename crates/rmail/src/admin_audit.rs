//! Admin audit log (`rmail.admin_audit`, migration 40): every admin change is
//! recorded with actor, action, target and client IP. The app role can only
//! append and list, through SECURITY DEFINER functions.
//!
//! ```text
//! GET /api/v1/admin/audit[?limit=200&since=2026-11-01T00:00:00Z]
//! ```

use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use sqlx::{PgPool, Row};

use crate::admin_auth::AdminAuthorizer;

/// Set once at startup: the database for [`record_global`] and the admin
/// session store that turns a bearer token into the signed-in username.
static GLOBAL: OnceLock<(PgPool, Arc<crate::admin_session::SessionStore>)> = OnceLock::new();

/// Enable [`record_global`] and username actors (called once from main).
pub fn init(pool: PgPool, sessions: Arc<crate::admin_session::SessionStore>) {
    let _ = GLOBAL.set((pool, sessions));
}

/// Who made the request: `admin:<username>` for an admin session, otherwise a
/// short fingerprint of the bearer token (API tokens), never the token itself.
pub fn actor(headers: &HeaderMap) -> String {
    if let Some(name) = GLOBAL.get().and_then(|(_, sessions)| {
        sessions.session_admin(headers, crate::failure_throttle::now_ms())
    }) {
        return format!("admin:{name}");
    }
    token_actor(headers)
}

fn token_actor(headers: &HeaderMap) -> String {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|token| !token.is_empty());
    match token {
        Some(token) => {
            let digest = ring::digest::digest(&ring::digest::SHA256, token.as_bytes());
            let hex: String = digest.as_ref()[..6]
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            format!("token:{hex}")
        }
        None => "unknown".to_owned(),
    }
}

/// Append one entry. Never fails the admin request: an audit write error is
/// logged to stderr instead.
pub async fn record(
    pool: &PgPool,
    headers: &HeaderMap,
    client_ip: Option<IpAddr>,
    action: &str,
    target: &str,
    detail: serde_json::Value,
) {
    let target: String = target.chars().take(256).collect();
    let result = sqlx::query("SELECT rmail.admin_audit_record($1,$2,$3,$4::inet,$5)")
        .bind(actor(headers))
        .bind(action)
        .bind(&target)
        .bind(client_ip.map(|ip| ip.to_string()))
        .bind(detail)
        .execute(pool)
        .await;
    if result.is_err() {
        eprintln!("rmail: admin audit write failed for action {action}");
    }
}

/// [`record`] through the pool given to [`init`]; a no-op before `init`
/// (unit tests, tools without a database).
pub async fn record_global(
    headers: &HeaderMap,
    client_ip: Option<IpAddr>,
    action: &str,
    target: &str,
    detail: serde_json::Value,
) {
    if let Some((pool, _)) = GLOBAL.get() {
        record(pool, headers, client_ip, action, target, detail).await;
    }
}

pub struct AuditAdminState {
    pool: PgPool,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
}

#[derive(Deserialize)]
struct AuditQuery {
    limit: Option<i32>,
    /// RFC 3339 timestamp.
    since: Option<String>,
}

impl AuditAdminState {
    pub fn new(pool: PgPool, authorizer: Arc<dyn AdminAuthorizer + Send + Sync>) -> Self {
        Self { pool, authorizer }
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/audit", get(list))
            .with_state(self)
    }
}

fn reply(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

async fn list(
    State(state): State<Arc<AuditAdminState>>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let since = query
        .since
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if since.is_some_and(|s| s.len() > 64) {
        return reply(StatusCode::BAD_REQUEST, "invalid since");
    }
    let rows = sqlx::query(
        "SELECT id, at::text AS at, actor, action, target, client_ip, detail \
         FROM rmail.admin_audit_list($1::timestamptz, $2)",
    )
    .bind(since)
    .bind(query.limit.unwrap_or(200))
    .fetch_all(&state.pool)
    .await;
    match rows {
        Ok(rows) => {
            let entries: Vec<serde_json::Value> = rows
                .iter()
                .map(|row| {
                    json!({
                        "id": row.get::<i64, _>("id"),
                        "at": row.get::<String, _>("at"),
                        "actor": row.get::<String, _>("actor"),
                        "action": row.get::<String, _>("action"),
                        "target": row.get::<String, _>("target"),
                        "client_ip": row.get::<Option<String>, _>("client_ip"),
                        "detail": row.get::<serde_json::Value, _>("detail"),
                    })
                })
                .collect();
            Json(json!({ "entries": entries })).into_response()
        }
        // A malformed `since` fails the cast in the database (22007/22008).
        Err(sqlx::Error::Database(db)) if db.code().is_some_and(|code| code.starts_with("22")) => {
            reply(StatusCode::BAD_REQUEST, "invalid since")
        }
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "audit log unavailable"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actor_is_a_token_fingerprint_never_the_token() {
        let mut headers = HeaderMap::new();
        assert_eq!(actor(&headers), "unknown");
        headers.insert(
            header::AUTHORIZATION,
            "Bearer secret-session-token".parse().unwrap(),
        );
        let first = actor(&headers);
        assert!(first.starts_with("token:"));
        assert_eq!(first.len(), "token:".len() + 12);
        assert!(!first.contains("secret"));
        assert_eq!(actor(&headers), first);
        headers.insert(header::AUTHORIZATION, "Bearer other".parse().unwrap());
        assert_ne!(actor(&headers), first);
    }
}
