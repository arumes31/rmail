//! Admin audit log (`rmail.admin_audit`, migration 40): every admin change is
//! recorded with actor, action, target and client IP. The app role can only
//! append and list, through SECURITY DEFINER functions.
//!
//! ```text
//! GET /api/v1/admin/audit[?actor=&action=token.&from=&to=&q=&before=&limit=100]
//! ```

use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

use axum::extract::{Query, State};
#[cfg(test)]
use axum::http::header;
use axum::http::{HeaderMap, StatusCode};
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

/// Who made the request: `<role>:<username>` for an account session
/// (`admin:ops`, `domain:ops`), otherwise a short fingerprint of the bearer
/// token (API tokens), never the token itself.
pub fn actor(headers: &HeaderMap) -> String {
    if let Some((name, role)) = GLOBAL.get().and_then(|(_, sessions)| {
        sessions.audit_account(headers, crate::failure_throttle::now_ms())
    }) {
        return format!("{}:{name}", role.as_str());
    }
    token_actor(headers)
}

fn token_actor(headers: &HeaderMap) -> String {
    match crate::util::bearer_token(headers) {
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

/// The client address extension a handler takes for [`record_global`].
pub type Client = Option<axum::Extension<crate::http_guard::ClientAddr>>;

pub fn client_ip(client: Client) -> Option<IpAddr> {
    client.map(|axum::Extension(crate::http_guard::ClientAddr(ip))| ip)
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
    if try_record(pool, headers, client_ip, action, target, detail)
        .await
        .is_err()
    {
        eprintln!("rmail: admin audit write failed for action {action}");
    }
}

/// [`record`] for actions that must not happen unrecorded: `Err` when the
/// entry was not committed, so the caller refuses.
pub async fn try_record(
    pool: &PgPool,
    headers: &HeaderMap,
    client_ip: Option<IpAddr>,
    action: &str,
    target: &str,
    detail: serde_json::Value,
) -> Result<(), sqlx::Error> {
    record_in(pool, headers, client_ip, action, target, detail).await
}

/// [`try_record`] on the caller's connection: inside the transaction of the
/// change, the entry and the change commit together or not at all.
pub async fn record_in(
    executor: impl sqlx::PgExecutor<'_>,
    headers: &HeaderMap,
    client_ip: Option<IpAddr>,
    action: &str,
    target: &str,
    detail: serde_json::Value,
) -> Result<(), sqlx::Error> {
    let target = truncate_target(target);
    sqlx::query("SELECT rmail.admin_audit_record($1,$2,$3,$4::inet,$5)")
        .bind(actor(headers))
        .bind(action)
        .bind(target)
        .bind(client_ip.map(|ip| ip.to_string()))
        .bind(detail)
        .execute(executor)
        .await
        .map(|_| ())
}

/// At most [`MAX_TARGET_BYTES`] bytes of `target`, cut at a char boundary.
fn truncate_target(target: &str) -> &str {
    let mut end = target.len().min(MAX_TARGET_BYTES);
    while !target.is_char_boundary(end) {
        end -= 1;
    }
    &target[..end]
}

/// Byte limit of a stored audit target.
const MAX_TARGET_BYTES: usize = 512;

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

/// [`record`] through the pool given to [`init`] in its own task, so a
/// disconnected client cannot cancel a post-commit audit write.
pub fn spawn_record_global(
    headers: &HeaderMap,
    client_ip: Option<IpAddr>,
    action: &'static str,
    target: &str,
    detail: serde_json::Value,
) {
    if let Some((pool, _)) = GLOBAL.get() {
        drop(spawn_record(
            pool, headers, client_ip, action, target, detail,
        ));
    }
}

/// [`record_as`] through the pool given to [`init`] in its own task.
pub fn spawn_record_as_global(
    actor: String,
    client_ip: Option<IpAddr>,
    action: &'static str,
    target: &str,
    detail: serde_json::Value,
) {
    if let Some((pool, _)) = GLOBAL.get() {
        drop(spawn_record_as(
            pool, actor, client_ip, action, target, detail,
        ));
    }
}

/// [`record`] with an explicit actor, for requests that carry no session yet
/// (the password sign-in itself).
pub async fn record_as_global(
    actor: &str,
    client_ip: Option<IpAddr>,
    action: &str,
    target: &str,
    detail: serde_json::Value,
) {
    if let Some((pool, _)) = GLOBAL.get() {
        record_as(pool, actor, client_ip, action, target, detail).await;
    }
}

/// [`record_as`] in its own task, for an entry written after the change has
/// committed: a client that disconnects (cancelling the handler) cannot skip it.
pub fn spawn_record_as(
    pool: &PgPool,
    actor: String,
    client_ip: Option<IpAddr>,
    action: &'static str,
    target: &str,
    detail: serde_json::Value,
) -> tokio::task::JoinHandle<()> {
    let (pool, target) = (pool.clone(), target.to_owned());
    tokio::spawn(async move {
        record_as(&pool, &actor, client_ip, action, &target, detail).await;
    })
}

/// [`record`] in its own task (see [`spawn_record_as`]).
pub fn spawn_record(
    pool: &PgPool,
    headers: &HeaderMap,
    client_ip: Option<IpAddr>,
    action: &'static str,
    target: &str,
    detail: serde_json::Value,
) -> tokio::task::JoinHandle<()> {
    spawn_record_as(pool, actor(headers), client_ip, action, target, detail)
}

/// [`record`] with an explicit actor, e.g. `user:<address>` for a mailbox
/// user's own security changes made in the webmail.
pub async fn record_as(
    pool: &PgPool,
    actor: &str,
    client_ip: Option<IpAddr>,
    action: &str,
    target: &str,
    detail: serde_json::Value,
) {
    let result = sqlx::query("SELECT rmail.admin_audit_record($1,$2,$3,$4::inet,$5)")
        .bind(actor)
        .bind(action)
        .bind(truncate_target(target))
        .bind(client_ip.map(|ip| ip.to_string()))
        .bind(detail)
        .execute(pool)
        .await;
    if result.is_err() {
        eprintln!("rmail: admin audit write failed for action {action}");
    }
}

pub struct AuditAdminState {
    pool: PgPool,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
}

/// Filters of the audit log page. Domain admins never reach this route
/// ([`crate::admin_scope::route_allowed`]); viewers may read it.
#[derive(Deserialize)]
struct AuditQuery {
    limit: Option<i32>,
    /// RFC 3339 timestamp (older name of `from`).
    since: Option<String>,
    /// Entries at or after this RFC 3339 time.
    from: Option<String>,
    /// Entries before this RFC 3339 time.
    to: Option<String>,
    /// Part of the actor (`admin:ops`, `token:ab12…`).
    actor: Option<String>,
    /// Action prefix (`token.` or `token.create`).
    action: Option<String>,
    /// Text in the target, detail or client IP.
    q: Option<String>,
    /// Keyset paging: entries with a smaller id (the previous page's `next`).
    before: Option<i64>,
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

pub(crate) fn reply(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

/// A trimmed, non-empty filter of at most `max` bytes; `Err` when longer.
fn filter(value: Option<&str>, max: usize) -> Result<Option<&str>, ()> {
    match value.map(str::trim).filter(|value| !value.is_empty()) {
        Some(value) if value.len() > max || value.chars().any(char::is_control) => Err(()),
        other => Ok(other),
    }
}

/// Default page size of the audit log.
const PAGE: i32 = 100;

async fn list(
    State(state): State<Arc<AuditAdminState>>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let Ok(from) = filter(query.from.as_deref().or(query.since.as_deref()), 64) else {
        return reply(StatusCode::BAD_REQUEST, "invalid from");
    };
    let Ok(to) = filter(query.to.as_deref(), 64) else {
        return reply(StatusCode::BAD_REQUEST, "invalid to");
    };
    let Ok(actor) = filter(query.actor.as_deref(), 320) else {
        return reply(StatusCode::BAD_REQUEST, "invalid actor");
    };
    let Ok(text) = filter(query.q.as_deref(), 200) else {
        return reply(StatusCode::BAD_REQUEST, "invalid search text");
    };
    let action = match filter(query.action.as_deref(), 64) {
        Ok(action)
            if action.is_none_or(|action| {
                action.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'_' | b'.' | b'-')
                })
            }) =>
        {
            action
        }
        _ => return reply(StatusCode::BAD_REQUEST, "invalid action"),
    };
    if query.before.is_some_and(|before| before <= 0) {
        return reply(StatusCode::BAD_REQUEST, "invalid page");
    }
    let limit = query.limit.unwrap_or(PAGE).clamp(1, 500);
    let rows = sqlx::query(
        "SELECT id, at::text AS at, actor, action, target, client_ip, detail \
         FROM rmail.admin_audit_search($1, $2, $3::timestamptz, $4::timestamptz, $5, $6, $7)",
    )
    .bind(actor)
    .bind(action)
    .bind(from)
    .bind(to)
    .bind(text)
    .bind(query.before)
    .bind(limit)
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
            // A full page may have more behind it.
            let next = (entries.len() == limit as usize)
                .then(|| entries.last().and_then(|entry| entry["id"].as_i64()))
                .flatten();
            Json(json!({ "entries": entries, "next": next })).into_response()
        }
        // A malformed time fails the cast in the database (22007/22008).
        Err(sqlx::Error::Database(db)) if db.code().is_some_and(|code| code.starts_with("22")) => {
            reply(StatusCode::BAD_REQUEST, "invalid date")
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

    #[tokio::test]
    async fn audit_search_is_authorized_and_validates_filters() {
        use tower::ServiceExt;
        const TOKEN: &str = "rmail-admin-token-0123456789";
        let app = Arc::new(AuditAdminState::new(
            sqlx::postgres::PgPoolOptions::new()
                .connect_lazy("postgres://rmail_app:unused@127.0.0.1:1/rmail")
                .unwrap(),
            Arc::new(crate::admin_auth::StaticToken::new(TOKEN).unwrap()),
        ))
        .router();
        let call = |uri: &str, token: bool| {
            let mut builder = axum::http::Request::builder().uri(uri);
            if token {
                builder = builder.header(header::AUTHORIZATION, format!("Bearer {TOKEN}"));
            }
            app.clone()
                .oneshot(builder.body(axum::body::Body::empty()).unwrap())
        };
        let anonymous = call("/api/v1/admin/audit", false).await.unwrap();
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
        for bad in [
            "/api/v1/admin/audit?action=Token%25",
            "/api/v1/admin/audit?before=0",
            "/api/v1/admin/audit?q=a%0Ab",
            &format!("/api/v1/admin/audit?actor={}", "a".repeat(321)),
            &format!("/api/v1/admin/audit?from={}", "1".repeat(65)),
        ] {
            let response = call(bad, true).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{bad}");
        }
    }

    #[test]
    fn target_is_cut_to_512_bytes_at_a_char_boundary() {
        assert_eq!(truncate_target("alice@example.test"), "alice@example.test");
        // 3-byte chars: 512 is not a boundary, so the cut falls back to 510.
        let wide = "\u{20ac}".repeat(300);
        let cut = truncate_target(&wide);
        assert_eq!(cut.len(), 510);
        assert!(cut.chars().all(|c| c == '\u{20ac}'));
        let ascii = "a".repeat(600);
        assert_eq!(truncate_target(&ascii).len(), MAX_TARGET_BYTES);
    }
}
