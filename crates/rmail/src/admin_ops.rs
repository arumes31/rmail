//! Admin operations: the overview dashboard, maintenance mode and reloads of
//! rmail-internal components.
//!
//! ```text
//! GET  /api/v1/admin/overview       one call for the overview tiles
//! GET  /api/v1/admin/maintenance    {"enabled","message"}
//! PUT  /api/v1/admin/maintenance    {"enabled":true,"message":"Upgrade until 22:00"}
//! GET  /api/v1/admin/reload         {"components":[{"id","label"}]}
//! POST /api/v1/admin/reload/{id}    {"message"}
//! GET  /api/v1/maintenance          public, for the webmail banner
//! ```
//!
//! Every overview tile is best effort with a short timeout; a tile that fails
//! or is slow is `{"error":"unavailable"}` instead of holding up the page.
//! Maintenance mode is stored in `rmail.server_settings` (key `maintenance`)
//! and shared with the SMTP listeners, which answer 421 at connect while it is
//! on. Writes need a full admin (the authorizer only lets viewers read).

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::admin_auth::AdminAuthorizer;
use crate::connection_registry::ConnectionRegistry;
use crate::login_audit::LoginAuditor;
use crate::monitoring_snapshot::SnapshotLimits;
use crate::quarantine_store::QuarantineStore;
use crate::queue_spool::{QueuePolicy, QueueSpool};
use crate::stats::DailyStats;

const KEY: &str = "maintenance";
const MAX_MESSAGE_CHARS: usize = 200;
const TILE_TIMEOUT: Duration = Duration::from_secs(2);
/// Settings loaders retry a database that is down for about 30 seconds.
const RELOAD_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_SMTP_TEXT: &str = "Service temporarily unavailable for maintenance, try again later";

/// Maintenance mode, shared by the admin API and the SMTP listeners.
/// `Some(message)` is on (the message may be empty).
#[derive(Debug, Default)]
pub struct Maintenance(RwLock<Option<String>>);

impl Maintenance {
    pub fn get(&self) -> Option<String> {
        self.0.read().map(|value| value.clone()).unwrap_or_default()
    }

    pub fn set(&self, message: Option<String>) {
        if let Ok(mut value) = self.0.write() {
            *value = message;
        }
    }

    /// The SMTP reply line while maintenance is on. The admin's message goes
    /// into the reply only when it is printable ASCII.
    pub fn smtp_reply(&self) -> Option<String> {
        self.get().map(|message| {
            let text = if !message.is_empty()
                && message.chars().all(|c| c == ' ' || c.is_ascii_graphic())
            {
                message.as_str()
            } else {
                DEFAULT_SMTP_TEXT
            };
            format!("421 4.3.2 {text}\r\n")
        })
    }

    fn json(&self) -> Value {
        let current = self.get();
        json!({ "enabled": current.is_some(), "message": current.unwrap_or_default() })
    }
}

#[derive(Deserialize)]
struct MaintenanceSettings {
    enabled: bool,
    #[serde(default)]
    message: String,
}

impl MaintenanceSettings {
    fn is_valid(&self) -> bool {
        self.message.chars().count() <= MAX_MESSAGE_CHARS
            && !self.message.chars().any(char::is_control)
    }

    fn state(self) -> Option<String> {
        self.enabled.then(|| self.message.trim().to_owned())
    }
}

/// Apply the stored maintenance mode (startup and settings reload).
pub async fn load(pool: &PgPool, maintenance: &Maintenance) {
    if let Some(settings) = crate::admin_settings::startup_setting(pool, KEY)
        .await
        .and_then(|value| serde_json::from_value::<MaintenanceSettings>(value).ok())
        .filter(MaintenanceSettings::is_valid)
    {
        maintenance.set(settings.state());
    }
}

/// Public `GET /api/v1/maintenance`, read by the webmail for its banner. The
/// message is what SMTP clients see anyway.
pub fn public_router(maintenance: Arc<Maintenance>) -> Router {
    Router::new()
        .route("/api/v1/maintenance", get(public_maintenance))
        .with_state(maintenance)
}

async fn public_maintenance(State(maintenance): State<Arc<Maintenance>>) -> Response {
    let mut response = Json(maintenance.json()).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

pub type ReloadFuture = Pin<Box<dyn Future<Output = Result<String, String>> + Send>>;

/// One reloadable rmail-internal component. `run` is idempotent and returns
/// the message shown to the admin.
#[derive(Clone)]
pub struct Reload {
    pub id: &'static str,
    pub label: &'static str,
    pub run: Arc<dyn Fn() -> ReloadFuture + Send + Sync>,
}

/// What the overview and the maintenance routes read, besides the queue
/// spool, counters, quarantine and connections the admin API already has.
#[derive(Default)]
pub struct OpsParts {
    pub maintenance: Arc<Maintenance>,
    /// Data volume, for the free space tile.
    pub data_root: Option<PathBuf>,
    pub certificate_file: Option<PathBuf>,
    pub filter: Option<crate::mx::ContentFilter>,
    pub logins: Option<Arc<LoginAuditor>>,
    pub reloads: Vec<Reload>,
}

pub struct OpsState {
    pub(crate) parts: OpsParts,
    pub(crate) spool: QueueSpool,
    pub(crate) policy: QueuePolicy,
    pub(crate) daily: Arc<DailyStats>,
    pub(crate) quarantine: Option<Arc<QuarantineStore>>,
    pub(crate) connections: Option<Arc<ConnectionRegistry>>,
    /// `None` keeps maintenance mode in memory only.
    pub(crate) pool: Option<PgPool>,
    pub(crate) authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
}

impl OpsState {
    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/overview", get(overview))
            .route(
                "/api/v1/admin/maintenance",
                get(show_maintenance).put(save_maintenance),
            )
            .route("/api/v1/admin/reload", get(reloads))
            .route("/api/v1/admin/reload/{id}", post(reload))
            .layer(axum::extract::DefaultBodyLimit::max(4096))
            .with_state(self)
    }
}

fn reply(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

type Client = Option<axum::Extension<crate::http_guard::ClientAddr>>;

fn client_ip(client: Client) -> Option<std::net::IpAddr> {
    client.map(|axum::Extension(crate::http_guard::ClientAddr(ip))| ip)
}

/// A tile's value, or `{"error":"unavailable"}` when it fails or is slow.
async fn tile(work: impl Future<Output = Option<Value>>) -> Value {
    match tokio::time::timeout(TILE_TIMEOUT, work).await {
        Ok(Some(value)) => value,
        _ => json!({ "error": "unavailable" }),
    }
}

/// File system work off the async threads (a slow disk must not stall them).
async fn blocking(work: impl FnOnce() -> Option<Value> + Send + 'static) -> Option<Value> {
    tokio::task::spawn_blocking(work).await.ok().flatten()
}

async fn overview(State(state): State<Arc<OpsState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let now = crate::util::unix_now();
    let queue = {
        let (spool, policy) = (state.spool.clone(), state.policy);
        tile(blocking(move || {
            let queue = crate::monitoring_snapshot::queue_section(
                &spool,
                policy,
                now,
                SnapshotLimits::default(),
            )
            .ok()?;
            Some(json!({
                "messages": queue.messages,
                "active": queue.active,
                "deferred": queue.deferred,
                "failed": queue.failed,
                "oldest_age_seconds": queue.oldest_age_seconds,
            }))
        }))
    };
    let quarantine = {
        let store = state.quarantine.clone();
        tile(blocking(move || match store {
            Some(store) => Some(json!({ "messages": store.list(None).ok()?.len() })),
            None => Some(json!({ "configured": false })),
        }))
    };
    let certificate = {
        let file = state.parts.certificate_file.clone();
        tile(blocking(move || match file {
            Some(file) => Some(crate::rmail_http::certificate_report(Some(&file)))
                .filter(|report| !report.is_null()),
            None => Some(json!({ "configured": false })),
        }))
    };
    let disk = {
        let root = state.parts.data_root.clone();
        tile(blocking(move || {
            Some(crate::rmail_http::storage_report(&root?)).filter(|report| !report.is_null())
        }))
    };
    let antispam = tile(async {
        Some(match &state.parts.filter {
            Some(filter) => filter.status().await,
            None => json!({
                "rspamd": { "configured": false },
                "clamav": { "configured": false },
                "classifier": { "configured": false },
            }),
        })
    });
    let (queue, quarantine, certificate, disk, antispam) =
        tokio::join!(queue, quarantine, certificate, disk, antispam);
    // Calendar-day (UTC) buckets, the mail traffic page's source.
    let today = crate::stats::utc_day(std::time::SystemTime::now());
    let traffic = crate::monitoring_snapshot::counters_section(&state.daily)
        .ok()
        .map(|days| {
            let values: serde_json::Map<String, Value> = days
                .into_iter()
                .find(|bucket| bucket.day == today)
                .map(|bucket| bucket.values)
                .unwrap_or_default()
                .into_iter()
                .map(|(key, value)| (key, json!(value)))
                .collect();
            json!({ "day": today, "values": values })
        })
        .unwrap_or_else(|| json!({ "error": "unavailable" }));
    let sign_ins = match &state.parts.logins {
        Some(logins) => {
            let (success, failure) = logins.outcomes_since(now.saturating_sub(24 * 3600));
            json!({ "success": success, "failure": failure })
        }
        None => json!({ "error": "unavailable" }),
    };
    let connections = match &state.connections {
        Some(registry) => json!({ "open": registry.len() }),
        None => json!({ "error": "unavailable" }),
    };
    Json(json!({
        "maintenance": state.parts.maintenance.json(),
        "queue": queue,
        "quarantine": quarantine,
        "certificate": certificate,
        "disk": disk,
        "antispam": antispam,
        "traffic": traffic,
        "sign_ins": sign_ins,
        "connections": connections,
    }))
    .into_response()
}

async fn show_maintenance(State(state): State<Arc<OpsState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    Json(state.parts.maintenance.json()).into_response()
}

async fn save_maintenance(
    State(state): State<Arc<OpsState>>,
    headers: HeaderMap,
    client: Client,
    Json(request): Json<MaintenanceSettings>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if !request.is_valid() {
        return reply(
            StatusCode::BAD_REQUEST,
            "the message must be one line of at most 200 characters",
        );
    }
    let stored = json!({ "enabled": request.enabled, "message": request.message.trim() });
    if let Some(pool) = &state.pool {
        let saved = sqlx::query(
            "INSERT INTO rmail.server_settings(key, value) VALUES($1, $2)
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value,
                revision = rmail.server_settings.revision + 1, updated_at = CURRENT_TIMESTAMP",
        )
        .bind(KEY)
        .bind(&stored)
        .execute(pool)
        .await;
        if saved.is_err() {
            return reply(StatusCode::SERVICE_UNAVAILABLE, "settings unavailable");
        }
    }
    state.parts.maintenance.set(request.state());
    crate::admin_audit::record_global(&headers, client_ip(client), "maintenance", "", stored).await;
    Json(state.parts.maintenance.json()).into_response()
}

async fn reloads(State(state): State<Arc<OpsState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let components: Vec<Value> = state
        .parts
        .reloads
        .iter()
        .map(|reload| json!({ "id": reload.id, "label": reload.label }))
        .collect();
    Json(json!({ "components": components })).into_response()
}

async fn reload(
    State(state): State<Arc<OpsState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    client: Client,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let Some(component) = state.parts.reloads.iter().find(|reload| reload.id == id) else {
        return reply(StatusCode::NOT_FOUND, "no such component");
    };
    let result = tokio::time::timeout(RELOAD_TIMEOUT, (component.run)())
        .await
        .unwrap_or_else(|_| Err("timed out; is the database reachable?".to_owned()));
    crate::admin_audit::record_global(
        &headers,
        client_ip(client),
        "reload",
        component.id,
        json!({ "ok": result.is_ok() }),
    )
    .await;
    match result {
        Ok(message) => Json(json!({ "message": message })).into_response(),
        Err(message) => reply(StatusCode::SERVICE_UNAVAILABLE, &message),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smtp_reply_carries_only_a_safe_message() {
        let maintenance = Maintenance::default();
        assert_eq!(maintenance.smtp_reply(), None);
        maintenance.set(Some("Upgrade until 22:00 UTC".into()));
        assert_eq!(
            maintenance.smtp_reply().unwrap(),
            "421 4.3.2 Upgrade until 22:00 UTC\r\n"
        );
        // Not ASCII, or empty: the default text, never a broken reply line.
        for message in ["Wartung läuft", ""] {
            maintenance.set(Some(message.into()));
            assert_eq!(
                maintenance.smtp_reply().unwrap(),
                format!("421 4.3.2 {DEFAULT_SMTP_TEXT}\r\n")
            );
        }
        maintenance.set(None);
        assert_eq!(maintenance.smtp_reply(), None);
    }

    #[test]
    fn messages_with_line_breaks_or_too_long_are_refused() {
        let settings = |message: &str| MaintenanceSettings {
            enabled: true,
            message: message.into(),
        };
        assert!(settings("Back at 22:00").is_valid());
        assert!(settings(&"ä".repeat(200)).is_valid());
        assert!(!settings(&"a".repeat(201)).is_valid());
        assert!(!settings("one\r\n250 injected").is_valid());
        assert_eq!(settings("  padded ").state(), Some("padded".into()));
        let off = MaintenanceSettings {
            enabled: false,
            message: "kept".into(),
        };
        assert_eq!(off.state(), None);
    }
}
