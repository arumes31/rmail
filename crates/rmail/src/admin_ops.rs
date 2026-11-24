//! Admin operations: the overview dashboard, maintenance mode and reloads of
//! rmail-internal components.
//!
//! ```text
//! GET  /api/v1/admin/overview       one call for the overview tiles
//! GET  /api/v1/admin/certificate    the configured certificate: expiry, issuer, names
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
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
const STARTING_SMTP_TEXT: &str = "Service starting, try again shortly";
/// Overview file system jobs running at once. A timed-out job keeps running
/// (blocking work cannot be aborted), so its permit is held until it ends.
const BLOCKING_JOBS: usize = 4;
/// A maintenance save whose database write hangs gives up (503) instead of
/// holding up the next save.
const SAVE_TIMEOUT: Duration = Duration::from_secs(5);

/// Maintenance mode, shared by the admin API and the SMTP listeners.
/// `Some(message)` is on (the message may be empty).
#[derive(Debug, Default)]
pub struct Maintenance {
    current: RwLock<Option<String>>,
    /// The stored state is not known yet (startup): SMTP answers 421 too.
    loading: AtomicBool,
    /// Orders "write the database, then publish" across admin saves and
    /// loads, so memory never ends up older than the database.
    writes: tokio::sync::Mutex<()>,
    /// Saves so far: a load that read before a save does not publish.
    saves: AtomicU64,
}

impl Maintenance {
    /// State for startup: unknown until [`load`] has read the database.
    pub fn loading() -> Self {
        Self {
            loading: AtomicBool::new(true),
            ..Self::default()
        }
    }

    pub fn get(&self) -> Option<String> {
        self.current
            .read()
            .map(|value| value.clone())
            .unwrap_or_default()
    }

    pub fn set(&self, message: Option<String>) {
        if let Ok(mut value) = self.current.write() {
            *value = message;
        }
        self.loading.store(false, Ordering::SeqCst);
    }

    /// The SMTP reply line while maintenance is on. The admin's message goes
    /// into the reply only when it is printable ASCII.
    pub fn smtp_reply(&self) -> Option<String> {
        if self.loading.load(Ordering::SeqCst) {
            return Some(format!("421 4.3.2 {STARTING_SMTP_TEXT}\r\n"));
        }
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
    // The read (bounded retries) runs without the lock; saves stay possible.
    let seen = maintenance.saves.load(Ordering::SeqCst);
    let stored = crate::admin_settings::startup_setting_result(pool, KEY).await;
    publish_load(maintenance, seen, stored).await;
}

/// Publish a loaded state unless a save happened since the read began.
async fn publish_load(maintenance: &Maintenance, seen: u64, stored: Result<Option<Value>, ()>) {
    let _writes = maintenance.writes.lock().await;
    if maintenance.saves.load(Ordering::SeqCst) == seen {
        apply(maintenance, stored);
    }
}

/// A database that stays unreadable keeps a known state; at startup it falls
/// back to off, so a database outage never stops inbound mail for good.
fn apply(maintenance: &Maintenance, stored: Result<Option<Value>, ()>) {
    match stored {
        Ok(value) => maintenance.set(
            value
                .and_then(|value| serde_json::from_value::<MaintenanceSettings>(value).ok())
                .filter(MaintenanceSettings::is_valid)
                .and_then(MaintenanceSettings::state),
        ),
        Err(()) if maintenance.loading.load(Ordering::SeqCst) => {
            eprintln!(
                "rmail: MAINTENANCE MODE UNKNOWN: the stored state could not be read; SMTP accepts mail (maintenance off) until it is saved again"
            );
            maintenance.set(None);
        }
        Err(()) => {}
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
    /// Last blocklist check of the server IPs, for its tile.
    pub dnsbl: Option<Arc<crate::dnsbl_monitor::DnsblMonitor>>,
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
    pub(crate) blocking: Arc<tokio::sync::Semaphore>,
}

impl OpsState {
    pub(crate) fn blocking_slots() -> Arc<tokio::sync::Semaphore> {
        Arc::new(tokio::sync::Semaphore::new(BLOCKING_JOBS))
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/overview", get(overview))
            .route("/api/v1/admin/certificate", get(certificate))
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

/// File system work off the async threads (a slow disk must not stall them),
/// at most [`BLOCKING_JOBS`] at once: with none free the tile is unavailable.
async fn blocking(
    slots: &Arc<tokio::sync::Semaphore>,
    work: impl FnOnce() -> Option<Value> + Send + 'static,
) -> Option<Value> {
    let permit = slots.clone().try_acquire_owned().ok()?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .ok()
    .flatten()
}

async fn overview(State(state): State<Arc<OpsState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let now = crate::util::unix_now();
    let queue = {
        let (spool, policy) = (state.spool.clone(), state.policy);
        tile(blocking(&state.blocking, move || {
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
        tile(blocking(&state.blocking, move || match store {
            Some(store) => Some(json!({ "messages": store.list(None).ok()?.len() })),
            None => Some(json!({ "configured": false })),
        }))
    };
    let certificate = {
        let file = state.parts.certificate_file.clone();
        tile(blocking(&state.blocking, move || match file {
            Some(file) => Some(crate::rmail_http::certificate_report(Some(&file)))
                .filter(|report| !report.is_null()),
            None => Some(json!({ "configured": false })),
        }))
    };
    let disk = {
        let root = state.parts.data_root.clone();
        tile(blocking(&state.blocking, move || {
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
            // Read after the tiles above have finished, not before.
            let (success, failure) = logins.outcomes_last_day(crate::util::unix_now());
            json!({ "success": success, "failure": failure })
        }
        None => json!({ "error": "unavailable" }),
    };
    let connections = match &state.connections {
        Some(registry) => json!({ "open": registry.len() }),
        None => json!({ "error": "unavailable" }),
    };
    let dnsbl = match &state.parts.dnsbl {
        Some(monitor) => monitor
            .report()
            .map(|report| report.summary())
            .unwrap_or_else(|| json!({ "pending": true })),
        None => json!({ "configured": false }),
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
        "dnsbl": dnsbl,
    }))
    .into_response()
}

/// The certificate the listeners use, ACME-managed or not.
async fn certificate(State(state): State<Arc<OpsState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let Some(file) = state.parts.certificate_file.clone() else {
        return Json(json!({ "configured": false })).into_response();
    };
    let report = tile(blocking(&state.blocking, move || {
        let mut report = crate::rmail_http::certificate_report(Some(&file));
        if let Some(fields) = report.as_object_mut() {
            fields.insert(
                "issuer".into(),
                json!(rmail_tls::certificate_issuer(&file).ok()),
            );
            fields.insert(
                "names".into(),
                json!(rmail_tls::certificate_dns_names(&file).unwrap_or_default()),
            );
        }
        Some(report)
    }))
    .await;
    if report.is_null() || report["error"].is_string() {
        return reply(
            StatusCode::SERVICE_UNAVAILABLE,
            "the certificate file cannot be read",
        );
    }
    Json(report).into_response()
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
    {
        // Write and publish under the lock; the audit below runs after it.
        let maintenance = &state.parts.maintenance;
        let _writes = maintenance.writes.lock().await;
        if let Some(pool) = &state.pool {
            let saved = tokio::time::timeout(
                SAVE_TIMEOUT,
                sqlx::query(
                    "INSERT INTO rmail.server_settings(key, value) VALUES($1, $2)
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value,
                revision = rmail.server_settings.revision + 1, updated_at = CURRENT_TIMESTAMP",
                )
                .bind(KEY)
                .bind(&stored)
                .execute(pool),
            )
            .await;
            if !matches!(saved, Ok(Ok(_))) {
                return reply(StatusCode::SERVICE_UNAVAILABLE, "settings unavailable");
            }
        }
        maintenance.saves.fetch_add(1, Ordering::SeqCst);
        maintenance.set(request.state());
    }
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
    fn smtp_is_deferred_until_the_stored_state_is_known() {
        let maintenance = Maintenance::loading();
        assert_eq!(
            maintenance.smtp_reply().unwrap(),
            format!("421 4.3.2 {STARTING_SMTP_TEXT}\r\n")
        );
        apply(
            &maintenance,
            Ok(Some(json!({ "enabled": true, "message": "Upgrade" }))),
        );
        assert_eq!(maintenance.smtp_reply().unwrap(), "421 4.3.2 Upgrade\r\n");
        // A later failed read (settings reload) keeps the known state.
        apply(&maintenance, Err(()));
        assert_eq!(maintenance.get().as_deref(), Some("Upgrade"));
        apply(&maintenance, Ok(None));
        assert_eq!(maintenance.smtp_reply(), None);

        // Unreadable at startup: off with a loud log, never a lasting outage.
        let unknown = Maintenance::loading();
        apply(&unknown, Err(()));
        assert_eq!(unknown.smtp_reply(), None);
        // Something invalid stored: off.
        let invalid = Maintenance::loading();
        apply(
            &invalid,
            Ok(Some(json!({ "enabled": true, "message": "a\nb" }))),
        );
        assert_eq!(invalid.smtp_reply(), None);
    }

    #[tokio::test]
    async fn timed_out_blocking_jobs_keep_their_slot_until_they_end() {
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let stuck = tokio::time::timeout(
            Duration::from_millis(50),
            blocking(&slots, move || {
                let _ = wait.recv();
                Some(json!(1))
            }),
        )
        .await;
        assert!(stuck.is_err());
        // The timed-out job still runs, so no second job is spawned.
        assert_eq!(slots.available_permits(), 0);
        assert_eq!(blocking(&slots, || Some(json!(2))).await, None);
        release.send(()).unwrap();
        while slots.available_permits() == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(blocking(&slots, || Some(json!(3))).await, Some(json!(3)));
    }

    #[tokio::test]
    async fn a_load_read_before_a_save_does_not_overwrite_it() {
        let maintenance = Maintenance::loading();
        let seen = maintenance.saves.load(Ordering::SeqCst);
        // A save lands while the load is still reading the old value.
        maintenance.saves.fetch_add(1, Ordering::SeqCst);
        maintenance.set(Some("saved".into()));
        publish_load(&maintenance, seen, Ok(None)).await;
        assert_eq!(maintenance.get().as_deref(), Some("saved"));
        // Without a save in between, the load publishes.
        let seen = maintenance.saves.load(Ordering::SeqCst);
        publish_load(&maintenance, seen, Ok(None)).await;
        assert_eq!(maintenance.get(), None);
    }

    #[tokio::test]
    async fn concurrent_saves_publish_in_database_order() {
        // The lock covers write + publish: while one save holds it, another
        // cannot publish in between.
        let maintenance = Arc::new(Maintenance::default());
        let guard = maintenance.writes.lock().await;
        let other = maintenance.clone();
        let waiting = tokio::spawn(async move {
            let _writes = other.writes.lock().await;
            other.set(Some("second".into()));
        });
        tokio::task::yield_now().await;
        maintenance.set(Some("first".into()));
        assert_eq!(maintenance.get().as_deref(), Some("first"));
        drop(guard);
        waiting.await.unwrap();
        assert_eq!(maintenance.get().as_deref(), Some("second"));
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
