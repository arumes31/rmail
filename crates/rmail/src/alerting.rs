//! Alerting: a background check every minute of the queue backlog, free disk
//! space, TLS certificate expiry and the rspamd / ClamAV sidecars, with
//! notices by webhook and mail.
//!
//! ```text
//! GET  /api/v1/admin/alerts        {"settings":{..,"webhook":"host"|null},"active":[{"rule","message"}]}
//! PUT  /api/v1/admin/alerts        settings; "webhook_url" absent keeps the stored URL, "" removes it
//! POST /api/v1/admin/alerts/test   send a test alert through the saved channels
//! ```
//!
//! One notice when a condition starts and one when it clears; a condition
//! that starts again within the cooldown is not announced again until the
//! cooldown is over. A check that fails (unknown) neither fires nor clears.
//! Settings live in `rmail.server_settings` (key `alerting`); the webhook URL
//! may carry a token, so it is sealed ([`crate::secret_box`]) and never shown
//! again, only its host. The webhook is a POST of JSON over HTTPS to a public
//! address (the migration SSRF guard); redirects are not followed. Mail goes
//! through the queue spool with a null sender, like the quota notices.
//! The classifier / LLM sidecar has no health probe, so it is not checked.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::admin_auth::AdminAuthorizer;
use crate::alias_forward::AliasForwarder;
use crate::queue_spool::{QueuePolicy, QueueSpool};

const SETTINGS_KEY: &str = "alerting";
const SECRET_CONTEXT: &str = "alert-webhook";
const INTERVAL: Duration = Duration::from_secs(60);
const WEBHOOK_TIMEOUT: Duration = Duration::from_secs(10);
const SAVE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_EMAILS: usize = 10;
const MAX_URL: usize = 2000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub enabled: bool,
    /// Active queue jobs above this alert; 0 is off.
    pub queue_max_jobs: u64,
    /// Oldest active job older than this alerts; 0 is off.
    pub queue_max_age_minutes: u64,
    /// Free space on the data volume below this share alerts; 0 is off.
    pub disk_min_free_percent: u8,
    /// Certificate expiring in fewer days alerts; 0 is off.
    pub cert_min_days: u32,
    /// rspamd or ClamAV configured but not answering alerts.
    pub sidecars: bool,
    pub cooldown_minutes: u64,
    pub emails: Vec<String>,
    /// Sealed webhook URL; empty is none. Never sent to the browser.
    pub webhook: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: false,
            queue_max_jobs: 1_000,
            queue_max_age_minutes: 60,
            disk_min_free_percent: 10,
            cert_min_days: 14,
            sidecars: true,
            cooldown_minutes: 60,
            emails: Vec::new(),
            webhook: String::new(),
        }
    }
}

impl Settings {
    fn validate(&self) -> Result<(), &'static str> {
        if self.queue_max_jobs > 1_000_000
            || self.queue_max_age_minutes > 30 * 24 * 60
            || self.disk_min_free_percent > 50
            || self.cert_min_days > 90
            || !(1..=7 * 24 * 60).contains(&self.cooldown_minutes)
        {
            return Err("a limit is out of range");
        }
        if self.emails.len() > MAX_EMAILS || !self.emails.iter().all(|a| valid_address(a)) {
            return Err("the alert addresses must be up to 10 valid mail addresses");
        }
        Ok(())
    }

    fn public(&self) -> Value {
        let webhook = (!self.webhook.is_empty())
            .then(|| crate::secret_box::open(SECRET_CONTEXT, &self.webhook).ok())
            .flatten()
            .and_then(|url| webhook_url(&url).ok())
            .and_then(|url| url.host_str().map(str::to_owned));
        json!({
            "enabled": self.enabled,
            "queue_max_jobs": self.queue_max_jobs,
            "queue_max_age_minutes": self.queue_max_age_minutes,
            "disk_min_free_percent": self.disk_min_free_percent,
            "cert_min_days": self.cert_min_days,
            "sidecars": self.sidecars,
            "cooldown_minutes": self.cooldown_minutes,
            "emails": self.emails,
            "webhook": webhook,
        })
    }
}

/// `local@domain` with an ASCII domain; nothing that could break a header.
fn valid_address(address: &str) -> bool {
    address.len() <= 254
        && address.rsplit_once('@').is_some_and(|(local, domain)| {
            !local.is_empty()
                && local
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && !b"<>()[]\\,;:\"@".contains(&b))
                && crate::admin_scope::valid_domain(domain)
        })
}

/// An `https` URL with a host and no user info.
fn webhook_url(value: &str) -> Result<url::Url, &'static str> {
    let url = url::Url::parse(value.trim()).map_err(|_| "the webhook URL is not valid")?;
    if value.len() > MAX_URL
        || url.scheme() != "https"
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err("the webhook URL must be an https:// address");
    }
    Ok(url)
}

/// One rule's result in a pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Check {
    Breach(String),
    Clear,
    /// The check could not run: keep the previous state.
    Unknown,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct RuleState {
    /// A start notice went out and no clear notice yet.
    notified: bool,
    last_fired: Option<u64>,
    /// Breaching now (for the admin page).
    active: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Alert {
    pub rule: String,
    pub state: &'static str,
    pub message: String,
}

/// Apply one pass: the notices due. Rules missing from `checks` (turned off)
/// are forgotten without a notice.
fn step(
    states: &mut BTreeMap<String, RuleState>,
    checks: &[(String, Check)],
    now: u64,
    cooldown: u64,
) -> Vec<Alert> {
    states.retain(|rule, _| checks.iter().any(|(id, _)| id == rule));
    let mut alerts = Vec::new();
    for (rule, check) in checks {
        let state = states.entry(rule.clone()).or_default();
        match check {
            Check::Breach(message) => {
                state.active = Some(message.clone());
                let cooled = state
                    .last_fired
                    .is_none_or(|at| now.saturating_sub(at) >= cooldown);
                if !state.notified && cooled {
                    state.notified = true;
                    state.last_fired = Some(now);
                    alerts.push(Alert {
                        rule: rule.clone(),
                        state: "firing",
                        message: message.clone(),
                    });
                }
            }
            Check::Clear => {
                state.active = None;
                if state.notified {
                    state.notified = false;
                    alerts.push(Alert {
                        rule: rule.clone(),
                        state: "resolved",
                        message: format!("{rule} is back to normal"),
                    });
                }
            }
            Check::Unknown => {}
        }
    }
    alerts
}

/// What the checks read; each `None` is a source that is not configured.
pub struct AlertSources {
    pub spool: QueueSpool,
    pub policy: QueuePolicy,
    pub data_root: Option<PathBuf>,
    pub certificate_file: Option<PathBuf>,
    pub filter: Option<crate::mx::ContentFilter>,
}

pub struct AlertState {
    sources: AlertSources,
    settings: Mutex<Settings>,
    rules: Mutex<BTreeMap<String, RuleState>>,
    /// Queue for alert mail (picked up on the next queue poll).
    mailer: Option<Arc<dyn AliasForwarder + Send + Sync>>,
    hostname: String,
    pool: Option<PgPool>,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    /// A save happened: the startup load must not overwrite it.
    saved: AtomicBool,
}

fn reply(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

fn breach_if(rule: &str, on: bool, observed: Option<(bool, String)>) -> Option<(String, Check)> {
    on.then(|| {
        let check = match observed {
            Some((true, message)) => Check::Breach(message),
            Some((false, _)) => Check::Clear,
            None => Check::Unknown,
        };
        (rule.to_owned(), check)
    })
}

impl AlertState {
    pub fn new(
        sources: AlertSources,
        mailer: Option<Arc<dyn AliasForwarder + Send + Sync>>,
        hostname: String,
        pool: Option<PgPool>,
        authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    ) -> Self {
        Self {
            sources,
            settings: Mutex::new(Settings::default()),
            rules: Mutex::new(BTreeMap::new()),
            mailer,
            hostname,
            pool,
            authorizer,
            saved: AtomicBool::new(false),
        }
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/alerts", get(show).put(save))
            .route("/api/v1/admin/alerts/test", post(test))
            .layer(axum::extract::DefaultBodyLimit::max(16 * 1024))
            .with_state(self)
    }

    fn current(&self) -> Settings {
        self.settings
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Load the stored settings, then check every minute until `stop`.
    pub async fn run(
        self: Arc<Self>,
        mut stop: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), &'static str> {
        let load = async {
            if let Some(pool) = &self.pool
                && let Some(stored) = crate::admin_settings::startup_setting(pool, SETTINGS_KEY)
                    .await
                    .and_then(|value| serde_json::from_value::<Settings>(value).ok())
                    .filter(|settings| settings.validate().is_ok())
                && !self.saved.load(Ordering::SeqCst)
            {
                *self.settings.lock().unwrap_or_else(|p| p.into_inner()) = stored;
            }
        };
        // The load retries a database that is down; shutdown must not wait for it.
        tokio::select! {
            () = load => {}
            _ = stop.changed() => return Ok(()),
        }
        // shortcut: rule state is process memory, so a restart announces a
        // condition that is still breached once more; persist it if that annoys.
        loop {
            // A slow check (a hanging sidecar) must not hold up shutdown either.
            tokio::select! {
                () = self.pass() => {}
                _ = stop.changed() => return Ok(()),
            }
            tokio::select! {
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        return Ok(());
                    }
                }
                _ = tokio::time::sleep(INTERVAL) => {}
            }
        }
    }

    async fn pass(&self) {
        let settings = self.current();
        if !settings.enabled {
            self.rules.lock().unwrap_or_else(|p| p.into_inner()).clear();
            return;
        }
        let checks = self.checks(&settings).await;
        let alerts = {
            let mut rules = self.rules.lock().unwrap_or_else(|p| p.into_inner());
            step(
                &mut rules,
                &checks,
                crate::util::unix_now(),
                settings.cooldown_minutes.saturating_mul(60),
            )
        };
        if !alerts.is_empty() {
            for (channel, result) in self.deliver(&settings, &alerts).await {
                if let Err(error) = result {
                    eprintln!("alert via {channel} failed: {error}");
                }
            }
        }
    }

    async fn checks(&self, settings: &Settings) -> Vec<(String, Check)> {
        let sources = &self.sources;
        let queue = {
            let (spool, policy) = (sources.spool.clone(), sources.policy);
            tokio::task::spawn_blocking(move || {
                crate::monitoring_snapshot::queue_section(
                    &spool,
                    policy,
                    crate::util::unix_now(),
                    crate::monitoring_snapshot::SnapshotLimits::default(),
                )
                .ok()
            })
            .await
            .ok()
            .flatten()
        };
        let mut checks = Vec::new();
        let jobs = settings.queue_max_jobs;
        checks.extend(breach_if(
            "queue_jobs",
            jobs > 0,
            queue.as_ref().map(|q| {
                (
                    q.active as u64 > jobs,
                    format!("{} messages wait in the queue (limit {jobs})", q.active),
                )
            }),
        ));
        let minutes = settings.queue_max_age_minutes;
        checks.extend(breach_if(
            "queue_age",
            minutes > 0,
            queue.as_ref().map(|q| {
                let age = q.oldest_age_seconds.unwrap_or(0) / 60;
                (
                    age > minutes,
                    format!("the oldest queued message waits {age} minutes (limit {minutes})"),
                )
            }),
        ));
        let percent = settings.disk_min_free_percent;
        if let Some(root) = sources.data_root.clone() {
            let report =
                tokio::task::spawn_blocking(move || crate::rmail_http::storage_report(&root))
                    .await
                    .unwrap_or(Value::Null);
            let free = match (
                report["free_bytes"].as_u64(),
                report["total_bytes"].as_u64(),
            ) {
                (Some(free), Some(total)) if total > 0 => Some(free * 100 / total),
                _ => None,
            };
            checks.extend(breach_if(
                "disk",
                percent > 0,
                free.map(|free| {
                    (
                        free < u64::from(percent),
                        format!("the data volume has {free} % free space (limit {percent} %)"),
                    )
                }),
            ));
        }
        let days = settings.cert_min_days;
        if let Some(file) = sources.certificate_file.clone() {
            let report = tokio::task::spawn_blocking(move || {
                crate::rmail_http::certificate_report(Some(&file))
            })
            .await
            .unwrap_or(Value::Null);
            checks.extend(breach_if(
                "certificate",
                days > 0,
                report["expires_in_seconds"].as_i64().map(|left| {
                    let left_days = left.div_euclid(86_400);
                    (
                        left < i64::from(days) * 86_400,
                        format!("the TLS certificate expires in {left_days} days"),
                    )
                }),
            ));
        }
        if let Some(filter) = &sources.filter {
            let status = filter.status().await;
            for name in ["rspamd", "clamav"] {
                let scanner = &status[name];
                if scanner["configured"] == true {
                    checks.extend(breach_if(
                        &format!("sidecar_{name}"),
                        settings.sidecars,
                        scanner["reachable"]
                            .as_bool()
                            .map(|up| (!up, format!("{name} does not answer"))),
                    ));
                }
            }
        }
        checks
    }

    /// Send `alerts` to every configured channel; one result per channel.
    async fn deliver(
        &self,
        settings: &Settings,
        alerts: &[Alert],
    ) -> Vec<(String, Result<(), String>)> {
        let mut results = Vec::new();
        let now = crate::util::unix_now();
        if !settings.webhook.is_empty() {
            let body = json!({
                "host": self.hostname,
                "at": now,
                "alerts": alerts.iter().map(|a| json!({
                    "rule": a.rule, "state": a.state, "message": a.message,
                })).collect::<Vec<_>>(),
            });
            let result = match crate::secret_box::open(SECRET_CONTEXT, &settings.webhook) {
                Ok(url) => post_json(&url, body.to_string().as_bytes()).await,
                Err(_) => Err("the stored webhook URL cannot be decrypted".to_owned()),
            };
            results.push(("webhook".to_owned(), result));
        }
        if !settings.emails.is_empty() {
            let subject = format!("[rmail] {} alert(s) on {}", alerts.len(), self.hostname);
            let mut body = String::new();
            for alert in alerts {
                body.push_str(&format!(
                    "{}: {} ({})\r\n",
                    alert.state, alert.message, alert.rule
                ));
            }
            body.push_str("\r\nSent by the alerting of the rmail admin center.\r\n");
            for address in &settings.emails {
                let message =
                    crate::submit::notice_message(&self.hostname, address, &subject, &body, now);
                let result = match &self.mailer {
                    // Null sender: an alert never bounces back into a loop.
                    Some(queue) => queue
                        .publish(None, std::slice::from_ref(address), &message)
                        .map_err(|_| "the alert mail could not be queued".to_owned()),
                    None => Err("no mail queue".to_owned()),
                };
                results.push((format!("mail {address}"), result));
            }
        }
        results
    }
}

/// POST `body` as JSON to `url` over HTTPS, to a public address only (the
/// address is resolved and vetted once, then connected to directly). Only the
/// status line is read; any non-2xx answer, redirects included, is an error.
async fn post_json(url: &str, body: &[u8]) -> Result<(), String> {
    let url = webhook_url(url).map_err(str::to_owned)?;
    let host = match url.host() {
        Some(url::Host::Domain(name)) => name.to_owned(),
        Some(url::Host::Ipv4(ip)) => ip.to_string(),
        Some(url::Host::Ipv6(ip)) => ip.to_string(),
        None => return Err("the webhook URL has no host".into()),
    };
    let port = url.port_or_known_default().unwrap_or(443);
    let exchange = async {
        let addresses = crate::imap_migration::vetted_addresses(&host, port, false).await?;
        let tcp = tokio::net::TcpStream::connect(addresses.as_slice())
            .await
            .map_err(|_| "cannot connect to the webhook".to_owned())?;
        let config = crate::outbound_smtp::SmtpClient::webpki_tls()
            .map_err(|_| "TLS setup failed".to_owned())?;
        let name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|_| "the webhook host is not a valid TLS name".to_owned())?;
        let mut tls = tokio_rustls::TlsConnector::from(config)
            .connect(name, tcp)
            .await
            .map_err(|_| "the webhook TLS handshake failed".to_owned())?;
        let target = &url[url::Position::BeforePath..url::Position::AfterQuery];
        let authority = &url[url::Position::BeforeHost..url::Position::AfterPort];
        let head = format!(
            "POST {target} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: rmail-alerts\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        tls.write_all(head.as_bytes())
            .await
            .and(tls.write_all(body).await)
            .and(tls.flush().await)
            .map_err(|_| "the webhook request could not be sent".to_owned())?;
        let mut status = [0u8; 12];
        tls.read_exact(&mut status)
            .await
            .map_err(|_| "the webhook sent no answer".to_owned())?;
        Ok::<_, String>(status)
    };
    let status = tokio::time::timeout(WEBHOOK_TIMEOUT, exchange)
        .await
        .map_err(|_| "the webhook timed out".to_owned())??;
    // "HTTP/1.1 204"
    match std::str::from_utf8(&status[9..12]).ok() {
        Some(code) if status.starts_with(b"HTTP/1.") && code.starts_with('2') => Ok(()),
        Some(code) if status.starts_with(b"HTTP/1.") => Err(format!("the webhook answered {code}")),
        _ => Err("the webhook answer is not HTTP".into()),
    }
}

async fn show(State(state): State<Arc<AlertState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let active: Vec<Value> = state
        .rules
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .iter()
        .filter_map(|(rule, s)| {
            s.active
                .as_ref()
                .map(|message| json!({ "rule": rule, "message": message }))
        })
        .collect();
    Json(json!({ "settings": state.current().public(), "active": active })).into_response()
}

#[derive(Deserialize)]
struct Update {
    #[serde(flatten)]
    settings: Settings,
    /// Absent keeps the stored URL, "" removes it.
    webhook_url: Option<String>,
}

async fn save(
    State(state): State<Arc<AlertState>>,
    headers: HeaderMap,
    body: Result<Json<Update>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let Ok(Json(Update {
        mut settings,
        webhook_url: new_url,
    })) = body
    else {
        return reply(StatusCode::BAD_REQUEST, "invalid alert settings");
    };
    settings.emails = settings
        .emails
        .iter()
        .map(|a| a.trim().to_ascii_lowercase())
        .filter(|a| !a.is_empty())
        .collect();
    if let Err(message) = settings.validate() {
        return reply(StatusCode::BAD_REQUEST, message);
    }
    // The browser never sees the sealed value, so it cannot send it back.
    settings.webhook = match new_url.as_deref().map(str::trim) {
        None => state.current().webhook,
        Some("") => String::new(),
        Some(value) => {
            if let Err(message) = webhook_url(value) {
                return reply(StatusCode::BAD_REQUEST, message);
            }
            match crate::secret_box::seal(SECRET_CONTEXT, value) {
                Ok(sealed) => sealed,
                Err(_) => return reply(StatusCode::SERVICE_UNAVAILABLE, "secret key unavailable"),
            }
        }
    };
    if let Some(pool) = &state.pool {
        let saved = tokio::time::timeout(
            SAVE_TIMEOUT,
            sqlx::query(
                "INSERT INTO rmail.server_settings(key, value) VALUES($1, $2)
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value,
                revision = rmail.server_settings.revision + 1, updated_at = CURRENT_TIMESTAMP",
            )
            .bind(SETTINGS_KEY)
            .bind(json!(settings))
            .execute(pool),
        )
        .await;
        if !matches!(saved, Ok(Ok(_))) {
            return reply(StatusCode::SERVICE_UNAVAILABLE, "settings unavailable");
        }
    }
    state.saved.store(true, Ordering::SeqCst);
    let public = settings.public();
    *state.settings.lock().unwrap_or_else(|p| p.into_inner()) = settings;
    // The public form: the webhook's host only, never its token.
    crate::admin_audit::record_global(
        &headers,
        None,
        "alerts.settings",
        SETTINGS_KEY,
        public.clone(),
    )
    .await;
    Json(json!({ "settings": public })).into_response()
}

async fn test(State(state): State<Arc<AlertState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let settings = state.current();
    let alert = Alert {
        rule: "test".into(),
        state: "test",
        message: "test alert from the rmail admin center".into(),
    };
    let results = state.deliver(&settings, std::slice::from_ref(&alert)).await;
    if results.is_empty() {
        return reply(
            StatusCode::BAD_REQUEST,
            "no webhook or alert address is saved",
        );
    }
    let results: Vec<Value> = results
        .into_iter()
        .map(|(channel, result)| {
            json!({ "channel": channel, "ok": result.is_ok(), "error": result.err() })
        })
        .collect();
    crate::admin_audit::record_global(
        &headers,
        None,
        "alerts.test",
        SETTINGS_KEY,
        json!({ "results": results }),
    )
    .await;
    Json(json!({ "results": results })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checks(list: &[(&str, Check)]) -> Vec<(String, Check)> {
        list.iter()
            .map(|(id, check)| ((*id).to_owned(), check.clone()))
            .collect()
    }

    #[test]
    fn alerts_fire_once_clear_once_and_respect_the_cooldown() {
        let mut states = BTreeMap::new();
        let breach = || checks(&[("disk", Check::Breach("low".into()))]);
        let clear = || checks(&[("disk", Check::Clear)]);
        let unknown = || checks(&[("disk", Check::Unknown)]);
        let fired = step(&mut states, &breach(), 1_000, 600);
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].state, "firing");
        assert!(
            step(&mut states, &breach(), 1_060, 600).is_empty(),
            "no repeat"
        );
        assert!(
            step(&mut states, &unknown(), 1_120, 600).is_empty(),
            "unknown keeps state"
        );
        let resolved = step(&mut states, &clear(), 1_180, 600);
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].state, "resolved");
        assert!(step(&mut states, &clear(), 1_240, 600).is_empty());
        // Starts again inside the cooldown: silent, then announced once it is over.
        assert!(step(&mut states, &breach(), 1_300, 600).is_empty());
        assert!(
            step(&mut states, &clear(), 1_360, 600).is_empty(),
            "no clear without a start"
        );
        assert!(step(&mut states, &breach(), 1_500, 600).is_empty());
        assert_eq!(step(&mut states, &breach(), 1_600, 600).len(), 1);
        // A rule turned off is forgotten without a notice.
        assert!(step(&mut states, &[], 1_700, 600).is_empty());
        assert!(states.is_empty());
    }

    #[test]
    fn settings_reject_bad_addresses_urls_and_limits() {
        assert!(Settings::default().validate().is_ok());
        for address in ["a@example.test", "first.last+tag@mail.example.org"] {
            assert!(valid_address(address), "{address}");
        }
        for address in [
            "",
            "a",
            "@example.test",
            "a@b",
            "a b@example.test",
            "a@example.test\r\nBcc: x@y.test",
            "<a@example.test>",
        ] {
            assert!(!valid_address(address), "{address}");
        }
        let too_many = Settings {
            emails: vec!["a@example.test".into(); MAX_EMAILS + 1],
            ..Settings::default()
        };
        assert!(too_many.validate().is_err());
        let no_cooldown = Settings {
            cooldown_minutes: 0,
            ..Settings::default()
        };
        assert!(no_cooldown.validate().is_err());
        assert!(webhook_url("https://hooks.example.test/x?token=1").is_ok());
        for url in [
            "http://hooks.example.test/x",
            "https://user:pw@hooks.example.test/",
            "ftp://x.test",
            "not a url",
        ] {
            assert!(webhook_url(url).is_err(), "{url}");
        }
    }

    #[tokio::test]
    async fn webhooks_to_private_addresses_are_refused() {
        for url in [
            "https://127.0.0.1/hook",
            "https://[::1]/hook",
            "https://10.0.0.5:8443/hook",
        ] {
            let error = post_json(url, b"{}").await.unwrap_err();
            assert!(error.contains("private"), "{url}: {error}");
        }
    }

    fn state(directory: &std::path::Path) -> Arc<AlertState> {
        use crate::admin_auth::StaticToken;
        Arc::new(AlertState::new(
            AlertSources {
                spool: QueueSpool::create(directory.join("queue")).unwrap(),
                policy: QueuePolicy::default(),
                data_root: Some(directory.to_owned()),
                certificate_file: None,
                filter: None,
            },
            None,
            "mail.example.test".into(),
            None,
            Arc::new(StaticToken::new("rmail-admin-token-0123456789").unwrap()),
        ))
    }

    async fn call(
        router: &Router,
        method: &str,
        uri: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        use axum::body::Body;
        use axum::http::{Request, header};
        use tower::ServiceExt;
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let request = match body {
            Some(body) => builder
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string())),
            None => builder.body(Body::empty()),
        }
        .unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    #[tokio::test]
    async fn routes_need_the_token_and_never_show_the_webhook_url() {
        let directory = tempfile::tempdir().unwrap();
        let state = state(directory.path());
        let router = state.clone().router();
        let token = Some("rmail-admin-token-0123456789");
        for (method, uri) in [
            ("GET", "/api/v1/admin/alerts"),
            ("PUT", "/api/v1/admin/alerts"),
            ("POST", "/api/v1/admin/alerts/test"),
        ] {
            let (status, _) = call(&router, method, uri, None, Some(json!({}))).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri}");
        }
        let (status, value) = call(&router, "GET", "/api/v1/admin/alerts", token, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["settings"]["enabled"], false);
        assert!(value["settings"]["webhook"].is_null());

        // Nothing saved yet: the test has no channel.
        let (status, _) = call(&router, "POST", "/api/v1/admin/alerts/test", token, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let body = json!({
            "enabled": true, "disk_min_free_percent": 20, "cooldown_minutes": 30,
            "emails": [" Ops@Example.TEST "],
            "webhook_url": "https://hooks.example.test/secret-token",
        });
        let (status, value) = call(&router, "PUT", "/api/v1/admin/alerts", token, Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["settings"]["webhook"], "hooks.example.test");
        assert_eq!(value["settings"]["emails"][0], "ops@example.test");
        assert!(!value.to_string().contains("secret-token"));

        // Absent webhook_url keeps it; a bad one is refused and changes nothing.
        let (status, value) = call(
            &router,
            "PUT",
            "/api/v1/admin/alerts",
            token,
            Some(json!({"enabled": true})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["settings"]["webhook"], "hooks.example.test");
        let bad = json!({"enabled": true, "webhook_url": "http://hooks.example.test/"});
        let (status, _) = call(&router, "PUT", "/api/v1/admin/alerts", token, Some(bad)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = call(
            &router,
            "PUT",
            "/api/v1/admin/alerts",
            token,
            Some(json!({"cooldown_minutes": 0})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(state.current().enabled);

        // A test goes to the saved channels; without a queue the mail fails.
        let (status, _) = call(
            &router,
            "PUT",
            "/api/v1/admin/alerts",
            token,
            Some(json!({"enabled": true, "emails": ["ops@example.test"], "webhook_url": ""})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, value) = call(&router, "POST", "/api/v1/admin/alerts/test", token, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["results"][0]["channel"], "mail ops@example.test");
        assert_eq!(value["results"][0]["ok"], false);
    }

    #[tokio::test]
    async fn a_pass_reports_the_breached_rules() {
        let directory = tempfile::tempdir().unwrap();
        let state = state(directory.path());
        // No certificate or filter configured: only the queue and disk rules run.
        let settings = Settings {
            enabled: true,
            disk_min_free_percent: 50,
            queue_max_jobs: 1,
            ..Settings::default()
        };
        let checks = state.checks(&settings).await;
        let rules: Vec<&str> = checks.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(rules, ["queue_jobs", "queue_age", "disk"]);
        assert_eq!(checks[0].1, Check::Clear, "an empty queue");
    }
}
