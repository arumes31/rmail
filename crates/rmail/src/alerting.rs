//! Alerting: a background check every minute of the queue backlog, free disk
//! space, TLS certificate expiry and the rspamd / ClamAV sidecars, with
//! notices by webhook and mail.
//!
//! ```text
//! GET  /api/v1/admin/alerts        {"settings":{..,"webhook":"host"|null},"active":[{"rule","message"}],
//!                                   "health":{"status":"ok"|"degraded","reasons":[..]},
//!                                   "delivery":{"reaching","failing","recipients":[..]}}
//! PUT  /api/v1/admin/alerts        settings; "webhook_url" absent keeps the stored URL, "" removes it
//! POST /api/v1/admin/alerts/test   send a test alert through the saved channels
//! ```
//!
//! One notice when a condition starts and one when it clears; a condition
//! that starts again within the cooldown is not announced again until the
//! cooldown is over. A check that fails (unknown) neither fires nor clears.
//! A sidecar must stay silent for `SIDECAR_GRACE` before it is announced, so
//! a restart (nightly patching) sends nothing.
//! Settings live in `rmail.server_settings` (key `alerting`); the webhook URL
//! may carry a token, so it is sealed ([`crate::secret_box`]) and never shown
//! again, only its host. The webhook is a POST of JSON over HTTPS to a public
//! address (the migration SSRF guard); redirects are not followed. Mail goes
//! through the queue spool with a null sender, like the quota notices.
//! The classifier / LLM sidecar has no health probe, so it is not checked.
//!
//! Operator notices run whatever the settings say: certificate expiry mail
//! (from 7 days before expiry, once a day, also while expired, and one when
//! a renewed certificate is in place) and the critical rules (overdue file
//! backup, data volume below `MIN_FREE_BYTES`), each to every admin notice
//! address ([`crate::ops_health::notice_recipients`]). Their state is kept in
//! `<data>/alert-state.json`, so a restart does not send them again.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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

use crate::admin_audit::{Client, client_ip, reply};
use crate::admin_auth::AdminAuthorizer;
use crate::alias_forward::AliasForwarder;
use crate::queue_spool::{QueuePolicy, QueueSpool};

pub(crate) const SETTINGS_KEY: &str = "alerting";
const SECRET_CONTEXT: &str = "alert-webhook";
const INTERVAL: Duration = Duration::from_secs(60);
const WEBHOOK_TIMEOUT: Duration = Duration::from_secs(10);
const SAVE_TIMEOUT: Duration = Duration::from_secs(5);
/// The rspamd / ClamAV status probe; a hung scanner must not stall the pass.
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
/// Bytes of webhook answer read while looking for the final status line.
const MAX_ANSWER_HEAD: usize = 16 * 1024;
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
pub(crate) fn valid_address(address: &str) -> bool {
    address.len() <= 254
        && address.rsplit_once('@').is_some_and(|(local, domain)| {
            !local.is_empty()
                && local.split('.').all(|atom| !atom.is_empty())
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Alert {
    pub rule: String,
    pub state: &'static str,
    pub message: String,
}

/// A persisted [`Alert`]; its state is read back as one of the fixed names.
#[derive(Deserialize)]
struct StoredAlert {
    rule: String,
    state: String,
    message: String,
}

// By hand: a derive would demand `'de: 'static` for the `&'static str`.
impl<'de> Deserialize<'de> for Alert {
    fn deserialize<D: serde::Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        StoredAlert::deserialize(from).map(Self::from)
    }
}

impl From<StoredAlert> for Alert {
    fn from(stored: StoredAlert) -> Self {
        let state = match stored.state.as_str() {
            "firing" => "firing",
            "resolved" => "resolved",
            _ => "test",
        };
        Self {
            rule: stored.rule,
            state,
            message: stored.message,
        }
    }
}

/// A notice one destination has not accepted yet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Owed {
    alert: Alert,
    failures: u32,
    next_at: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct RuleState {
    /// A start was announced and no clear yet.
    announced: bool,
    last_fired: Option<u64>,
    /// Breaching now (for the admin page).
    #[serde(skip)]
    active: Option<String>,
    /// When the current breach was first seen (for the grace period).
    #[serde(skip)]
    since: Option<u64>,
    /// Destinations that accepted the current start notice; only they get
    /// the clear notice.
    accepted: BTreeSet<String>,
    /// Notices still to deliver, per destination (persisted, so a restart
    /// retries them without resending to destinations that accepted).
    owed: BTreeMap<String, Owed>,
}

/// Operator notice state that survives a restart (`<data>/alert-state.json`).
#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct Persisted {
    /// The current certificate notice; `None` while the certificate is fine.
    cert_notice: Option<CertNotice>,
    critical: BTreeMap<String, RuleState>,
}

/// One certificate notice (a day's expiry notice, or the renewed notice) and
/// the recipients that accepted it; the others are retried.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct CertNotice {
    /// `firing` or `resolved`.
    state: String,
    /// UTC day (Unix days) of the expiry notice; the renewed notice keeps
    /// the day it started.
    day: u64,
    sent: BTreeSet<String>,
}

const STATE_FILE: &str = "alert-state.json";

/// The certificate notice owed now (with the recipients that already
/// accepted it), or `None` when none is: an expiry notice each UTC day from
/// [`crate::ops_health::CERT_NOTICE_DAYS`] before expiry (also while
/// expired), then one renewed notice once the certificate in service is fine.
fn cert_notice_plan(
    current: Option<&CertNotice>,
    seconds_left: i64,
    today: u64,
) -> Option<CertNotice> {
    let (state, day) = if seconds_left <= crate::ops_health::CERT_NOTICE_DAYS * 86_400 {
        ("firing", today)
    } else {
        match current {
            Some(notice) if notice.state == "firing" => ("resolved", today),
            Some(notice) => ("resolved", notice.day),
            None => return None,
        }
    };
    let sent = current
        .filter(|notice| notice.state == state && notice.day == day)
        .map(|notice| notice.sent.clone())
        .unwrap_or_default();
    Some(CertNotice {
        state: state.to_owned(),
        day,
        sent,
    })
}

/// Retry delay after `failures` failed attempts: 2, 4, 8 ... minutes, at most an hour.
fn backoff(failures: u32) -> u64 {
    (60u64 << failures.min(6)).min(3600)
}

/// How long a sidecar must stay down before it is announced: longer than a
/// container restart while the host patches.
const SIDECAR_GRACE: u64 = 300;

/// Apply one pass to the rule states: a start owes a notice to every
/// destination, a clear owes one to each destination that accepted the
/// start. Rules missing from `checks` (turned off) are forgotten silently.
fn step(
    states: &mut BTreeMap<String, RuleState>,
    checks: &[(String, Check)],
    destinations: &[String],
    now: u64,
    cooldown: u64,
) {
    states.retain(|rule, _| checks.iter().any(|(id, _)| id == rule));
    for (rule, check) in checks {
        let state = states.entry(rule.clone()).or_default();
        match check {
            Check::Breach(message) => {
                state.active = Some(message.clone());
                let grace = if rule.starts_with("sidecar_") {
                    SIDECAR_GRACE
                } else {
                    0
                };
                let held = now.saturating_sub(*state.since.get_or_insert(now)) >= grace;
                let cooled = state
                    .last_fired
                    .is_none_or(|at| now.saturating_sub(at) >= cooldown);
                if !state.announced && cooled && held {
                    state.announced = true;
                    state.last_fired = Some(now);
                    state.accepted.clear();
                    let alert = Alert {
                        rule: rule.clone(),
                        state: "firing",
                        message: message.clone(),
                    };
                    state.owed = owe(destinations.iter(), &alert, now);
                }
            }
            Check::Clear => {
                state.active = None;
                state.since = None;
                if state.announced {
                    state.announced = false;
                    let alert = Alert {
                        rule: rule.clone(),
                        state: "resolved",
                        message: format!("{rule} is back to normal"),
                    };
                    let accepted = std::mem::take(&mut state.accepted);
                    state.owed = owe(
                        accepted.iter().filter(|d| destinations.contains(d)),
                        &alert,
                        now,
                    );
                }
            }
            Check::Unknown => {}
        }
    }
}

fn owe<'a>(
    destinations: impl Iterator<Item = &'a String>,
    alert: &Alert,
    now: u64,
) -> BTreeMap<String, Owed> {
    destinations
        .map(|d| {
            let owed = Owed {
                alert: alert.clone(),
                failures: 0,
                next_at: now,
            };
            (d.clone(), owed)
        })
        .collect()
}

/// The notices due now, grouped by destination. Notices for destinations
/// that are no longer configured are dropped.
fn due(
    states: &mut BTreeMap<String, RuleState>,
    destinations: &[String],
    now: u64,
) -> BTreeMap<String, Vec<Alert>> {
    let mut due: BTreeMap<String, Vec<Alert>> = BTreeMap::new();
    for state in states.values_mut() {
        state.owed.retain(|d, _| destinations.contains(d));
        for (destination, owed) in &state.owed {
            if owed.next_at <= now {
                due.entry(destination.clone())
                    .or_default()
                    .push(owed.alert.clone());
            }
        }
    }
    due
}

/// Record one destination's answer for `alerts`: accepted notices are not
/// sent again, failed ones are retried with [`backoff`].
fn settle(
    states: &mut BTreeMap<String, RuleState>,
    destination: &str,
    alerts: &[Alert],
    accepted: bool,
    now: u64,
) {
    for alert in alerts {
        let Some(state) = states.get_mut(&alert.rule) else {
            continue;
        };
        let Some(owed) = state
            .owed
            .get_mut(destination)
            .filter(|o| o.alert == *alert)
        else {
            continue;
        };
        if accepted {
            state.owed.remove(destination);
            if alert.state == "firing" {
                state.accepted.insert(destination.to_owned());
            }
        } else {
            owed.failures = owed.failures.saturating_add(1);
            owed.next_at = now.saturating_add(backoff(owed.failures));
        }
    }
}

/// Destination names: `webhook` and `mail <address>`.
fn destinations(settings: &Settings) -> Vec<String> {
    let webhook = (!settings.webhook.is_empty()).then(|| "webhook".to_owned());
    webhook
        .into_iter()
        .chain(settings.emails.iter().map(|a| format!("mail {a}")))
        .collect()
}

/// What the checks read; each `None` is a source that is not configured.
pub struct AlertSources {
    pub spool: QueueSpool,
    pub policy: QueuePolicy,
    pub data_root: Option<PathBuf>,
    pub certificate_file: Option<PathBuf>,
    pub filter: Option<crate::mx::ContentFilter>,
    /// Degraded health: the certificate and backup it reads, the sidecar
    /// state this loop publishes.
    pub health: crate::ops_health::Health,
}

pub struct AlertState {
    sources: AlertSources,
    settings: Mutex<Settings>,
    rules: Mutex<BTreeMap<String, RuleState>>,
    /// Operator notices (certificate day, critical rules), see [`Persisted`].
    notices: Mutex<Persisted>,
    /// The last certificate notice could not be queued.
    notice_failed: AtomicBool,
    /// Queue for alert mail (picked up on the next queue poll).
    mailer: Option<Arc<dyn AliasForwarder + Send + Sync>>,
    /// A queue worker delivers the spool; without one alert mail would sit there.
    queue_running: AtomicBool,
    hostname: String,
    pool: Option<PgPool>,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    /// A save happened: the startup load must not overwrite it.
    saved: AtomicBool,
    /// Serializes the startup load and saves through publication.
    writes: tokio::sync::Mutex<()>,
    /// Bumped by every save: a pass started under older settings stops.
    generation: AtomicU64,
    instance_lock: tokio::sync::Mutex<Option<crate::instance_lock::InstanceLock>>,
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
        // An unreadable state file starts empty: at worst one notice repeats.
        let notices = sources
            .data_root
            .as_ref()
            .and_then(|root| std::fs::read(root.join(STATE_FILE)).ok())
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        Self {
            sources,
            settings: Mutex::new(Settings::default()),
            rules: Mutex::new(BTreeMap::new()),
            notices: Mutex::new(notices),
            notice_failed: AtomicBool::new(false),
            mailer,
            queue_running: AtomicBool::new(false),
            hostname,
            pool,
            authorizer,
            saved: AtomicBool::new(false),
            writes: tokio::sync::Mutex::new(()),
            generation: AtomicU64::new(0),
            instance_lock: tokio::sync::Mutex::new(None),
        }
    }

    pub async fn set_instance_lock(&self, lock: crate::instance_lock::InstanceLock) {
        *self.instance_lock.lock().await = Some(lock);
    }

    /// Re-read alerting settings from the database (called on admin settings reload).
    pub async fn reload(&self) {
        let Some(pool) = &self.pool else {
            return;
        };
        let stored = sqlx::query_scalar::<_, serde_json::Value>(
            "SELECT value FROM rmail.server_settings WHERE key = $1",
        )
        .bind(SETTINGS_KEY)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .and_then(|value| serde_json::from_value::<Settings>(value).ok())
        .filter(|settings| settings.validate().is_ok());
        let _writes = self.writes.lock().await;
        if let Some(stored) = stored {
            *self.settings.lock().unwrap_or_else(|p| p.into_inner()) = stored;
            self.generation.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// A queue worker runs and delivers what alert mail puts in the spool.
    pub fn queue_running(&self) {
        self.queue_running.store(true, Ordering::SeqCst);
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
            let Some(pool) = &self.pool else {
                return;
            };
            let stored = crate::admin_settings::startup_setting(pool, SETTINGS_KEY)
                .await
                .and_then(|value| serde_json::from_value::<Settings>(value).ok())
                .filter(|settings| settings.validate().is_ok());
            // Checked under the save lock: a save that published first wins.
            let _writes = self.writes.lock().await;
            if let Some(stored) = stored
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
        // shortcut: the configurable rules' state is process memory, so a
        // restart announces a condition that is still breached once more (the
        // operator notices persist theirs); persist it too if that annoys.
        loop {
            let held = {
                let mut lock = self.instance_lock.lock().await;
                crate::instance_lock::try_acquire(&mut lock).await
            };
            if held {
                // A slow check (a hanging sidecar) must not hold up shutdown either.
                tokio::select! {
                    () = self.pass() => {}
                    _ = stop.changed() => return Ok(()),
                }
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
        let generation = self.generation.load(Ordering::SeqCst);
        let changed = || self.generation.load(Ordering::SeqCst) != generation;
        let settings = self.current();
        let sidecars = self.probe_sidecars().await;
        match &sidecars {
            Some(Ok(status)) => self.sources.health.set_sidecars_down(
                ["rspamd", "clamav"]
                    .into_iter()
                    .filter(|name| {
                        status[name]["configured"] == true && status[name]["reachable"] == false
                    })
                    .collect(),
            ),
            // A probe that timed out tells nothing: keep the last result.
            Some(Err(())) => self.sources.health.sidecar_probe_timed_out(),
            None => self.sources.health.set_sidecars_down(Vec::new()),
        }
        self.operator_notices(&settings).await;
        if !settings.enabled {
            self.rules.lock().unwrap_or_else(|p| p.into_inner()).clear();
            return;
        }
        let checks = self.checks(&settings, sidecars.as_ref()).await;
        // Settings saved meanwhile (alerting turned off, other channels): the
        // next pass works with them instead.
        if changed() {
            return;
        }
        let destinations = destinations(&settings);
        let due = {
            let mut rules = self.rules.lock().unwrap_or_else(|p| p.into_inner());
            let now = crate::util::unix_now();
            let cooldown = settings.cooldown_minutes.saturating_mul(60);
            step(&mut rules, &checks, &destinations, now, cooldown);
            due(&mut rules, &destinations, now)
        };
        for (destination, alerts) in due {
            if changed() {
                return;
            }
            let result = self.send(&settings, &destination, &alerts).await;
            if let Err(error) = &result {
                eprintln!("alert via {destination} failed: {error}");
            }
            let mut rules = self.rules.lock().unwrap_or_else(|p| p.into_inner());
            settle(
                &mut rules,
                &destination,
                &alerts,
                result.is_ok(),
                crate::util::unix_now(),
            );
        }
    }

    /// The rspamd / ClamAV status; `None` without a filter, `Err` when the
    /// probe did not finish within [`PROBE_TIMEOUT`].
    async fn probe_sidecars(&self) -> Option<Result<Value, ()>> {
        let filter = self.sources.filter.as_ref()?;
        Some(
            tokio::time::timeout(PROBE_TIMEOUT, filter.status())
                .await
                .map_err(|_| ()),
        )
    }

    /// Who gets operator notices now.
    async fn notice_recipients(&self) -> Vec<String> {
        let admins = match &self.pool {
            Some(pool) => crate::ops_health::admin_notify_addresses(pool)
                .await
                .unwrap_or_default(),
            None => Vec::new(),
        };
        crate::ops_health::notice_recipients(admins, |key| std::env::var(key).ok(), &self.hostname)
    }

    /// Certificate expiry mail and the critical rules, whatever the alerting
    /// settings say (only their cooldown is used).
    async fn operator_notices(&self, settings: &Settings) {
        let health = self.sources.health.clone();
        let data_root = self.sources.data_root.clone();
        let (certificate_left, backup, disk) = tokio::task::spawn_blocking(move || {
            let backup = health.backup_configured().then(|| health.backup_overdue());
            // Outer: configured; inner `None`: could not be read (unknown).
            let disk = data_root.map(|root| {
                let minimum = std::env::var("MIN_FREE_BYTES")
                    .ok()
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(1024 * 1024 * 1024);
                match crate::ops_checks::free_space(&root)
                    .map(|free| crate::ops_checks::evaluate_free_space(free, minimum))
                {
                    Ok(crate::ops_checks::CheckStatus::Critical) => Some(true),
                    Ok(crate::ops_checks::CheckStatus::Unknown) | Err(_) => None,
                    Ok(_) => Some(false),
                }
            });
            (health.certificate_seconds_left(), backup, disk)
        })
        .await
        .unwrap_or((None, None, None));
        let recipients = self.notice_recipients().await;
        let now = crate::util::unix_now();
        if let Some(left) = certificate_left {
            self.certificate_notice(settings, &recipients, left, now)
                .await;
        }
        let mut checks = Vec::new();
        checks.extend(breach_if(
            "backup_overdue",
            backup.is_some(),
            backup.map(|overdue| {
                (
                    overdue,
                    "the last good file backup is older than its interval plus 2 hours".to_owned(),
                )
            }),
        ));
        checks.extend(breach_if(
            "disk_critical",
            disk.is_some(),
            disk.flatten().map(|critical| {
                (
                    critical,
                    "the data volume has less free space than MIN_FREE_BYTES".to_owned(),
                )
            }),
        ));
        let destinations: Vec<String> = recipients.iter().map(|a| format!("mail {a}")).collect();
        let due = {
            let mut notices = self.notices.lock().unwrap_or_else(|p| p.into_inner());
            let cooldown = settings.cooldown_minutes.saturating_mul(60);
            step(&mut notices.critical, &checks, &destinations, now, cooldown);
            due(&mut notices.critical, &destinations, now)
        };
        for (destination, alerts) in due {
            let result = self.send(settings, &destination, &alerts).await;
            if let Err(error) = &result {
                eprintln!("critical alert via {destination} failed: {error}");
            }
            let mut notices = self.notices.lock().unwrap_or_else(|p| p.into_inner());
            settle(
                &mut notices.critical,
                &destination,
                &alerts,
                result.is_ok(),
                crate::util::unix_now(),
            );
        }
        self.persist_notices().await;
    }

    /// From [`crate::ops_health::CERT_NOTICE_DAYS`] before expiry one mail a
    /// UTC day to every recipient; one more once a renewed certificate is in.
    /// Each recipient is tracked: only those that did not accept are retried.
    async fn certificate_notice(
        &self,
        settings: &Settings,
        recipients: &[String],
        seconds_left: i64,
        now: u64,
    ) {
        let current = self
            .notices
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .cert_notice
            .clone();
        let Some(mut notice) = cert_notice_plan(current.as_ref(), seconds_left, now / 86_400)
        else {
            self.notices
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .cert_notice = None;
            return;
        };
        let alert = if notice.state == "firing" {
            let days = seconds_left.div_euclid(86_400);
            let message = if seconds_left < 0 {
                format!(
                    "the TLS certificate EXPIRED {} day(s) ago; clients refuse or warn. Renew it \
                     (rmail picks up new files without a restart); see doc/operations.md#expired-certificate",
                    -days
                )
            } else {
                format!(
                    "the TLS certificate expires in {days} day(s). Renew it before then; see \
                     doc/operations.md#expired-certificate"
                )
            };
            Alert {
                rule: "certificate".into(),
                state: "firing",
                message,
            }
        } else {
            Alert {
                rule: "certificate".into(),
                state: "resolved",
                message: "a renewed TLS certificate is in place".into(),
            }
        };
        let mut failed = false;
        let pending: Vec<String> = recipients
            .iter()
            .filter(|a| !notice.sent.contains(*a))
            .cloned()
            .collect();
        for address in &pending {
            match self
                .send(
                    settings,
                    &format!("mail {address}"),
                    std::slice::from_ref(&alert),
                )
                .await
            {
                Ok(()) => {
                    notice.sent.insert(address.clone());
                }
                Err(error) => {
                    failed = true;
                    eprintln!("certificate notice to {address} failed: {error}");
                }
            }
        }
        self.notice_failed.store(failed, Ordering::SeqCst);
        let done = notice.state == "resolved" && recipients.iter().all(|a| notice.sent.contains(a));
        // Nothing accepted yet: keep the previous state so the plan repeats.
        if done || !notice.sent.is_empty() {
            self.notices
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .cert_notice = (!done).then_some(notice);
        }
    }

    /// Write the notice state when it changed; best effort.
    async fn persist_notices(&self) {
        let Some(root) = self.sources.data_root.clone() else {
            return;
        };
        let Ok(bytes) =
            serde_json::to_vec(&*self.notices.lock().unwrap_or_else(|p| p.into_inner()))
        else {
            return;
        };
        let _ = tokio::task::spawn_blocking(move || {
            let path = root.join(STATE_FILE);
            if std::fs::read(&path).ok().as_deref() != Some(bytes.as_slice()) {
                let _ = crate::util::write_atomic(&path, &bytes, 0o600);
            }
        })
        .await;
    }

    /// Whether operator notices reach anyone, for the admin banner:
    /// `reaching` is false when alerting sends nowhere and no admin has a
    /// notice address; `failing` when recent notices could not be queued.
    async fn delivery(&self, settings: &Settings) -> Value {
        let admins = match &self.pool {
            Some(pool) => crate::ops_health::admin_notify_addresses(pool)
                .await
                .unwrap_or_default(),
            None => Vec::new(),
        };
        let configured = settings.enabled && !destinations(settings).is_empty();
        let failed = |rules: &BTreeMap<String, RuleState>| {
            rules
                .values()
                .any(|rule| rule.owed.values().any(|owed| owed.failures > 0))
        };
        let failing = self.notice_failed.load(Ordering::SeqCst)
            || failed(&self.rules.lock().unwrap_or_else(|p| p.into_inner()))
            || failed(
                &self
                    .notices
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .critical,
            );
        let recipients = crate::ops_health::notice_recipients(
            admins.clone(),
            |key| std::env::var(key).ok(),
            &self.hostname,
        );
        json!({
            "reaching": configured || !admins.is_empty(),
            "failing": failing,
            "recipients": recipients,
        })
    }

    async fn checks(
        &self,
        settings: &Settings,
        sidecars: Option<&Result<Value, ()>>,
    ) -> Vec<(String, Check)> {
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
                let age = q.oldest_age_seconds.unwrap_or(0);
                (
                    age > minutes.saturating_mul(60),
                    format!(
                        "the oldest queued message waits {} minutes (limit {minutes})",
                        age / 60
                    ),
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
        // Probed once per pass (for the degraded health too), within PROBE_TIMEOUT.
        if settings.sidecars
            && let Some(probe) = sidecars
        {
            match probe {
                Ok(status) => {
                    for name in ["rspamd", "clamav"] {
                        let scanner = &status[name];
                        if scanner["configured"] == true {
                            checks.extend(breach_if(
                                &format!("sidecar_{name}"),
                                true,
                                scanner["reachable"]
                                    .as_bool()
                                    .map(|up| (!up, format!("{name} does not answer"))),
                            ));
                        }
                    }
                }
                Err(_) => {
                    for name in ["rspamd", "clamav"] {
                        checks.push((format!("sidecar_{name}"), Check::Unknown));
                    }
                }
            }
        }
        checks
    }

    /// Send `alerts` to one destination (`webhook` or `mail <address>`).
    async fn send(
        &self,
        settings: &Settings,
        destination: &str,
        alerts: &[Alert],
    ) -> Result<(), String> {
        let now = crate::util::unix_now();
        if destination == "webhook" {
            let body = json!({
                "host": self.hostname,
                "at": now,
                "alerts": alerts.iter().map(|a| json!({
                    "rule": a.rule, "state": a.state, "message": a.message,
                })).collect::<Vec<_>>(),
            });
            return match crate::secret_box::open(SECRET_CONTEXT, &settings.webhook) {
                Ok(url) => post_json(&url, body.to_string().as_bytes()).await,
                Err(_) => Err("the stored webhook URL cannot be decrypted".to_owned()),
            };
        }
        let Some(address) = destination.strip_prefix("mail ") else {
            return Err("unknown destination".to_owned());
        };
        let (Some(queue), true) = (&self.mailer, self.queue_running.load(Ordering::SeqCst)) else {
            return Err("no queue worker delivers mail on this server".to_owned());
        };
        let subject = format!("[rmail] {} alert(s) on {}", alerts.len(), self.hostname);
        let mut body = String::new();
        for alert in alerts {
            body.push_str(&format!(
                "{}: {} ({})\r\n",
                alert.state, alert.message, alert.rule
            ));
        }
        body.push_str("\r\nSent by the alerting of the rmail admin center.\r\n");
        let message = crate::submit::notice_message(&self.hostname, address, &subject, &body, now);
        // Null sender: an alert never bounces back into a loop.
        queue
            .publish(None, &[address.to_owned()], &message)
            .map_err(|_| "the alert mail could not be queued".to_owned())
    }

    /// Send `alerts` to every configured destination; one result each.
    async fn deliver(
        &self,
        settings: &Settings,
        alerts: &[Alert],
    ) -> Vec<(String, Result<(), String>)> {
        let mut results = Vec::new();
        for destination in destinations(settings) {
            let result = self.send(settings, &destination, alerts).await;
            results.push((destination, result));
        }
        results
    }
}

/// The final status code once a whole status line is buffered, skipping
/// complete 1xx informational responses; `None` while more bytes are needed.
fn final_status(mut buffer: &[u8]) -> Result<Option<u16>, &'static str> {
    const NOT_HTTP: &str = "the webhook answer is not HTTP";
    loop {
        let Some(end) = memchr::memmem::find(buffer, b"\r\n") else {
            return Ok(None);
        };
        let line = &buffer[..end];
        if line.len() < 12 || !line.starts_with(b"HTTP/1.") || line[8] != b' ' {
            return Err(NOT_HTTP);
        }
        let code: u16 = std::str::from_utf8(&line[9..12])
            .ok()
            .and_then(|code| code.parse().ok())
            .filter(|code| (100..600).contains(code))
            .ok_or(NOT_HTTP)?;
        if code >= 200 {
            return Ok(Some(code));
        }
        let Some(head) = memchr::memmem::find(buffer, b"\r\n\r\n") else {
            return Ok(None);
        };
        buffer = &buffer[head + 4..];
    }
}

/// POST `body` as JSON to `url` over HTTPS, to a public address only. Any
/// final non-2xx answer, redirects included, is an error.
async fn post_json(url: &str, body: &[u8]) -> Result<(), String> {
    let headers = "User-Agent: rmail-alerts\r\nContent-Type: application/json\r\n";
    let code = post_https(url, headers, body).await?;
    if (200..300).contains(&code) {
        Ok(())
    } else {
        Err(format!("the webhook answered {code}"))
    }
}

/// POST `body` to `url` over HTTPS, to a public address only (the address is
/// resolved and vetted once, then connected to directly), within
/// [`WEBHOOK_TIMEOUT`]. `headers` are whole CRLF-terminated lines. Only the
/// final status code is read.
pub(crate) async fn post_https(url: &str, headers: &str, body: &[u8]) -> Result<u16, String> {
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
            "POST {target} HTTP/1.1\r\nHost: {authority}\r\n{headers}\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        tls.write_all(head.as_bytes())
            .await
            .and(tls.write_all(body).await)
            .and(tls.flush().await)
            .map_err(|_| "the webhook request could not be sent".to_owned())?;
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            if let Some(code) = final_status(&buffer).map_err(str::to_owned)? {
                return Ok::<_, String>(code);
            }
            if buffer.len() > MAX_ANSWER_HEAD {
                return Err("the webhook answer is too long".to_owned());
            }
            let read = tls
                .read(&mut chunk)
                .await
                .map_err(|_| "the webhook sent no answer".to_owned())?;
            if read == 0 {
                return Err("the webhook sent no answer".to_owned());
            }
            buffer.extend_from_slice(&chunk[..read]);
        }
    };
    tokio::time::timeout(WEBHOOK_TIMEOUT, exchange)
        .await
        .map_err(|_| "the webhook timed out".to_owned())?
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
    let settings = state.current();
    let reasons = state.sources.health.reasons_async().await;
    let health = json!({
        "status": if reasons.is_empty() { "ok" } else { "degraded" },
        "reasons": reasons,
    });
    let delivery = state.delivery(&settings).await;
    Json(json!({
        "settings": settings.public(),
        "active": active,
        "health": health,
        "delivery": delivery,
    }))
    .into_response()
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
    client: Client,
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
    // Domains are case-insensitive, local parts may not be: keep their case.
    settings.emails = settings
        .emails
        .iter()
        .map(|a| match a.trim().rsplit_once('@') {
            Some((local, domain)) => format!("{local}@{}", domain.to_ascii_lowercase()),
            None => a.trim().to_owned(),
        })
        .filter(|a| !a.is_empty())
        .collect();
    if let Err(message) = settings.validate() {
        return reply(StatusCode::BAD_REQUEST, message);
    }
    let keep_webhook = new_url.is_none();
    if let Some(value) = new_url.as_deref().map(str::trim) {
        // The browser never sees the sealed value, so it cannot send it back.
        settings.webhook = if value.is_empty() {
            String::new()
        } else {
            if let Err(message) = webhook_url(value) {
                return reply(StatusCode::BAD_REQUEST, message);
            }
            match crate::secret_box::seal(SECRET_CONTEXT, value) {
                Ok(sealed) => sealed,
                Err(_) => return reply(StatusCode::SERVICE_UNAVAILABLE, "secret key unavailable"),
            }
        };
    }
    // One save at a time from the write through publication, so memory ends
    // in commit order and the startup load cannot overwrite a newer save.
    let writes = state.writes.lock().await;
    if keep_webhook {
        settings.webhook = state.current().webhook;
    }
    if let Some(pool) = &state.pool {
        // An omitted webhook keeps the stored one in the same statement, even
        // before the startup load has filled memory.
        let saved = tokio::time::timeout(
            SAVE_TIMEOUT,
            sqlx::query_scalar::<_, Value>(
                "INSERT INTO rmail.server_settings(key, value) VALUES($1, $2)
             ON CONFLICT (key) DO UPDATE SET value = CASE WHEN $3
                    THEN jsonb_set(EXCLUDED.value, '{webhook}',
                                   COALESCE(rmail.server_settings.value -> 'webhook', '\"\"'::jsonb))
                    ELSE EXCLUDED.value END,
                revision = rmail.server_settings.revision + 1, updated_at = CURRENT_TIMESTAMP
             RETURNING value",
            )
            .bind(SETTINGS_KEY)
            .bind(json!(settings))
            .bind(keep_webhook)
            .fetch_one(pool),
        )
        .await;
        let Ok(Ok(stored)) = saved else {
            return reply(StatusCode::SERVICE_UNAVAILABLE, "settings unavailable");
        };
        if let Some(webhook) = stored["webhook"].as_str() {
            settings.webhook = webhook.to_owned();
        }
    }
    let public = settings.public();
    *state.settings.lock().unwrap_or_else(|p| p.into_inner()) = settings;
    state.saved.store(true, Ordering::SeqCst);
    state.generation.fetch_add(1, Ordering::SeqCst);
    drop(writes);
    // The public form: the webhook's host only, never its token.
    crate::admin_audit::record_global(
        &headers,
        client_ip(client),
        "alerts.settings",
        SETTINGS_KEY,
        public.clone(),
    )
    .await;
    Json(json!({ "settings": public })).into_response()
}

async fn test(
    State(state): State<Arc<AlertState>>,
    client: Client,
    headers: HeaderMap,
) -> Response {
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
        client_ip(client),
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

    /// One pass with every destination answering `accepted`; the notices sent.
    fn pass(
        states: &mut BTreeMap<String, RuleState>,
        list: &[(&str, Check)],
        destinations: &[String],
        now: u64,
        accepted: &dyn Fn(&str) -> bool,
    ) -> Vec<(String, &'static str)> {
        step(states, &checks(list), destinations, now, 600);
        let mut sent = Vec::new();
        for (destination, alerts) in due(states, destinations, now) {
            let ok = accepted(&destination);
            for alert in &alerts {
                sent.push((destination.clone(), alert.state));
            }
            settle(states, &destination, &alerts, ok, now);
        }
        sent
    }

    #[test]
    fn alerts_fire_once_clear_once_and_respect_the_cooldown() {
        let mut states = BTreeMap::new();
        let to = ["webhook".to_owned()];
        let ok = |_: &str| true;
        let breach = [("disk", Check::Breach("low".into()))];
        let clear = [("disk", Check::Clear)];
        let unknown = [("disk", Check::Unknown)];
        let fired = pass(&mut states, &breach, &to, 1_000, &ok);
        assert_eq!(fired, [("webhook".to_owned(), "firing")]);
        assert!(
            pass(&mut states, &breach, &to, 1_060, &ok).is_empty(),
            "no repeat"
        );
        assert!(
            pass(&mut states, &unknown, &to, 1_120, &ok).is_empty(),
            "unknown keeps state"
        );
        let resolved = pass(&mut states, &clear, &to, 1_180, &ok);
        assert_eq!(resolved, [("webhook".to_owned(), "resolved")]);
        assert!(pass(&mut states, &clear, &to, 1_240, &ok).is_empty());
        // Starts again inside the cooldown: silent, then announced once it is over.
        assert!(pass(&mut states, &breach, &to, 1_300, &ok).is_empty());
        assert!(
            pass(&mut states, &clear, &to, 1_360, &ok).is_empty(),
            "no clear without a start"
        );
        assert!(pass(&mut states, &breach, &to, 1_500, &ok).is_empty());
        assert_eq!(pass(&mut states, &breach, &to, 1_600, &ok).len(), 1);
        // A rule turned off is forgotten without a notice.
        assert!(pass(&mut states, &[], &to, 1_700, &ok).is_empty());
        assert!(states.is_empty());
    }

    #[test]
    fn a_sidecar_is_announced_only_after_the_grace_period() {
        let mut states = BTreeMap::new();
        let to = ["webhook".to_owned()];
        let ok = |_: &str| true;
        let breach = [("sidecar_clamav", Check::Breach("down".into()))];
        let clear = [("sidecar_clamav", Check::Clear)];
        // A restart: down for four minutes, then back. Nothing is sent.
        assert!(pass(&mut states, &breach, &to, 1_000, &ok).is_empty());
        assert!(pass(&mut states, &breach, &to, 1_240, &ok).is_empty());
        assert!(pass(&mut states, &clear, &to, 1_300, &ok).is_empty());
        // A real outage: announced once it lasted SIDECAR_GRACE, counted afresh.
        assert!(pass(&mut states, &breach, &to, 2_000, &ok).is_empty());
        assert!(pass(&mut states, &breach, &to, 2_299, &ok).is_empty());
        assert_eq!(pass(&mut states, &breach, &to, 2_300, &ok).len(), 1);
        assert_eq!(pass(&mut states, &clear, &to, 2_360, &ok).len(), 1);
    }

    #[test]
    fn a_failed_destination_is_retried_alone_and_gets_no_clear_without_a_start() {
        let mut states = BTreeMap::new();
        let to = ["webhook".to_owned(), "mail ops@example.test".to_owned()];
        let mail_only = |d: &str| d != "webhook";
        let breach = [("disk", Check::Breach("low".into()))];
        let clear = [("disk", Check::Clear)];
        let sent = pass(&mut states, &breach, &to, 1_000, &mail_only);
        assert_eq!(sent.len(), 2);
        // The webhook failed: retried after the backoff (2 minutes), mail is not resent.
        assert!(pass(&mut states, &breach, &to, 1_060, &mail_only).is_empty());
        let retry = pass(&mut states, &breach, &to, 1_120, &mail_only);
        assert_eq!(retry, [("webhook".to_owned(), "firing")]);
        // It clears while the webhook never accepted the start: only mail hears of it.
        let resolved = pass(&mut states, &clear, &to, 1_130, &mail_only);
        assert_eq!(resolved, [("mail ops@example.test".to_owned(), "resolved")]);
        // A failed clear is retried too, and stops once accepted.
        let mut states = BTreeMap::new();
        let all = |_: &str| true;
        let none = |_: &str| false;
        pass(&mut states, &breach, &to[..1], 2_000, &all);
        assert_eq!(pass(&mut states, &clear, &to[..1], 2_060, &none).len(), 1);
        assert!(pass(&mut states, &clear, &to[..1], 2_100, &none).is_empty());
        assert_eq!(pass(&mut states, &clear, &to[..1], 2_180, &all).len(), 1);
        assert!(pass(&mut states, &clear, &to[..1], 9_000, &all).is_empty());
        assert_eq!(backoff(1), 120);
        assert_eq!(backoff(30), 3600);
    }

    #[test]
    fn the_final_status_skips_informational_answers() {
        assert_eq!(final_status(b"HTTP/1.1 204 No Content\r\n"), Ok(Some(204)));
        assert_eq!(final_status(b"HTTP/1.1 20"), Ok(None));
        let early = b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\n";
        assert_eq!(final_status(early), Ok(Some(200)));
        assert_eq!(final_status(b"HTTP/1.1 100 Continue\r\n"), Ok(None));
        assert_eq!(final_status(b"HTTP/1.1 302 Found\r\n"), Ok(Some(302)));
        assert!(final_status(b"SSH-2.0-OpenSSH\r\n").is_err());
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
            "ops..oncall@example.test",
            ".ops@example.test",
            "ops.@example.test",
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
                health: Default::default(),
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
        assert_eq!(value["settings"]["emails"][0], "Ops@example.test");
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
        assert!(
            value["results"][0]["error"]
                .as_str()
                .unwrap()
                .contains("queue worker")
        );
    }

    #[tokio::test]
    async fn alert_mail_needs_a_running_queue_worker() {
        let directory = tempfile::tempdir().unwrap();
        let spool = QueueSpool::create(directory.path().join("queue")).unwrap();
        let mailer: Arc<dyn AliasForwarder + Send + Sync> = Arc::new(
            crate::alias_forward::QueueForwarder::new(spool.clone(), QueuePolicy::default())
                .unwrap(),
        );
        let state = AlertState::new(
            AlertSources {
                spool,
                policy: QueuePolicy::default(),
                data_root: None,
                certificate_file: None,
                filter: None,
                health: Default::default(),
            },
            Some(mailer),
            "mail.example.test".into(),
            None,
            Arc::new(crate::admin_auth::StaticToken::new("rmail-admin-token-0123456789").unwrap()),
        );
        let settings = Settings {
            emails: vec!["ops@example.test".into()],
            ..Settings::default()
        };
        let alert = Alert {
            rule: "test".into(),
            state: "test",
            message: "x".into(),
        };
        let refused = state.deliver(&settings, std::slice::from_ref(&alert)).await;
        assert!(refused[0].1.as_ref().unwrap_err().contains("queue worker"));
        state.queue_running();
        let queued = state.deliver(&settings, std::slice::from_ref(&alert)).await;
        assert_eq!(queued[0].1, Ok(()));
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
        let checks = state.checks(&settings, None).await;
        let rules: Vec<&str> = checks.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(rules, ["queue_jobs", "queue_age", "disk"]);
        assert_eq!(checks[0].1, Check::Clear, "an empty queue");
    }

    #[derive(Default)]
    struct Outbox(Mutex<Vec<(Vec<String>, String)>>);

    impl AliasForwarder for Outbox {
        fn publish(
            &self,
            sender: Option<&str>,
            recipients: &[String],
            message: &[u8],
        ) -> Result<(), crate::alias_forward::ForwardError> {
            assert!(sender.is_none(), "notices use the null sender");
            self.0
                .lock()
                .unwrap()
                .push((recipients.to_vec(), String::from_utf8_lossy(message).into()));
            Ok(())
        }
    }

    fn certificate(directory: &std::path::Path, days_left: i64) -> PathBuf {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["mail.example.test".into()]).unwrap();
        params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(60);
        params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(days_left);
        let path = directory.join("fullchain.pem");
        std::fs::write(&path, params.self_signed(&key).unwrap().pem()).unwrap();
        path
    }

    fn notice_state(directory: &std::path::Path, outbox: Arc<Outbox>) -> AlertState {
        let file = directory.join("fullchain.pem");
        let state = AlertState::new(
            AlertSources {
                spool: QueueSpool::create(directory.join("queue")).unwrap(),
                policy: QueuePolicy::default(),
                data_root: Some(directory.to_owned()),
                certificate_file: Some(file.clone()),
                filter: None,
                health: crate::ops_health::Health::new(Some(file), None),
            },
            Some(outbox),
            "mail.example.test".into(),
            None,
            Arc::new(crate::admin_auth::StaticToken::new("rmail-admin-token-0123456789").unwrap()),
        );
        state.queue_running();
        state
    }

    #[tokio::test]
    async fn certificate_notices_go_out_with_alerting_off_once_a_day_across_restarts() {
        let directory = tempfile::tempdir().unwrap();
        let outbox = Arc::new(Outbox::default());
        // Certificate notices only (a full test disk may add a critical alert).
        let notices = || -> Vec<(Vec<String>, String)> {
            let all = outbox.0.lock().unwrap();
            all.iter()
                .filter(|(_, m)| m.contains("(certificate)"))
                .cloned()
                .collect()
        };
        let sent = || notices().len();
        certificate(directory.path(), 30);
        let state = notice_state(directory.path(), outbox.clone());
        state.pass().await;
        assert_eq!(sent(), 0, "30 days left: nothing yet");

        certificate(directory.path(), -2);
        state.pass().await;
        assert_eq!(sent(), 1);
        let (to, message) = notices()[0].clone();
        // No admin address and no environment: the postmaster fallback.
        assert_eq!(to, ["postmaster@mail.example.test"]);
        assert!(message.contains("EXPIRED"), "{message}");
        state.pass().await;
        assert_eq!(sent(), 1, "once per day");

        // A restart reads the day back and does not send again.
        let restarted = notice_state(directory.path(), outbox.clone());
        restarted.pass().await;
        assert_eq!(sent(), 1);

        // A renewed certificate: one resolved notice, then quiet.
        certificate(directory.path(), 80);
        restarted.pass().await;
        assert_eq!(sent(), 2);
        assert!(notices()[1].1.contains("renewed"));
        restarted.pass().await;
        assert_eq!(sent(), 2);
    }

    #[test]
    fn certificate_notice_plan_is_daily_per_recipient_then_renewed_once() {
        let day = 86_400;
        assert_eq!(cert_notice_plan(None, 8 * day, 100), None);
        let first = cert_notice_plan(None, 7 * day, 100).unwrap();
        assert_eq!((first.state.as_str(), first.day), ("firing", 100));
        let mut sent = first.clone();
        sent.sent.insert("a@x.test".into());
        // Same day: the accepted recipient stays accepted (only others retried).
        assert_eq!(
            cert_notice_plan(Some(&sent), 3 * day, 100)
                .unwrap()
                .sent
                .len(),
            1
        );
        // Next day (also while expired): everyone again.
        let next = cert_notice_plan(Some(&sent), -5 * day, 101).unwrap();
        assert!(next.sent.is_empty() && next.day == 101);
        // Renewed: a resolved notice, kept per recipient until all have it.
        let renewed = cert_notice_plan(Some(&sent), 60 * day, 102).unwrap();
        assert_eq!(
            (renewed.state.as_str(), renewed.sent.len()),
            ("resolved", 0)
        );
        let mut partly = renewed.clone();
        partly.sent.insert("a@x.test".into());
        assert_eq!(
            cert_notice_plan(Some(&partly), 60 * day, 103).unwrap(),
            partly
        );
    }

    #[test]
    fn critical_rule_state_survives_a_round_trip() {
        let mut critical = BTreeMap::new();
        let to = ["mail a@x.test".to_owned()];
        let breach = checks(&[("disk_critical", Check::Breach("low".into()))]);
        step(&mut critical, &breach, &to, 1_000, 600);
        let alerts = due(&mut critical, &to, 1_000).remove(&to[0]).unwrap();
        settle(&mut critical, &to[0], &alerts, true, 1_000);
        // One destination still owes the start notice (it failed once).
        let pending = "mail b@x.test".to_owned();
        critical.get_mut("disk_critical").unwrap().owed.insert(
            pending.clone(),
            Owed {
                alert: alerts[0].clone(),
                failures: 1,
                next_at: 1_000,
            },
        );
        let persisted = Persisted {
            cert_notice: None,
            critical,
        };
        let mut back: Persisted =
            serde_json::from_slice(&serde_json::to_vec(&persisted).unwrap()).unwrap();
        assert_eq!(
            back.critical["disk_critical"].owed[&pending].alert.state,
            "firing"
        );
        // Still breached after the restart: no second start notice to the
        // destination that accepted; the pending one is retried.
        let both = [to[0].clone(), pending.clone()];
        step(&mut back.critical, &breach, &both, 1_060, 600);
        let retry = due(&mut back.critical, &both, 1_060);
        assert_eq!(retry.keys().collect::<Vec<_>>(), [&pending]);
        back.critical.get_mut("disk_critical").unwrap().owed.clear();
        // The clear goes to the destination that accepted the start.
        let clear = checks(&[("disk_critical", Check::Clear)]);
        step(&mut back.critical, &clear, &to, 1_120, 600);
        assert_eq!(due(&mut back.critical, &to, 1_120).len(), 1);
    }
}
