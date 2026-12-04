//! Blocklist (DNSBL) monitoring of this server's public IP addresses, with
//! their reverse DNS (PTR, forward-confirmed), for the admin center.
//!
//! ```text
//! GET  /api/v1/admin/dnsbl         {"settings":{"zones","ips"},"report":{..}|null,"running"}
//! PUT  /api/v1/admin/dnsbl         {"zones":["zen.spamhaus.org"],"ips":["192.0.2.1"]}
//! POST /api/v1/admin/dnsbl/check   run a check now (refused while one runs or ran in the last minute)
//! ```
//!
//! The public IPs are the ones the admin entered, or else the A/AAAA records
//! of `MAIL_HOSTNAME`. A check runs at startup and every 6 hours through the
//! configured resolver (`OUTBOUND_DNS_SERVER`), at most [`CONCURRENCY`]
//! lookups at once, each bounded by [`LOOKUP_TIMEOUT`]. Settings and the last
//! report live in `rmail.server_settings` (keys `dnsbl`, `dnsbl_status`).
//!
//! An answer in 127.255.255.0/24 (or a REFUSED reply) is the list operator
//! refusing our resolver, as Spamhaus does for public resolvers: that is
//! "check not possible", never "listed".

use std::net::{IpAddr, Ipv4Addr};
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

use crate::admin_auth::AdminAuthorizer;
use crate::dns::{DnsError, DnsResolver, Record, RecordType};

/// Used until the admin saves a list. dnsbl.sorbs.net closed in 2024.
pub const DEFAULT_ZONES: &[&str] = &[
    "zen.spamhaus.org",
    "bl.spamcop.net",
    "b.barracudacentral.org",
];
const SETTINGS_KEY: &str = "dnsbl";
const STATUS_KEY: &str = "dnsbl_status";
const INTERVAL: Duration = Duration::from_secs(6 * 3600);
pub const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const CONCURRENCY: usize = 4;
const MAX_ZONES: usize = 10;
const MAX_IPS: usize = 4;
const MAX_PTR_NAMES: usize = 5;
/// A manual check right after another one is refused.
const MANUAL_COOLDOWN_SECS: u64 = 60;
const SAVE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ListStatus {
    Listed,
    Clean,
    /// The list refused our resolver: no verdict.
    Refused,
    Error,
}

/// One zone's verdict from its A lookup; `codes` are the answers when listed.
pub fn classify(answer: Result<Vec<Ipv4Addr>, DnsError>) -> (ListStatus, Vec<String>) {
    let addresses = match answer {
        Ok(addresses) => addresses,
        Err(DnsError::NxDomain | DnsError::NoData) => return (ListStatus::Clean, Vec::new()),
        Err(DnsError::Refused) => return (ListStatus::Refused, Vec::new()),
        Err(_) => return (ListStatus::Error, Vec::new()),
    };
    if addresses.iter().any(|a| a.octets()[..3] == [127, 255, 255]) {
        return (ListStatus::Refused, Vec::new());
    }
    let ips: Vec<IpAddr> = addresses.iter().copied().map(IpAddr::V4).collect();
    match crate::ops_checks::evaluate_dnsbl(&ips) {
        crate::ops_checks::DnsblResult::Listed => (
            ListStatus::Listed,
            addresses.iter().map(ToString::to_string).collect(),
        ),
        crate::ops_checks::DnsblResult::NotListed => (ListStatus::Clean, Vec::new()),
        // Non-loopback answers: a resolver rewriting NXDOMAIN, not a listing.
        crate::ops_checks::DnsblResult::LookupError => (ListStatus::Error, Vec::new()),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    pub zones: Vec<String>,
    /// Empty: the A/AAAA records of the mail hostname.
    #[serde(default)]
    pub ips: Vec<IpAddr>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            zones: DEFAULT_ZONES.iter().map(|z| (*z).to_owned()).collect(),
            ips: Vec::new(),
        }
    }
}

impl Settings {
    /// Normalized copy, or why it is refused.
    pub fn validated(mut self) -> Result<Self, &'static str> {
        for zone in &mut self.zones {
            *zone = zone.trim().trim_end_matches('.').to_ascii_lowercase();
        }
        self.zones.retain(|zone| !zone.is_empty());
        self.zones.dedup();
        if self.zones.len() > MAX_ZONES
            || !self
                .zones
                .iter()
                .all(|zone| crate::smtp_checks::valid_hostname(zone) && zone.contains('.'))
        {
            return Err("enter up to 10 blocklist zone names");
        }
        self.ips.dedup();
        if self.ips.len() > MAX_IPS || !self.ips.iter().all(|ip| public(*ip)) {
            return Err("enter up to 4 public IP addresses");
        }
        Ok(self)
    }
}

/// Worth checking against a blocklist: not loopback, private, link-local or unspecified.
pub fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast())
        }
        IpAddr::V6(v6) => {
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local())
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneResult {
    pub zone: String,
    pub status: ListStatus,
    #[serde(default)]
    pub codes: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpReport {
    pub ip: IpAddr,
    /// "configured" or "hostname".
    pub source: String,
    pub ptr: Vec<String>,
    /// The PTR lookup failed (timeout, SERVFAIL): `ptr` is unknown, not empty.
    #[serde(default)]
    pub ptr_error: bool,
    /// The mail hostname is a PTR name of this IP and resolves back to it.
    pub fcrdns: bool,
    pub lists: Vec<ZoneResult>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub checked_at: u64,
    pub hostname: String,
    pub ips: Vec<IpReport>,
    /// Why no IP could be checked.
    #[serde(default)]
    pub error: Option<String>,
}

impl Report {
    pub fn listings(&self) -> Vec<(IpAddr, &str)> {
        self.ips
            .iter()
            .flat_map(|ip| {
                ip.lists
                    .iter()
                    .filter(|list| list.status == ListStatus::Listed)
                    .map(move |list| (ip.ip, list.zone.as_str()))
            })
            .collect()
    }

    /// The overview tile (no `error` key: the tile reads that as unavailable).
    pub fn summary(&self) -> Value {
        let lists = || self.ips.iter().flat_map(|ip| ip.lists.iter());
        let listings: Vec<Value> = self
            .listings()
            .into_iter()
            .map(|(ip, zone)| json!({ "ip": ip, "zone": zone }))
            .collect();
        json!({
            "checked_at": self.checked_at,
            "ips": self.ips.len(),
            "listed": listings.len(),
            "listings": listings,
            "clean": lists().filter(|l| l.status == ListStatus::Clean).count(),
            "refused": lists().filter(|l| l.status == ListStatus::Refused).count(),
            "errors": lists().filter(|l| l.status == ListStatus::Error).count(),
            "no_ip": self.ips.is_empty(),
        })
    }
}

pub struct DnsblMonitor {
    resolver: Arc<dyn DnsResolver>,
    hostname: String,
    pool: Option<PgPool>,
    settings: Mutex<Settings>,
    report: Mutex<Option<Report>>,
    checking: tokio::sync::Mutex<()>,
    /// Orders settings saves and the startup load.
    writes: tokio::sync::Mutex<()>,
}

async fn bounded<T>(
    future: impl std::future::Future<Output = Result<T, DnsError>>,
) -> Result<T, DnsError> {
    tokio::time::timeout(LOOKUP_TIMEOUT, future)
        .await
        .unwrap_or(Err(DnsError::Timeout))
}

fn reverse_lookup_name(ip: IpAddr) -> String {
    let suffix = if ip.is_ipv4() {
        "in-addr.arpa"
    } else {
        "ip6.arpa"
    };
    format!("{}.{suffix}", crate::ops_checks::reverse_name(ip))
}

impl DnsblMonitor {
    pub fn new(resolver: Arc<dyn DnsResolver>, hostname: String, pool: Option<PgPool>) -> Self {
        Self {
            resolver,
            hostname: hostname.trim_end_matches('.').to_ascii_lowercase(),
            pool,
            settings: Mutex::new(Settings::default()),
            report: Mutex::new(None),
            checking: tokio::sync::Mutex::new(()),
            writes: tokio::sync::Mutex::new(()),
        }
    }

    pub fn settings(&self) -> Settings {
        self.settings
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub fn report(&self) -> Option<Report> {
        self.report
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn set_report(&self, report: Report) {
        *self.report.lock().unwrap_or_else(|p| p.into_inner()) = Some(report);
    }

    /// The configured IPs, or the public A/AAAA records of the hostname.
    async fn server_ips(&self, configured: &[IpAddr]) -> (Vec<IpAddr>, &'static str) {
        if !configured.is_empty() {
            return (configured.to_vec(), "configured");
        }
        let (v4, v6) = tokio::join!(
            bounded(self.resolver.a(&self.hostname)),
            bounded(self.resolver.aaaa(&self.hostname))
        );
        let ips = v4
            .unwrap_or_default()
            .into_iter()
            .map(IpAddr::V4)
            .chain(v6.unwrap_or_default().into_iter().map(IpAddr::V6))
            .filter(|ip| public(*ip))
            .take(MAX_IPS)
            .collect();
        (ips, "hostname")
    }

    /// PTR names of `ip` (`Err` when the lookup failed; NXDOMAIN / no data is
    /// an empty list) and whether the mail hostname is one of them and
    /// resolves back to `ip`.
    async fn reverse(&self, ip: IpAddr) -> (Result<Vec<String>, ()>, bool) {
        let names: Vec<String> = match bounded(
            self.resolver
                .lookup(&reverse_lookup_name(ip), RecordType::Ptr),
        )
        .await
        {
            Ok(records) => records
                .into_iter()
                .filter_map(|record| match record {
                    Record::Ptr(name) => Some(name.trim_end_matches('.').to_ascii_lowercase()),
                    _ => None,
                })
                .take(MAX_PTR_NAMES)
                .collect(),
            Err(DnsError::NxDomain | DnsError::NoData) => Vec::new(),
            Err(_) => return (Err(()), false),
        };
        let confirmed = names.contains(&self.hostname)
            && match ip {
                IpAddr::V4(v4) => bounded(self.resolver.a(&self.hostname))
                    .await
                    .is_ok_and(|all| all.contains(&v4)),
                IpAddr::V6(v6) => bounded(self.resolver.aaaa(&self.hostname))
                    .await
                    .is_ok_and(|all| all.contains(&v6)),
            };
        (Ok(names), confirmed)
    }

    async fn zone(&self, ip: IpAddr, zone: String, slots: &tokio::sync::Semaphore) -> ZoneResult {
        let _slot = slots.acquire().await;
        let name = format!("{}.{zone}", crate::ops_checks::reverse_name(ip));
        let (status, codes) = classify(bounded(self.resolver.a(&name)).await);
        ZoneResult {
            zone,
            status,
            codes,
        }
    }

    /// Resolve the IPs, then PTR and every zone for each (bounded).
    pub async fn check(&self) -> Report {
        let _running = self.checking.lock().await;
        self.check_locked().await
    }

    /// [`Self::check`] for a caller that holds `checking`.
    async fn check_locked(&self) -> Report {
        let settings = self.settings();
        let (ips, source) = self.server_ips(&settings.ips).await;
        let slots = tokio::sync::Semaphore::new(CONCURRENCY);
        let mut reports = Vec::new();
        for ip in &ips {
            let ((ptr, fcrdns), lists) = tokio::join!(
                self.reverse(*ip),
                futures_util::future::join_all(settings.zones.iter().map(|zone| self.zone(
                    *ip,
                    zone.clone(),
                    &slots
                )))
            );
            reports.push(IpReport {
                ip: *ip,
                source: source.to_owned(),
                ptr_error: ptr.is_err(),
                ptr: ptr.unwrap_or_default(),
                fcrdns,
                lists,
            });
        }
        let report = Report {
            checked_at: crate::util::unix_now(),
            hostname: self.hostname.clone(),
            error: ips.is_empty().then(|| {
                format!(
                    "No public IP address known: {} has no public A/AAAA record. Enter the server's IP addresses.",
                    self.hostname
                )
            }),
            ips: reports,
        };
        self.set_report(report.clone());
        if let Some(pool) = &self.pool
            && let Ok(value) = serde_json::to_value(&report)
            && save(pool, STATUS_KEY, &value).await.is_err()
        {
            eprintln!("rmail: the blocklist report could not be saved");
        }
        for (ip, zone) in report.listings() {
            eprintln!("rmail: server IP {ip} is listed on {zone}");
        }
        report
    }

    /// Load the stored settings and report, then check now and every 6 hours.
    ///
    /// Supervised with the listeners, so it returns only when `stop` fires:
    /// the loads fall back to defaults (a database that stays down is
    /// retried by the next save), [`Self::check`] cannot fail (lookup errors
    /// become per-zone results) and the arithmetic saturates.
    /// The IPs and zones saved in the admin center; defaults when none are stored.
    pub async fn load_settings(&self) {
        let Some(pool) = &self.pool else {
            return;
        };
        // Read and publish under the write lock: a save during the
        // read is not overwritten by the older stored value.
        let _writes = self.writes.lock().await;
        if let Some(settings) = crate::admin_settings::startup_setting(pool, SETTINGS_KEY)
            .await
            .and_then(|value| serde_json::from_value::<Settings>(value).ok())
            .and_then(|settings| settings.validated().ok())
        {
            *self.settings.lock().unwrap_or_else(|p| p.into_inner()) = settings;
        }
    }

    pub async fn run(
        self: Arc<Self>,
        mut stop: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), &'static str> {
        self.load_settings().await;
        if let Some(pool) = &self.pool
            && let Some(report) = crate::admin_settings::startup_setting(pool, STATUS_KEY)
                .await
                .and_then(|value| serde_json::from_value::<Report>(value).ok())
        {
            self.set_report(report);
        }
        loop {
            let due = self
                .report()
                .map(|report| report.checked_at.saturating_add(INTERVAL.as_secs()))
                .unwrap_or(0);
            // A stored time in the future (clock change) waits one interval at most.
            let wait =
                Duration::from_secs(due.saturating_sub(crate::util::unix_now())).min(INTERVAL);
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = stop.wait_for(|stop| *stop) => return Ok(()),
            }
            tokio::select! {
                _ = self.check() => {}
                _ = stop.wait_for(|stop| *stop) => return Ok(()),
            }
        }
    }

    pub fn router(self: Arc<Self>, authorizer: Arc<dyn AdminAuthorizer + Send + Sync>) -> Router {
        Router::new()
            .route("/api/v1/admin/dnsbl", get(show).put(update))
            .route("/api/v1/admin/dnsbl/check", post(check_now))
            .layer(axum::extract::DefaultBodyLimit::max(4096))
            .with_state(Arc::new(AdminState {
                monitor: self,
                authorizer,
            }))
    }
}

async fn save(pool: &PgPool, key: &str, value: &Value) -> Result<(), ()> {
    let saved = tokio::time::timeout(
        SAVE_TIMEOUT,
        sqlx::query(
            "INSERT INTO rmail.server_settings(key, value) VALUES($1, $2)
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value,
                revision = rmail.server_settings.revision + 1, updated_at = CURRENT_TIMESTAMP",
        )
        .bind(key)
        .bind(value)
        .execute(pool),
    )
    .await;
    matches!(saved, Ok(Ok(_))).then_some(()).ok_or(())
}

struct AdminState {
    monitor: Arc<DnsblMonitor>,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
}

fn reply(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

type Client = Option<axum::Extension<crate::http_guard::ClientAddr>>;

fn client_ip(client: Client) -> Option<IpAddr> {
    client.map(|axum::Extension(crate::http_guard::ClientAddr(ip))| ip)
}

fn status_json(monitor: &DnsblMonitor) -> Value {
    json!({
        "settings": monitor.settings(),
        "default_zones": DEFAULT_ZONES,
        "hostname": monitor.hostname,
        "report": monitor.report(),
        "running": monitor.checking.try_lock().is_err(),
    })
}

async fn show(State(state): State<Arc<AdminState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    Json(status_json(&state.monitor)).into_response()
}

async fn update(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    client: Client,
    Json(request): Json<Settings>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let settings = match request.validated() {
        Ok(settings) => settings,
        Err(message) => return reply(StatusCode::BAD_REQUEST, message),
    };
    let value = json!(settings);
    {
        // Save and publish together, so concurrent saves end with the
        // database and memory on the same settings.
        let _writes = state.monitor.writes.lock().await;
        if let Some(pool) = &state.monitor.pool
            && save(pool, SETTINGS_KEY, &value).await.is_err()
        {
            return reply(StatusCode::SERVICE_UNAVAILABLE, "settings unavailable");
        }
        *state
            .monitor
            .settings
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = settings;
    }
    crate::admin_audit::record_global(&headers, client_ip(client), "dnsbl_settings", "", value)
        .await;
    Json(status_json(&state.monitor)).into_response()
}

async fn check_now(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    client: Client,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let busy = || {
        reply(
            StatusCode::CONFLICT,
            "a blocklist check is running or ran less than a minute ago",
        )
    };
    let Ok(running) = state.monitor.checking.try_lock() else {
        return busy();
    };
    if state.monitor.report().is_some_and(|report| {
        crate::util::unix_now() < report.checked_at.saturating_add(MANUAL_COOLDOWN_SECS)
    }) {
        return busy();
    }
    let report = state.monitor.check_locked().await;
    drop(running);
    crate::admin_audit::record_global(
        &headers,
        client_ip(client),
        "dnsbl_check",
        "",
        json!({ "listed": report.listings().len() }),
    )
    .await;
    Json(status_json(&state.monitor)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::MemoryResolver;
    use tower::ServiceExt;

    fn v4(list: &[[u8; 4]]) -> Vec<Ipv4Addr> {
        list.iter().map(|o| Ipv4Addr::from(*o)).collect()
    }

    #[test]
    fn return_codes_are_listed_clean_or_refused() {
        assert_eq!(
            classify(Ok(v4(&[[127, 0, 0, 2], [127, 0, 0, 10]]))),
            (
                ListStatus::Listed,
                vec!["127.0.0.2".to_owned(), "127.0.0.10".to_owned()]
            )
        );
        assert_eq!(classify(Err(DnsError::NxDomain)).0, ListStatus::Clean);
        assert_eq!(classify(Err(DnsError::NoData)).0, ListStatus::Clean);
        assert_eq!(classify(Ok(Vec::new())).0, ListStatus::Clean);
        // Spamhaus: public resolver (254), typo (252), rate limited (255).
        for last in [252, 254, 255] {
            assert_eq!(
                classify(Ok(v4(&[[127, 255, 255, last]]))),
                (ListStatus::Refused, Vec::new())
            );
        }
        assert_eq!(classify(Err(DnsError::Refused)).0, ListStatus::Refused);
        assert_eq!(classify(Err(DnsError::Timeout)).0, ListStatus::Error);
        assert_eq!(classify(Err(DnsError::ServFail)).0, ListStatus::Error);
        // A resolver that rewrites NXDOMAIN to an ad server is no listing.
        assert_eq!(classify(Ok(v4(&[[203, 0, 113, 9]]))).0, ListStatus::Error);
    }

    #[test]
    fn settings_are_validated() {
        let ok = Settings {
            zones: vec![" Zen.Spamhaus.org. ".into(), "".into()],
            ips: vec!["192.0.2.1".parse().unwrap()],
        }
        .validated()
        .unwrap();
        assert_eq!(ok.zones, vec!["zen.spamhaus.org"]);
        for bad in [
            Settings {
                zones: vec!["bad zone".into()],
                ips: Vec::new(),
            },
            Settings {
                zones: (0..11).map(|i| format!("z{i}.example.org")).collect(),
                ips: Vec::new(),
            },
            Settings {
                zones: Vec::new(),
                ips: vec!["10.0.0.1".parse().unwrap()],
            },
            Settings {
                zones: Vec::new(),
                ips: vec!["127.0.0.1".parse().unwrap()],
            },
        ] {
            assert!(bad.validated().is_err());
        }
    }

    fn resolver() -> MemoryResolver {
        let mut dns = MemoryResolver::new();
        dns.insert(
            "mail.example.test",
            RecordType::A,
            vec![Record::A(Ipv4Addr::new(192, 0, 2, 1))],
        )
        .unwrap();
        dns.insert(
            "1.2.0.192.in-addr.arpa",
            RecordType::Ptr,
            vec![Record::Ptr("mail.example.test.".into())],
        )
        .unwrap();
        dns.insert(
            "1.2.0.192.bl.example.org",
            RecordType::A,
            vec![Record::A(Ipv4Addr::new(127, 0, 0, 2))],
        )
        .unwrap();
        dns.insert(
            "1.2.0.192.zen.example.org",
            RecordType::A,
            vec![Record::A(Ipv4Addr::new(127, 255, 255, 254))],
        )
        .unwrap();
        dns
    }

    fn monitor() -> Arc<DnsblMonitor> {
        let monitor = DnsblMonitor::new(Arc::new(resolver()), "mail.example.test".into(), None);
        *monitor.settings.lock().unwrap() = Settings {
            zones: vec![
                "bl.example.org".into(),
                "zen.example.org".into(),
                "clean.example.org".into(),
            ],
            ips: Vec::new(),
        };
        Arc::new(monitor)
    }

    #[tokio::test]
    async fn check_uses_hostname_ips_ptr_and_every_zone() {
        let report = monitor().check().await;
        assert_eq!(report.error, None);
        let ip = &report.ips[0];
        assert_eq!(ip.ip, "192.0.2.1".parse::<IpAddr>().unwrap());
        assert_eq!(ip.source, "hostname");
        assert_eq!(ip.ptr, vec!["mail.example.test"]);
        assert!(ip.fcrdns);
        let status: Vec<ListStatus> = ip.lists.iter().map(|l| l.status).collect();
        assert_eq!(
            status,
            vec![ListStatus::Listed, ListStatus::Refused, ListStatus::Clean]
        );
        let summary = report.summary();
        assert_eq!(summary["listed"], 1);
        assert_eq!(summary["refused"], 1);
        assert_eq!(summary["clean"], 1);
        assert_eq!(summary["listings"][0]["zone"], "bl.example.org");
    }

    #[tokio::test]
    async fn without_a_public_ip_the_report_says_so() {
        let monitor = DnsblMonitor::new(
            Arc::new(MemoryResolver::new()),
            "mail.example.test".into(),
            None,
        );
        let report = monitor.check().await;
        assert!(report.ips.is_empty());
        assert!(report.error.unwrap().contains("No public IP"));
    }

    fn failing_resolver() -> MemoryResolver {
        let mut dns = MemoryResolver::new();
        for (name, kind) in [
            ("mail.example.test", RecordType::A),
            ("mail.example.test", RecordType::Aaaa),
            ("7.2.0.192.in-addr.arpa", RecordType::Ptr),
            ("7.2.0.192.bl.example.org", RecordType::A),
        ] {
            dns.insert_error(name, kind, DnsError::ServFail).unwrap();
        }
        dns
    }

    #[tokio::test]
    async fn a_failing_resolver_gives_unknown_results_and_the_loop_keeps_running() {
        let monitor = Arc::new(DnsblMonitor::new(
            Arc::new(failing_resolver()),
            "mail.example.test".into(),
            None,
        ));
        *monitor.settings.lock().unwrap() = Settings {
            zones: vec!["bl.example.org".into()],
            ips: vec!["192.0.2.7".parse().unwrap()],
        };
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(monitor.clone().run(stopped));
        let report = loop {
            if let Some(report) = monitor.report() {
                break report;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        // SERVFAIL on the PTR is unknown, not "no PTR record".
        assert!(report.ips[0].ptr_error);
        assert!(report.ips[0].ptr.is_empty());
        assert_eq!(report.ips[0].lists[0].status, ListStatus::Error);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!task.is_finished(), "the monitor must only end on stop");
        stop.send(true).unwrap();
        assert_eq!(task.await.unwrap(), Ok(()));
    }

    #[tokio::test]
    async fn fcrdns_counts_only_the_mail_hostname() {
        let mut dns = MemoryResolver::new();
        dns.insert(
            "7.2.0.192.in-addr.arpa",
            RecordType::Ptr,
            vec![Record::Ptr("vps-7.hoster.net.".into())],
        )
        .unwrap();
        // The other name resolves back, but it is not ours.
        dns.insert(
            "vps-7.hoster.net",
            RecordType::A,
            vec![Record::A(Ipv4Addr::new(192, 0, 2, 7))],
        )
        .unwrap();
        let monitor = DnsblMonitor::new(Arc::new(dns), "mail.example.test".into(), None);
        let ip: IpAddr = "192.0.2.7".parse().unwrap();
        let (names, confirmed) = monitor.reverse(ip).await;
        assert_eq!(names, Ok(vec!["vps-7.hoster.net".to_owned()]));
        assert!(!confirmed);
        // NXDOMAIN is "no PTR record", not a lookup failure.
        let empty = DnsblMonitor::new(
            Arc::new(MemoryResolver::new()),
            "mail.example.test".into(),
            None,
        );
        assert_eq!(empty.reverse(ip).await, (Ok(Vec::new()), false));
    }

    #[tokio::test]
    async fn routes_need_auth_and_rate_limit_manual_checks() {
        const TOKEN: &str = "rmail-admin-token-0123456789";
        let app = monitor().router(Arc::new(
            crate::admin_auth::StaticToken::new(TOKEN).unwrap(),
        ));
        let call = |method: &str, uri: &str, auth: bool, body: &str| {
            let mut builder = axum::http::Request::builder()
                .method(method)
                .uri(uri)
                .header(axum::http::header::CONTENT_TYPE, "application/json");
            if auth {
                builder =
                    builder.header(axum::http::header::AUTHORIZATION, format!("Bearer {TOKEN}"));
            }
            builder
                .body(axum::body::Body::from(body.to_owned()))
                .unwrap()
        };
        for (method, uri, body) in [
            ("GET", "/api/v1/admin/dnsbl", ""),
            ("PUT", "/api/v1/admin/dnsbl", r#"{"zones":[]}"#),
            ("POST", "/api/v1/admin/dnsbl/check", ""),
        ] {
            let response = app
                .clone()
                .oneshot(call(method, uri, false, body))
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{method} {uri}"
            );
        }
        let first = app
            .clone()
            .oneshot(call("POST", "/api/v1/admin/dnsbl/check", true, ""))
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        let again = app
            .clone()
            .oneshot(call("POST", "/api/v1/admin/dnsbl/check", true, ""))
            .await
            .unwrap();
        assert_eq!(again.status(), StatusCode::CONFLICT);
        let bad = app
            .clone()
            .oneshot(call(
                "PUT",
                "/api/v1/admin/dnsbl",
                true,
                r#"{"zones":["x"],"ips":[]}"#,
            ))
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
        let saved = app
            .clone()
            .oneshot(call(
                "PUT",
                "/api/v1/admin/dnsbl",
                true,
                r#"{"zones":["bl.example.org"],"ips":["192.0.2.7"]}"#,
            ))
            .await
            .unwrap();
        assert_eq!(saved.status(), StatusCode::OK);
        let body = axum::body::to_bytes(saved.into_body(), 1 << 20)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["settings"]["ips"][0], "192.0.2.7");
        assert_eq!(body["report"]["ips"][0]["lists"][0]["status"], "listed");
    }
}
