//! DNS health check per accepted domain (MX, SPF, DKIM, DMARC) for the admin
//! center, through the configured resolver (`OUTBOUND_DNS_SERVER`).
//!
//! ```text
//! GET /api/v1/admin/dns-health?domain=example.com
//!   {"domain","hostname","resolver","score":{"points","grade"}|null,
//!    "checks":[{"name","status":"ok|warning|error|unknown","detail","records":[..]}],
//!    "publish":[{"type","name","value","live":[..],"status","optional"}]}
//! ```
//!
//! `publish` is the DNS wizard: the records to publish for the domain with
//! their live values. The score weighs MX, SPF, DKIM, DMARC, the server's
//! reverse DNS and blocklist status ([`crate::dnsbl_monitor`]); a check that
//! could not run (`unknown`) is left out of the score. Domain admins may call
//! it for their own domains.

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::admin_auth::AdminAuthorizer;
use crate::dns::{DnsError, DnsResolver, Record, RecordType};
use crate::dnsbl_monitor::{DnsblMonitor, ListStatus, Report};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Ok,
    Warning,
    Error,
    /// The check could not run; left out of the score.
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Check {
    pub name: &'static str,
    pub status: Status,
    pub detail: String,
    pub records: Vec<String>,
}

fn check(
    name: &'static str,
    status: Status,
    detail: impl Into<String>,
    records: Vec<String>,
) -> Check {
    Check {
        name,
        status,
        detail: detail.into(),
        records,
    }
}

/// MX: present, and pointing at this server's hostname.
pub fn evaluate_mx(exchanges: &[String], hostname: &str) -> Check {
    let hostname = hostname.trim_end_matches('.').to_ascii_lowercase();
    if exchanges.is_empty() {
        return check(
            "MX",
            Status::Error,
            "No MX record: other servers cannot deliver mail to this domain.",
            Vec::new(),
        );
    }
    let ours = exchanges
        .iter()
        .any(|e| e.trim_end_matches('.').eq_ignore_ascii_case(&hostname));
    if ours {
        check(
            "MX",
            Status::Ok,
            format!("Mail is delivered to {hostname}."),
            exchanges.to_vec(),
        )
    } else {
        check(
            "MX",
            Status::Warning,
            format!("No MX points at {hostname}; mail goes to another server."),
            exchanges.to_vec(),
        )
    }
}

/// SPF: exactly one `v=spf1` record, not `+all`.
pub fn evaluate_spf(txt: &[String]) -> Check {
    let spf: Vec<String> = txt
        .iter()
        .filter(|t| t.trim().to_ascii_lowercase().starts_with("v=spf1"))
        .cloned()
        .collect();
    match spf.as_slice() {
        [] => check(
            "SPF",
            Status::Error,
            "No SPF record: receivers cannot tell which servers may send for this domain.",
            spf,
        ),
        [record] => {
            let lower = record.to_ascii_lowercase();
            if lower
                .split_whitespace()
                .any(|term| term == "+all" || term == "all")
            {
                check(
                    "SPF",
                    Status::Error,
                    "SPF allows every server (+all); anyone can send as this domain.",
                    spf,
                )
            } else if lower
                .split_whitespace()
                .any(|term| term == "~all" || term == "-all")
            {
                check(
                    "SPF",
                    Status::Ok,
                    "One SPF record with a closing ~all/-all.",
                    spf,
                )
            } else {
                check(
                    "SPF",
                    Status::Warning,
                    "The SPF record has no ~all or -all at the end.",
                    spf,
                )
            }
        }
        _ => check(
            "SPF",
            Status::Error,
            "More than one SPF record: receivers treat SPF as broken.",
            spf,
        ),
    }
}

/// DKIM: the published key matches the signing key.
pub fn evaluate_dkim(expected: Option<(&str, &str)>, published: &[String]) -> Check {
    let Some((name, value)) = expected else {
        return check(
            "DKIM",
            Status::Warning,
            "No DKIM key on this server: outgoing mail is not signed.",
            Vec::new(),
        );
    };
    let key = |record: &str| {
        record
            .split(';')
            .find_map(|tag| tag.trim().strip_prefix("p="))
            .map(|p| p.chars().filter(|c| !c.is_whitespace()).collect::<String>())
    };
    let want = key(value);
    if published.is_empty() {
        return check(
            "DKIM",
            Status::Error,
            format!("{name} has no TXT record: publish the key shown on the DKIM page."),
            Vec::new(),
        );
    }
    if published.iter().any(|record| key(record) == want) {
        check(
            "DKIM",
            Status::Ok,
            format!("{name} publishes the signing key."),
            published.to_vec(),
        )
    } else {
        check(
            "DKIM",
            Status::Error,
            format!("{name} publishes a different key than this server signs with."),
            published.to_vec(),
        )
    }
}

/// DMARC: one `v=DMARC1` record; `p=none` only monitors.
pub fn evaluate_dmarc(txt: &[String]) -> Check {
    let dmarc: Vec<String> = txt
        .iter()
        .filter(|t| t.trim().to_ascii_uppercase().starts_with("V=DMARC1"))
        .cloned()
        .collect();
    match dmarc.as_slice() {
        [] => check(
            "DMARC",
            Status::Warning,
            "No DMARC record: receivers get no policy for failed SPF/DKIM.",
            dmarc,
        ),
        [record] => {
            let policy = record
                .split(';')
                .find_map(|tag| tag.trim().strip_prefix("p="))
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            match policy.as_str() {
                "reject" | "quarantine" => check(
                    "DMARC",
                    Status::Ok,
                    format!("DMARC policy {policy}."),
                    dmarc,
                ),
                "none" => check(
                    "DMARC",
                    Status::Warning,
                    "DMARC p=none only monitors; spoofed mail is still delivered.",
                    dmarc,
                ),
                _ => check(
                    "DMARC",
                    Status::Error,
                    "The DMARC record has no valid p= policy.",
                    dmarc,
                ),
            }
        }
        _ => check(
            "DMARC",
            Status::Error,
            "More than one DMARC record: receivers ignore DMARC.",
            dmarc,
        ),
    }
}

/// Whether an SPF record authorizes this server, evaluated left to right like
/// SPF: the first mechanism that matches decides (a pass qualifier covers,
/// `-`/`~`/`?` does not). Matches: `mx` (when the MX is ours),
/// `a:<hostname>`, an `ip4:`/`ip6:` range holding a server IP, `all`.
/// `None` when a mechanism before the decision cannot be evaluated here.
// shortcut: include:/redirect=/a/exists/ptr are not resolved, so reaching one
// makes the answer unknown; use a full SPF evaluator if one is added.
pub fn spf_covers(record: &str, hostname: &str, ips: &[IpAddr], mx_ours: bool) -> Option<bool> {
    let hostname = hostname.trim_end_matches('.').to_ascii_lowercase();
    for term in record.split_whitespace().skip(1) {
        let term = term.to_ascii_lowercase();
        let (pass, term) = match term.as_bytes().first() {
            Some(b'-' | b'~' | b'?') => (false, &term[1..]),
            Some(b'+') => (true, &term[1..]),
            _ => (true, &term[..]),
        };
        let (mechanism, argument) = term.split_once([':', '=']).unwrap_or((term, ""));
        let mechanism = mechanism.split('/').next().unwrap_or_default();
        let target = argument.split('/').next().unwrap_or_default();
        let matches = match mechanism {
            "all" => true,
            "mx" if argument.is_empty() => mx_ours,
            "a" if target.trim_end_matches('.') == hostname => true,
            "ip4" | "ip6" if ips.is_empty() => return None,
            "ip4" | "ip6" => ips.iter().any(|ip| cidr_contains(argument, *ip)),
            "include" | "redirect" | "exists" | "a" | "mx" | "ptr" => return None,
            // Other modifiers (exp=, unknown ones) do not match.
            _ => false,
        };
        if matches {
            return Some(pass);
        }
    }
    Some(false)
}

/// `addr[/len]` holds `ip` (same family only).
fn cidr_contains(range: &str, ip: IpAddr) -> bool {
    let (address, length) = range.split_once('/').unwrap_or((range, ""));
    let Ok(address) = address.parse::<IpAddr>() else {
        return false;
    };
    let (network, ip, bits) = match (address, ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) as u128, u32::from(b) as u128, 32),
        (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a), u128::from(b), 128),
        _ => return false,
    };
    let length = if length.is_empty() {
        bits
    } else {
        match length.parse::<u32>() {
            Ok(length) if length <= bits => length,
            _ => return false,
        }
    };
    length == 0 || network >> (bits - length) == ip >> (bits - length)
}

/// Reverse DNS of the server IPs (from the last blocklist check): each has a
/// PTR to the mail hostname that resolves back (FCrDNS).
pub fn evaluate_ptr(report: Option<&Report>, hostname: &str) -> Check {
    let hostname = hostname.trim_end_matches('.').to_ascii_lowercase();
    let Some(report) = report.filter(|report| !report.ips.is_empty()) else {
        let detail = report
            .and_then(|report| report.error.clone())
            .unwrap_or_else(|| "The server's reverse DNS has not been checked yet.".to_owned());
        return check("PTR", Status::Unknown, detail, Vec::new());
    };
    let records = report
        .ips
        .iter()
        .map(|ip| format!("{} -> {}", ip.ip, ip.ptr.join(", ")))
        .collect();
    if let Some(ip) = report.ips.iter().find(|ip| ip.ptr_error) {
        return check(
            "PTR",
            Status::Unknown,
            format!(
                "The PTR lookup of {} failed; it is checked again later.",
                ip.ip
            ),
            records,
        );
    }
    if let Some(ip) = report.ips.iter().find(|ip| ip.ptr.is_empty()) {
        return check(
            "PTR",
            Status::Error,
            format!(
                "{} has no PTR record: many receivers reject mail from it.",
                ip.ip
            ),
            records,
        );
    }
    match report
        .ips
        .iter()
        // `fcrdns` is about the mail hostname only (see IpReport).
        .find(|ip| !ip.fcrdns || !ip.ptr.contains(&hostname))
    {
        Some(ip) => check(
            "PTR",
            Status::Warning,
            format!(
                "The PTR of {} is {}, not {hostname} resolving back to it.",
                ip.ip,
                ip.ptr.join(", ")
            ),
            records,
        ),
        None => check(
            "PTR",
            Status::Ok,
            format!("The server IPs point back to {hostname} (forward-confirmed)."),
            records,
        ),
    }
}

/// Blocklist status of the server IPs (from the last blocklist check).
pub fn evaluate_blocklists(report: Option<&Report>) -> Check {
    const NAME: &str = "Blocklists";
    let Some(report) = report.filter(|report| !report.ips.is_empty()) else {
        return check(NAME, Status::Unknown, "Not checked yet.", Vec::new());
    };
    let records: Vec<String> = report
        .listings()
        .iter()
        .map(|(ip, zone)| format!("{ip} listed on {zone}"))
        .collect();
    if !records.is_empty() {
        return check(
            NAME,
            Status::Error,
            format!("Listed: {}.", records.join(", ")),
            records,
        );
    }
    let lists = || report.ips.iter().flat_map(|ip| ip.lists.iter());
    let count = |status| lists().filter(|list| list.status == status).count();
    let (clean, refused) = (count(ListStatus::Clean), count(ListStatus::Refused));
    if clean == 0 {
        let detail = if refused > 0 {
            "No blocklist could be checked through this resolver (query refused)."
        } else if lists().next().is_none() {
            "No blocklists configured."
        } else {
            "The blocklist lookups failed."
        };
        return check(NAME, Status::Unknown, detail, records);
    }
    let mut detail = format!("Not listed ({clean} checks).");
    if refused > 0 {
        detail.push_str(&format!(" {refused} not possible through this resolver."));
    }
    check(NAME, Status::Ok, detail, records)
}

/// Score weight of each check.
fn weight(name: &str) -> u32 {
    match name {
        "MX" | "SPF" | "DKIM" => 20,
        "DMARC" | "PTR" => 15,
        "Blocklists" => 10,
        _ => 0,
    }
}

/// 0-100 and a grade; ok counts fully, warning half, unknown not at all.
pub fn score(checks: &[Check]) -> Option<(u32, &'static str)> {
    let (mut earned, mut possible) = (0, 0);
    for item in checks {
        let weight = weight(item.name) * 2;
        match item.status {
            Status::Ok => earned += weight,
            Status::Warning => earned += weight / 2,
            Status::Error => {}
            Status::Unknown => continue,
        }
        possible += weight;
    }
    (possible > 0).then(|| {
        let points = (earned * 100 + possible / 2) / possible;
        let grade = match points {
            90.. => "A",
            75..=89 => "B",
            60..=74 => "C",
            40..=59 => "D",
            _ => "F",
        };
        (points, grade)
    })
}

/// SPF to publish: the current record when it covers this server, else the
/// current record with `a:<hostname>` added, else a new one. A `+all`/`?all`
/// or missing ending becomes `~all`.
pub fn suggest_spf(hostname: &str, spf: &[String], covered: Option<bool>) -> String {
    let [record] = spf else {
        return format!("v=spf1 a:{hostname} ~all");
    };
    let mechanism = format!("a:{hostname}");
    let mut terms: Vec<&str> = record
        .split_whitespace()
        .filter(|term| !matches!(term.to_ascii_lowercase().as_str(), "all" | "+all" | "?all"))
        .collect();
    let at = terms
        .iter()
        .position(|term| term.ends_with("all") || term.starts_with("redirect="))
        .unwrap_or(terms.len());
    if covered == Some(false) {
        terms.insert(at, &mechanism);
    }
    if !terms
        .iter()
        .any(|term| term.ends_with("all") || term.starts_with("redirect="))
    {
        terms.push("~all");
    }
    terms.join(" ")
}

/// DMARC to publish: keep an enforcing record; quarantine once SPF and DKIM
/// pass, otherwise start with monitoring. No rua: rmail does not collect reports.
/// One existing p=none record keeps its other tags (rua, pct, ...).
pub fn suggest_dmarc(dmarc: &Check, spf_ok: bool, dkim_ok: bool) -> String {
    let policy = if spf_ok && dkim_ok {
        "quarantine"
    } else {
        "none"
    };
    match dmarc.records.as_slice() {
        [record] if dmarc.status == Status::Ok => record.clone(),
        [record] if dmarc.status == Status::Warning => record
            .split(';')
            .map(|tag| match tag.trim().strip_prefix("p=") {
                Some(_) => format!(" p={policy}"),
                None => tag.to_owned(),
            })
            .collect::<Vec<_>>()
            .join(";"),
        _ if policy == "quarantine" => "v=DMARC1; p=quarantine; adkim=r; aspf=r".to_owned(),
        _ => "v=DMARC1; p=none".to_owned(),
    }
}

/// One record of the DNS wizard.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Publish {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub name: String,
    pub value: String,
    pub live: Vec<String>,
    /// ok, mismatch, missing, unknown (not looked up) or unchecked.
    pub status: &'static str,
    pub optional: bool,
}

/// Values of one record set: empty when it does not exist, `Err` when the
/// lookup failed, timed out or there is no resolver.
pub(crate) type Live = Result<Vec<String>, ()>;

/// The `k=v` tags of a TXT record in order; `None` when a tag is malformed.
fn txt_tags(record: &str) -> Option<Vec<(String, String)>> {
    record
        .split(';')
        .map(str::trim)
        .filter(|tag| !tag.is_empty())
        .map(|tag| {
            let (key, value) = tag.split_once('=')?;
            let (key, value) = (key.trim(), value.trim());
            (!key.is_empty() && !value.is_empty()).then(|| (key.to_owned(), value.to_owned()))
        })
        .collect()
}

/// An `_mta-sts` record (RFC 8461 §3.1): `v=STSv1` first, then an `id` of
/// 1-32 alphanumerics equal to the expected one.
fn sts_record_matches(record: &str, expected: &str) -> bool {
    let id = |record: &str| {
        let tags = txt_tags(record)?;
        tags.first().filter(|(k, v)| k == "v" && v == "STSv1")?;
        tags.iter()
            .find(|(k, _)| k == "id")
            .map(|(_, v)| v.clone())
            .filter(|v| (1..=32).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_alphanumeric()))
    };
    id(record).is_some_and(|found| Some(found) == id(expected))
}

/// A TLS-RPT record (RFC 8460 §3): `v=TLSRPTv1` first and a `rua` of
/// `mailto:` or `https:` addresses.
fn valid_tlsrpt(record: &str) -> bool {
    let Some(tags) = txt_tags(record) else {
        return false;
    };
    tags.first()
        .is_some_and(|(k, v)| k == "v" && v == "TLSRPTv1")
        && tags
            .iter()
            .find(|(k, _)| k == "rua")
            .is_some_and(|(_, rua)| {
                rua.split(',').map(str::trim).all(|uri| {
                    let lower = uri.to_ascii_lowercase();
                    lower
                        .strip_prefix("mailto:")
                        .is_some_and(|address| address.contains('@') && !address.ends_with('@'))
                        || lower
                            .strip_prefix("https://")
                            .is_some_and(|rest| !rest.is_empty())
                })
            })
}

fn publish(
    kind: &'static str,
    name: impl Into<String>,
    value: impl Into<String>,
    live: &Live,
    ok: bool,
) -> Publish {
    let status = match live {
        Err(()) => "unknown",
        Ok(_) if ok => "ok",
        Ok(values) if values.is_empty() => "missing",
        Ok(_) => "mismatch",
    };
    Publish {
        kind,
        name: name.into(),
        value: value.into(),
        live: live.clone().unwrap_or_default(),
        status,
        optional: false,
    }
}

pub(crate) async fn live(
    resolver: Option<&dyn DnsResolver>,
    name: &str,
    record_type: RecordType,
) -> Live {
    let resolver = resolver.ok_or(())?;
    match tokio::time::timeout(LOOKUP_TIMEOUT, resolver.lookup(name, record_type)).await {
        Ok(Ok(records)) => Ok(records
            .into_iter()
            .map(|record| match record {
                Record::Mx { exchange, .. } => exchange,
                Record::Txt(text) | Record::Ptr(text) | Record::Cname(text) => text,
                Record::A(ip) => ip.to_string(),
                Record::Aaaa(ip) => ip.to_string(),
            })
            .take(MAX_VALUES)
            .collect()),
        Ok(Err(DnsError::NxDomain | DnsError::NoData)) => Ok(Vec::new()),
        _ => Err(()),
    }
}

pub struct DnsHealthState {
    pub(crate) resolver: Option<Arc<dyn DnsResolver>>,
    /// Primary server only: blocklists poison answers to public resolvers.
    dnsbl_resolver: Option<Arc<dyn DnsResolver>>,
    pub(crate) hostname: String,
    /// The policy rmail serves; its id goes into `_mta-sts` TXT.
    mta_sts_policy: String,
    pub(crate) dkim_dir: Option<PathBuf>,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    dnsbl: Option<Arc<DnsblMonitor>>,
}

impl DnsHealthState {
    /// `OUTBOUND_DNS_SERVER` picks the resolver; without it the check reports
    /// that it is not configured.
    pub fn from_lookup(
        lookup: impl Fn(&str) -> Option<String>,
        hostname: String,
        authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    ) -> Result<Self, &'static str> {
        let resolver = crate::dns::outbound_resolver(&lookup)?;
        let dnsbl_resolver = crate::dns::dnsbl_resolver(&lookup)?;
        Ok(Self {
            resolver,
            dnsbl_resolver,
            mta_sts_policy: crate::mta_sts::own_policy(
                crate::mta_sts::serving_mode(&lookup)?,
                &hostname,
            ),
            hostname,
            dkim_dir: lookup("DKIM_KEY_DIR").map(PathBuf::from),
            authorizer,
            dnsbl: None,
        })
    }

    /// Blocklist monitoring of the server IPs, when a resolver is configured.
    /// Run [`DnsblMonitor::run`] for the periodic check.
    pub fn with_dnsbl(mut self, pool: Option<sqlx::PgPool>) -> Self {
        self.dnsbl = self
            .dnsbl_resolver
            .clone()
            .map(|resolver| Arc::new(DnsblMonitor::new(resolver, self.hostname.clone(), pool)));
        self
    }

    pub fn dnsbl(&self) -> Option<Arc<DnsblMonitor>> {
        self.dnsbl.clone()
    }

    pub fn router(self: Arc<Self>) -> Router {
        let dnsbl = self
            .dnsbl
            .clone()
            .map(|monitor| monitor.router(self.authorizer.clone()));
        let router = Router::new()
            .route("/api/v1/admin/dns-health", get(health))
            .route("/api/v1/admin/dns-lookup", get(lookup))
            .with_state(self);
        match dnsbl {
            Some(dnsbl) => router.merge(dnsbl),
            None => router,
        }
    }
}

/// What the diagnostics tool looks up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Ip(std::net::IpAddr),
    Domain(String),
}

/// An IP address or a host/domain name; anything else is refused.
pub fn parse_target(raw: &str) -> Option<Target> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > 253 {
        return None;
    }
    if let Ok(ip) = raw.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
        return Some(Target::Ip(ip));
    }
    let domain = raw.trim_end_matches('.').to_ascii_lowercase();
    crate::smtp_checks::valid_hostname(&domain).then_some(Target::Domain(domain))
}

const LOOKUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
/// Values shown per record type.
const MAX_VALUES: usize = 20;

/// One record set of the diagnostics answer.
async fn record_set(
    resolver: &dyn DnsResolver,
    label: &str,
    name: &str,
    record_type: RecordType,
    keep: fn(&str) -> bool,
) -> serde_json::Value {
    let answer = tokio::time::timeout(LOOKUP_TIMEOUT, resolver.lookup(name, record_type)).await;
    let (values, error): (Vec<String>, Option<&str>) = match answer {
        Ok(Ok(records)) => (
            records
                .into_iter()
                .filter_map(|record| match record {
                    Record::A(ip) => Some(ip.to_string()),
                    Record::Aaaa(ip) => Some(ip.to_string()),
                    Record::Mx {
                        preference,
                        exchange,
                    } => Some(format!("{preference} {exchange}")),
                    Record::Txt(text) | Record::Ptr(text) => Some(text),
                    Record::Cname(_) => None,
                })
                .filter(|value| keep(value))
                .take(MAX_VALUES)
                .collect(),
            None,
        ),
        Ok(Err(DnsError::NxDomain | DnsError::NoData)) => (Vec::new(), None),
        Ok(Err(_)) => (Vec::new(), Some("lookup failed")),
        Err(_) => (Vec::new(), Some("timed out")),
    };
    json!({ "type": label, "name": name, "values": values, "error": error })
}

#[derive(Deserialize)]
struct LookupQuery {
    target: String,
}

/// MX, A/AAAA, SPF and DMARC of a domain, or PTR (and its forward records)
/// of an IP address, through the configured resolver.
async fn lookup(
    State(state): State<Arc<DnsHealthState>>,
    headers: HeaderMap,
    Query(query): Query<LookupQuery>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    }
    let Some(resolver) = state.resolver.as_deref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "set OUTBOUND_DNS_SERVER to run DNS lookups" })),
        )
            .into_response();
    };
    let Some(target) = parse_target(&query.target) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "enter a domain name or an IP address" })),
        )
            .into_response();
    };
    let all = |_: &str| true;
    let records = match &target {
        Target::Ip(ip) => {
            let suffix = if ip.is_ipv4() {
                "in-addr.arpa"
            } else {
                "ip6.arpa"
            };
            let name = format!("{}.{suffix}", crate::ops_checks::reverse_name(*ip));
            let ptr = record_set(resolver, "PTR", &name, RecordType::Ptr, all).await;
            let mut records = vec![ptr.clone()];
            // Forward-confirm the first PTR name (FCrDNS).
            if let Some(host) = ptr["values"][0].as_str() {
                let host = host.trim_end_matches('.').to_owned();
                records.push(record_set(resolver, "A", &host, RecordType::A, all).await);
                records.push(record_set(resolver, "AAAA", &host, RecordType::Aaaa, all).await);
            }
            records
        }
        Target::Domain(domain) => vec![
            record_set(resolver, "MX", domain, RecordType::Mx, all).await,
            record_set(resolver, "A", domain, RecordType::A, all).await,
            record_set(resolver, "AAAA", domain, RecordType::Aaaa, all).await,
            record_set(resolver, "SPF", domain, RecordType::Txt, |text| {
                text.trim().to_ascii_lowercase().starts_with("v=spf1")
            })
            .await,
            record_set(
                resolver,
                "DMARC",
                &format!("_dmarc.{domain}"),
                RecordType::Txt,
                |text| text.trim().to_ascii_uppercase().starts_with("V=DMARC1"),
            )
            .await,
        ],
    };
    let target = match target {
        Target::Ip(ip) => ip.to_string(),
        Target::Domain(domain) => domain,
    };
    Json(json!({ "target": target, "records": records })).into_response()
}

#[derive(Deserialize)]
struct HealthQuery {
    domain: String,
}

async fn health(
    State(state): State<Arc<DnsHealthState>>,
    headers: HeaderMap,
    Query(query): Query<HealthQuery>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    }
    let domain = query
        .domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if !crate::smtp_checks::valid_hostname(&domain) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid domain" })),
        )
            .into_response();
    }
    if crate::admin_scope::domain_scope(&headers)
        .is_some_and(|scope| !crate::admin_scope::domain_allowed(&scope, &domain))
    {
        return crate::admin_scope::outside();
    }
    Json(evaluate_domain(&state, &domain).await).into_response()
}

/// Checks, score and wizard records of one domain. Without a resolver the
/// records are still listed, with unknown live values.
pub(crate) async fn evaluate_domain(state: &DnsHealthState, domain: &str) -> serde_json::Value {
    let hostname = state.hostname.trim_end_matches('.').to_ascii_lowercase();
    let resolver = state.resolver.as_deref();
    let unknown = |name: &'static str| {
        let detail = if resolver.is_some() {
            "The DNS lookup failed; try again later."
        } else {
            "Set OUTBOUND_DNS_SERVER to check the published records."
        };
        check(name, Status::Unknown, detail, Vec::new())
    };
    let expected = match state.dkim_dir.clone() {
        Some(dir) => {
            let domain = domain.to_owned();
            tokio::task::spawn_blocking(move || {
                crate::dkim_admin::DkimStore::new(&dir)
                    .list()
                    .ok()?
                    .into_iter()
                    .find(|entry| entry.domain == domain)
            })
            .await
            .ok()
            .flatten()
        }
        None => None,
    };
    let dmarc_name = format!("_dmarc.{domain}");
    let autoconfig_name = format!("autoconfig.{domain}");
    let autodiscover_name = format!("autodiscover.{domain}");
    let sts_name = format!("_mta-sts.{domain}");
    let sts_host = format!("mta-sts.{domain}");
    let tlsrpt_name = format!("_smtp._tls.{domain}");
    let dkim_lookup = async {
        match &expected {
            Some(entry) => live(resolver, &entry.dns_name, RecordType::Txt).await,
            None => Ok(Vec::new()),
        }
    };
    let (mx_live, root_txt, dmarc_txt, dkim_txt, autoconfig, autodiscover) = tokio::join!(
        live(resolver, domain, RecordType::Mx),
        live(resolver, domain, RecordType::Txt),
        live(resolver, &dmarc_name, RecordType::Txt),
        dkim_lookup,
        live(resolver, &autoconfig_name, RecordType::Cname),
        live(resolver, &autodiscover_name, RecordType::Cname),
    );
    let (sts_txt, sts_cname, tlsrpt_txt) = tokio::join!(
        live(resolver, &sts_name, RecordType::Txt),
        live(resolver, &sts_host, RecordType::Cname),
        live(resolver, &tlsrpt_name, RecordType::Txt),
    );
    let report = state.dnsbl.as_ref().and_then(|monitor| monitor.report());
    let ips: Vec<IpAddr> = report
        .iter()
        .flat_map(|report| report.ips.iter().map(|ip| ip.ip))
        .collect();

    let mx = match &mx_live {
        Ok(exchanges) => evaluate_mx(exchanges, &hostname),
        Err(()) => unknown("MX"),
    };
    let spf_live: Live = root_txt.as_ref().map_err(|_| ()).map(|records| {
        records
            .iter()
            .filter(|t| t.trim().to_ascii_lowercase().starts_with("v=spf1"))
            .cloned()
            .collect()
    });
    let spf_records = spf_live.clone().unwrap_or_default();
    let covered = match spf_records.as_slice() {
        [record] => spf_covers(record, &hostname, &ips, mx.status == Status::Ok),
        _ => Some(false),
    };
    let spf = match &spf_live {
        Ok(records) => {
            let mut spf = evaluate_spf(records);
            if spf.status != Status::Error {
                match covered {
                    Some(true) => {}
                    Some(false) => {
                        spf.status = Status::Warning;
                        spf.detail = format!("The SPF record does not include {hostname}.");
                    }
                    // Not counted as passing: unknown in the score, the
                    // wizard state and the DMARC suggestion.
                    None if spf.status == Status::Ok => {
                        spf.status = Status::Unknown;
                        spf.detail = "One SPF record; whether it includes this server depends on include/redirect/a terms that are not followed here.".to_owned();
                    }
                    None => {}
                }
            }
            spf
        }
        Err(()) => unknown("SPF"),
    };
    let dkim = match (&expected, &dkim_txt) {
        (Some(entry), Ok(records)) => {
            evaluate_dkim(Some((&entry.dns_name, &entry.dns_value)), records)
        }
        (Some(_), Err(())) => unknown("DKIM"),
        (None, _) => evaluate_dkim(None, &[]),
    };
    let dmarc = match &dmarc_txt {
        Ok(records) => evaluate_dmarc(records),
        Err(()) => unknown("DMARC"),
    };
    let ptr = evaluate_ptr(report.as_ref(), &hostname);
    let blocklists = evaluate_blocklists(report.as_ref());

    let mut records = vec![
        publish(
            "MX",
            domain,
            format!("10 {hostname}."),
            &mx_live,
            mx.status == Status::Ok,
        ),
        publish(
            "TXT",
            domain,
            suggest_spf(&hostname, &spf_records, covered),
            &spf_live,
            spf.status == Status::Ok,
        ),
    ];
    if spf.status == Status::Unknown {
        records[1].status = "unknown";
    }
    if let Some(entry) = &expected {
        records.push(publish(
            "TXT",
            entry.dns_name.clone(),
            entry.dns_value.clone(),
            &dkim_txt,
            dkim.status == Status::Ok,
        ));
    }
    let dmarc_live: Live = dmarc_txt
        .as_ref()
        .map_err(|_| ())
        .map(|_| dmarc.records.clone());
    let dmarc_value = suggest_dmarc(&dmarc, spf.status == Status::Ok, dkim.status == Status::Ok);
    // p=none published as suggested (SPF or DKIM not passing yet) matches too.
    let dmarc_ok = dmarc.status == Status::Ok || dmarc.records == [dmarc_value.clone()];
    records.push(publish(
        "TXT",
        dmarc_name,
        dmarc_value,
        &dmarc_live,
        dmarc_ok,
    ));
    // Account setup (Thunderbird autoconfig, Outlook autodiscover) is served
    // by rmail's HTTP listener under the mail hostname.
    // MTA-STS: rmail serves the policy itself at mta-sts.<domain>.
    let sts_value = format!(
        "v=STSv1; id={}",
        crate::mta_sts::policy_id(&state.mta_sts_policy)
    );
    let sts_ok = sts_txt
        .as_ref()
        .is_ok_and(|records| records.iter().any(|r| sts_record_matches(r, &sts_value)));
    records.push(Publish {
        optional: true,
        ..publish("TXT", sts_name, sts_value, &sts_txt, sts_ok)
    });
    let tlsrpt_ok = tlsrpt_txt
        .as_ref()
        .is_ok_and(|records| records.iter().any(|r| valid_tlsrpt(r)));
    records.push(Publish {
        optional: true,
        ..publish(
            "TXT",
            tlsrpt_name,
            format!("v=TLSRPTv1; rua=mailto:postmaster@{domain}"),
            &tlsrpt_txt,
            tlsrpt_ok,
        )
    });
    for (name, live) in [
        (autoconfig_name, &autoconfig),
        (autodiscover_name, &autodiscover),
        (sts_host, &sts_cname),
    ] {
        let ok = live.as_ref().is_ok_and(|names| {
            names
                .iter()
                .any(|name| name.trim_end_matches('.').eq_ignore_ascii_case(&hostname))
        });
        records.push(Publish {
            optional: true,
            ..publish("CNAME", name, format!("{hostname}."), live, ok)
        });
    }
    // The resolver has no SRV support: shown, not checked (RFC 6186, 8314, 6764).
    for (service, port) in [
        ("_autodiscover", 443),
        ("_imaps", 993),
        ("_submission", 587),
        ("_submissions", 465),
        ("_caldavs", 443),
        ("_carddavs", 443),
    ] {
        records.push(Publish {
            kind: "SRV",
            name: format!("{service}._tcp.{domain}"),
            value: format!("0 1 {port} {hostname}."),
            live: Vec::new(),
            status: "unchecked",
            optional: true,
        });
    }
    for ip in report.iter().flat_map(|report| report.ips.iter()) {
        let suffix = if ip.ip.is_ipv4() {
            "in-addr.arpa"
        } else {
            "ip6.arpa"
        };
        records.push(publish(
            "PTR",
            format!("{}.{suffix}", crate::ops_checks::reverse_name(ip.ip)),
            format!("{hostname}."),
            &(!ip.ptr_error).then(|| ip.ptr.clone()).ok_or(()),
            ip.fcrdns && ip.ptr.contains(&hostname),
        ));
    }

    let checks = [mx, spf, dkim, dmarc, ptr, blocklists];
    let score = score(&checks).map(|(points, grade)| json!({ "points": points, "grade": grade }));
    json!({
        "domain": domain,
        "hostname": hostname,
        "resolver": resolver.is_some(),
        "score": score,
        "checks": checks,
        "publish": records,
        "checked_at": report.map(|report| report.checked_at),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| (*v).to_owned()).collect()
    }

    #[test]
    fn mx_spf_dkim_dmarc_rules() {
        assert_eq!(
            evaluate_mx(&s(&["mail.example.com."]), "mail.example.com").status,
            Status::Ok
        );
        assert_eq!(
            evaluate_mx(&s(&["mx.other.net"]), "mail.example.com").status,
            Status::Warning
        );
        assert_eq!(evaluate_mx(&[], "mail.example.com").status, Status::Error);

        assert_eq!(evaluate_spf(&s(&["v=spf1 mx -all"])).status, Status::Ok);
        assert_eq!(evaluate_spf(&s(&["v=spf1 +all"])).status, Status::Error);
        assert_eq!(
            evaluate_spf(&s(&["v=spf1 mx", "google-site-verification=x"])).status,
            Status::Warning
        );
        assert_eq!(
            evaluate_spf(&s(&["v=spf1 mx -all", "v=spf1 a -all"])).status,
            Status::Error
        );
        assert_eq!(evaluate_spf(&s(&["other"])).status, Status::Error);

        let value = "v=DKIM1; k=rsa; p=ABC DEF";
        assert_eq!(
            evaluate_dkim(
                Some(("s._domainkey.x", value)),
                &s(&["v=DKIM1;k=rsa;p=ABCDEF"])
            )
            .status,
            Status::Ok
        );
        assert_eq!(
            evaluate_dkim(Some(("s._domainkey.x", value)), &s(&["v=DKIM1; p=OTHER"])).status,
            Status::Error
        );
        assert_eq!(
            evaluate_dkim(Some(("s._domainkey.x", value)), &[]).status,
            Status::Error
        );
        assert_eq!(evaluate_dkim(None, &[]).status, Status::Warning);

        assert_eq!(
            evaluate_dmarc(&s(&["v=DMARC1; p=reject; rua=mailto:x@y"])).status,
            Status::Ok
        );
        assert_eq!(
            evaluate_dmarc(&s(&["v=DMARC1; p=none"])).status,
            Status::Warning
        );
        assert_eq!(evaluate_dmarc(&[]).status, Status::Warning);
        assert_eq!(
            evaluate_dmarc(&s(&["v=DMARC1; p=bogus"])).status,
            Status::Error
        );
    }

    #[test]
    fn diagnostics_targets_are_validated() {
        assert_eq!(
            parse_target(" Example.COM. "),
            Some(Target::Domain("example.com".into()))
        );
        assert_eq!(
            parse_target("192.0.2.1"),
            Some(Target::Ip("192.0.2.1".parse().unwrap()))
        );
        assert_eq!(
            parse_target("[2001:db8::1]"),
            Some(Target::Ip("2001:db8::1".parse().unwrap()))
        );
        for bad in [
            "",
            "   ",
            "bad domain",
            "a@example.com",
            "example.com/path",
            "-x.example",
            "x;rm -rf",
            &"a".repeat(300),
        ] {
            assert_eq!(parse_target(bad), None, "{bad:?}");
        }
    }

    #[tokio::test]
    async fn lookup_requires_authorization_and_a_resolver() {
        use tower::ServiceExt;
        let state = |token: &str| {
            Arc::new(
                DnsHealthState::from_lookup(
                    |_| None,
                    "mail.example.test".into(),
                    Arc::new(crate::admin_auth::StaticToken::new(token).unwrap()),
                )
                .unwrap(),
            )
            .router()
        };
        let token = "rmail-admin-token-0123456789";
        let get = |auth: bool| {
            let mut builder =
                axum::http::Request::get("/api/v1/admin/dns-lookup?target=example.com");
            if auth {
                builder =
                    builder.header(axum::http::header::AUTHORIZATION, format!("Bearer {token}"));
            }
            builder.body(axum::body::Body::empty()).unwrap()
        };
        let refused = state(token).oneshot(get(false)).await.unwrap();
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
        let unconfigured = state(token).oneshot(get(true)).await.unwrap();
        assert_eq!(unconfigured.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|ip| ip.parse().unwrap()).collect()
    }

    #[test]
    fn spf_coverage_of_this_server() {
        let host = "mail.example.com";
        let ours = ips(&["192.0.2.10", "2001:db8::25"]);
        let covers = |record: &str, mx_ours| spf_covers(record, host, &ours, mx_ours);
        assert_eq!(covers("v=spf1 mx -all", true), Some(true));
        assert_eq!(covers("v=spf1 mx -all", false), Some(false));
        assert_eq!(covers("v=spf1 a:MAIL.example.com ~all", false), Some(true));
        assert_eq!(covers("v=spf1 ip4:192.0.2.0/24 -all", false), Some(true));
        assert_eq!(covers("v=spf1 +ip4:192.0.2.10 -all", false), Some(true));
        assert_eq!(covers("v=spf1 ip6:2001:db8::/32 -all", false), Some(true));
        assert_eq!(
            covers("v=spf1 ip4:198.51.100.0/24 -all", false),
            Some(false)
        );
        // A fail/softfail qualifier never authorizes.
        assert_eq!(
            covers("v=spf1 -ip4:192.0.2.10 ~a:mail.example.com -all", false),
            Some(false)
        );
        assert_eq!(covers("v=spf1 include:_spf.example.net -all", false), None);
        assert_eq!(covers("v=spf1 redirect=_spf.example.net", false), None);
        assert_eq!(covers("v=spf1 a -all", false), None);
        // The first matching mechanism decides, negative ones too.
        assert_eq!(covers("v=spf1 -ip4:192.0.2.10 mx -all", true), Some(false));
        assert_eq!(covers("v=spf1 ~all mx", true), Some(false));
        assert_eq!(
            covers("v=spf1 mx include:_spf.x.net -all", true),
            Some(true)
        );
        // An earlier term that cannot be evaluated makes it unknown.
        assert_eq!(covers("v=spf1 include:_spf.x.net mx -all", true), None);
        assert_eq!(covers("v=spf1 exp=explain.x.net mx -all", true), Some(true));
        // Without known IPs an ip4 range cannot be judged.
        assert_eq!(
            spf_covers("v=spf1 ip4:192.0.2.0/24 -all", host, &[], false),
            None
        );
        assert!(cidr_contains("0.0.0.0/0", "203.0.113.1".parse().unwrap()));
        assert!(!cidr_contains("192.0.2.0/33", "192.0.2.1".parse().unwrap()));
        assert!(!cidr_contains(
            "192.0.2.0/24",
            "2001:db8::1".parse().unwrap()
        ));
    }

    #[test]
    fn record_suggestions() {
        let host = "mail.example.com";
        assert_eq!(
            suggest_spf(host, &[], Some(false)),
            "v=spf1 a:mail.example.com ~all"
        );
        assert_eq!(
            suggest_spf(host, &s(&["v=spf1 include:x.net -all"]), Some(false)),
            "v=spf1 include:x.net a:mail.example.com -all"
        );
        assert_eq!(
            suggest_spf(host, &s(&["v=spf1 mx -all"]), Some(true)),
            "v=spf1 mx -all"
        );
        assert_eq!(
            suggest_spf(host, &s(&["v=spf1 a", "v=spf1 mx"]), Some(false)),
            "v=spf1 a:mail.example.com ~all"
        );
        let none = evaluate_dmarc(&[]);
        assert_eq!(
            suggest_dmarc(&none, true, true),
            "v=DMARC1; p=quarantine; adkim=r; aspf=r"
        );
        assert_eq!(suggest_dmarc(&none, true, false), "v=DMARC1; p=none");
        let reject = evaluate_dmarc(&s(&["v=DMARC1; p=reject"]));
        assert_eq!(suggest_dmarc(&reject, false, false), "v=DMARC1; p=reject");
        // An existing p=none record keeps its other tags.
        let monitoring = evaluate_dmarc(&s(&["v=DMARC1; p=none; rua=mailto:d@x.net"]));
        assert_eq!(
            suggest_dmarc(&monitoring, true, true),
            "v=DMARC1; p=quarantine; rua=mailto:d@x.net"
        );
        assert_eq!(
            suggest_dmarc(&monitoring, false, true),
            "v=DMARC1; p=none; rua=mailto:d@x.net"
        );
        // A permissive or missing ending is never offered for publishing.
        assert_eq!(
            suggest_spf(host, &s(&["v=spf1 mx +all"]), Some(true)),
            "v=spf1 mx ~all"
        );
        assert_eq!(
            suggest_spf(host, &s(&["v=spf1 ip4:198.51.100.1"]), Some(false)),
            "v=spf1 ip4:198.51.100.1 a:mail.example.com ~all"
        );
        assert_eq!(
            suggest_spf(host, &s(&["v=spf1 redirect=_spf.x.net"]), None),
            "v=spf1 redirect=_spf.x.net"
        );
    }

    fn report(ptr: &[&str], fcrdns: bool, lists: &[ListStatus]) -> Report {
        Report {
            checked_at: 1,
            hostname: "mail.example.com".into(),
            ips: vec![crate::dnsbl_monitor::IpReport {
                ip: "192.0.2.10".parse().unwrap(),
                source: "hostname".into(),
                ptr: s(ptr),
                ptr_error: false,
                fcrdns,
                lists: lists
                    .iter()
                    .enumerate()
                    .map(|(i, status)| crate::dnsbl_monitor::ZoneResult {
                        zone: format!("z{i}.example.org"),
                        status: *status,
                        codes: Vec::new(),
                    })
                    .collect(),
            }],
            error: None,
        }
    }

    #[test]
    fn ptr_and_blocklist_checks() {
        let host = "mail.example.com";
        use ListStatus::*;
        assert_eq!(evaluate_ptr(None, host).status, Status::Unknown);
        assert_eq!(
            evaluate_ptr(Some(&report(&["mail.example.com"], true, &[])), host).status,
            Status::Ok
        );
        assert_eq!(
            evaluate_ptr(Some(&report(&["vps-1.hoster.net"], true, &[])), host).status,
            Status::Warning
        );
        assert_eq!(
            evaluate_ptr(Some(&report(&["mail.example.com"], false, &[])), host).status,
            Status::Warning
        );
        assert_eq!(
            evaluate_ptr(Some(&report(&[], false, &[])), host).status,
            Status::Error
        );
        // A failed PTR lookup is unknown, not "no PTR record".
        let mut failed = report(&[], false, &[]);
        failed.ips[0].ptr_error = true;
        assert_eq!(evaluate_ptr(Some(&failed), host).status, Status::Unknown);

        assert_eq!(evaluate_blocklists(None).status, Status::Unknown);
        let check = |lists: &[ListStatus]| evaluate_blocklists(Some(&report(&[], false, lists)));
        assert_eq!(check(&[Clean, Clean]).status, Status::Ok);
        assert_eq!(check(&[Clean, Refused]).status, Status::Ok);
        assert!(check(&[Clean, Refused]).detail.contains("not possible"));
        let listed = check(&[Clean, Listed]);
        assert_eq!(listed.status, Status::Error);
        assert_eq!(listed.records, vec!["192.0.2.10 listed on z1.example.org"]);
        // A refused query is never "listed".
        assert_eq!(check(&[Refused, Refused]).status, Status::Unknown);
        assert_eq!(check(&[Error]).status, Status::Unknown);
        assert_eq!(check(&[]).status, Status::Unknown);
    }

    #[test]
    fn mta_sts_and_tlsrpt_records_need_valid_syntax() {
        let expected = "v=STSv1; id=abc123";
        assert!(sts_record_matches("v=STSv1;id=abc123", expected));
        assert!(sts_record_matches(" v=STSv1 ; id=abc123 ; ", expected));
        // v= must come first; wrong id, bad id, missing or malformed tags do not match.
        assert!(!sts_record_matches("id=abc123; v=STSv1", expected));
        assert!(!sts_record_matches("v=STSv1; id=abc124", expected));
        assert!(!sts_record_matches(
            "v=STSv1; id=abc-123",
            "v=STSv1; id=abc-123"
        ));
        assert!(!sts_record_matches("v=STSv1", expected));
        assert!(!sts_record_matches("v=STSv1; id", expected));

        assert!(valid_tlsrpt(
            "v=TLSRPTv1; rua=mailto:postmaster@example.com"
        ));
        assert!(valid_tlsrpt(
            "v=TLSRPTv1;rua=mailto:a@example.com,https://reports.example.com/tlsrpt"
        ));
        assert!(!valid_tlsrpt("rua=mailto:a@example.com; v=TLSRPTv1"));
        assert!(!valid_tlsrpt("v=TLSRPTv1"));
        assert!(!valid_tlsrpt("v=TLSRPTv1; rua=ftp://example.com"));
        assert!(!valid_tlsrpt("v=TLSRPTv1; rua=mailto:"));
        assert!(!valid_tlsrpt("v=TLSRPTv1; rua=http://example.com/x"));
    }

    #[test]
    fn score_and_grade() {
        let c = |name: &'static str, status| check(name, status, "", Vec::new());
        let all = |status| {
            ["MX", "SPF", "DKIM", "DMARC", "PTR", "Blocklists"]
                .map(|name| c(name, status))
                .to_vec()
        };
        assert_eq!(score(&all(Status::Ok)), Some((100, "A")));
        assert_eq!(score(&all(Status::Warning)), Some((50, "D")));
        assert_eq!(score(&all(Status::Error)), Some((0, "F")));
        assert_eq!(score(&all(Status::Unknown)), None);
        // Unknown checks leave the denominator: 4 of 4 known pass.
        let mut checks = all(Status::Ok);
        checks[4].status = Status::Unknown;
        checks[5].status = Status::Unknown;
        assert_eq!(score(&checks), Some((100, "A")));
        // DMARC p=none (warning, 15 of 100 weight) costs 7.5 points.
        let mut checks = all(Status::Ok);
        checks[3].status = Status::Warning;
        assert_eq!(score(&checks), Some((93, "A")));
        checks[0].status = Status::Error;
        assert_eq!(score(&checks), Some((73, "C")));
    }

    const TOKEN: &str = "rmail-admin-token-0123456789";

    fn wizard_state(resolver: Option<Arc<dyn DnsResolver>>) -> Router {
        Arc::new(DnsHealthState {
            resolver,
            dnsbl_resolver: None,
            mta_sts_policy: crate::mta_sts::own_policy("testing", "mail.example.com"),
            hostname: "mail.example.com".into(),
            dkim_dir: None,
            authorizer: Arc::new(crate::admin_auth::StaticToken::new(TOKEN).unwrap()),
            dnsbl: None,
        })
        .router()
    }

    async fn get_health(
        app: Router,
        query: &str,
        scope: Option<&str>,
    ) -> (StatusCode, serde_json::Value) {
        use tower::ServiceExt;
        let mut builder = axum::http::Request::get(format!("/api/v1/admin/dns-health?{query}"))
            .header(axum::http::header::AUTHORIZATION, format!("Bearer {TOKEN}"));
        if let Some(scope) = scope {
            builder = builder.header(crate::admin_scope::DOMAIN_MARKER, scope);
        }
        let response = app
            .oneshot(builder.body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    #[tokio::test]
    async fn wizard_lists_records_with_live_values_and_a_score() {
        let mut dns = crate::dns::MemoryResolver::new();
        dns.insert(
            "example.com",
            RecordType::Mx,
            vec![Record::Mx {
                preference: 10,
                exchange: "mail.example.com.".into(),
            }],
        )
        .unwrap();
        dns.insert(
            "example.com",
            RecordType::Txt,
            vec![Record::Txt("v=spf1 mx -all".into())],
        )
        .unwrap();
        dns.insert(
            "autoconfig.example.com",
            RecordType::Cname,
            vec![Record::Cname("mail.example.com.".into())],
        )
        .unwrap();
        let policy = crate::mta_sts::own_policy("testing", "mail.example.com");
        let id = crate::mta_sts::policy_id(&policy);
        dns.insert(
            "_mta-sts.example.com",
            RecordType::Txt,
            vec![Record::Txt(format!("v=STSv1;id={id}"))],
        )
        .unwrap();
        let app = wizard_state(Some(Arc::new(dns)));
        let (status, body) = get_health(app, "domain=Example.COM", None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["domain"], "example.com");
        let publish = body["publish"].as_array().unwrap();
        let find = |kind: &str, name: &str| {
            publish
                .iter()
                .find(|r| r["type"] == kind && r["name"] == name)
                .unwrap_or_else(|| panic!("{kind} {name}: {body}"))
        };
        assert_eq!(find("MX", "example.com")["value"], "10 mail.example.com.");
        assert_eq!(find("MX", "example.com")["status"], "ok");
        assert_eq!(find("TXT", "example.com")["status"], "ok");
        assert_eq!(find("TXT", "example.com")["value"], "v=spf1 mx -all");
        let dmarc = find("TXT", "_dmarc.example.com");
        assert_eq!(dmarc["status"], "missing");
        assert_eq!(dmarc["value"], "v=DMARC1; p=none");
        assert_eq!(find("CNAME", "autoconfig.example.com")["status"], "ok");
        assert_eq!(
            find("CNAME", "autodiscover.example.com")["status"],
            "missing"
        );
        assert_eq!(
            find("SRV", "_autodiscover._tcp.example.com")["status"],
            "unchecked"
        );
        // MTA-STS id from the served policy; spacing around tags is free.
        let sts = find("TXT", "_mta-sts.example.com");
        assert_eq!(sts["value"], format!("v=STSv1; id={id}"));
        assert_eq!(
            (sts["status"].as_str(), sts["optional"].as_bool()),
            (Some("ok"), Some(true))
        );
        assert_eq!(find("CNAME", "mta-sts.example.com")["status"], "missing");
        let tlsrpt = find("TXT", "_smtp._tls.example.com");
        assert_eq!(
            tlsrpt["value"],
            "v=TLSRPTv1; rua=mailto:postmaster@example.com"
        );
        assert_eq!(tlsrpt["status"], "missing");
        for srv in [
            "_imaps",
            "_submission",
            "_submissions",
            "_caldavs",
            "_carddavs",
        ] {
            assert_eq!(
                find("SRV", &format!("{srv}._tcp.example.com"))["status"],
                "unchecked"
            );
        }
        assert_eq!(
            find("SRV", "_submissions._tcp.example.com")["value"],
            "0 1 465 mail.example.com."
        );
        // MX 20 + SPF 20 ok, DKIM (no key) half of 20, DMARC missing half of 15;
        // PTR and blocklists unknown: (40 + 10 + 7.5) / 75.
        assert_eq!(body["score"]["points"], 77);
        assert_eq!(body["score"]["grade"], "B");
    }

    #[tokio::test]
    async fn unverifiable_spf_is_unknown_not_passing() {
        let mut dns = crate::dns::MemoryResolver::new();
        dns.insert(
            "example.com",
            RecordType::Txt,
            vec![Record::Txt("v=spf1 include:_spf.x.net -all".into())],
        )
        .unwrap();
        let (status, body) = get_health(
            wizard_state(Some(Arc::new(dns))),
            "domain=example.com",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["checks"][1]["name"], "SPF");
        assert_eq!(body["checks"][1]["status"], "unknown");
        let spf = &body["publish"][1];
        assert_eq!(spf["name"], "example.com");
        assert_eq!(spf["status"], "unknown");
        assert_eq!(spf["value"], "v=spf1 include:_spf.x.net -all");
    }

    #[tokio::test]
    async fn wizard_without_resolver_and_domain_scope() {
        let (status, body) = get_health(wizard_state(None), "domain=example.com", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["resolver"], false);
        assert_eq!(body["publish"][0]["status"], "unknown");
        assert_eq!(body["checks"][0]["status"], "unknown");
        // DKIM (no key) is the only known check.
        assert_eq!(body["score"]["points"], 50);

        let (status, _) =
            get_health(wizard_state(None), "domain=other.org", Some("example.com")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = get_health(
            wizard_state(None),
            "domain=example.com",
            Some("example.com"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = get_health(wizard_state(None), "domain=bad%20name", None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
}
