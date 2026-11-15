//! DNS health check per accepted domain (MX, SPF, DKIM, DMARC) for the admin
//! center, through the configured resolver (`OUTBOUND_DNS_SERVER`).
//!
//! ```text
//! GET /api/v1/admin/dns-health?domain=example.com
//!   {"domain","checks":[{"name","status":"ok|warning|error","detail","records":[..]}]}
//! ```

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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Ok,
    Warning,
    Error,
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
            } else if lower.contains("~all") || lower.contains("-all") {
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

pub struct DnsHealthState {
    resolver: Option<Arc<dyn DnsResolver>>,
    hostname: String,
    dkim_dir: Option<PathBuf>,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
}

impl DnsHealthState {
    /// `OUTBOUND_DNS_SERVER` picks the resolver; without it the check reports
    /// that it is not configured.
    pub fn from_lookup(
        lookup: impl Fn(&str) -> Option<String>,
        hostname: String,
        authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    ) -> Result<Self, &'static str> {
        let resolver: Option<Arc<dyn DnsResolver>> = match lookup("OUTBOUND_DNS_SERVER") {
            Some(value) => {
                let server = value
                    .parse::<std::net::SocketAddr>()
                    .or_else(|_| {
                        value
                            .parse::<std::net::IpAddr>()
                            .map(|ip| std::net::SocketAddr::new(ip, 53))
                    })
                    .map_err(|_| "invalid OUTBOUND_DNS_SERVER")?;
                Some(Arc::new(
                    crate::dns::UdpTcpResolver::new(crate::dns::ResolverConfig {
                        server,
                        ..Default::default()
                    })
                    .map_err(|_| "invalid OUTBOUND_DNS_SERVER")?,
                ))
            }
            None => None,
        };
        Ok(Self {
            resolver,
            hostname,
            dkim_dir: lookup("DKIM_KEY_DIR").map(PathBuf::from),
            authorizer,
        })
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/dns-health", get(health))
            .route("/api/v1/admin/dns-lookup", get(lookup))
            .with_state(self)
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

async fn txt(resolver: &dyn DnsResolver, name: &str) -> Result<Vec<String>, DnsError> {
    match resolver.lookup(name, RecordType::Txt).await {
        Ok(records) => Ok(records
            .into_iter()
            .filter_map(|r| match r {
                Record::Txt(text) => Some(text),
                _ => None,
            })
            .collect()),
        Err(DnsError::NxDomain | DnsError::NoData) => Ok(Vec::new()),
        Err(error) => Err(error),
    }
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
    let Some(resolver) = state.resolver.as_deref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "set OUTBOUND_DNS_SERVER to run DNS checks" })),
        )
            .into_response();
    };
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
    let lookup_error = |name: &'static str| {
        check(
            name,
            Status::Error,
            "The DNS lookup failed; try again later.",
            Vec::new(),
        )
    };
    let mx = match resolver.mx(&domain).await {
        Ok(records) => evaluate_mx(
            &records.into_iter().map(|r| r.exchange).collect::<Vec<_>>(),
            &state.hostname,
        ),
        Err(DnsError::NxDomain | DnsError::NoData) => evaluate_mx(&[], &state.hostname),
        Err(_) => lookup_error("MX"),
    };
    let spf = match txt(resolver, &domain).await {
        Ok(records) => evaluate_spf(&records),
        Err(_) => lookup_error("SPF"),
    };
    let expected = state.dkim_dir.as_ref().and_then(|dir| {
        crate::dkim_admin::DkimStore::new(dir)
            .list()
            .ok()?
            .into_iter()
            .find(|entry| entry.domain == domain)
    });
    let dkim = match &expected {
        Some(entry) => match txt(resolver, &entry.dns_name).await {
            Ok(records) => evaluate_dkim(Some((&entry.dns_name, &entry.dns_value)), &records),
            Err(_) => lookup_error("DKIM"),
        },
        None => evaluate_dkim(None, &[]),
    };
    let dmarc = match txt(resolver, &format!("_dmarc.{domain}")).await {
        Ok(records) => evaluate_dmarc(&records),
        Err(_) => lookup_error("DMARC"),
    };
    Json(json!({ "domain": domain, "checks": [mx, spf, dkim, dmarc] })).into_response()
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
}
