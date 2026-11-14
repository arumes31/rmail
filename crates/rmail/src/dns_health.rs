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
            .with_state(self)
    }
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
}
