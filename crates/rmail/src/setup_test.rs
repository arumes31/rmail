//! "Test my setup" for one domain: the DNS health checks, a DKIM signature
//! verified against the key in live DNS, the server certificate, and an
//! optional real test message to an outside address. Only what rmail itself
//! observes; nothing is sent to third-party checking services.
//!
//! ```text
//! POST /api/v1/admin/setup-test {"domain","send_to"?,"from"?}
//!   {"domain","checks":[{"id","status":"pass|warn|fail","detail","hint"}],"message":{"id"}?}
//! GET  /api/v1/admin/setup-test/message/{id}
//!   {"state":"pending|queued|deferred|delivered|failed","done","host","response","tls":null,
//!    "events":[{"at","event","detail"}]}
//! ```
//!
//! With `"inbound": true` an inbound probe goes to the domain's own public MX
//! on port 25, as an outside sender would send it: STARTTLS with a verified
//! certificate, EHLO `MAIL_HOSTNAME`, `MAIL FROM:<postmaster@domain>`, DKIM
//! signed, to a random single-use `rmail-probe-<hex>@domain`. The MX knows that
//! recipient (registered in this process for five minutes), skips greylisting
//! for it, runs the usual checks and filter, records the SPF/DKIM/DMARC and
//! spam verdict and drops the message, so no mailbox ever sees it. The reply to
//! DATA comes after that, so the verdict is read right away: the result lists
//! connect/STARTTLS, SPF, DKIM, DMARC, spam and acceptance as steps. A connect
//! failure is a warning: hairpin NAT often hides the public address from inside.
//!
//! A DNS check's `hint` is empty: the admin center shows its own fix text.
//! The test message goes through webmail's submission path (DKIM signing,
//! sending limits, outbound rules) from `postmaster@<domain>` or `from`, at
//! most [`SENDS_PER_HOUR`] per admin. Full admins only (not in
//! [`crate::admin_scope::route_allowed`]); viewers cannot POST.

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::admin_auth::AdminAuthorizer;
use crate::dns::RecordType;
use crate::dns_health::{DnsHealthState, Live};

const SENDS_PER_HOUR: u32 = 5;
const PROBE_TTL: Duration = Duration::from_secs(300);
const PROBE_TIMEOUT: Duration = Duration::from_secs(90);
const EXPIRY_WARNING: Duration = Duration::from_secs(14 * 86_400);
const SUBMIT_TIMEOUT: Duration = Duration::from_secs(30);
const DB_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Item {
    pub id: &'static str,
    pub status: &'static str,
    pub detail: String,
    pub hint: &'static str,
}

fn item(
    id: &'static str,
    status: &'static str,
    detail: impl Into<String>,
    hint: &'static str,
) -> Item {
    Item {
        id,
        status,
        detail: detail.into(),
        // A passing check needs no fix.
        hint: if status == "pass" { "" } else { hint },
    }
}

const DKIM_HINT: &str = "Publish the DKIM TXT record exactly as shown on the DKIM page, or activate the key whose record is published.";
const TLS_HINT: &str = "Get or renew a certificate that covers the mail hostname (ACME, or upload on the certificates page).";
const SEND_HINT: &str = "Check the sender mailbox, sending limits and outbound rules, then the message trace for the delivery attempt.";
const UNKNOWN_HINT: &str =
    "The check could not run or decide; read the finding and check again later.";

/// The DNS health checks of [`crate::dns_health`]: ok/warning/error, and a
/// check that could not run as a warning.
pub fn dns_items(health: &serde_json::Value) -> Vec<Item> {
    const IDS: [&str; 6] = ["MX", "SPF", "DKIM", "DMARC", "PTR", "Blocklists"];
    let checks = health["checks"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    checks
        .iter()
        .filter_map(|check| {
            let id = IDS.into_iter().find(|id| check["name"] == *id)?;
            // The admin center has the record fixes; a check that could not run needs none.
            let (status, hint) = match check["status"].as_str() {
                Some("ok") => ("pass", ""),
                Some("error") => ("fail", ""),
                Some("warning") => ("warn", ""),
                _ => ("warn", UNKNOWN_HINT),
            };
            Some(item(
                id,
                status,
                check["detail"].as_str().unwrap_or_default(),
                hint,
            ))
        })
        .collect()
}

/// DKIM end to end: `signed` (signed by the active key) against the TXT
/// records published at `name`.
pub fn dkim_item(signed: &[u8], name: &str, published: &Live) -> Item {
    let id = "DKIM signature";
    let Ok(records) = published else {
        return item(
            id,
            "warn",
            format!("The DNS lookup of {name} failed; try again later."),
            DKIM_HINT,
        );
    };
    let records: Vec<&String> = records
        .iter()
        .filter(|r| crate::dkim::tag_value(r, "p").is_some())
        .collect();
    if records.is_empty() {
        return item(
            id,
            "fail",
            format!("{name} publishes no DKIM key."),
            DKIM_HINT,
        );
    }
    let mut why = "";
    for record in &records {
        match crate::dkim::verify_with_record(signed, record) {
            // Receivers may use any of several key records at one selector.
            Ok(()) if records.len() > 1 => {
                return item(
                    id,
                    "warn",
                    format!(
                        "{name} publishes {} key records; receivers may check with another one.",
                        records.len()
                    ),
                    DKIM_HINT,
                );
            }
            Ok(()) => {
                return item(
                    id,
                    "pass",
                    format!("A test signature verifies with the key published at {name}."),
                    "",
                );
            }
            Err(reason) => why = reason,
        }
    }
    item(
        id,
        "fail",
        format!("The key at {name} does not match the signing key: {why}."),
        DKIM_HINT,
    )
}

/// Whether certificate name `pattern` covers `host` (one-label wildcard).
fn name_covers(pattern: &str, host: &str) -> bool {
    let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
    match pattern.strip_prefix("*.") {
        Some(parent) => host
            .split_once('.')
            .is_some_and(|(label, rest)| !label.is_empty() && rest == parent),
        None => pattern == host,
    }
}

/// The certificate for `hostname`: `None` when none is configured, `Err`
/// when it cannot be read.
pub fn tls_item(
    certificate: Option<Result<(SystemTime, Vec<String>), ()>>,
    hostname: &str,
    now: SystemTime,
) -> Item {
    let id = "TLS certificate";
    let (not_after, names) = match certificate {
        None => {
            return item(
                id,
                "warn",
                "No certificate is configured: clients and servers connect without TLS.",
                TLS_HINT,
            );
        }
        Some(Err(())) => return item(id, "fail", "The certificate file cannot be read.", TLS_HINT),
        Some(Ok(found)) => found,
    };
    // The file on disk; a listener reloads it on its own schedule.
    if !names.iter().any(|name| name_covers(name, hostname)) {
        return item(
            id,
            "fail",
            format!(
                "Certificate file on disk: does not cover {hostname} (names: {}).",
                names.join(", ")
            ),
            TLS_HINT,
        );
    }
    let days = |d: Duration| d.as_secs() / 86_400;
    match not_after.duration_since(now) {
        Err(_) => item(id, "fail", "Certificate file on disk: expired.", TLS_HINT),
        Ok(left) if left < EXPIRY_WARNING => item(
            id,
            "warn",
            format!("Certificate file on disk: expires in {} days.", days(left)),
            TLS_HINT,
        ),
        Ok(left) => item(
            id,
            "pass",
            format!(
                "Certificate file on disk: valid for {hostname}, {} more days.",
                days(left)
            ),
            "",
        ),
    }
}

const INBOUND_HINT: &str = "Check the MX record, port 25 and the certificate for the MX host name; the steps below show which check refused.";
const HAIRPIN_HINT: &str = "Send a message from an outside mailbox to an address of the domain and check the message trace.";

/// Inbound probe recipients this process expects -> the MX filter's verdict.
type Probes = std::collections::BTreeMap<String, (Instant, Option<ProbeVerdict>)>;
static PROBES: std::sync::Mutex<Probes> = std::sync::Mutex::new(std::collections::BTreeMap::new());

/// What the MX saw for an inbound probe: its filter's header block
/// (Authentication-Results, X-Spam-Score, ...) and whether it would quarantine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeVerdict {
    pub headers: String,
    pub quarantine: bool,
}

fn probes() -> std::sync::MutexGuard<'static, Probes> {
    PROBES.lock().unwrap_or_else(|p| p.into_inner())
}

/// Whether `address` is a live inbound probe recipient (exact match of a
/// random 128-bit name; nothing else is ever treated as a probe).
pub fn is_probe(address: &str) -> bool {
    let now = Instant::now();
    probes()
        .get(&address.to_ascii_lowercase())
        .is_some_and(|(until, _)| *until > now)
}

/// The MX hands over its verdict for a probe; the message itself is dropped.
pub fn record_probe(address: &str, verdict: ProbeVerdict) {
    if let Some(entry) = probes().get_mut(&address.to_ascii_lowercase()) {
        entry.1 = Some(verdict);
    }
}

pub(crate) fn register_probe(address: &str) {
    let now = Instant::now();
    let mut probes = probes();
    probes.retain(|_, (until, _)| *until > now);
    probes.insert(address.to_ascii_lowercase(), (now + PROBE_TTL, None));
}

pub(crate) fn take_probe(address: &str) -> Option<ProbeVerdict> {
    probes()
        .remove(&address.to_ascii_lowercase())
        .and_then(|(_, verdict)| verdict)
}

/// `method=result` of our Authentication-Results in a filter header block.
fn auth_result(headers: &str, method: &str) -> Option<String> {
    let lower = headers.to_ascii_lowercase();
    let start = lower
        .match_indices(&format!("{method}="))
        .map(|(i, _)| i)
        .find(|&i| i == 0 || !lower.as_bytes()[i - 1].is_ascii_alphanumeric())?
        + method.len()
        + 1;
    let value: String = lower[start..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric())
        .collect();
    (!value.is_empty()).then_some(value)
}

/// The steps of an inbound probe: `sent` is the MX's answer to the message
/// (outcome and status) or why the session failed, `verdict` what our MX
/// recorded for it.
pub fn inbound_items(
    mx: &str,
    sent: Result<(crate::queue_spool::RecipientOutcome, String), String>,
    verdict: Option<&ProbeVerdict>,
    recipient: &str,
) -> Vec<Item> {
    use crate::queue_spool::RecipientOutcome;
    let (outcome, status) = match sent {
        Err(reason) if reason.starts_with("4.4.1 connect") => {
            return vec![item(
                "Inbound MX",
                "warn",
                format!(
                    "Could not reach own MX {mx} from inside (hairpin NAT?) - test from outside."
                ),
                HAIRPIN_HINT,
            )];
        }
        Err(reason) if reason.contains("TLS") => {
            return vec![item(
                "Inbound MX",
                "fail",
                format!("{mx}: STARTTLS with a verified certificate failed ({reason})."),
                INBOUND_HINT,
            )];
        }
        Err(reason) => {
            return vec![item(
                "Inbound MX",
                "fail",
                format!("{mx}: {reason}"),
                INBOUND_HINT,
            )];
        }
        Ok(answer) => answer,
    };
    let mut items = vec![item(
        "Inbound MX",
        "pass",
        format!("Connected to {mx} on port 25 with verified STARTTLS."),
        "",
    )];
    match (outcome, verdict) {
        (RecipientOutcome::Delivered, Some(verdict)) => {
            for (id, method) in [("Inbound SPF", "spf"), ("Inbound DKIM", "dkim"), ("Inbound DMARC", "dmarc")] {
                items.push(match auth_result(&verdict.headers, method) {
                    _ if verdict.headers.is_empty() => item(
                        id,
                        "warn",
                        "Not checked: the spam filter (rspamd) is off.",
                        UNKNOWN_HINT,
                    ),
                    Some(result) if result == "pass" => item(id, "pass", format!("{method}=pass"), ""),
                    Some(result) if matches!(result.as_str(), "none" | "neutral" | "softfail") => {
                        item(id, "warn", format!("{method}={result}"), "")
                    }
                    Some(result) => item(id, "fail", format!("{method}={result}"), ""),
                    None => item(id, "warn", format!("No {method} result."), UNKNOWN_HINT),
                });
            }
            let score = verdict
                .headers
                .lines()
                .find_map(|line| {
                    line.split_once(':')
                        .filter(|(name, _)| name.eq_ignore_ascii_case("x-spam-score"))
                        .map(|(_, value)| value.trim().to_owned())
                })
                .unwrap_or_else(|| "none".to_owned());
            let spam = verdict.headers.to_ascii_lowercase().contains("x-spam: yes");
            items.push(match (verdict.quarantine, spam) {
                _ if verdict.headers.is_empty() => {
                    item("Inbound spam check", "warn", "Not scanned.", UNKNOWN_HINT)
                }
                (true, _) => item(
                    "Inbound spam check",
                    "fail",
                    format!("Would be quarantined (score {score})."),
                    "",
                ),
                (false, true) => item(
                    "Inbound spam check",
                    "warn",
                    format!("Marked as spam (score {score})."),
                    "",
                ),
                (false, false) => item("Inbound spam check", "pass", format!("Not spam (score {score})."), ""),
            });
            items.push(item(
                "Inbound delivery",
                "pass",
                format!("Accepted for {recipient}; the probe is deleted on arrival, no mailbox sees it."),
                "",
            ));
        }
        (RecipientOutcome::Delivered, None) => items.push(item(
            "Inbound delivery",
            "warn",
            format!("{mx} accepted the probe, but this server did not receive it: does the MX point to another server?"),
            INBOUND_HINT,
        )),
        (RecipientOutcome::Deferred, _) => items.push(item(
            "Inbound delivery",
            "warn",
            format!("Deferred: {status}"),
            INBOUND_HINT,
        )),
        _ => items.push(item("Inbound delivery", "fail", format!("Refused: {status}"), INBOUND_HINT)),
    }
    items
}

/// A single plain address for the `To:` header with a lower-case domain (the
/// local part keeps its case), or `None`.
pub fn valid_recipient(value: &str) -> Option<String> {
    let value = value.trim();
    if value.len() > 254
        || value
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "<>\"(),;:\\[]".contains(c))
    {
        return None;
    }
    let (local, domain) = value.rsplit_once('@')?;
    let domain = domain.to_ascii_lowercase();
    (!local.is_empty() && !local.contains('@') && crate::smtp_checks::valid_hostname(&domain))
        .then(|| format!("{local}@{domain}"))
}

/// Delivery state of the test message from its trace events (oldest first):
/// the last event decides, a delivery event's detail is `status (via host)`.
pub fn message_outcome(events: &[(String, String, String)]) -> serde_json::Value {
    let last = events.last();
    let state = match last.map(|(_, event, _)| event.as_str()) {
        None => "pending",
        Some("sent") => "queued",
        Some("deferred") => "deferred",
        Some("delivered") => "delivered",
        Some("bounced" | "rejected") => "failed",
        Some(_) => "queued",
    };
    let detail = last
        .map(|(_, _, detail)| detail.as_str())
        .unwrap_or_default();
    let (response, host) = match detail
        .strip_suffix(')')
        .and_then(|d| d.rsplit_once(" (via "))
    {
        Some((response, host)) => (response, Some(host)),
        None => (detail, None),
    };
    json!({
        "state": state,
        "done": matches!(state, "delivered" | "failed"),
        "host": host,
        "response": response,
        // The queue does not record whether a delivery used TLS.
        "tls": null,
        "events": events.iter().map(|(at, event, detail)| json!({ "at": at, "event": event, "detail": detail })).collect::<Vec<_>>(),
    })
}

fn message_id(id: &str, hostname: &str) -> String {
    format!("<setup-test.{id}@{}>", hostname.trim_end_matches('.'))
}

fn test_message(from: &str, to: &str, id: &str, hostname: &str, now: u64) -> Vec<u8> {
    format!(
        "From: <{from}>\r\nTo: <{to}>\r\nSubject: rmail setup test\r\nDate: {}\r\n\
         Message-ID: {}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n\
         This is a test message from the rmail admin center (Test setup).\r\n\
         It checks that mail from {from} leaves this server and is delivered.\r\n",
        crate::queue_dsn::rfc5322_date(now),
        message_id(id, hostname)
    )
    .into_bytes()
}

fn probe_message(from: &str, to: &str, key: &str, hostname: &str, now: u64) -> Vec<u8> {
    format!(
        "From: <{from}>\r\nTo: <{to}>\r\nSubject: rmail inbound test\r\nDate: {}\r\n\
         Message-ID: <setup-test-in.{key}@{}>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n\
         Inbound test from the rmail admin center (Test mail flow).\r\n\
         It is deleted on arrival.\r\n",
        crate::queue_dsn::rfc5322_date(now),
        hostname.trim_end_matches('.')
    )
    .into_bytes()
}

pub struct SetupTestState {
    dns: Arc<DnsHealthState>,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    certificate_file: Option<PathBuf>,
    pool: Option<sqlx::PgPool>,
    sending: OnceLock<(crate::submit::SubmitServices, tokio::runtime::Handle)>,
    sends: crate::failure_throttle::FailureThrottle,
}

impl SetupTestState {
    pub fn new(
        dns: Arc<DnsHealthState>,
        authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
        certificate_file: Option<PathBuf>,
        pool: Option<sqlx::PgPool>,
    ) -> Self {
        Self {
            dns,
            authorizer,
            certificate_file,
            pool,
            sending: OnceLock::new(),
            sends: crate::failure_throttle::FailureThrottle::new(
                SENDS_PER_HOUR,
                Duration::from_secs(3600),
            )
            .expect("valid static throttle limits"),
        }
    }

    /// The submission services the test message goes through. Their own
    /// authenticator mints the sender grant, so it revalidates.
    pub fn enable_sending(&self, services: crate::submit::SubmitServices) {
        let _ = self
            .sending
            .set((services, tokio::runtime::Handle::current()));
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/setup-test", post(run))
            .route("/api/v1/admin/setup-test/message/{id}", get(status))
            .with_state(self)
    }

    async fn dkim(&self, domain: &str) -> Item {
        dkim_check(&self.dns, domain).await
    }

    async fn tls(&self) -> Item {
        certificate_check(self.certificate_file.clone(), &self.dns.hostname).await
    }
}

/// A test signature by the domain's active DKIM key against the key in live DNS.
pub async fn dkim_check(dns: &DnsHealthState, domain: &str) -> Item {
    let Some(dir) = dns.dkim_dir.clone() else {
        return item(
            "DKIM signature",
            "warn",
            "DKIM_KEY_DIR is not set: outgoing mail is not signed.",
            DKIM_HINT,
        );
    };
    let message = test_message(
        &format!("postmaster@{domain}"),
        "test@example.invalid",
        "dkim",
        &dns.hostname,
        now(),
    );
    let signed = tokio::task::spawn_blocking(move || {
        crate::dkim::DkimSigner::new(dir).sign(&message, now())
    })
    .await;
    let signed = match signed {
        Ok(Ok(Some(signed))) => signed,
        Ok(Ok(None)) => {
            return item(
                "DKIM signature",
                "warn",
                "No DKIM key for this domain: its mail leaves unsigned.",
                DKIM_HINT,
            );
        }
        _ => {
            return item(
                "DKIM signature",
                "fail",
                "The DKIM key of this domain cannot sign.",
                DKIM_HINT,
            );
        }
    };
    let Some(selector) = crate::dkim::signature_tag(&signed, "s") else {
        return item(
            "DKIM signature",
            "fail",
            "The test signature has no selector.",
            DKIM_HINT,
        );
    };
    let name = format!("{selector}._domainkey.{domain}");
    let published = crate::dns_health::live(dns.resolver.as_deref(), &name, RecordType::Txt).await;
    dkim_item(&signed, &name, &published)
}

/// The certificate file on disk against `hostname` (expiry and names).
pub async fn certificate_check(certificate_file: Option<PathBuf>, hostname: &str) -> Item {
    let hostname = hostname.trim_end_matches('.').to_ascii_lowercase();
    let certificate = match certificate_file {
        None => None,
        Some(file) => Some(
            tokio::task::spawn_blocking(move || {
                rmail_tls::certificate_not_after_and_names(&file).map_err(|_| ())
            })
            .await
            .unwrap_or(Err(())),
        ),
    };
    tls_item(certificate, &hostname, SystemTime::now())
}

impl SetupTestState {
    /// Send the inbound probe to the domain's public MX and read back what
    /// this server's MX decided.
    async fn inbound(&self, domain: &str) -> Vec<Item> {
        let id = "Inbound MX";
        let Some(resolver) = self.dns.resolver.clone() else {
            return vec![item(
                id,
                "warn",
                "Set OUTBOUND_DNS_SERVER to find the public MX.",
                INBOUND_HINT,
            )];
        };
        let mx = match resolver.mx(domain).await {
            Ok(list) => list
                .into_iter()
                .map(|record| record.exchange.trim_end_matches('.').to_ascii_lowercase())
                .find(|host| !host.is_empty()),
            Err(_) => None,
        };
        let Some(mx) = mx else {
            return vec![item(
                id,
                "fail",
                format!("{domain} has no usable MX record."),
                INBOUND_HINT,
            )];
        };
        let ip = match resolver.a(&mx).await.ok().and_then(|v| v.first().copied()) {
            Some(v4) => Some(std::net::IpAddr::V4(v4)),
            None => resolver
                .aaaa(&mx)
                .await
                .ok()
                .and_then(|v| v.first().copied())
                .map(std::net::IpAddr::V6),
        };
        let Some(ip) = ip else {
            return vec![item(
                id,
                "fail",
                format!("{mx} has no address."),
                INBOUND_HINT,
            )];
        };
        let mut random = [0u8; 16];
        if ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut random).is_err() {
            return vec![item(
                id,
                "fail",
                "No random probe name available.",
                INBOUND_HINT,
            )];
        }
        let key: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let recipient = format!("rmail-probe-{key}@{domain}");
        let from = format!("postmaster@{domain}");
        let message = probe_message(&from, &recipient, &key, &self.dns.hostname, now());
        // Signed like real outgoing mail, so DKIM and DMARC can pass.
        let message = match self.dns.dkim_dir.clone() {
            Some(dir) => tokio::task::spawn_blocking(move || {
                crate::dkim::DkimSigner::new(dir)
                    .sign(&message, now())
                    .ok()
                    .flatten()
                    .unwrap_or(message)
            })
            .await
            .unwrap_or_default(),
            None => message,
        };
        let client = match crate::outbound_smtp::SmtpClient::webpki_tls().and_then(|tls| {
            crate::outbound_smtp::SmtpClient::new(
                self.dns.hostname.clone(),
                Some(tls),
                crate::outbound_smtp::SmtpClientLimits::default(),
            )
        }) {
            Ok(client) => client,
            Err(error) => return vec![item(id, "fail", error.to_string(), INBOUND_HINT)],
        };
        register_probe(&recipient);
        let sent = tokio::time::timeout(
            PROBE_TIMEOUT,
            client.probe(
                &mx,
                std::net::SocketAddr::new(ip, 25),
                &from,
                &recipient,
                &message,
            ),
        )
        .await
        .unwrap_or_else(|_| Err("4.4.2 the MX did not answer in time".to_owned()));
        let verdict = take_probe(&recipient);
        inbound_items(
            &format!("{mx} ({ip})"),
            sent.map(|status| (status.outcome, status.status.unwrap_or_default())),
            verdict.as_ref(),
            &recipient,
        )
    }

    /// Submit the test message; the item and, once queued, its id.
    async fn send(&self, from: String, to: String) -> (Item, Option<String>) {
        let id = "Test message";
        let Some((services, runtime)) = self.sending.get().cloned() else {
            return (
                item(
                    id,
                    "fail",
                    "Mail submission is not enabled on this server.",
                    SEND_HINT,
                ),
                None,
            );
        };
        let grant =
            tokio::time::timeout(SUBMIT_TIMEOUT, services.auth.grant_for_passkey(&from)).await;
        let grant = match grant {
            Ok(Ok(Some(grant))) => grant,
            Ok(Ok(None)) | Ok(Err(crate::smtp_auth::SmtpAuthError::InvalidInput)) => {
                return (
                    item(
                        id,
                        "fail",
                        format!(
                            "{from} is not an enabled mailbox (an alias cannot send); enter an existing mailbox of the domain as sender."
                        ),
                        SEND_HINT,
                    ),
                    None,
                );
            }
            _ => {
                return (
                    item(
                        id,
                        "fail",
                        "The account service is busy or unavailable; try again later.",
                        SEND_HINT,
                    ),
                    None,
                );
            }
        };
        let mut random = [0u8; 16];
        if ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut random).is_err() {
            return (
                item(id, "fail", "No random message id available.", SEND_HINT),
                None,
            );
        }
        let message_key: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let message = test_message(&from, &to, &message_key, &self.dns.hostname, now());
        let (sender, recipient) = (from.clone(), to.clone());
        let submitted = tokio::time::timeout(
            SUBMIT_TIMEOUT,
            tokio::task::spawn_blocking(move || {
                let domain = recipient.rsplit_once('@').map_or("", |(_, d)| d);
                // For external delivery only; a lookup error refuses too.
                if !matches!(services.directory.is_local_domain(domain), Ok(false)) {
                    return Err(
                        "The address is on a domain of this server; enter an outside address."
                            .to_owned(),
                    );
                }
                services
                    .submit_as(runtime, Arc::new(grant), &sender, &[recipient], &message)
                    .map_err(|f| format!("Refused: {} {} {}", f.code, f.status, f.text))
            }),
        )
        .await;
        match submitted {
            Ok(Ok(Ok(()))) => (
                item(
                    id,
                    "pass",
                    format!("Queued from {from} to {to}; waiting for the delivery result."),
                    "",
                ),
                Some(message_key),
            ),
            Ok(Ok(Err(why))) => (item(id, "fail", why, SEND_HINT), None),
            // The blocking submission keeps running and may still queue it:
            // hand out the id so the status endpoint can tell.
            Err(_) => (
                item(
                    id,
                    "warn",
                    "The submission is still running; follow the delivery result.",
                    SEND_HINT,
                ),
                Some(message_key),
            ),
            Ok(Err(_)) => (item(id, "fail", "The submission failed.", SEND_HINT), None),
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

#[derive(Deserialize)]
struct RunRequest {
    domain: String,
    send_to: Option<String>,
    from: Option<String>,
    #[serde(default)]
    inbound: bool,
}

async fn run(
    State(state): State<Arc<SetupTestState>>,
    headers: HeaderMap,
    client: crate::admin_audit::Client,
    Json(request): Json<RunRequest>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let domain = request
        .domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if !crate::smtp_checks::valid_hostname(&domain) {
        return error(StatusCode::BAD_REQUEST, "invalid domain");
    }
    let actor = crate::admin_audit::actor(&headers);
    let client = crate::admin_audit::client_ip(client);
    let send = match request
        .send_to
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        None => None,
        Some(to) => {
            let Some(to) = valid_recipient(to) else {
                return error(StatusCode::BAD_REQUEST, "enter one outside mail address");
            };
            if to.ends_with(&format!("@{domain}")) {
                return error(
                    StatusCode::BAD_REQUEST,
                    "the test message is for an address outside this server",
                );
            }
            let from = match request
                .from
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                None => format!("postmaster@{domain}"),
                // The local part keeps its case: the grant needs the stored spelling.
                Some(from) => match valid_recipient(from) {
                    Some(from) if from.ends_with(&format!("@{domain}")) => from,
                    _ => {
                        return error(
                            StatusCode::BAD_REQUEST,
                            "the sender must be a mailbox of the domain",
                        );
                    }
                },
            };
            Some((from, to))
        }
    };
    if request.inbound {
        // Only to this server's own domains: the probe goes to the domain's MX.
        let hosted = match &state.pool {
            Some(pool) => crate::doctor::hosted_domains(pool).await.ok(),
            None => None,
        };
        if !hosted.is_some_and(|domains| domains.contains(&domain)) {
            return error(
                StatusCode::BAD_REQUEST,
                "the inbound test needs a domain of this server",
            );
        }
    }
    // Real mail, charged per admin and never released; only after every check
    // passed, and both messages at once or neither.
    let messages = u32::from(send.is_some()) + u32::from(request.inbound);
    if messages > 0
        && state
            .sends
            .reserve_n(
                &format!("setup-test|{actor}"),
                messages,
                crate::failure_throttle::now_ms(),
            )
            .is_err()
    {
        return error(
            StatusCode::TOO_MANY_REQUESTS,
            "too many test messages; try again later or leave the address empty",
        );
    }
    let (health, dkim, tls) = tokio::join!(
        crate::dns_health::evaluate_domain(&state.dns, &domain),
        state.dkim(&domain),
        state.tls(),
    );
    let mut checks = dns_items(&health);
    checks.extend([dkim, tls]);
    if request.inbound {
        let task = tokio::spawn({
            let (state, headers, domain) = (state.clone(), headers.clone(), domain.clone());
            async move {
                let items = state.inbound(&domain).await;
                let outcome = items
                    .iter()
                    .map(|i| format!("{}: {}", i.id, i.status))
                    .collect::<Vec<_>>();
                crate::admin_audit::record_global(
                    &headers,
                    client,
                    "setup_test.inbound",
                    &domain,
                    json!({ "steps": outcome }),
                )
                .await;
                items
            }
        });
        checks.extend(task.await.unwrap_or_else(|_| {
            vec![item(
                "Inbound MX",
                "fail",
                "The inbound test task failed.",
                INBOUND_HINT,
            )]
        }));
    }
    let mut message = None;
    if let Some((from, to)) = send {
        // Own task: a client that disconnects cannot skip the audit of a sent mail.
        let task = tokio::spawn({
            let state = state.clone();
            async move {
                let (sent, id) = state.send(from.clone(), to.clone()).await;
                crate::admin_audit::record_global(
                    &headers,
                    client,
                    "setup_test.send",
                    &to,
                    json!({ "from": from, "outcome": sent.status, "message": id, "detail": sent.detail }),
                )
                .await;
                (sent, id)
            }
        });
        let (sent, id) = task.await.unwrap_or_else(|_| {
            (
                item(
                    "Test message",
                    "fail",
                    "The test message task failed.",
                    SEND_HINT,
                ),
                None,
            )
        });
        checks.push(sent);
        message = id.map(|id| json!({ "id": id }));
    }
    Json(json!({ "domain": domain, "checks": checks, "message": message })).into_response()
}

async fn status(
    State(state): State<Arc<SetupTestState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if id.len() != 32
        || !id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return error(StatusCode::BAD_REQUEST, "invalid message id");
    }
    let Some(pool) = &state.pool else {
        return error(StatusCode::SERVICE_UNAVAILABLE, "message trace unavailable");
    };
    let rows = tokio::time::timeout(
        DB_TIMEOUT,
        sqlx::query_as::<_, (String, String, String)>(
            "SELECT to_char(at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), event, detail
             FROM rmail.message_trace
             WHERE message_id = $1 AND at >= clock_timestamp() - interval '1 day'
             ORDER BY at, id LIMIT 50",
        )
        .bind(message_id(&id, &state.dns.hostname))
        .fetch_all(pool),
    )
    .await;
    match rows {
        Ok(Ok(events)) => Json(message_outcome(&events)).into_response(),
        _ => error(StatusCode::SERVICE_UNAVAILABLE, "message trace unavailable"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| (*v).to_owned()).collect()
    }

    #[test]
    fn inbound_steps_from_the_session_and_the_mx_verdict() {
        use crate::queue_spool::RecipientOutcome::{Deferred, Delivered, Failed};
        let steps = |sent, verdict: Option<ProbeVerdict>| {
            inbound_items(
                "mx.example.com",
                sent,
                verdict.as_ref(),
                "rmail-probe-1@example.com",
            )
            .into_iter()
            .map(|i| (i.id, i.status))
            .collect::<Vec<_>>()
        };
        let hairpin = steps(Err("4.4.1 connect failed".into()), None);
        assert_eq!(hairpin, [("Inbound MX", "warn")]);
        assert_eq!(
            steps(Err("4.7.0 STARTTLS handshake failed".into()), None),
            [("Inbound MX", "fail")]
        );
        let clean = ProbeVerdict {
            headers: "Authentication-Results: mx.example.com;\r\n\tspf=pass smtp.mailfrom=example.com;\r\n\tdkim=pass header.d=example.com;\r\n\tdmarc=pass\r\nX-Spam-Score: 0.50 / 15.00\r\n".into(),
            quarantine: false,
        };
        assert_eq!(
            steps(Ok((Delivered, "2.0.0 ok".into())), Some(clean.clone())),
            [
                ("Inbound MX", "pass"),
                ("Inbound SPF", "pass"),
                ("Inbound DKIM", "pass"),
                ("Inbound DMARC", "pass"),
                ("Inbound spam check", "pass"),
                ("Inbound delivery", "pass"),
            ]
        );
        let bad = ProbeVerdict {
            headers: "Authentication-Results: mx.example.com;\r\n\tspf=softfail;\r\n\tdkim=fail;\r\n\tdmarc=fail\r\nX-Spam: Yes\r\nX-Spam-Score: 9.00 / 15.00\r\n".into(),
            quarantine: true,
        };
        let got = steps(Ok((Delivered, "2.0.0 ok".into())), Some(bad));
        assert_eq!(
            &got[1..5],
            [
                ("Inbound SPF", "warn"),
                ("Inbound DKIM", "fail"),
                ("Inbound DMARC", "fail"),
                ("Inbound spam check", "fail"),
            ]
        );
        let unscanned = ProbeVerdict {
            headers: String::new(),
            quarantine: false,
        };
        assert!(
            steps(Ok((Delivered, String::new())), Some(unscanned))[1..5]
                .iter()
                .all(|(_, s)| *s == "warn")
        );
        assert_eq!(
            steps(Ok((Delivered, String::new())), None)[1],
            ("Inbound delivery", "warn")
        );
        assert_eq!(
            steps(Ok((Deferred, "451 greylisted".into())), None)[1],
            ("Inbound delivery", "warn")
        );
        assert_eq!(
            steps(Ok((Failed, "550 no".into())), None)[1],
            ("Inbound delivery", "fail")
        );
        // dkim= inside another token (e.g. "xdkim=") is not the DKIM result.
        assert_eq!(
            auth_result("a; xdkim=pass; dkim=fail", "dkim").as_deref(),
            Some("fail")
        );
        assert_eq!(auth_result("none", "spf"), None);
    }

    #[test]
    fn probe_names_are_single_use_and_expire_with_the_registry() {
        let probe = "rmail-probe-registry@example.test";
        assert!(!is_probe(probe));
        register_probe(probe);
        assert!(is_probe("RMAIL-probe-registry@example.test"));
        assert_eq!(take_probe(probe), None);
        assert!(!is_probe(probe));
        // A verdict for a name that is not registered is dropped.
        record_probe(
            probe,
            ProbeVerdict {
                headers: "x".into(),
                quarantine: false,
            },
        );
        assert_eq!(take_probe(probe), None);
    }

    #[test]
    fn dns_checks_map_to_pass_warn_fail() {
        let health = json!({ "checks": [
            { "name": "MX", "status": "ok", "detail": "fine" },
            { "name": "SPF", "status": "warning", "detail": "w" },
            { "name": "DMARC", "status": "error", "detail": "e" },
            { "name": "PTR", "status": "unknown", "detail": "u" },
        ]});
        let items = dns_items(&health);
        let got: Vec<(&str, &str)> = items.iter().map(|i| (i.id, i.status)).collect();
        assert_eq!(
            got,
            [
                ("MX", "pass"),
                ("SPF", "warn"),
                ("DMARC", "fail"),
                ("PTR", "warn")
            ]
        );
        assert_eq!(items[0].detail, "fine");
        assert_eq!((items[1].hint, items[3].hint), ("", UNKNOWN_HINT));
        assert_eq!(dns_items(&json!({})), []);
    }

    #[test]
    fn dkim_signature_verifies_only_against_the_published_signing_key() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::dkim_admin::DkimStore::new(dir.path());
        let entry = store.generate("example.test", 2048, "s1").unwrap();
        let other = tempfile::tempdir().unwrap();
        let wrong = crate::dkim_admin::DkimStore::new(other.path())
            .generate("example.test", 2048, "s1")
            .unwrap();
        let message = test_message(
            "postmaster@example.test",
            "x@example.net",
            "k",
            "mail.example.test",
            7,
        );
        let signed = crate::dkim::DkimSigner::new(dir.path())
            .sign(&message, 7)
            .unwrap()
            .unwrap();
        assert_eq!(
            crate::dkim::signature_tag(&signed, "s").as_deref(),
            Some("s1")
        );
        let name = "s1._domainkey.example.test";
        let check = |published: Live| dkim_item(&signed, name, &published);

        assert_eq!(check(Ok(vec![entry.dns_value.clone()])).status, "pass");
        // A matching record among several keys at one selector only warns.
        assert_eq!(
            check(Ok(vec![wrong.dns_value.clone(), entry.dns_value.clone()])).status,
            "warn"
        );
        // Whitespace around tags is valid.
        let spaced = entry.dns_value.replace("p=", "p = ");
        assert_eq!(check(Ok(vec![spaced])).status, "pass");
        // The key record limits hash algorithms (h=).
        let sha1 = format!("{}; h=sha1", entry.dns_value);
        assert!(check(Ok(vec![sha1])).detail.contains("sha256"));
        let both = format!("{}; h=sha1:sha256", entry.dns_value);
        assert_eq!(check(Ok(vec![both])).status, "pass");
        // A bare PKCS#1 RSAPublicKey in p= verifies too.
        use base64::Engine as _;
        let spki = base64::engine::general_purpose::STANDARD
            .decode(entry.dns_value.rsplit_once("p=").unwrap().1)
            .unwrap();
        let bare = {
            use rsa::pkcs1::EncodeRsaPublicKey;
            use rsa::pkcs8::DecodePublicKey;
            rsa::RsaPublicKey::from_public_key_der(&spki)
                .unwrap()
                .to_pkcs1_der()
                .unwrap()
        };
        let bare = format!(
            "v=DKIM1; k=rsa; p={}",
            base64::engine::general_purpose::STANDARD.encode(bare.as_bytes())
        );
        assert_eq!(check(Ok(vec![bare])).status, "pass");
        let mismatch = check(Ok(vec![wrong.dns_value.clone()]));
        assert_eq!(mismatch.status, "fail");
        assert!(
            mismatch.detail.contains("does not verify"),
            "{}",
            mismatch.detail
        );
        assert!(!mismatch.hint.is_empty());
        assert_eq!(check(Ok(Vec::new())).status, "fail");
        assert_eq!(check(Ok(s(&["v=spf1 -all"]))).status, "fail");
        assert!(
            check(Ok(s(&["v=DKIM1; k=rsa; p="])))
                .detail
                .contains("revoked")
        );
        let ed = entry.dns_value.replace("k=rsa", "k=ed25519");
        assert!(check(Ok(vec![ed])).detail.contains("type does not match"));
        assert!(
            check(Ok(s(&["v=DKIM1; p=!!notbase64"])))
                .detail
                .contains("not base64")
        );
        assert_eq!(check(Err(())).status, "warn");
        // A changed body breaks the signature.
        let mut tampered = signed.clone();
        tampered.extend_from_slice(b"more\r\n");
        let check = dkim_item(&tampered, name, &Ok(vec![entry.dns_value.clone()]));
        assert!(check.detail.contains("body hash"), "{}", check.detail);
    }

    #[test]
    fn certificate_must_cover_the_hostname_and_not_expire_soon() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        let day = Duration::from_secs(86_400);
        let host = "mail.example.test";
        let tls =
            |after: SystemTime, names: &[&str]| tls_item(Some(Ok((after, s(names)))), host, now);
        assert_eq!(tls(now + day * 60, &["mail.example.test"]).status, "pass");
        assert_eq!(tls(now + day * 60, &["*.example.test"]).status, "pass");
        assert_eq!(tls(now + day * 60, &["*.test"]).status, "fail");
        assert_eq!(tls(now + day * 60, &["example.test"]).status, "fail");
        assert_eq!(tls(now + day * 5, &["mail.example.test"]).status, "warn");
        assert_eq!(tls(now - day, &["mail.example.test"]).status, "fail");
        assert_eq!(tls_item(Some(Err(())), host, now).status, "fail");
        assert_eq!(tls_item(None, host, now).status, "warn");
        assert_eq!(tls(now + day * 60, &["mail.example.test"]).hint, "");
    }

    #[test]
    fn recipients_are_single_plain_addresses() {
        assert_eq!(
            valid_recipient(" Bob@Example.NET ").as_deref(),
            Some("Bob@example.net")
        );
        for bad in [
            "",
            "bob",
            "@example.net",
            "bob@",
            "a b@example.net",
            "bob@example.net\r\nBcc: x@y.z",
            "<bob@example.net>",
            "a@b@example.net",
            "bob@exa mple.net",
            "a,b@example.net",
        ] {
            assert_eq!(valid_recipient(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn outcome_follows_the_last_trace_event() {
        let ev = |event: &str, detail: &str| {
            (
                "2026-01-01T00:00:00Z".to_owned(),
                event.to_owned(),
                detail.to_owned(),
            )
        };
        assert_eq!(message_outcome(&[])["state"], "pending");
        assert_eq!(message_outcome(&[ev("sent", "")])["state"], "queued");
        let deferred = message_outcome(&[
            ev("sent", ""),
            ev("deferred", "451 4.7.1 greylisted (via mx.example.net)"),
        ]);
        assert_eq!(deferred["state"], "deferred");
        assert_eq!(deferred["done"], false);
        assert_eq!(deferred["host"], "mx.example.net");
        assert_eq!(deferred["response"], "451 4.7.1 greylisted");
        let delivered = message_outcome(&[
            ev("sent", ""),
            ev("delivered", "250 2.0.0 ok (via mx.example.net)"),
        ]);
        assert_eq!(delivered["state"], "delivered");
        assert_eq!(delivered["done"], true);
        assert_eq!(delivered["events"].as_array().unwrap().len(), 2);
        let bounced = message_outcome(&[ev("bounced", "550 5.1.1 no such user")]);
        assert_eq!(bounced["state"], "failed");
        assert_eq!(bounced["host"], serde_json::Value::Null);
    }

    #[tokio::test]
    async fn run_validates_input_and_rate_limits_test_messages() {
        use tower::ServiceExt;
        let token = "rmail-admin-token-0123456789";
        let authorizer: Arc<dyn AdminAuthorizer + Send + Sync> =
            Arc::new(crate::admin_auth::StaticToken::new(token).unwrap());
        let dns =
            DnsHealthState::from_lookup(|_| None, "mail.example.test".into(), authorizer.clone())
                .unwrap();
        let router = Arc::new(SetupTestState::new(Arc::new(dns), authorizer, None, None)).router();
        let call = |auth: bool, method: &str, path: &str, body: serde_json::Value| {
            let mut builder = axum::http::Request::builder()
                .method(method)
                .uri(path)
                .header(axum::http::header::CONTENT_TYPE, "application/json");
            if auth {
                builder =
                    builder.header(axum::http::header::AUTHORIZATION, format!("Bearer {token}"));
            }
            let request = builder
                .body(axum::body::Body::from(body.to_string()))
                .unwrap();
            let router = router.clone();
            async move {
                let response = router.oneshot(request).await.unwrap();
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                    .await
                    .unwrap();
                (
                    status,
                    serde_json::from_slice::<serde_json::Value>(&bytes).unwrap_or_default(),
                )
            }
        };
        let post = |auth, body| call(auth, "POST", "/api/v1/admin/setup-test", body);

        assert_eq!(
            post(false, json!({ "domain": "example.test" })).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            post(true, json!({ "domain": "bad name" })).await.0,
            StatusCode::BAD_REQUEST
        );
        for (to, from) in [
            ("x@example.net\r\nBcc: y@example.org", None),
            ("someone@example.test", None),
            ("x@example.net", Some("boss@other.test")),
        ] {
            let (status, _) = post(
                true,
                json!({ "domain": "example.test", "send_to": to, "from": from }),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{to} {from:?}");
        }
        // A valid outbound address with a refused inbound part (no domain list
        // here) is refused as a whole and charges nothing either.
        let (status, _) = post(
            true,
            json!({ "domain": "example.test", "send_to": "x@example.net", "inbound": true }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, body) = post(true, json!({ "domain": "Example.TEST." })).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["domain"], "example.test");
        let ids: Vec<&str> = body["checks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["id"].as_str().unwrap())
            .collect();
        assert_eq!(
            ids,
            [
                "MX",
                "SPF",
                "DKIM",
                "DMARC",
                "PTR",
                "Blocklists",
                "DKIM signature",
                "TLS certificate"
            ]
        );
        assert_eq!(body["message"], serde_json::Value::Null);

        // Invalid requests above charged nothing; five sends pass, the sixth is refused.
        for _ in 0..SENDS_PER_HOUR {
            let (status, body) = post(
                true,
                json!({ "domain": "example.test", "send_to": "x@example.net" }),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            let sent = body["checks"].as_array().unwrap().last().unwrap().clone();
            assert_eq!(
                (sent["id"].as_str(), sent["status"].as_str()),
                (Some("Test message"), Some("fail"))
            );
        }
        let (status, _) = post(
            true,
            json!({ "domain": "example.test", "send_to": "x@example.net" }),
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        // Without an address the checks still run.
        assert_eq!(
            post(true, json!({ "domain": "example.test" })).await.0,
            StatusCode::OK
        );

        let get = |path: &str| call(true, "GET", path, json!(null));
        assert_eq!(
            get("/api/v1/admin/setup-test/message/xyz").await.0,
            StatusCode::BAD_REQUEST
        );
        let valid = format!("/api/v1/admin/setup-test/message/{}", "a".repeat(32));
        assert_eq!(get(&valid).await.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            call(false, "GET", &valid, json!(null)).await.0,
            StatusCode::UNAUTHORIZED
        );
    }
}
