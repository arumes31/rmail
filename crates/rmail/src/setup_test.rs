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
//! A DNS check's `hint` is empty: the admin center shows its own fix text.
//! The test message goes through webmail's submission path (DKIM signing,
//! sending limits, outbound rules) from `postmaster@<domain>` or `from`, at
//! most [`SENDS_PER_HOUR`] per admin. Full admins only (not in
//! [`crate::admin_scope::route_allowed`]); viewers cannot POST.

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime};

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
        let Some(dir) = self.dns.dkim_dir.clone() else {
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
            &self.dns.hostname,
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
        let published =
            crate::dns_health::live(self.dns.resolver.as_deref(), &name, RecordType::Txt).await;
        dkim_item(&signed, &name, &published)
    }

    async fn tls(&self) -> Item {
        let hostname = self.dns.hostname.trim_end_matches('.').to_ascii_lowercase();
        let certificate = match self.certificate_file.clone() {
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
            // It sends real mail: charged per admin, never released.
            let actor = crate::admin_audit::actor(&headers);
            if state
                .sends
                .reserve(
                    &format!("setup-test|{actor}"),
                    crate::failure_throttle::now_ms(),
                )
                .is_err()
            {
                return error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "too many test messages; try again later or leave the address empty",
                );
            }
            Some((from, to))
        }
    };
    let (health, dkim, tls) = tokio::join!(
        crate::dns_health::evaluate_domain(&state.dns, &domain),
        state.dkim(&domain),
        state.tls(),
    );
    let mut checks = dns_items(&health);
    checks.extend([dkim, tls]);
    let mut message = None;
    if let Some((from, to)) = send {
        // Own task: a client that disconnects cannot skip the audit of a sent mail.
        let task = tokio::spawn({
            let state = state.clone();
            let client = crate::admin_audit::client_ip(client);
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
