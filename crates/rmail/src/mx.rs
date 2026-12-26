//! Inbound SMTP (MX, port 25): unauthenticated, local recipients only.
//!
//! Recipients resolve against the active PostgreSQL identity generation
//! (mailboxes, redirects, discard, catch-all, forward domains). An accepted
//! message is published to the durable queue before the final `250`, so a
//! failing Maildir never loses mail; the queue worker delivers local targets
//! through [`crate::lmtp_server::LocalDelivery`] and remote redirect targets
//! over outbound SMTP.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use sqlx::{PgPool, Row};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore, watch};

use crate::alias_forward::AliasForwarder;
use crate::lmtp::{Config, DeliveryResult, Failure, RcptResult, RecipientSink, Session};

/// Most redirect targets one recipient may expand to.
const MAX_TARGETS: usize = 100;
/// Most delivery targets one accepted message may expand to (queue job limit).
const MAX_JOB_TARGETS: usize = 1_000;
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

/// Where one envelope recipient goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// Final addresses (local mailboxes and/or remote redirect targets).
    Deliver(Vec<String>),
    /// Accepted and dropped (`discard` mailboxes).
    Discard,
    Rejected(Failure),
}

/// The directory could not answer (database down or timed out).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LookupError;

impl std::fmt::Display for LookupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("recipient directory unavailable")
    }
}

impl std::error::Error for LookupError {}

/// Blocking recipient directory; callers run it on the blocking pool.
pub trait RecipientDirectory: Send + Sync {
    fn route(&self, address: &str) -> Result<Route, LookupError>;
    /// [`Self::route`] for mail already in the queue: an address for internal
    /// mail only takes it too (RCPT refused such mail from outside).
    fn route_queued(&self, address: &str) -> Result<Route, LookupError> {
        self.route(address)
    }
    /// Whether mail `address` submits gets a copy in its Sent folder
    /// (imported `copyToSent`).
    fn copy_to_sent(&self, _address: &str) -> Result<bool, LookupError> {
        Ok(false)
    }
    fn is_local_domain(&self, domain: &str) -> Result<bool, LookupError>;
    /// Whether `domain` is hosted here at all, disabled domains included.
    fn is_hosted_domain(&self, domain: &str) -> Result<bool, LookupError> {
        self.is_local_domain(domain)
    }
    /// Whether `user` may use `sender` as envelope sender because `sender`
    /// is an alias that redirects to `user`.
    fn may_send_as(&self, _sender: &str, _user: &str) -> Result<bool, LookupError> {
        Ok(false)
    }
    /// Whether the mailbox `address` is a resource (room, equipment) that
    /// books itself ([`crate::resources`]).
    fn is_resource(&self, _address: &str) -> Result<bool, LookupError> {
        Ok(false)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DomainRow {
    pub disabled: bool,
    pub forward_domain: Option<String>,
    pub catch_all: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserRow {
    pub address: String,
    pub disabled: bool,
    pub redirect_only: bool,
    pub redirect_to: Option<String>,
    pub discard: bool,
    /// Accepts only mail from this server's own users, not from the internet.
    pub internal_only: bool,
    /// Its expiry date (`rmail.alias_expiry`) has passed.
    pub expired: bool,
}

/// Every recipient is a live admin-center inbound probe.
fn only_probes(recipients: &[String]) -> bool {
    !recipients.is_empty() && recipients.iter().all(|r| crate::setup_test::is_probe(r))
}

/// `box+tag@domain` -> `box@domain` (first `+` of the local part).
pub fn without_plus_tag(address: &str) -> Option<String> {
    let (local, domain) = address.rsplit_once('@')?;
    let (base, _) = local.split_once('+')?;
    (!base.is_empty()).then(|| format!("{base}@{domain}"))
}

/// Pure routing decision over the looked-up rows.
pub fn route_from(address: &str, domain: Option<&DomainRow>, user: Option<&UserRow>) -> Route {
    let Some(domain) = domain else {
        return Route::Rejected(Failure::permanent("5.7.1", "Relay access denied"));
    };
    if domain.disabled {
        return Route::Rejected(Failure::permanent("5.1.2", "Domain is disabled"));
    }
    if let Some(user) = user {
        // An expired alias is gone: refused like an unknown address, never
        // passed on to the catch-all.
        if user.expired && user.redirect_only {
            return Route::Rejected(Failure::permanent("5.1.1", "No such user here"));
        }
        if user.disabled {
            return Route::Rejected(Failure::permanent("5.2.1", "Mailbox is disabled"));
        }
        if user.internal_only {
            return Route::Rejected(Failure::permanent(
                "5.7.1",
                "This mailbox accepts internal mail only",
            ));
        }
        if user.discard {
            return Route::Discard;
        }
        // Doctrine simple_array: comma-separated, unquoted.
        let mut targets: Vec<String> = user
            .redirect_to
            .as_deref()
            .unwrap_or("")
            .split(',')
            .map(str::trim)
            .filter(|target| target.contains('@'))
            .map(str::to_ascii_lowercase)
            .collect();
        if !user.redirect_only {
            targets.insert(0, user.address.to_ascii_lowercase());
        }
        let mut seen = std::collections::HashSet::new();
        targets.retain(|target| seen.insert(target.clone()));
        if targets.is_empty() || targets.len() > MAX_TARGETS {
            return Route::Rejected(Failure::permanent("5.1.1", "No such user here"));
        }
        return Route::Deliver(targets);
    }
    let local = address.rsplit_once('@').map_or(address, |(local, _)| local);
    if let Some(forward) = domain.forward_domain.as_deref().filter(|d| !d.is_empty()) {
        return Route::Deliver(vec![format!("{local}@{forward}").to_ascii_lowercase()]);
    }
    if let Some(catch_all) = domain.catch_all.as_deref().filter(|a| a.contains('@')) {
        return Route::Deliver(vec![catch_all.to_ascii_lowercase()]);
    }
    Route::Rejected(Failure::permanent("5.1.1", "No such user here"))
}

/// Directory over the `rmail_app`-readable identity views.
pub struct PgDirectory {
    pool: PgPool,
    runtime: tokio::runtime::Handle,
}

impl PgDirectory {
    /// Must be called inside the Tokio runtime that later serves lookups.
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            runtime: tokio::runtime::Handle::current(),
        }
    }

    fn block<T>(
        &self,
        query: impl Future<Output = Result<T, sqlx::Error>>,
    ) -> Result<T, LookupError> {
        self.runtime
            .block_on(tokio::time::timeout(LOOKUP_TIMEOUT, query))
            .map_err(|_| LookupError)?
            .map_err(|_| LookupError)
    }

    fn domain(&self, domain: &str) -> Result<Option<DomainRow>, LookupError> {
        let row = self.block(
            sqlx::query(
                "SELECT disabled, forward, forward_domain, domain_bin, domain_bin_address \
                 FROM rmail.identity_recipient_domains WHERE lower(name) = lower($1) LIMIT 1",
            )
            .bind(domain.trim_end_matches('.'))
            .fetch_optional(&self.pool),
        )?;
        Ok(row.map(|row| DomainRow {
            disabled: row.get::<Option<bool>, _>("disabled").unwrap_or(false),
            forward_domain: row
                .get::<Option<bool>, _>("forward")
                .unwrap_or(false)
                .then(|| row.get::<Option<String>, _>("forward_domain"))
                .flatten(),
            catch_all: row
                .get::<Option<bool>, _>("domain_bin")
                .unwrap_or(false)
                .then(|| row.get::<Option<String>, _>("domain_bin_address"))
                .flatten(),
        }))
    }
}

impl PgDirectory {
    /// `hops`: how many domain aliases onto local domains are followed.
    /// `queued`: see [`RecipientDirectory::route_queued`].
    fn route_hop(&self, address: &str, hops: u8, queued: bool) -> Result<Route, LookupError> {
        // `bob@example.com.` is `bob@example.com`: trim the root dot once so
        // the user lookup and `route_from` see the same address as `domain()`.
        let trimmed;
        let address = match address.rsplit_once('@') {
            Some((local, domain)) if domain.ends_with('.') => {
                trimmed = format!("{local}@{}", domain.trim_end_matches('.'));
                trimmed.as_str()
            }
            _ => address,
        };
        let Some((_, domain)) = address.rsplit_once('@') else {
            return Ok(Route::Rejected(Failure::permanent(
                "5.1.3",
                "Bad recipient address",
            )));
        };
        let domain = self.domain(domain)?;
        if domain.is_none() {
            return Ok(route_from(address, None, None));
        }
        let lookup = |address: &str| {
            self.block(
                sqlx::query(
                    "SELECT u.address, u.disabled, u.redirect_only, u.redirect_to_legacy, u.discard, \
                     u.internal_only, EXISTS (SELECT 1 FROM rmail.alias_expiry e \
                     WHERE e.address = lower(u.address) AND e.expires_at <= now()) AS expired \
                     FROM rmail.identity_recipient_users u WHERE lower(u.address) = lower($1) LIMIT 1",
                )
                .bind(address)
                .fetch_optional(&self.pool),
            )
        };
        let mut user = lookup(address)?;
        // Plus-addressing: `box+tag@domain` delivers to `box@domain`.
        if user.is_none()
            && let Some(base) = without_plus_tag(address)
        {
            user = lookup(&base)?;
        }
        let user = user.map(|row| UserRow {
            address: row.get("address"),
            disabled: row.get::<Option<bool>, _>("disabled").unwrap_or(false),
            redirect_only: row.get::<Option<bool>, _>("redirect_only").unwrap_or(false),
            redirect_to: row.get("redirect_to_legacy"),
            discard: row.get::<Option<bool>, _>("discard").unwrap_or(false),
            internal_only: !queued && row.get::<Option<bool>, _>("internal_only").unwrap_or(false),
            expired: row.get("expired"),
        });
        // A domain alias onto another domain hosted here: refuse unknown
        // local parts at RCPT instead of accepting and bouncing them later.
        if hops > 0
            && user.is_none()
            && let Some(row) = domain.as_ref().filter(|row| !row.disabled)
            && let Some(forward) = row.forward_domain.as_deref().filter(|d| !d.is_empty())
            && self.domain(forward)?.is_some()
        {
            let local = address.rsplit_once('@').map_or(address, |(local, _)| local);
            let target = format!("{local}@{forward}").to_ascii_lowercase();
            return self.route_hop(&target, hops - 1, queued);
        }
        Ok(route_from(address, domain.as_ref(), user.as_ref()))
    }
}

impl RecipientDirectory for PgDirectory {
    fn route(&self, address: &str) -> Result<Route, LookupError> {
        self.route_hop(address, 1, false)
    }

    fn route_queued(&self, address: &str) -> Result<Route, LookupError> {
        self.route_hop(address, 1, true)
    }

    fn is_local_domain(&self, domain: &str) -> Result<bool, LookupError> {
        Ok(self.domain(domain)?.is_some_and(|row| !row.disabled))
    }

    fn is_hosted_domain(&self, domain: &str) -> Result<bool, LookupError> {
        Ok(self.domain(domain)?.is_some())
    }

    fn copy_to_sent(&self, address: &str) -> Result<bool, LookupError> {
        let flag: Option<Option<bool>> = self.block(
            sqlx::query_scalar(
                "SELECT copy_to_sent FROM rmail.identity_recipient_users \
                 WHERE lower(address) = lower($1) LIMIT 1",
            )
            .bind(address)
            .fetch_optional(&self.pool),
        )?;
        Ok(flag.flatten().unwrap_or(false))
    }

    fn may_send_as(&self, sender: &str, user: &str) -> Result<bool, LookupError> {
        let redirect: Option<Option<String>> = self.block(
            sqlx::query_scalar(
                "SELECT s.redirect_to_legacy FROM rmail.identity_sender_aliases s \
                 WHERE lower(s.address) = lower($1) AND NOT EXISTS (SELECT 1 FROM \
                 rmail.alias_expiry e WHERE e.address = lower(s.address) AND e.expires_at <= now()) \
                 LIMIT 1",
            )
            .bind(sender)
            .fetch_optional(&self.pool),
        )?;
        Ok(redirect
            .flatten()
            .is_some_and(|list| list.split(',').any(|t| t.trim().eq_ignore_ascii_case(user))))
    }

    fn is_resource(&self, address: &str) -> Result<bool, LookupError> {
        self.block(
            sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM rmail.mailbox_resources WHERE address = lower($1))",
            )
            .bind(address)
            .fetch_one(&self.pool),
        )
    }
}

/// Inbound content checks before acceptance: rspamd `/checkv2` (spam score,
/// SPF/DKIM/DMARC when rspamd is configured for it) and ClamAV INSTREAM.
/// A configured scanner that cannot answer fails closed with `451`.
#[derive(Clone, Default)]
pub struct ContentFilter {
    rspamd: Option<Arc<crate::rspamd::RspamdClient>>,
    clamav: Option<Arc<crate::clamav::ClamAvClient>>,
    /// Admin score tiers; defaults when unset.
    settings: Option<Arc<crate::spam_policy::SpamSettings>>,
    /// Local classifier (+ optional LLM) second opinion; see [`crate::antispam`].
    antispam: Option<crate::antispam::AntispamConfig>,
    /// `MAIL_HOSTNAME`, the authserv-id of the `Authentication-Results`
    /// header written from rspamd's SPF/DKIM/DMARC results (none when empty).
    authserv_id: String,
}

impl ContentFilter {
    pub fn new(
        rspamd: Option<crate::rspamd::RspamdClient>,
        clamav: Option<crate::clamav::ClamAvClient>,
    ) -> Self {
        Self {
            rspamd: rspamd.map(Arc::new),
            clamav: clamav.map(Arc::new),
            settings: None,
            antispam: None,
            authserv_id: String::new(),
        }
    }

    pub fn with_settings(mut self, settings: Arc<crate::spam_policy::SpamSettings>) -> Self {
        self.settings = Some(settings);
        self
    }

    /// The authserv-id our `Authentication-Results` carry (`MAIL_HOSTNAME`).
    pub fn with_authserv_id(mut self, id: &str) -> Self {
        self.authserv_id = id.to_owned();
        self
    }

    /// `RSPAMD_HOST`/`RSPAMD_PORT` and `CLAMAV_HOST`/`CLAMAV_PORT` enable a
    /// scanner; `DISABLE_RSPAMD`/`DISABLE_CLAMAV` switch it off again.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, &'static str> {
        let truthy = |key: &str| {
            lookup(key).is_some_and(|v| {
                let v = v.trim().to_ascii_lowercase();
                !v.is_empty() && !matches!(v.as_str(), "0" | "false" | "no" | "off")
            })
        };
        let port = |key: &str, default: u16| -> Result<u16, &'static str> {
            lookup(key).map_or(Ok(default), |v| {
                v.trim().parse().map_err(|_| "invalid scanner port")
            })
        };
        // Whole seconds, 1..=300 (both clients' upper bound).
        let seconds = |key: &str, default: Duration, error: &'static str| {
            lookup(key).map_or(Ok(default), |v| {
                v.trim()
                    .parse::<u64>()
                    .ok()
                    .filter(|s| (1..=300).contains(s))
                    .map(Duration::from_secs)
                    .ok_or(error)
            })
        };
        let rspamd = match lookup("RSPAMD_HOST") {
            Some(host) if !truthy("DISABLE_RSPAMD") => {
                let defaults = crate::rspamd::RspamdConfig::default();
                let request_timeout = seconds(
                    "RSPAMD_TIMEOUT_SECS",
                    defaults.request_timeout,
                    "RSPAMD_TIMEOUT_SECS must be 1 to 300",
                )?;
                Some(
                    crate::rspamd::RspamdClient::new(crate::rspamd::RspamdConfig {
                        host,
                        port: port("RSPAMD_PORT", 11_333)?,
                        request_timeout,
                        // The connect timeout may not exceed the whole request.
                        connect_timeout: defaults.connect_timeout.min(request_timeout),
                        ..defaults
                    })
                    .map_err(|_| "invalid rspamd configuration")?,
                )
            }
            _ => None,
        };
        let clamav = match lookup("CLAMAV_HOST") {
            Some(host) if !truthy("DISABLE_CLAMAV") => Some(
                crate::clamav::ClamAvClient::new(crate::clamav::ClamAvConfig {
                    host,
                    port: port("CLAMAV_PORT", 3_310)?,
                    timeout: seconds(
                        "CLAMAV_TIMEOUT_SECS",
                        crate::clamav::ClamAvConfig::default().timeout,
                        "CLAMAV_TIMEOUT_SECS must be 1 to 300",
                    )?,
                    ..Default::default()
                })
                .map_err(|_| "invalid ClamAV configuration")?,
            ),
            _ => None,
        };
        let mut filter = Self::new(rspamd, clamav);
        filter.antispam = crate::antispam::config_from_lookup(&lookup)?;
        filter.authserv_id = lookup("MAIL_HOSTNAME")
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| crate::smtp_checks::valid_hostname(h))
            .unwrap_or_default();
        Ok(filter)
    }

    /// The authserv-id this filter stamps on every accepted message
    /// (`MAIL_HOSTNAME`, when valid); DMARC results only with rspamd.
    pub fn authserv_id(&self) -> Option<String> {
        (!self.authserv_id.is_empty()).then(|| self.authserv_id.clone())
    }

    pub fn is_enabled(&self) -> bool {
        self.rspamd.is_some() || self.clamav.is_some() || self.antispam.is_some()
    }

    /// A local classifier is configured, so mail may wait in the scan hold.
    pub fn has_classifier(&self) -> bool {
        self.antispam.is_some()
    }

    /// The local classifier's thresholds and whether it runs in observe mode.
    pub fn classifier_thresholds(&self) -> Option<(crate::antispam::Thresholds, bool)> {
        self.antispam
            .as_ref()
            .map(|config| (config.thresholds(), config.observe()))
    }

    /// Live state of each configured scanner, for the admin center.
    pub async fn status(&self) -> serde_json::Value {
        let rspamd = match &self.rspamd {
            Some(client) => serde_json::json!({
                "configured": true,
                "endpoint": client.config().authority(),
                "reachable": client.ping().await,
            }),
            None => serde_json::json!({ "configured": false }),
        };
        let clamav = match &self.clamav {
            Some(client) => {
                let version = client.version().await;
                serde_json::json!({
                    "configured": true,
                    "endpoint": format!("{}:{}", client.config().host, client.config().port),
                    "reachable": version.is_some(),
                    "version": version,
                })
            }
            None => serde_json::json!({ "configured": false }),
        };
        let classifier = match &self.antispam {
            Some(config) => serde_json::json!({
                "configured": true,
                "llm": config.llm().is_some(),
            }),
            None => serde_json::json!({ "configured": false }),
        };
        serde_json::json!({ "rspamd": rspamd, "clamav": clamav, "classifier": classifier })
    }

    /// Returns header lines to prepend, or the refusal.
    #[allow(clippy::too_many_arguments)]
    pub async fn check(
        &self,
        message: &[u8],
        sender: Option<&str>,
        recipients: &[&str],
        helo: Option<&str>,
        client_ip: Option<std::net::IpAddr>,
        hostname: Option<&str>,
        claim: SenderClaim,
        allowed: Allow,
    ) -> Result<crate::spam_policy::Verdict, Failure> {
        self.check_reviewed(
            message, sender, recipients, helo, client_ip, hostname, claim, allowed, &mut None,
        )
        .await
    }

    /// [`Self::check`], also returning (observe mode) the background LLM
    /// review to queue once the message is delivered.
    #[allow(clippy::too_many_arguments)]
    pub async fn check_reviewed(
        &self,
        message: &[u8],
        sender: Option<&str>,
        recipients: &[&str],
        helo: Option<&str>,
        client_ip: Option<std::net::IpAddr>,
        hostname: Option<&str>,
        claim: SenderClaim,
        allowed: Allow,
        review: &mut Option<crate::antispam::review::Pending>,
    ) -> Result<crate::spam_policy::Verdict, Failure> {
        if let Some(clamav) = &self.clamav {
            match clamav.scan_message(message).await {
                crate::clamav::ScanResult::Clean => {}
                crate::clamav::ScanResult::Infected(_) => {
                    return Err(Failure::new(554, "5.7.1", "Message rejected: virus found"));
                }
                _ => return Err(Failure::temporary("4.3.0", "Virus scanner unavailable")),
            }
        }
        let mut verdict = match self.rspamd.as_ref() {
            Some(rspamd) => {
                self.rspamd_verdict(
                    rspamd, message, sender, recipients, helo, client_ip, hostname, claim, allowed,
                )
                .await?
            }
            None => crate::spam_policy::Verdict {
                headers: String::new(),
                quarantine: false,
                scan_pending: false,
            },
        };
        if let Some(config) = &self.antispam {
            let mut parts = crate::antispam::mime::parts_from_message(
                message,
                &crate::antispam::mime::Envelope {
                    helo,
                    peer_ip: client_ip,
                    mail_from: sender,
                    rcpt_count: recipients.len(),
                },
            );
            // Our own SPF/DKIM/DMARC results (from rspamd) are trustworthy.
            parts.auth_results = own_auth_results(verdict.headers.as_bytes(), &self.authserv_id);
            parts.auth_results_trusted = !parts.auth_results.is_empty();
            let review_parts = config.observe().then(|| parts.clone());
            // No verdict: the sink holds the message and the scan is retried.
            match crate::antispam::evaluate_parts(config, parts).await {
                Ok(outcome) if config.observe() => {
                    observe_classifier(&mut verdict, &outcome);
                    *review = review_parts.and_then(|parts| {
                        crate::antispam::review::prepare(
                            config,
                            parts,
                            review_meta(&outcome, sender, recipients, message),
                        )
                    });
                    crate::spam_admin::record_observed(
                        classifier_label(outcome.verdict),
                        &outcome,
                        sender,
                        recipients,
                        message,
                    );
                }
                Ok(outcome) => match outcome.verdict {
                    // A retry can never scan this message: Junk it now
                    // instead of holding it for 24 hours.
                    crate::antispam::Verdict::Unavailable { .. } if unscannable(&outcome) => {
                        mark_unscanned(&mut verdict);
                    }
                    crate::antispam::Verdict::Unavailable { tier, reason }
                        if reason != crate::antispam::UnavailableReason::Disabled =>
                    {
                        eprintln!(
                            "antispam unavailable: {tier:?} {reason:?} after {} ms",
                            outcome.evidence.elapsed_ms
                        );
                        verdict.scan_pending = true;
                    }
                    other => merge_classifier(&mut verdict, other),
                },
                Err(_) if config.observe() => observe_misconfigured(&mut verdict),
                Err(_) => {
                    eprintln!("antispam pipeline misconfigured");
                    return Err(Failure::temporary("4.3.0", "Spam filter unavailable"));
                }
            }
        }
        Ok(verdict)
    }

    #[allow(clippy::too_many_arguments)]
    async fn rspamd_verdict(
        &self,
        rspamd: &crate::rspamd::RspamdClient,
        message: &[u8],
        sender: Option<&str>,
        recipients: &[&str],
        helo: Option<&str>,
        client_ip: Option<std::net::IpAddr>,
        hostname: Option<&str>,
        claim: SenderClaim,
        allowed: Allow,
    ) -> Result<crate::spam_policy::Verdict, Failure> {
        let request = crate::rspamd::CheckRequest {
            message,
            sender,
            recipients,
            helo,
            client_ip,
            hostname,
            user: None,
        };
        let Ok(result) = rspamd.check(&request).await else {
            return Err(Failure::temporary("4.3.0", "Spam filter unavailable"));
        };
        // Forged senders: own domains must authenticate, others' DMARC holds.
        let loopback = client_ip.is_some_and(|ip| ip.is_loopback());
        let claim = if loopback {
            SenderClaim::default()
        } else {
            claim
        };
        let dmarc_quarantine = sender_authentication(&result.symbols, claim)?;
        use crate::rspamd::RspamdPolicy;
        let thresholds = match &self.settings {
            Some(settings) => settings.for_recipients(recipients).await,
            None => crate::spam_policy::SpamThresholds::default(),
        };
        match rspamd_policy(&result) {
            // rspamd's own reject/soft reject stand; otherwise the admin tiers
            // decide tag / Junk / reject from the score.
            // `greylist` is only rspamd's score band (4 by default): rmail
            // keeps no rspamd greylist state and greylists itself (see
            // `check_data`), so answering it with 451 would defer such mail on
            // every retry until the sender gives up.
            // An allow entry only lowers the score, and a sender entry (anyone
            // can write that MAIL FROM) only when SPF passed for the sender.
            RspamdPolicy::Accept | RspamdPolicy::AddHeader | RspamdPolicy::Greylist => {
                let proven = match allowed {
                    Allow::Client => true,
                    Allow::Sender => result.symbols.iter().any(|s| s.name == "R_SPF_ALLOW"),
                    Allow::None => false,
                };
                let bonus = if proven { ALLOW_SCORE_BONUS } else { 0.0 };
                let mut score = result.score - bonus;
                // The sender domain asks receivers to quarantine failing mail: Junk.
                if dmarc_quarantine {
                    score = score.max(thresholds.junk_score);
                }
                let mut verdict = thresholds.apply(score, result.required_score)?;
                if !self.authserv_id.is_empty() {
                    verdict.headers.insert_str(
                        0,
                        &authentication_results(&self.authserv_id, &result.symbols),
                    );
                }
                Ok(verdict)
            }
            RspamdPolicy::SoftReject => Err(Failure::new(451, "4.7.1", "Try again later")),
            RspamdPolicy::Reject => Err(Failure::new(554, "5.7.1", "Message rejected as spam")),
            RspamdPolicy::Unavailable => {
                Err(Failure::temporary("4.3.0", "Spam filter unavailable"))
            }
        }
    }
}

/// How a transaction matched the admin-wide allow list.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Allow {
    #[default]
    None,
    /// By envelope sender only, which the client chooses freely.
    Sender,
    /// By the client's IP address.
    Client,
}

/// Which sender addresses of an MX message claim a domain hosted here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SenderClaim {
    /// An address in `From:` is ours.
    pub from_local: bool,
    /// The envelope sender (`MAIL FROM`) is ours.
    pub envelope_local: bool,
    /// The envelope domain equals the (single) `From:` domain, so rspamd's
    /// SPF result speaks for the From domain.
    pub aligned: bool,
}

impl SenderClaim {
    /// Like [`Self::of`], failing closed on lookup errors.
    pub fn try_of<E>(
        message: &[u8],
        sender: Option<&str>,
        is_local: impl Fn(&str) -> Result<bool, E>,
    ) -> Result<Self, E> {
        let domain = |address: &str| {
            address
                .rsplit_once('@')
                .map(|(_, d)| d.trim_end_matches('.').to_ascii_lowercase())
                .filter(|d| !d.is_empty())
        };
        let envelope = sender.and_then(domain);
        let froms: Vec<String> = crate::mime::header_fields(crate::mime::split(message).0)
            .into_iter()
            .filter(|(name, _)| name == "from")
            .map(|(_, value)| value)
            .collect();
        let from = match froms.as_slice() {
            [value] => {
                let field = format!("From:{value}\r\n\r\n");
                (!crate::dkim::from_has_multiple_mailboxes(field.as_bytes()))
                    .then(|| crate::dkim::from_address(field.as_bytes()))
                    .flatten()
                    .and_then(|a| domain(&a))
            }
            _ => None,
        };
        let from_local = match &from {
            Some(from) => is_local(from)?,
            None => {
                let mut found = false;
                for addr in crate::dkim::from_addresses(message) {
                    if let Some(d) = domain(&addr)
                        && is_local(&d)?
                    {
                        found = true;
                        break;
                    }
                }
                found
            }
        };
        let envelope_local = match envelope.as_deref() {
            Some(env) => is_local(env)?,
            None => false,
        };
        Ok(Self {
            from_local,
            envelope_local,
            aligned: envelope.is_some() && envelope == from,
        })
    }

    /// `From:` counts as local when any address in it is ours, even when it
    /// is malformed or names several mailboxes (rspamd's DMARC skips those).
    pub fn of(message: &[u8], sender: Option<&str>, is_local: impl Fn(&str) -> bool) -> Self {
        let domain = |address: &str| {
            address
                .rsplit_once('@')
                .map(|(_, d)| d.trim_end_matches('.').to_ascii_lowercase())
                .filter(|d| !d.is_empty())
        };
        let envelope = sender.and_then(domain);
        // Every From field as mail clients read it: a header the strict
        // parser refuses (raw 8-bit bytes, no blank line) or a second From
        // must not hide a claim to our domain.
        let froms: Vec<String> = crate::mime::header_fields(crate::mime::split(message).0)
            .into_iter()
            .filter(|(name, _)| name == "from")
            .map(|(_, value)| value)
            .collect();
        // Exactly one From that names exactly one mailbox, nothing after it.
        // Parsed on its own, so a raw byte in another header does not hide it.
        let from = match froms.as_slice() {
            [value] => {
                let field = format!("From:{value}\r\n\r\n");
                (!crate::dkim::from_has_multiple_mailboxes(field.as_bytes()))
                    .then(|| crate::dkim::from_address(field.as_bytes()))
                    .flatten()
                    .and_then(|a| domain(&a))
            }
            _ => None,
        };
        let from_local = match &from {
            Some(from) => is_local(from),
            None => crate::dkim::from_addresses(message)
                .iter()
                .filter_map(|a| domain(a))
                .any(|d| is_local(&d)),
        };
        Self {
            from_local,
            envelope_local: envelope.as_deref().is_some_and(&is_local),
            aligned: envelope.is_some() && envelope == from,
        }
    }
}

/// Sender authentication from rspamd's SPF / DKIM / DMARC symbols.
///
/// Mail on an unauthenticated MX connection that claims one of our domains
/// must prove it: a local `From:` needs DMARC to pass, or (no DMARC record)
/// SPF for that very domain; a local envelope sender needs SPF, or DMARC of
/// the same domain. Rspamd's `R_SPF_ALLOW` / `R_DKIM_ALLOW` name no domain, so
/// they only count when aligned. A failure is refused when the domain's own
/// DMARC policy is reject or quarantine, and filed as Junk otherwise
/// (`p=none` or no record: mailing lists and forwarders break DKIM/SPF).
/// For every domain a DMARC `p=reject` failure is refused. Returns whether
/// the message goes to Junk.
fn sender_authentication(
    symbols: &[crate::rspamd::RspamdSymbol],
    claim: SenderClaim,
) -> Result<bool, Failure> {
    let has = |name: &str| symbols.iter().any(|s| s.name == name);
    let dmarc_pass = has("DMARC_POLICY_ALLOW");
    let spf_pass = has("R_SPF_ALLOW");
    let from_ok = !claim.from_local || dmarc_pass || (has("DMARC_NA") && spf_pass && claim.aligned);
    let envelope_ok = !claim.envelope_local || spf_pass || (dmarc_pass && claim.aligned);
    let mut junk = false;
    if !(from_ok && envelope_ok) {
        if has("DMARC_DNSFAIL") || has("R_SPF_DNSFAIL") || has("R_DKIM_TEMPFAIL") {
            return Err(Failure::temporary(
                "4.7.5",
                "Cannot verify the local sender right now; try again later",
            ));
        }
        if has("DMARC_POLICY_REJECT") || has("DMARC_POLICY_QUARANTINE") {
            return Err(Failure::new(
                550,
                "5.7.1",
                "Sender address of a local domain is not authenticated; sign in and send through port 587",
            ));
        }
        junk = true;
    }
    if has("DMARC_POLICY_REJECT") {
        return Err(Failure::new(
            550,
            "5.7.1",
            "Rejected by the DMARC policy of the sender's domain",
        ));
    }
    Ok(junk || has("DMARC_POLICY_QUARANTINE"))
}

/// rspamd's verdict for both directions. With rspamd's `reject = null`
/// (rmail's tiers deciding), its `required_score` can be a lower action's
/// threshold, so a high score with `add header` looks contradictory.
/// Answering that with 451 would defer the mail on every retry; the score
/// itself is finite and the admin tiers judge it (`reject_score`).
fn rspamd_policy(result: &crate::rspamd::RspamdResult) -> crate::rspamd::RspamdPolicy {
    use crate::rspamd::RspamdPolicy as P;
    match result.effective_policy() {
        P::Unavailable
            if result.score.is_finite()
                && result.required_score.is_finite()
                && matches!(result.action, P::Accept | P::AddHeader | P::Greylist) =>
        {
            P::AddHeader
        }
        policy => policy,
    }
}

/// Outcome of [`ContentFilter::check_outbound`].
#[derive(Clone, Debug, PartialEq)]
pub enum OutboundVerdict {
    Clean,
    /// rspamd wanted a header or subject rewrite: sent unchanged, but noted.
    Flagged(String),
    Refused(Failure),
    /// A configured scanner gave no verdict; the caller's fail policy decides.
    Unavailable(&'static str),
}

impl ContentFilter {
    /// rspamd or ClamAV is configured (the local classifier is inbound-only).
    pub fn scans_outbound(&self) -> bool {
        self.rspamd.is_some() || self.clamav.is_some()
    }

    /// Scan mail an authenticated `user` submits: ClamAV, then rspamd with the
    /// `User` header so its outbound rules apply. The admin spam tiers and the
    /// classifier are for inbound mail only.
    pub async fn check_outbound(
        &self,
        message: &[u8],
        sender: Option<&str>,
        recipients: &[&str],
        user: &str,
        client_ip: Option<std::net::IpAddr>,
    ) -> OutboundVerdict {
        if let Some(clamav) = &self.clamav {
            match clamav.scan_message(message).await {
                crate::clamav::ScanResult::Clean => {}
                crate::clamav::ScanResult::Infected(signature) => {
                    eprintln!("outbound scan: virus {signature} from {user}");
                    return OutboundVerdict::Refused(Failure::new(
                        554,
                        "5.7.1",
                        "Message rejected: virus found",
                    ));
                }
                _ => return OutboundVerdict::Unavailable("virus scanner unavailable"),
            }
        }
        let Some(rspamd) = &self.rspamd else {
            return OutboundVerdict::Clean;
        };
        let request = crate::rspamd::CheckRequest {
            message,
            sender,
            // rspamd takes at most 100 `Rcpt` headers; the rest add nothing.
            recipients: &recipients[..recipients.len().min(100)],
            helo: None,
            client_ip,
            hostname: None,
            user: Some(user),
        };
        let Ok(result) = rspamd.check(&request).await else {
            return OutboundVerdict::Unavailable("spam filter unavailable");
        };
        use crate::rspamd::RspamdPolicy as P;
        let policy = rspamd_policy(&result);
        // Without an rspamd reject action, the admin reject tier still holds.
        if matches!(policy, P::Accept | P::AddHeader | P::Greylist) {
            let reject_score = match &self.settings {
                Some(settings) => settings.current().await.reject_score,
                None => crate::spam_policy::SpamThresholds::default().reject_score,
            };
            if result.score >= reject_score {
                eprintln!(
                    "outbound scan: score {:.2} from {user} at the reject tier",
                    result.score
                );
                return OutboundVerdict::Refused(Failure::new(
                    550,
                    "5.7.1",
                    "Message rejected as spam",
                ));
            }
        }
        match policy {
            P::Accept => OutboundVerdict::Clean,
            // rspamd does not greylist its own users; treat like a tag.
            policy @ (P::AddHeader | P::Greylist) => OutboundVerdict::Flagged(format!(
                "outbound scan: rspamd {policy}, score {:.2}",
                result.score
            )),
            // Outbound ratelimits answer with a soft reject.
            P::SoftReject => {
                OutboundVerdict::Refused(Failure::new(451, "4.7.1", "Try again later"))
            }
            P::Reject => {
                OutboundVerdict::Refused(Failure::new(550, "5.7.1", "Message rejected as spam"))
            }
            P::Unavailable => OutboundVerdict::Unavailable("spam filter unavailable"),
        }
    }
}

/// Hash characters of the SRS addresses this server signs.
const SRS_HASH_LENGTH: usize = 8;

/// Sender Rewriting Scheme for mail forwarded to external targets.
#[derive(Clone)]
pub struct SrsRewriter {
    srs: Arc<crate::srs::Srs>,
    domain: String,
}

impl SrsRewriter {
    /// `SRS_SECRET` (or comma-separated `SRS_SECRETS`, first signs) enables
    /// SRS; `SRS_DOMAIN` defaults to the mail hostname.
    pub fn from_lookup(
        lookup: impl Fn(&str) -> Option<String>,
        hostname: &str,
    ) -> Result<Option<Self>, &'static str> {
        let secrets: Vec<String> = lookup("SRS_SECRETS")
            .or_else(|| lookup("SRS_SECRET"))
            .map(|v| {
                v.split(',')
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        if secrets.is_empty() {
            return Ok(None);
        }
        // New addresses carry 8 hash characters (48 bits). Reverse requires
        // 8 by default; operators upgrading from 4-char addresses may set
        // `SRS_HASH_MIN=4` until the 21-day window has passed.
        let hash_min = match lookup("SRS_HASH_MIN").filter(|v| !v.trim().is_empty()) {
            None => SRS_HASH_LENGTH,
            Some(value) => value
                .trim()
                .parse()
                .ok()
                .filter(|n| (crate::srs::MIN_HASH_LENGTH..=SRS_HASH_LENGTH).contains(n))
                .ok_or("SRS_HASH_MIN must be 4 to 8")?,
        };
        let config = crate::srs::SrsConfig {
            hash_length: SRS_HASH_LENGTH,
            hash_min,
            ..crate::srs::SrsConfig::default()
        };
        let srs =
            crate::srs::Srs::with_secrets(secrets, config).map_err(|_| "invalid SRS_SECRET")?;
        let domain = lookup("SRS_DOMAIN").unwrap_or_else(|| hostname.to_owned());
        Ok(Some(Self {
            srs: Arc::new(srs),
            domain: domain.to_ascii_lowercase(),
        }))
    }

    pub fn new(srs: crate::srs::Srs, domain: &str) -> Self {
        Self {
            srs: Arc::new(srs),
            domain: domain.to_ascii_lowercase(),
        }
    }

    /// The original address behind one of our SRS addresses, if valid.
    pub(crate) fn reverse(&self, address: &str) -> Option<Result<String, ()>> {
        self.reverse_checked(address)
            .map(|reversed| reversed.map_err(|_| ()))
    }

    /// [`Self::reverse`] with the check that failed.
    fn reverse_checked(&self, address: &str) -> Option<Result<String, crate::srs::SrsError>> {
        let (_, domain) = address.rsplit_once('@')?;
        if !domain.eq_ignore_ascii_case(&self.domain) || !crate::srs::is_srs_address(address) {
            return None;
        }
        Some(
            self.srs
                .reverse(address, crate::util::unix_now())
                .map(|r| r.address),
        )
    }

    pub(crate) fn forward(&self, sender: &str) -> Result<String, ()> {
        self.srs
            .forward(sender, &self.domain, crate::util::unix_now())
            .map(|f| f.address)
            .map_err(|_| ())
    }
}

/// Delivery targets grouped by the envelope sender they are published with.
type SenderGroups = Vec<(Option<String>, Vec<String>)>;

/// Session sink: validates recipients, then publishes one queue job.
pub struct MxSink {
    directory: Arc<dyn RecipientDirectory>,
    queue: Arc<dyn AliasForwarder + Send + Sync>,
    wake: Arc<Notify>,
    hostname: String,
    sender: Option<String>,
    routes: HashMap<String, Vec<String>>,
    filter: ContentFilter,
    runtime: Option<tokio::runtime::Handle>,
    client: (Option<std::net::IpAddr>, String),
    srs: Option<SrsRewriter>,
    quarantine: Option<Arc<crate::quarantine_store::QuarantineStore>>,
    /// Accepted mail waiting for a classifier verdict ([`scan_retry_loop`]).
    scan_hold: Option<Arc<crate::quarantine_store::QuarantineStore>>,
    lists: Option<Arc<crate::sender_lists::SenderLists>>,
    /// The current transaction matched an admin-wide allow entry.
    allowed: Allow,
    checks: Option<Arc<crate::connection_checks::ConnectionChecks>>,
    /// Connection-check outcome, evaluated once per connection.
    checked: Option<Option<Failure>>,
    /// The client's forward-confirmed reverse DNS name from those checks.
    client_hostname: Option<String>,
    rules: Option<Arc<crate::mail_rules::MailRules>>,
    /// Daily spam / quarantine counters for the reporting charts.
    stats: Option<crate::stats::StatsRecorder>,
    trace: Option<crate::message_trace::Tracer>,
    /// What the last accepted message became, for the trace.
    outcome: &'static str,
    greylist: Option<Arc<crate::greylist::Greylist>>,
    /// Addresses our users wrote to: their replies skip greylisting.
    known: Option<Arc<std::sync::Mutex<crate::reputation_store::KnownSenders>>>,
    urls: Option<Arc<crate::url_policy::UrlPolicy>>,
    /// Maildir root whose operator quotas ([`crate::maildir_sink::check_store_quota`])
    /// refuse full mailboxes at RCPT.
    mail_root: Option<std::path::PathBuf>,
    /// Fallback of postmaster@ and abuse@ ([`postmaster_address`]).
    postmaster: String,
}

impl MxSink {
    pub fn with_postmaster(mut self, postmaster: String) -> Self {
        self.postmaster = postmaster;
        self
    }

    pub fn with_mail_root(mut self, mail_root: Option<std::path::PathBuf>) -> Self {
        self.mail_root = mail_root;
        self
    }

    /// Every target is a local mailbox at or over its quota (cached usage).
    /// Unknown usage or a non-local target accepts; delivery decides then.
    fn over_quota(&self, targets: &[String]) -> bool {
        let Some(root) = &self.mail_root else {
            return false;
        };
        !targets.is_empty()
            && targets.iter().all(|target| {
                let Some((user, domain)) = target.split_once('@') else {
                    return false;
                };
                let user = crate::imap::AuthenticatedUser {
                    username: user.to_owned(),
                    domain: Some(domain.to_owned()),
                };
                // shortcut: ignores `identity_userdb.home` overrides (their
                // default path has no usage, so they are judged at delivery).
                let Ok(maildir) = crate::user_mailbox::user_maildir_path(root, &user) else {
                    return false;
                };
                // One more byte than the usage: "at or over" the limit.
                matches!(
                    crate::maildir_sink::check_store_quota(root, target, &maildir, || Ok(1)),
                    Err(crate::imap::MailboxError::OverQuota)
                )
            })
    }

    pub fn with_stats(mut self, stats: Option<crate::stats::StatsRecorder>) -> Self {
        self.stats = stats;
        self
    }

    pub fn with_trace(mut self, trace: Option<crate::message_trace::Tracer>) -> Self {
        self.trace = trace;
        self
    }

    pub fn with_known_senders(
        mut self,
        known: Option<Arc<std::sync::Mutex<crate::reputation_store::KnownSenders>>>,
    ) -> Self {
        self.known = known;
        self
    }

    pub fn with_greylist(mut self, greylist: Option<Arc<crate::greylist::Greylist>>) -> Self {
        self.greylist = greylist;
        self
    }

    pub fn with_url_policy(mut self, urls: Option<Arc<crate::url_policy::UrlPolicy>>) -> Self {
        self.urls = urls;
        self
    }

    fn count(&self, counter: crate::stats::Counter) {
        if let Some(stats) = &self.stats {
            stats.add(counter, 1);
        }
    }

    pub fn with_rules(mut self, rules: Option<Arc<crate::mail_rules::MailRules>>) -> Self {
        self.rules = rules;
        self
    }

    pub fn with_checks(
        mut self,
        checks: Option<Arc<crate::connection_checks::ConnectionChecks>>,
    ) -> Self {
        self.checks = checks;
        self
    }

    fn karma(&self, delta: i64) {
        if let (Some(checks), Some(ip)) = (&self.checks, self.client.0) {
            checks.record(ip, delta);
        }
    }

    pub fn with_lists(mut self, lists: Option<Arc<crate::sender_lists::SenderLists>>) -> Self {
        self.lists = lists;
        self
    }

    pub fn with_quarantine(
        mut self,
        quarantine: Option<Arc<crate::quarantine_store::QuarantineStore>>,
    ) -> Self {
        self.quarantine = quarantine;
        self
    }

    pub fn with_scan_hold(
        mut self,
        scan_hold: Option<Arc<crate::quarantine_store::QuarantineStore>>,
    ) -> Self {
        self.scan_hold = scan_hold;
        self
    }

    pub fn with_srs(mut self, srs: Option<SrsRewriter>) -> Self {
        self.srs = srs;
        self
    }

    /// Run `filter` (async scanners) before acceptance, on `runtime`.
    pub fn with_filter(mut self, filter: ContentFilter, runtime: tokio::runtime::Handle) -> Self {
        self.filter = filter;
        self.runtime = Some(runtime);
        self
    }

    pub fn new(
        directory: Arc<dyn RecipientDirectory>,
        queue: Arc<dyn AliasForwarder + Send + Sync>,
        wake: Arc<Notify>,
        hostname: impl Into<String>,
    ) -> Self {
        let hostname = hostname.into();
        Self {
            directory,
            queue,
            wake,
            postmaster: format!("postmaster@{hostname}"),
            hostname,
            sender: None,
            routes: HashMap::new(),
            filter: ContentFilter::default(),
            runtime: None,
            client: (None, String::new()),
            srs: None,
            quarantine: None,
            scan_hold: None,
            lists: None,
            allowed: Allow::None,
            checks: None,
            checked: None,
            client_hostname: None,
            rules: None,
            stats: None,
            trace: None,
            outcome: "received",
            greylist: None,
            known: None,
            urls: None,
            mail_root: None,
        }
    }
}

impl MxSink {
    /// Queue the message for every route target of `recipients`; external
    /// targets get the SRS sender.
    /// Delivery targets of the accepted recipients (deduplicated).
    fn targets(&self, recipients: &[String]) -> Vec<String> {
        let mut targets: Vec<String> = Vec::new();
        for recipient in recipients {
            for target in self
                .routes
                .get(&recipient.to_ascii_lowercase())
                .into_iter()
                .flatten()
            {
                if !targets.contains(target) {
                    targets.push(target.clone());
                }
            }
        }
        targets
    }

    /// `targets` grouped by envelope sender: external targets get the
    /// SRS-rewritten sender so SPF passes at the receiver; local targets keep
    /// the original sender. Holds store these groups too, so a later release
    /// (which republishes the stored sender as is) still forwards with SRS.
    fn sender_groups(&self, targets: Vec<String>) -> Result<SenderGroups, Failure> {
        let mut jobs: Vec<(Option<String>, Vec<String>)> = vec![(self.sender.clone(), targets)];
        if let (Some(srs), Some(sender)) = (&self.srs, self.sender.as_deref()) {
            let mut local = Vec::new();
            let mut remote = Vec::new();
            for target in std::mem::take(&mut jobs[0].1) {
                let domain = target.rsplit_once('@').map_or("", |(_, d)| d);
                match self.directory.is_local_domain(domain) {
                    Ok(true) => local.push(target),
                    Ok(false) => remote.push(target),
                    Err(_) => {
                        return Err(Failure::temporary("4.3.0", "Recipient lookup unavailable"));
                    }
                }
            }
            jobs[0].1 = local;
            if !remote.is_empty() {
                // A sender SRS cannot carry (a local part over 64 bytes, as
                // VERP bounce addresses have) is forwarded with the null
                // sender: a 451 would defer the transaction on every retry.
                jobs.push((srs.forward(sender).ok(), remote));
            }
        }
        jobs.retain(|(_, targets)| !targets.is_empty());
        Ok(jobs)
    }

    fn publish_targets(&self, targets: Vec<String>, message: &[u8]) -> DeliveryResult {
        if targets.is_empty() {
            return DeliveryResult::Delivered;
        }
        let jobs = match self.sender_groups(targets) {
            Ok(jobs) => jobs,
            Err(failure) => return DeliveryResult::Failed(failure),
        };
        // shortcut: two jobs are not atomic; a failure on the second makes the
        // client retry and the first set may receive a duplicate (rare, local disk).
        for (sender, targets) in &jobs {
            if self
                .queue
                .publish(sender.as_deref(), targets, message)
                .is_err()
            {
                return DeliveryResult::Failed(Failure::temporary("4.3.0", "Queue unavailable"));
            }
        }
        self.wake.notify_one();
        DeliveryResult::Delivered
    }

    /// Hold for review under the resolved delivery targets (what a release
    /// delivers to). Without a store the message goes to Junk instead, so a
    /// misconfiguration never silently delivers spam to the inbox.
    fn hold(&self, targets: Vec<String>, message: &[u8]) -> DeliveryResult {
        let Some(store) = &self.quarantine else {
            let mut junk = format!("{}: junk\r\n", crate::spam_policy::JUNK_HEADER).into_bytes();
            junk.extend_from_slice(message);
            return self.publish_targets(targets, &junk);
        };
        match self.hold_in(store, targets, message) {
            Ok(()) => DeliveryResult::Delivered,
            Err(failure) => DeliveryResult::Failed(failure),
        }
    }

    /// Hold `message` in `store`, one entry per sender group (see
    /// [`Self::sender_groups`]). No targets (discard only) holds nothing.
    fn hold_in(
        &self,
        store: &crate::quarantine_store::QuarantineStore,
        targets: Vec<String>,
        message: &[u8],
    ) -> Result<(), Failure> {
        // shortcut: like publish_targets, two holds are not atomic; a failure
        // on the second makes the client retry and may hold the first twice.
        for (sender, targets) in self.sender_groups(targets)? {
            store
                .hold(sender.as_deref(), &targets, message)
                .map_err(|_| Failure::temporary("4.3.0", "Quarantine unavailable"))?;
        }
        Ok(())
    }
}

impl MxSink {
    fn sender_is_known(&self) -> bool {
        let (Some(known), Some(sender)) = (self.known.as_ref(), self.sender.as_deref()) else {
            return false;
        };
        known
            .lock()
            .is_ok_and(|known| known.is_known(sender, crate::util::unix_now()))
    }

    /// Sender block lists and connection checks for `MAIL FROM`.
    fn check_mail_inner(&mut self, sender: Option<&str>) -> Option<Failure> {
        self.allowed = Allow::None;
        if let Some(lists) = self.lists.as_ref() {
            let senders: Vec<String> = sender.map(str::to_ascii_lowercase).into_iter().collect();
            match lists.global(self.client.0, &senders) {
                Some(crate::sender_lists::ListKind::Block) => {
                    return Some(Failure::permanent("5.7.1", "Rejected by local policy"));
                }
                // Without the sender only an IP entry can match.
                Some(crate::sender_lists::ListKind::Allow) => {
                    self.allowed = match lists.global(self.client.0, &[]) {
                        Some(crate::sender_lists::ListKind::Allow) => Allow::Client,
                        _ => Allow::Sender,
                    }
                }
                None => {}
            }
        }
        if self.checked.is_none()
            && let (Some(checks), Some(ip), Some(runtime)) =
                (self.checks.clone(), self.client.0, self.runtime.as_ref())
        {
            let helo = self.client.1.clone();
            let outcome = runtime.block_on(checks.evaluate(ip, &helo));
            self.client_hostname = outcome.as_ref().ok().cloned().flatten();
            self.checked = Some(outcome.err());
        }
        self.checked.clone().flatten()
    }
}

impl MxSink {
    fn rcpt_inner(&mut self, address: &str) -> RcptResult {
        // The admin center's inbound probe: accepted, delivered nowhere.
        if crate::setup_test::is_probe(address) {
            self.routes.insert(address.to_ascii_lowercase(), Vec::new());
            return RcptResult::Accepted;
        }
        // A bounce to one of our SRS addresses goes back to the original sender.
        let targets = if let Some(reversed) = self
            .srs
            .as_ref()
            .and_then(|srs| srs.reverse_checked(address))
        {
            // Only bounces (null sender) may use the reverse path; anything
            // else would make every valid SRS address an open relay.
            if self.sender.is_some() {
                return RcptResult::Rejected(Failure::permanent(
                    "5.7.1",
                    "Recipient address rejected",
                ));
            }
            let original = match reversed {
                Ok(original) => original,
                Err(error) => {
                    // Guessing the hash costs the client like guessing
                    // recipients; a late (expired) genuine bounce does not.
                    if error == crate::srs::SrsError::HashMismatch {
                        self.karma(crate::connection_checks::KARMA_BAD_RECIPIENT);
                    }
                    return RcptResult::Rejected(Failure::permanent(
                        "5.1.1",
                        "Invalid SRS address",
                    ));
                }
            };
            // An original in a domain hosted here (disabled ones too) obeys
            // the directory like any other recipient: disabled domains and
            // mailboxes, internal-only mailboxes stay closed.
            let domain = original.rsplit_once('@').map_or("", |(_, d)| d);
            let unavailable = || {
                RcptResult::Rejected(Failure::temporary("4.3.0", "Recipient lookup unavailable"))
            };
            match self.directory.is_hosted_domain(domain) {
                Ok(false) => vec![original],
                Ok(true) => match self.directory.route(&original) {
                    Ok(Route::Deliver(targets)) => targets,
                    Ok(Route::Discard) => Vec::new(),
                    Ok(Route::Rejected(failure)) => return RcptResult::Rejected(failure),
                    Err(LookupError) => return unavailable(),
                },
                Err(_) => return unavailable(),
            }
        } else {
            // RFC 5321 4.5.1: the bare postmaster mailbox must be accepted; it
            // is the configured postmaster.
            let bare = address.eq_ignore_ascii_case("postmaster");
            let lookup = if bare {
                self.postmaster.clone()
            } else {
                address.to_owned()
            };
            let mut route = self.directory.route(&lookup);
            // RFC 5321 4.5.1 / RFC 2142: postmaster@ and abuse@ of every
            // hosted domain (5.1.1: hosted and enabled, no such mailbox) and
            // of our own hostname reach the configured postmaster unless a
            // mailbox or alias exists.
            let role_miss = |failure: &Failure| {
                bare || lookup.rsplit_once('@').is_some_and(|(local, domain)| {
                    (local.eq_ignore_ascii_case("postmaster")
                        || local.eq_ignore_ascii_case("abuse"))
                        && (failure.status == "5.1.1"
                            || domain
                                .trim_end_matches('.')
                                .eq_ignore_ascii_case(&self.hostname))
                })
            };
            if let Ok(Route::Rejected(failure)) = &route
                && role_miss(failure)
                && !lookup.eq_ignore_ascii_case(&self.postmaster)
            {
                // A refused fallback keeps the original refusal.
                let fallback = self.directory.route(&self.postmaster);
                if !matches!(fallback, Ok(Route::Rejected(_))) {
                    route = fallback;
                }
            }
            match route {
                Ok(Route::Deliver(targets)) => targets,
                Ok(Route::Discard) => Vec::new(),
                Ok(Route::Rejected(failure)) => {
                    // Reporting abuse is not address harvesting; relay probes
                    // for postmaster@ of foreign domains still count.
                    if !role_miss(&failure) {
                        self.karma(crate::connection_checks::KARMA_BAD_RECIPIENT);
                    }
                    return RcptResult::Rejected(failure);
                }
                Err(LookupError) => {
                    return RcptResult::Rejected(Failure::temporary(
                        "4.3.0",
                        "Recipient lookup unavailable",
                    ));
                }
            }
        };
        // The queue refuses these: refuse the RCPT, not the whole message at DATA.
        if !targets
            .iter()
            .all(|target| crate::queue_spool::valid_recipient(target))
        {
            return RcptResult::Rejected(Failure::new(
                553,
                "5.1.3",
                "Bad recipient address syntax",
            ));
        }
        // Refused now rather than queued, deferred for days and bounced.
        if self.over_quota(&targets) {
            return RcptResult::Rejected(Failure::new(452, "4.2.2", "Mailbox full"));
        }
        // The queue takes at most 1,000 recipients per job: refuse further
        // recipients with 452 so the client sends them in a later transaction.
        let total: usize = self.routes.values().map(Vec::len).sum();
        if total + targets.len() > MAX_JOB_TARGETS {
            return RcptResult::Rejected(Failure::new(452, "4.5.3", "Too many recipients"));
        }
        self.routes.insert(address.to_ascii_lowercase(), targets);
        RcptResult::Accepted
    }

    /// A refusal before DATA in the message trace (capped per client).
    fn trace_refusal(&self, stage: &str, recipients: &[String], failure: &Failure) {
        crate::message_trace::record_rejection(self.trace.as_ref(), || {
            let reply = format!(
                "at {stage} from {}: {} {} {}",
                self.client
                    .0
                    .map_or_else(|| "unknown".to_owned(), |ip| ip.to_string()),
                failure.code,
                failure.status,
                failure.text
            );
            let reason = crate::message_trace::why("rejected", &reply);
            let mut event = crate::message_trace::Event::about(
                crate::message_trace::Direction::Inbound,
                "rejected",
                self.sender.as_deref(),
                recipients,
                b"",
                &format!("{reason} ({reply})"),
            );
            event.client_ip = self.client.0;
            event
        });
    }
}

impl RecipientSink for MxSink {
    fn rcpt(&mut self, address: &str) -> RcptResult {
        let result = self.rcpt_inner(address);
        if let RcptResult::Rejected(failure) = &result {
            self.trace_refusal("RCPT", &[address.to_owned()], failure);
        }
        result
    }

    fn deliver(&mut self, address: &str, message: &[u8]) -> DeliveryResult {
        // LMTP mode: one queue job per recipient, so each gets its own reply.
        self.accept(&[address.to_owned()], message)
    }

    fn set_sender(&mut self, sender: Option<&str>) {
        self.sender = sender.filter(|s| !s.is_empty()).map(str::to_owned);
        self.routes.clear();
    }

    fn set_client(&mut self, peer: Option<std::net::IpAddr>, helo: &str) {
        if self.client.0 != peer || !self.client.1.eq_ignore_ascii_case(helo) {
            self.client = (peer, helo.to_owned());
            self.checked = None;
            self.client_hostname = None;
        }
    }

    fn check_mail(&mut self, sender: Option<&str>) -> Option<Failure> {
        let failure = self.check_mail_inner(sender)?;
        // Rate-limited MAIL-time refusal trace so one blocked peer cannot flood message_trace.
        self.trace_refusal("MAIL", &[], &failure);
        Some(failure)
    }

    fn check_data(&mut self, recipients: &[String]) -> Option<Failure> {
        // Allow-listed clients (a sender entry alone is spoofable), people our
        // users wrote to and the admin center's inbound probe (a fresh random
        // recipient each time) skip greylisting.
        if self.allowed == Allow::Client || self.sender_is_known() || only_probes(recipients) {
            return None;
        }
        let (greylist, ip) = (self.greylist.as_ref()?, self.client.0?);
        let wait = greylist.check(ip, self.sender.as_deref().unwrap_or(""), recipients)?;
        let failure = Failure::new(
            451,
            "4.7.1",
            format!("Greylisted, please try again in {wait} seconds"),
        );
        self.trace_refusal("DATA", recipients, &failure);
        Some(failure)
    }

    fn accept(&mut self, recipients: &[String], message: &[u8]) -> DeliveryResult {
        self.outcome = "received";
        let result = self.accept_inner(recipients, message);
        crate::message_trace::record(self.trace.as_ref(), || {
            let (event, detail) = match &result {
                DeliveryResult::Delivered => (self.outcome, String::new()),
                DeliveryResult::Failed(failure) => (
                    "rejected",
                    format!("{} {} {}", failure.code, failure.status, failure.text),
                ),
            };
            crate::message_trace::Event::about(
                crate::message_trace::Direction::Inbound,
                event,
                self.sender.as_deref(),
                recipients,
                message,
                &detail,
            )
            .with_client(self.client.0)
        });
        result
    }
}

impl MxSink {
    fn accept_inner(&mut self, recipients: &[String], message: &[u8]) -> DeliveryResult {
        // Planted spam markers and results claiming to be ours are stripped in one pass.
        let mut stripped =
            crate::spam_policy::strip_spam_and_own_auth(message, &self.filter.authserv_id);
        // Unscanned mail (LMTP) still gets our results, so delivery never
        // mistakes it for mail submitted here (see `itip::apply_update`).
        if self.filter.rspamd.is_none() && !self.filter.authserv_id.is_empty() {
            let header = format!(
                "Authentication-Results: {}; none\r\n",
                self.filter.authserv_id
            );
            stripped.to_mut().splice(0..0, header.into_bytes());
        }
        let mut filtered;
        let mut message = stripped.as_ref();
        let mut spam_quarantine = false;
        let mut scan_pending = false;
        let mut verdict_headers = String::new();
        let mut review = None;
        if let (true, Some(runtime)) = (self.filter.is_enabled(), self.runtime.as_ref()) {
            let rcpts: Vec<&str> = recipients.iter().map(String::as_str).collect();
            let claim = match SenderClaim::try_of(message, self.sender.as_deref(), |domain| {
                self.directory.is_local_domain(domain)
            }) {
                Ok(claim) => claim,
                Err(_) => {
                    return DeliveryResult::Failed(Failure::temporary(
                        "4.3.0",
                        "Recipient lookup unavailable",
                    ));
                }
            };
            let verdict = runtime.block_on(self.filter.check_reviewed(
                message,
                self.sender.as_deref(),
                &rcpts,
                Some(self.client.1.as_str()).filter(|h| !h.is_empty()),
                self.client.0,
                self.client_hostname.as_deref(),
                claim,
                self.allowed,
                &mut review,
            ));
            match verdict {
                Ok(verdict) => {
                    verdict_headers.clone_from(&verdict.headers);
                    if verdict.quarantine || !verdict.headers.is_empty() {
                        filtered = Vec::new();
                        // Provenance for digest release links: the spam filter held it.
                        if verdict.quarantine {
                            filtered
                                .extend_from_slice(crate::quarantine_store::SPAM_HOLD.as_bytes());
                        }
                        filtered.extend_from_slice(verdict.headers.as_bytes());
                        filtered.extend_from_slice(message);
                        message = &filtered;
                    }
                    spam_quarantine = verdict.quarantine;
                    scan_pending = verdict.scan_pending;
                }
                Err(failure) => {
                    if failure.code >= 500 {
                        self.karma(crate::connection_checks::KARMA_REJECTED);
                    }
                    return DeliveryResult::Failed(failure);
                }
            }
        }
        if only_probes(recipients) {
            for recipient in recipients {
                crate::setup_test::record_probe(
                    recipient,
                    crate::setup_test::ProbeVerdict {
                        headers: verdict_headers.clone(),
                        quarantine: spam_quarantine,
                    },
                );
            }
            return DeliveryResult::Delivered;
        }
        // Admin URL block list.
        let mut linked;
        if let Some((action, domain)) = self.urls.as_ref().and_then(|u| u.verdict(message)) {
            match action {
                crate::url_policy::UrlAction::Reject => {
                    return DeliveryResult::Failed(Failure::new(
                        554,
                        "5.7.1",
                        format!("Message links to a blocked site ({domain})"),
                    ));
                }
                crate::url_policy::UrlAction::Junk => {
                    linked = format!("{}: junk\r\n", crate::spam_policy::JUNK_HEADER).into_bytes();
                    linked.extend_from_slice(message);
                    message = &linked;
                }
            }
        }
        let mut targets = self.targets(recipients);
        let mut ruled;
        if let Some(rules) = &self.rules {
            // Never loaded (database down since start): defer, do not skip the policy.
            let Some(active) = rules.for_direction(true) else {
                return DeliveryResult::Failed(Failure::temporary(
                    "4.3.0",
                    "Mail rules unavailable",
                ));
            };
            let outcome = crate::mail_rules::evaluate(
                &active,
                &crate::mail_rules::MessageFacts {
                    sender: self.sender.as_deref(),
                    recipients,
                    message,
                },
            );
            rules.record_hits(&outcome);
            if let Some(failure) = outcome.reject {
                return DeliveryResult::Failed(failure);
            }
            targets = outcome.recipients(&targets);
            let mut prefix = outcome.headers.clone();
            if outcome.junk {
                prefix.insert_str(0, &format!("{}: junk\r\n", crate::spam_policy::JUNK_HEADER));
            }
            if outcome.quarantine {
                prefix.insert_str(0, crate::quarantine_store::POLICY_HOLD);
            }
            if !prefix.is_empty() {
                ruled = prefix.into_bytes();
                ruled.extend_from_slice(message);
                message = &ruled;
            }
            spam_quarantine |= outcome.quarantine;
        }
        self.karma(crate::connection_checks::KARMA_ACCEPTED);
        if crate::spam_policy::is_junk(message)
            || crate::mime::header(
                &crate::mime::header_fields(crate::mime::split(message).0),
                "x-spam",
            )
            .is_some_and(|v| v.eq_ignore_ascii_case("yes"))
        {
            self.count(crate::stats::Counter::SmtpSpam);
        }
        if spam_quarantine {
            self.count(crate::stats::Counter::Quarantined);
            self.outcome = "quarantined";
            return self.hold(targets, message);
        }
        if scan_pending {
            // Accept and keep the mail; the scan is retried for up to 24 hours.
            let Some(store) = &self.scan_hold else {
                return DeliveryResult::Failed(Failure::temporary(
                    "4.3.0",
                    "Spam filter unavailable",
                ));
            };
            return match self.hold_in(store, targets, message) {
                Ok(()) => {
                    self.outcome = "scan pending";
                    DeliveryResult::Delivered
                }
                Err(_) => {
                    DeliveryResult::Failed(Failure::temporary("4.3.0", "Spam filter unavailable"))
                }
            };
        }
        // Only mail that was really delivered is reviewed: not a discard-only
        // message (no targets), nor one only held in quarantine (returned above).
        let review = review.filter(|_| !targets.is_empty());
        let result = self.publish_targets(targets, message);
        if let (DeliveryResult::Delivered, Some(pending), Some(config), Some(runtime)) = (
            &result,
            review,
            self.filter.antispam.as_ref(),
            self.runtime.as_ref(),
        ) {
            // The first review starts the worker task on the server's runtime.
            let _runtime = runtime.enter();
            crate::antispam::review::enqueue(config, pending);
        }
        result
    }
}

#[derive(Clone)]
pub struct MxServices {
    pub directory: Arc<dyn RecipientDirectory>,
    pub queue: Arc<dyn AliasForwarder + Send + Sync>,
    pub wake: Arc<Notify>,
    pub filter: ContentFilter,
    pub quarantine: Option<Arc<crate::quarantine_store::QuarantineStore>>,
    pub scan_hold: Option<Arc<crate::quarantine_store::QuarantineStore>>,
    pub lists: Option<Arc<crate::sender_lists::SenderLists>>,
    pub checks: Option<Arc<crate::connection_checks::ConnectionChecks>>,
    pub rules: Option<Arc<crate::mail_rules::MailRules>>,
    pub srs: Option<SrsRewriter>,
    pub stats: Option<crate::stats::StatsRecorder>,
    pub trace: Option<crate::message_trace::Tracer>,
    pub greylist: Option<Arc<crate::greylist::Greylist>>,
    pub known: Option<Arc<std::sync::Mutex<crate::reputation_store::KnownSenders>>>,
    pub urls: Option<Arc<crate::url_policy::UrlPolicy>>,
    /// Where postmaster@ and abuse@ of hosted domains go ([`postmaster_address`]).
    pub postmaster: String,
}

/// `POSTMASTER_ADDRESS`, else `OUTBOUND_POSTMASTER`, else `postmaster@<hostname>`:
/// the mailbox that takes postmaster@ and abuse@ of every hosted domain
/// without its own mailbox or alias.
pub fn postmaster_address(lookup: impl Fn(&str) -> Option<String>, hostname: &str) -> String {
    ["POSTMASTER_ADDRESS", "OUTBOUND_POSTMASTER"]
        .into_iter()
        .filter_map(lookup)
        .map(|value| value.trim().to_owned())
        .find(|value| !value.is_empty())
        .unwrap_or_else(|| format!("postmaster@{hostname}"))
}

/// Startup check (blocking): say so when the postmaster fallback is not a
/// deliverable address, since postmaster@/abuse@ mail is then refused.
pub fn warn_unless_routed(directory: &dyn RecipientDirectory, postmaster: &str) {
    if matches!(directory.route(postmaster), Ok(Route::Rejected(_))) {
        eprintln!(
            "rmail: postmaster fallback {postmaster} is not a hosted mailbox or alias; \
             postmaster@ and abuse@ of hosted domains without their own mailbox are refused. \
             Set POSTMASTER_ADDRESS to a hosted address"
        );
    }
}

impl MxServices {
    /// One fresh MX sink per connection.
    /// Must be called inside the Tokio runtime that serves the sessions.
    pub fn sink_factory(self, hostname: String) -> impl Fn() -> MxSink + Send + Sync + 'static {
        let runtime = tokio::runtime::Handle::current();
        move || {
            MxSink::new(
                self.directory.clone(),
                self.queue.clone(),
                self.wake.clone(),
                hostname.clone(),
            )
            .with_filter(self.filter.clone(), runtime.clone())
            .with_srs(self.srs.clone())
            .with_quarantine(self.quarantine.clone())
            .with_scan_hold(self.scan_hold.clone())
            .with_lists(self.lists.clone())
            .with_checks(self.checks.clone())
            .with_rules(self.rules.clone())
            .with_stats(self.stats.clone())
            .with_trace(self.trace.clone())
            .with_greylist(self.greylist.clone())
            .with_known_senders(self.known.clone())
            .with_url_policy(self.urls.clone())
            .with_postmaster(self.postmaster.clone())
        }
    }
}

/// How a listener starts TLS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsMode {
    /// Cleartext greeting, STARTTLS offered (ports 25 and 587).
    StartTls,
    /// TLS handshake before the greeting (port 465).
    Implicit,
}

/// How long accepted mail waits for a classifier verdict before it goes to
/// Junk, marked unscanned (rspamd and ClamAV have already passed it).
pub const SCAN_HOLD_MAX_SECS: u64 = 24 * 60 * 60;
const SCAN_RETRY_SECS: u64 = 5 * 60;

/// One retry round over mail held for a classifier verdict, oldest first.
/// A verdict releases the message with the classifier headers (Phishing goes
/// to `quarantine`); after `max_age` seconds it goes to Junk. The round stops
/// asking the classifier at its first missing verdict, so a down classifier
/// is asked once per round. Returns how many messages left the hold.
pub async fn scan_retry_pass(
    filter: &ContentFilter,
    scan: &crate::quarantine_store::QuarantineStore,
    quarantine: Option<&crate::quarantine_store::QuarantineStore>,
    max_age: u64,
) -> Result<usize, crate::quarantine_store::QuarantineError> {
    // shortcut: store calls are small blocking file operations on a runtime
    // worker; move them to spawn_blocking if the hold ever gets large.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let junk = format!("{}: junk\r\n", crate::spam_policy::JUNK_HEADER);
    let mut held = scan.list(None)?;
    held.reverse();
    let mut classifier_down = false;
    let mut released = 0;
    for item in held {
        // One entry that fails (deleted meanwhile, publish error) must not
        // stop the round for every newer entry.
        let retried = scan_retry_one(
            filter,
            scan,
            quarantine,
            &item,
            (now, max_age),
            &junk,
            &mut classifier_down,
        )
        .await;
        match retried {
            Ok(true) => released += 1,
            Ok(false) => {}
            Err(error) => eprintln!("antispam scan hold: {} failed: {error:?}", item.id),
        }
    }
    Ok(released)
}

/// One held entry; `Ok(true)` when it left the hold. `clock` is
/// `(now, max_age)`.
async fn scan_retry_one(
    filter: &ContentFilter,
    scan: &crate::quarantine_store::QuarantineStore,
    quarantine: Option<&crate::quarantine_store::QuarantineStore>,
    item: &crate::quarantine_store::HeldMessage,
    (now, max_age): (u64, u64),
    junk: &str,
    classifier_down: &mut bool,
) -> Result<bool, crate::quarantine_store::QuarantineError> {
    // Observe mode never junks, also not mail held before the switch.
    let unscanned = if filter.antispam.as_ref().is_some_and(|c| c.observe()) {
        "X-Rmail-Antispam: unscanned\r\nX-Rmail-Antispam-Mode: observe\r\n".to_owned()
    } else {
        format!("{junk}X-Rmail-Antispam: unscanned\r\n")
    };
    if now.saturating_sub(item.held_at) >= max_age {
        scan.release_prefixed(&item.id, unscanned.as_bytes())?;
        return Ok(true);
    }
    let Some(config) = filter.antispam.as_ref().filter(|_| !*classifier_down) else {
        return Ok(false);
    };
    let crate::quarantine_store::HeldMail {
        sender,
        recipients,
        message: payload,
    } = scan.message(&item.id)?;
    let mut parts = crate::antispam::mime::parts_from_message(
        &payload,
        &crate::antispam::mime::Envelope {
            helo: None,
            peer_ip: None,
            mail_from: sender.as_deref(),
            rcpt_count: recipients.len(),
        },
    );
    // Forged results carrying our authserv-id were stripped before the hold.
    parts.auth_results = own_auth_results(crate::mime::split(&payload).0, &filter.authserv_id);
    parts.auth_results_trusted = !parts.auth_results.is_empty();
    let outcome = match crate::antispam::evaluate_parts(config, parts).await {
        Ok(outcome) if config.observe() => {
            let mut verdict = crate::spam_policy::Verdict {
                headers: String::new(),
                quarantine: false,
                scan_pending: false,
            };
            observe_classifier(&mut verdict, &outcome);
            let rcpts: Vec<&str> = recipients.iter().map(String::as_str).collect();
            crate::spam_admin::record_observed(
                classifier_label(outcome.verdict),
                &outcome,
                sender.as_deref(),
                &rcpts,
                &payload,
            );
            scan.release_prefixed(&item.id, verdict.headers.as_bytes())?;
            return Ok(true);
        }
        Ok(outcome) => match outcome.verdict {
            crate::antispam::Verdict::Unavailable { .. } if unscannable(&outcome) => {
                // This message can never be scanned; the classifier is fine.
                scan.release_prefixed(&item.id, unscanned.as_bytes())?;
                return Ok(true);
            }
            // The LLM slot is per message: the next one may still get it.
            crate::antispam::Verdict::Unavailable {
                tier: crate::antispam::Tier::Llm,
                ..
            } => return Ok(false),
            crate::antispam::Verdict::Unavailable { .. } => {
                *classifier_down = true;
                return Ok(false);
            }
            verdict => verdict,
        },
        Err(_) if config.observe() => {
            let mut verdict = crate::spam_policy::Verdict {
                headers: String::new(),
                quarantine: false,
                scan_pending: false,
            };
            observe_misconfigured(&mut verdict);
            scan.release_prefixed(&item.id, verdict.headers.as_bytes())?;
            return Ok(true);
        }
        Err(_) => {
            *classifier_down = true;
            return Ok(false);
        }
    };
    let mut verdict = crate::spam_policy::Verdict {
        headers: String::new(),
        quarantine: false,
        scan_pending: false,
    };
    merge_classifier(&mut verdict, outcome);
    match (verdict.quarantine, quarantine) {
        (true, Some(store)) => {
            // Authentication-Results may sit ahead of X-Rmail-Spam: junk.
            let clean_payload = crate::spam_policy::strip_headers(&payload, |name, _| {
                name.eq_ignore_ascii_case(crate::spam_policy::JUNK_HEADER)
            });
            let message = [
                crate::quarantine_store::SPAM_HOLD.as_bytes(),
                verdict.headers.as_bytes(),
                clean_payload.as_slice(),
            ]
            .concat();
            store.hold(sender.as_deref(), &recipients, &message)?;
            scan.delete(&item.id, None)?;
        }
        (true, None) => {
            let prefix = format!("{junk}{}", verdict.headers);
            scan.release_prefixed(&item.id, prefix.as_bytes())?;
        }
        (false, _) => scan.release_prefixed(&item.id, verdict.headers.as_bytes())?,
    }
    Ok(true)
}

/// Values of our own `Authentication-Results` fields in `head` that carry
/// method results (not a bare `none`). Only meaningful where forged fields
/// with our authserv-id were already removed.
fn own_auth_results(head: &[u8], authserv_id: &str) -> Vec<String> {
    if authserv_id.is_empty() {
        return Vec::new();
    }
    crate::mime::header_fields(head)
        .into_iter()
        .filter(|(name, value)| {
            name == "authentication-results"
                && value.contains('=')
                && value
                    .split(';')
                    .next()
                    .is_some_and(|id| id.trim().eq_ignore_ascii_case(authserv_id))
        })
        .map(|(_, value)| value)
        .collect()
}

/// The classifier cannot scan this one message: its snapshot exceeds the
/// limits, so a retry would fail the same way. Only the snapshot build
/// fails without building one (`snapshot_bytes == 0`); an oversized
/// sidecar answer is also `TooLarge` but means the sidecar misbehaves, so
/// that mail is held and retried like any other outage.
fn unscannable(outcome: &crate::antispam::AntispamOutcome) -> bool {
    matches!(
        outcome.verdict,
        crate::antispam::Verdict::Unavailable {
            reason: crate::antispam::UnavailableReason::TooLarge,
            ..
        }
    ) && outcome.evidence.snapshot_bytes == 0
}

/// No classifier verdict will ever come: Junk, marked unscanned (rspamd and
/// ClamAV have already passed it). A quarantine verdict stays as it is.
fn mark_unscanned(verdict: &mut crate::spam_policy::Verdict) {
    let junk = format!("{}: junk\r\n", crate::spam_policy::JUNK_HEADER);
    verdict
        .headers
        .insert_str(0, "X-Rmail-Antispam: unscanned\r\n");
    if !verdict.quarantine && !verdict.headers.contains(&junk) {
        verdict.headers.insert_str(0, &junk);
    }
}

/// Retry held scans every five minutes until `stop`.
pub async fn scan_retry_loop(
    filter: ContentFilter,
    scan: Arc<crate::quarantine_store::QuarantineStore>,
    quarantine: Option<Arc<crate::quarantine_store::QuarantineStore>>,
    // Instances sharing the hold retry it one at a time; `None` always runs.
    mut lock: Option<crate::instance_lock::InstanceLock>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(), &'static str> {
    loop {
        let leader = match lock.as_mut() {
            Some(lock) => lock.acquire().await,
            None => true,
        };
        if leader
            && scan_retry_pass(&filter, &scan, quarantine.as_deref(), SCAN_HOLD_MAX_SECS)
                .await
                .is_err()
        {
            eprintln!("antispam scan hold retry failed");
        }
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return Ok(());
                }
            }
            _ = tokio::time::sleep(std::time::Duration::from_secs(SCAN_RETRY_SECS)) => {}
        }
    }
}

/// Fold the local classifier's verdict into the rspamd tiers: it can only make
/// handling stricter. Suspect tags, Spam goes to Junk, Phishing is quarantined
/// (Junk without a quarantine store). Unavailable changes nothing: the
/// pipeline is an optional second opinion, rspamd stays the gate.
/// Drop incoming `Authentication-Results` that carry our authserv-id: only
/// this server may claim them (RFC 8601 section 5); others' results stay.
/// True when `name`/`value` is an `Authentication-Results` field claiming `authserv_id`.
pub(crate) fn is_own_authentication_results(name: &str, value: &str, authserv_id: &str) -> bool {
    // RFC 8601 allows comments and a version beside the id (`id (x) 1;`),
    // and the id may be quoted: clients read all of those as ours.
    // Comments go first (they may hold `;`), nested and with `\` escapes.
    let (mut depth, mut escaped) = (0usize, false);
    let uncommented: String = value
        .chars()
        .filter(|&c| {
            if escaped {
                escaped = false;
                return false;
            }
            match c {
                '\\' if depth > 0 => escaped = true,
                '(' => depth += 1,
                ')' if depth > 0 => depth -= 1,
                _ => return depth == 0,
            }
            false
        })
        .collect();
    name.trim().eq_ignore_ascii_case("authentication-results")
        && uncommented
            .split(';')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .next()
            .is_some_and(|id| id.trim_matches('"').eq_ignore_ascii_case(authserv_id))
}

pub(crate) fn strip_own_authentication_results(message: &[u8], authserv_id: &str) -> Vec<u8> {
    if authserv_id.is_empty() {
        return message.to_vec();
    }
    crate::spam_policy::strip_headers(message, |name, value| {
        is_own_authentication_results(name, value, authserv_id)
    })
}

/// `Authentication-Results` (RFC 8601) from rspamd's SPF, DKIM and DMARC
/// symbols. It goes on top, where clients and
/// Sieve rules look first.
fn authentication_results(authserv_id: &str, symbols: &[crate::rspamd::RspamdSymbol]) -> String {
    const METHODS: &[(&str, &[(&str, &str)])] = &[
        (
            "spf",
            &[
                ("R_SPF_ALLOW", "pass"),
                ("R_SPF_FAIL", "fail"),
                ("R_SPF_SOFTFAIL", "softfail"),
                ("R_SPF_NEUTRAL", "neutral"),
                ("R_SPF_DNSFAIL", "temperror"),
                ("R_SPF_PERMFAIL", "permerror"),
                ("R_SPF_NA", "none"),
            ],
        ),
        (
            "dkim",
            &[
                ("R_DKIM_ALLOW", "pass"),
                ("R_DKIM_REJECT", "fail"),
                ("R_DKIM_TEMPFAIL", "temperror"),
                ("R_DKIM_PERMFAIL", "permerror"),
                ("R_DKIM_NA", "none"),
            ],
        ),
        (
            "dmarc",
            &[
                ("DMARC_POLICY_ALLOW", "pass"),
                ("DMARC_POLICY_REJECT", "fail"),
                ("DMARC_POLICY_QUARANTINE", "fail"),
                ("DMARC_POLICY_SOFTFAIL", "fail"),
                ("DMARC_DNSFAIL", "temperror"),
                ("DMARC_BAD_POLICY", "permerror"),
                ("DMARC_NA", "none"),
            ],
        ),
    ];
    let results: Vec<String> = METHODS
        .iter()
        .filter_map(|(method, map)| {
            map.iter()
                .find(|(symbol, _)| symbols.iter().any(|s| s.name == *symbol))
                .map(|(_, result)| format!("{method}={result}"))
        })
        .collect();
    if results.is_empty() {
        format!("Authentication-Results: {authserv_id}; none\r\n")
    } else {
        format!(
            "Authentication-Results: {authserv_id};\r\n\t{}\r\n",
            results.join(";\r\n\t")
        )
    }
}

/// Log fields for a background LLM review of a delivered message.
fn review_meta(
    outcome: &crate::antispam::AntispamOutcome,
    sender: Option<&str>,
    recipients: &[&str],
    message: &[u8],
) -> crate::antispam::review::ReviewMeta {
    let fields = crate::mime::header_fields(crate::mime::split(message).0);
    let header = |name| {
        crate::mime::header(&fields, name)
            .map(|v| crate::mime::decode_words(v).chars().take(200).collect())
            .unwrap_or_default()
    };
    let classifier = outcome.evidence.classifier.as_ref();
    let subjects = crate::message_trace::subjects_setting(
        std::env::var("MESSAGE_TRACE_SUBJECTS").ok().as_deref(),
    )
    .unwrap_or(true);
    crate::antispam::review::ReviewMeta {
        message_id: header("message-id"),
        sender: sender.unwrap_or("").chars().take(320).collect(),
        recipient: recipients
            .first()
            .copied()
            .unwrap_or("")
            .chars()
            .take(320)
            .collect(),
        // Same privacy switch as the message trace and the observed list.
        subject: if subjects {
            header("subject")
        } else {
            String::new()
        },
        classifier_spam: classifier.map(|c| c.spam),
        classifier_phishing: classifier.map(|c| c.phishing),
    }
}

fn classifier_label(outcome: crate::antispam::Verdict) -> &'static str {
    use crate::antispam::Verdict as V;
    match outcome {
        V::Clean => "clean",
        V::Suspect => "suspect",
        V::Spam => "spam",
        V::Phishing => "phishing",
        V::Unavailable { .. } => "unavailable",
    }
}

/// `ANTISPAM_MODE=observe`: label and scores only (no message content),
/// logged for review; never junks, quarantines or holds.
fn observe_classifier(
    verdict: &mut crate::spam_policy::Verdict,
    outcome: &crate::antispam::AntispamOutcome,
) {
    let label = classifier_label(outcome.verdict);
    let evidence = &outcome.evidence;
    let mut scores = Vec::new();
    if let Some(c) = &evidence.classifier {
        scores.push(format!(
            "spam={:.3} phishing={:.3} risk={:.3}",
            c.spam, c.phishing, c.risk
        ));
    }
    if let Some(llm) = &evidence.llm {
        scores.push(format!("llm_risk={}", llm.risk));
    }
    let scores = scores.join(" ");
    let mut headers = format!("X-Rmail-Antispam: {label}\r\nX-Rmail-Antispam-Mode: observe\r\n");
    if !scores.is_empty() {
        headers.push_str(&format!("X-Rmail-Antispam-Score: {scores}\r\n"));
    }
    verdict.headers.insert_str(0, &headers);
    let digest: String = if evidence.snapshot_bytes == 0 {
        "-".into()
    } else {
        evidence.digest.iter().map(|b| format!("{b:02x}")).collect()
    };
    let reason = match outcome.verdict {
        crate::antispam::Verdict::Unavailable { tier, reason } => format!(" ({tier:?} {reason:?})"),
        _ => String::new(),
    };
    eprintln!(
        "antispam observe: {label}{reason} [{scores}] after {} ms digest={digest}",
        evidence.elapsed_ms
    );
}

/// Observe mode on a pipeline configuration error: deliver, labelled.
fn observe_misconfigured(verdict: &mut crate::spam_policy::Verdict) {
    eprintln!("antispam observe: unavailable (pipeline misconfigured)");
    verdict.headers.insert_str(
        0,
        "X-Rmail-Antispam: unavailable\r\nX-Rmail-Antispam-Mode: observe\r\n",
    );
}

fn merge_classifier(verdict: &mut crate::spam_policy::Verdict, outcome: crate::antispam::Verdict) {
    use crate::antispam::Verdict as V;
    let tag = "X-Spam: Yes\r\nX-Spam-Flag: YES\r\n";
    let junk = format!("{}: junk\r\n", crate::spam_policy::JUNK_HEADER);
    let label = classifier_label(outcome);
    let tagged = verdict.headers.contains("X-Spam: Yes");
    if matches!(outcome, V::Suspect | V::Spam | V::Phishing) && !tagged {
        verdict.headers.insert_str(0, tag);
    }
    match outcome {
        V::Spam if !verdict.quarantine && !verdict.headers.contains(&junk) => {
            verdict.headers.insert_str(0, &junk);
        }
        V::Phishing => {
            // A held message is released to the inbox, so it carries no Junk mark.
            verdict.headers = verdict.headers.replace(&junk, "");
            verdict.quarantine = true;
        }
        _ => {}
    }
    verdict
        .headers
        .insert_str(0, &format!("X-Rmail-Antispam: {label}\r\n"));
}

/// Points an admin-wide allow entry takes off the rspamd score. Allow entries
/// match the envelope sender, which anyone can type, so they never skip checks.
pub const ALLOW_SCORE_BONUS: f64 = 5.0;

/// Default concurrent sessions per SMTP listener (`SMTP_MAX_CONNECTIONS`).
pub const MAX_CONNECTIONS: usize = 128;
/// Default for SMTP listeners (`SMTP_MAX_CONNECTIONS_PER_IP`), and the fixed
/// cap of the others. Concurrent connections one client IP may hold on one listener (MX,
/// submission, IMAP, ManageSieve, LMTP), so a single host cannot take
/// every session slot.
/// IMAP counts only connections not yet logged in (see
/// `imap::LoginSlot`).
/// An IPv6 /64 together gets [`crate::lmtp::PREFIX_SHARE`] times this
/// ([`PeerSlots::acquire_client`]).
pub const MAX_CONNECTIONS_PER_IP: usize = 16;

/// `SMTP_MAX_CONNECTIONS` (1..=4096) and `SMTP_MAX_CONNECTIONS_PER_IP`
/// (1..=total) for every SMTP listener; unset keeps the defaults above.
pub fn connection_caps(
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<(usize, usize), &'static str> {
    let read =
        |key: &str, default: usize| lookup(key).map_or(Ok(default), |v| v.trim().parse::<usize>());
    let total = read("SMTP_MAX_CONNECTIONS", MAX_CONNECTIONS)
        .ok()
        .filter(|n| (1..=4096).contains(n))
        .ok_or("SMTP_MAX_CONNECTIONS must be 1 to 4096")?;
    let per_ip = read(
        "SMTP_MAX_CONNECTIONS_PER_IP",
        MAX_CONNECTIONS_PER_IP.min(total),
    )
    .ok()
    .filter(|n| (1..=total).contains(n))
    .ok_or("SMTP_MAX_CONNECTIONS_PER_IP must be 1 to SMTP_MAX_CONNECTIONS")?;
    Ok((total, per_ip))
}

/// Open connections per key (client IP, or user and IP); a [`PeerSlot`]
/// gives its slot back on drop.
pub(crate) struct PeerSlots<K = std::net::IpAddr>(std::sync::Mutex<HashMap<K, usize>>);

impl<K> Default for PeerSlots<K> {
    fn default() -> Self {
        Self(std::sync::Mutex::new(HashMap::new()))
    }
}

pub(crate) struct PeerSlot<K: std::hash::Hash + Eq = std::net::IpAddr> {
    slots: Arc<PeerSlots<K>>,
    key: K,
}

impl<K: std::hash::Hash + Eq + Clone> PeerSlots<K> {
    pub(crate) fn acquire(self: &Arc<Self>, key: K, limit: usize) -> Option<PeerSlot<K>> {
        let mut open = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = open.entry(key.clone()).or_insert(0);
        if *count >= limit {
            return None;
        }
        *count += 1;
        Some(PeerSlot {
            slots: self.clone(),
            key,
        })
    }

    /// One client's slots: `limit` per address and, for IPv6, `limit` ×
    /// [`crate::lmtp::PREFIX_SHARE`] for its whole /64, so rotating within a
    /// prefix gains little while a provider's many hosts are not starved.
    /// `key` turns an address into the map key.
    pub(crate) fn acquire_client(
        self: &Arc<Self>,
        ip: std::net::IpAddr,
        limit: usize,
        key: impl Fn(std::net::IpAddr) -> K,
    ) -> Option<Vec<PeerSlot<K>>> {
        let ip = ip.to_canonical();
        let mut held = vec![self.acquire(key(ip), limit)?];
        if let std::net::IpAddr::V6(v6) = ip {
            // The /64 with a zero interface id is the subnet-router anycast
            // address, never a client's own source address.
            let prefix = std::net::Ipv6Addr::from(u128::from(v6) & (u128::MAX << 64));
            let shared = limit.saturating_mul(crate::lmtp::PREFIX_SHARE);
            held.push(self.acquire(key(prefix.into()), shared)?);
        }
        Some(held)
    }
}

impl<K: std::hash::Hash + Eq> Drop for PeerSlot<K> {
    fn drop(&mut self) {
        let mut open = self
            .slots
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = open.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.key);
            }
        }
    }
}

const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// Whole-session cap: a client trickling one byte per idle period would
/// otherwise hold a connection slot forever (IMAP has the same cap).
const SESSION_DEADLINE: Duration = Duration::from_secs(30 * 60);

/// Accept SMTP connections until `stop` fires; `make_sink` supplies one sink
/// per connection (MX or authenticated submission).
#[allow(clippy::too_many_arguments)]
pub async fn serve<S, F>(
    listener: TcpListener,
    config: Config,
    mode: TlsMode,
    make_sink: F,
    service: crate::connection_diagnostics::Service,
    tls: watch::Receiver<Arc<rustls::ServerConfig>>,
    registry: Option<Arc<crate::connection_registry::ConnectionRegistry>>,
    stats: Option<crate::stats::StatsRecorder>,
    checks: Option<Arc<crate::connection_checks::ConnectionChecks>>,
    maintenance: Option<Arc<crate::admin_ops::Maintenance>>,
    mut stop: watch::Receiver<bool>,
) -> Result<(), &'static str>
where
    S: RecipientSink + Send + 'static,
    F: Fn() -> S + Send + Sync + 'static,
{
    if !config.smtp {
        return Err("SMTP listener requires the SMTP session profile");
    }
    Session::new(config.clone(), make_sink()).map_err(|_| "invalid SMTP session policy")?;
    let make_sink = Arc::new(make_sink);
    let permits = Arc::new(Semaphore::new(config.max_connections));
    let per_ip = config.max_connections_per_ip;
    // Every SMTP listener caps connections per client IP, so one host cannot
    // take all session slots before AUTH. Submission exempts loopback and
    // private networks, where an internal proxy or an office NAT may carry
    // many users behind one address.
    let peer_slots = Arc::new(PeerSlots::default());
    let capped = move |ip: std::net::IpAddr| {
        service != crate::connection_diagnostics::Service::Submission
            || !crate::lmtp_server::trusted_network(ip)
    };
    let mut sessions = tokio::task::JoinSet::new();
    loop {
        if *stop.borrow() {
            break;
        }
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() { break; }
            }
            joined = sessions.join_next(), if !sessions.is_empty() => {
                if matches!(joined, Some(Err(_))) {
                    eprintln!("SMTP session panicked");
                }
            }
            accepted = listener.accept() => {
                let Ok((stream, mut peer)) = accepted else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                // An IPv4 client on a dual-stack `[::]` listener arrives as
                // `::ffff:a.b.c.d`; greylisting, DNSBL, per-IP slots and the
                // private-network exemptions all need the IPv4 address.
                peer.set_ip(peer.ip().to_canonical());
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    // Bounded: refuse excess clients instead of queueing.
                    if mode == TlsMode::StartTls {
                        let mut stream = stream;
                        let _ = stream.write_all(b"421 4.3.2 Too many connections\r\n").await;
                    }
                    continue;
                };
                let peer_slot = match capped(peer.ip()) {
                    true => match peer_slots.acquire_client(peer.ip(), per_ip, |ip| ip) {
                        Some(slot) => Some(slot),
                        None => {
                            if mode == TlsMode::StartTls {
                                let mut stream = stream;
                                let _ = stream
                                    .write_all(b"421 4.7.0 Too many connections from your host\r\n")
                                    .await;
                            }
                            continue;
                        }
                    },
                    false => None,
                };
                let config = config.clone();
                let make_sink = make_sink.clone();
                let tls = tls.borrow().clone();
                let registry = registry.clone();
                let stats = stats.clone();
                let checks = checks.clone();
                let maintenance = maintenance.clone();
                sessions.spawn(async move {
                    let _permit = permit;
                    let _peer_slot = peer_slot;
                    let tracked = registry
                        .as_ref()
                        .and_then(|registry| registry.open(service, peer.ip(), false));
                    let Ok(mut session) = Session::new(config, make_sink()) else { return };
                    if let Some(stats) = stats {
                        stats.add(crate::stats::Counter::SmtpConnections, 1);
                        session = session.with_recorder(stats);
                    }
                    let session = session.with_peer(peer.ip());
                    let _ = handle_connection(stream, session, mode, tls, tracked.as_ref(), checks.as_deref(), maintenance.as_deref(), peer.ip()).await;
                });
            }
        }
    }
    sessions.abort_all();
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while sessions.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_connection<S: RecipientSink + Send + 'static>(
    mut stream: tokio::net::TcpStream,
    mut session: Session<S>,
    mode: TlsMode,
    tls: Arc<rustls::ServerConfig>,
    tracked: Option<&crate::connection_registry::TrackedConnection>,
    checks: Option<&crate::connection_checks::ConnectionChecks>,
    maintenance: Option<&crate::admin_ops::Maintenance>,
    peer: std::net::IpAddr,
) -> Result<(), &'static str> {
    let _ = stream.set_nodelay(true);
    let deadline = tokio::time::Instant::now() + SESSION_DEADLINE;
    // Maintenance: 421 in place of the greeting (RFC 5321 3.1), before any
    // check, so no karma is recorded and the client retries later. Implicit
    // TLS clients only understand the reply after the handshake.
    if let Some(line) = maintenance.and_then(crate::admin_ops::Maintenance::smtp_reply) {
        if mode == TlsMode::Implicit {
            let acceptor = tokio_rustls::TlsAcceptor::from(tls);
            let mut stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream))
                .await
                .map_err(|_| "SMTP TLS handshake timed out")?
                .map_err(|_| "SMTP TLS handshake failed")?;
            let _ = stream.write_all(line.as_bytes()).await;
            let _ = stream.shutdown().await;
        } else {
            let _ = stream.write_all(line.as_bytes()).await;
        }
        return Ok(());
    }
    if let Some(checks) = checks {
        if let Some(failure) = checks.connect(peer) {
            let line = format!("{} {} {}\r\n", failure.code, failure.status, failure.text);
            eprintln!("smtp: refused {peer} at connect: {}", line.trim_end());
            let _ = stream.write_all(line.as_bytes()).await;
            return Ok(());
        }
        // Early talker: a client that sends before our greeting is not a
        // patient RFC 5321 client (Haraka/legacy early_talker).
        if !checks.early_talker().is_zero() {
            let mut probe = [0u8; 1];
            if let Ok(Ok(read)) =
                tokio::time::timeout(checks.early_talker(), stream.peek(&mut probe)).await
                && read > 0
            {
                checks.record(peer, crate::connection_checks::KARMA_REJECTED);
                eprintln!("smtp: refused {peer} at connect: early talker");
                let _ = stream
                    .write_all(b"554 5.7.1 Protocol violation: talking before the greeting\r\n")
                    .await;
                return Ok(());
            }
        }
    }
    let acceptor = tokio_rustls::TlsAcceptor::from(tls);
    if mode == TlsMode::Implicit {
        let mut stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream))
            .await
            .map_err(|_| "SMTP TLS handshake timed out")?
            .map_err(|_| "SMTP TLS handshake failed")?;
        if let Some(tracked) = tracked {
            tracked.set_tls(true);
        }
        session.tls_started();
        stream
            .write_all(&session.greeting())
            .await
            .map_err(|_| "SMTP greeting failed")?;
        run(&mut stream, session, deadline).await?;
        return Ok(());
    }
    stream
        .write_all(&session.greeting())
        .await
        .map_err(|_| "SMTP greeting failed")?;
    session = run(&mut stream, session, deadline).await?;
    if !session.starttls_requested() {
        return Ok(());
    }
    let mut stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream))
        .await
        .map_err(|_| "SMTP STARTTLS handshake timed out")?
        .map_err(|_| "SMTP STARTTLS handshake failed")?;
    if let Some(tracked) = tracked {
        tracked.set_tls(true);
    }
    session.tls_started();
    run(&mut stream, session, deadline).await?;
    Ok(())
}

/// Drive the session until close, EOF, idle timeout, a STARTTLS request or
/// `deadline`, which closes the connection with a 421. The deadline only
/// ends a wait for the client: a feed in flight may be queuing the message,
/// so it always finishes and its reply is written first.
async fn run<T: AsyncRead + AsyncWrite + Unpin, S: RecipientSink + Send + 'static>(
    stream: &mut T,
    mut session: Session<S>,
    deadline: tokio::time::Instant,
) -> Result<Session<S>, &'static str> {
    let mut buf = [0u8; 8192];
    while !session.is_closed() && !session.starttls_requested() {
        let wait = session.read_timeout(IDLE_TIMEOUT);
        let read = tokio::select! {
            biased;
            () = tokio::time::sleep_until(deadline) => None,
            read = tokio::time::timeout(wait, stream.read(&mut buf)) => Some(read),
        };
        let Some(read) = read else {
            let reply = b"421 4.4.2 Session time limit exceeded, closing connection\r\n";
            let _ = tokio::time::timeout(Duration::from_secs(5), stream.write_all(reply)).await;
            return Err("SMTP session deadline exceeded");
        };
        let read = match read {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(read)) => read,
        };
        let replies = if session.in_data_body() && !buf[..read].contains(&b'.') {
            // Pure in-memory DATA accumulation without a possible end-of-DATA dot.
            session.feed(&buf[..read])
        } else {
            // Directory lookups, AUTH hashing and queue writes block; move the
            // session to the blocking pool and back per read.
            let chunk = buf[..read].to_vec();
            let Ok((returned, replies)) = tokio::task::spawn_blocking(move || {
                let replies = session.feed(&chunk);
                (session, replies)
            })
            .await
            else {
                let reply = b"421 4.3.0 Internal error, closing connection\r\n";
                let _ = tokio::time::timeout(Duration::from_secs(5), stream.write_all(reply)).await;
                return Err("SMTP session worker failed");
            };
            session = returned;
            replies
        };
        // Bounded on its own: a client that never reads must not hold the slot.
        let write = async {
            if !replies.is_empty() {
                stream.write_all(&replies).await?;
            }
            stream.flush().await
        };
        if !matches!(tokio::time::timeout(IDLE_TIMEOUT, write).await, Ok(Ok(()))) {
            break;
        }
    }
    Ok(session)
}

#[cfg(test)]
mod tests {
    #[test]
    fn forged_local_senders_and_dmarc_reject_are_refused() {
        use super::SenderClaim;
        let symbols = |names: &[&str]| -> Vec<crate::rspamd::RspamdSymbol> {
            names
                .iter()
                .map(|n| crate::rspamd::RspamdSymbol {
                    name: (*n).into(),
                    score: 0.0,
                })
                .collect()
        };
        let from = SenderClaim {
            from_local: true,
            ..SenderClaim::default()
        };
        let aligned = SenderClaim {
            from_local: true,
            envelope_local: true,
            aligned: true,
        };
        let check = |names: &[&str], claim: SenderClaim| {
            super::sender_authentication(&symbols(names), claim)
        };
        // Our own domain, authenticated by DMARC: accepted.
        assert!(!check(&["DMARC_POLICY_ALLOW", "R_SPF_ALLOW"], aligned).unwrap());
        // Our own domain from outside, failing a strict DMARC policy: refused.
        let forged = check(&["DMARC_POLICY_QUARANTINE", "R_SPF_FAIL"], from).unwrap_err();
        assert_eq!((forged.code, forged.status.as_str()), (550, "5.7.1"));
        // p=none (mailing lists break DKIM): Junk, not a bounce.
        assert!(check(&["DMARC_POLICY_SOFTFAIL", "R_SPF_ALLOW"], from).unwrap());
        // DNS trouble: try again later, not a bounce.
        assert_eq!(check(&["DMARC_DNSFAIL"], from).unwrap_err().code, 451);
        // No DMARC record: SPF counts only for the From domain itself.
        assert!(!check(&["DMARC_NA", "R_SPF_ALLOW"], aligned).unwrap());
        assert!(check(&["DMARC_NA", "R_SPF_ALLOW"], from).unwrap());
        assert!(check(&["DMARC_NA", "R_DKIM_ALLOW"], from).unwrap());
        // A local envelope sender needs SPF (or aligned DMARC).
        let envelope = SenderClaim {
            envelope_local: true,
            ..SenderClaim::default()
        };
        assert!(check(&["DMARC_POLICY_ALLOW", "R_SPF_FAIL"], envelope).unwrap());
        assert!(!check(&["R_SPF_ALLOW"], envelope).unwrap());
        // Other domains: their DMARC policy decides.
        let foreign = SenderClaim::default();
        assert_eq!(
            check(&["DMARC_POLICY_REJECT"], foreign).unwrap_err().code,
            550
        );
        assert!(check(&["DMARC_POLICY_QUARANTINE"], foreign).unwrap());
        assert!(!check(&["R_SPF_FAIL", "DMARC_NA"], foreign).unwrap());
    }

    #[test]
    fn sender_claim_sees_local_addresses_in_odd_from_headers() {
        use super::SenderClaim;
        let local = |d: &str| d == "example.org";
        let msg = |from: &str| format!("From: {from}\r\nSubject: s\r\n\r\nb\r\n").into_bytes();
        let claim = SenderClaim::of(
            &msg("CEO <ceo@example.org>"),
            Some("x@attacker.test"),
            local,
        );
        assert!(claim.from_local && !claim.envelope_local && !claim.aligned);
        // Two mailboxes, or a malformed From: still a claim on our domain.
        let two = SenderClaim::of(
            &msg("\"CEO\" <ceo@example.org>, <x@attacker.test>"),
            None,
            local,
        );
        assert!(two.from_local);
        let broken = SenderClaim::of(&msg("<ceo@Example.org> ("), None, local);
        assert!(broken.from_local);
        let same = SenderClaim::of(&msg("ceo@example.org"), Some("bounce@example.org"), local);
        assert!(same.from_local && same.envelope_local && same.aligned);
        assert_eq!(
            SenderClaim::of(&msg("a@other.test"), Some("b@other.test"), local),
            SenderClaim {
                from_local: false,
                envelope_local: false,
                aligned: true
            }
        );
        // What the strict parser refuses (a raw 8-bit byte, no blank line)
        // or reads only in part (a second From) still claims our domain.
        let raw = b"From: CEO <ceo@example.org>\r\nSubject: caf\xe9\r\n\r\nb\r\n";
        assert!(SenderClaim::of(raw, None, local).from_local);
        let headers_only = b"From: CEO <ceo@example.org>\r\nSubject: s\r\n";
        assert!(SenderClaim::of(headers_only, None, local).from_local);
        let second = b"From: x@attacker.test\r\nFrom: ceo@example.org\r\n\r\nb\r\n";
        let second = SenderClaim::of(second, Some("x@attacker.test"), local);
        assert!(second.from_local && !second.aligned);
        // Text after the angle-addr is shown by clients: still our claim.
        let trailing = SenderClaim::of(
            &msg("<a@attacker.test> ceo@example.org"),
            Some("a@attacker.test"),
            local,
        );
        assert!(trailing.from_local && !trailing.aligned);
        // A raw byte in another header does not break alignment.
        let aligned = SenderClaim::of(raw, Some("bounce@example.org"), local);
        assert!(aligned.from_local && aligned.envelope_local && aligned.aligned);
    }

    use super::*;

    #[test]
    fn connection_slots_count_an_ipv6_client_by_address_and_prefix() {
        let slots = Arc::new(PeerSlots::default());
        let take = |ip: &str| slots.acquire_client(ip.parse().unwrap(), 2, |ip| ip);
        // Each host of a /64 has its own 2 slots, the /64 together 2 × 4.
        let held: Vec<_> = (1..=4)
            .flat_map(|n| {
                let ip = format!("2001:db8:1:2::{n}");
                [take(&ip).unwrap(), take(&ip).unwrap()]
            })
            .collect();
        assert!(take("2001:db8:1:2::1").is_none(), "per address");
        assert!(take("2001:db8:1:2::5").is_none(), "per /64");
        assert!(take("2001:db8:1:3::1").is_some(), "another /64");
        // IPv4 counts per address only; a mapped address is the same client.
        let v4: Vec<_> = (0..2).map(|_| take("::ffff:192.0.2.7").unwrap()).collect();
        assert!(take("192.0.2.7").is_none());
        assert!(take("192.0.2.8").is_some());
        drop((held, v4));
        assert!(slots.0.lock().unwrap().is_empty());
    }

    #[test]
    fn srs_signs_long_hashes_and_local_originals_obey_the_directory() {
        let secret = "secret-one-for-tests";
        let env = |min: Option<&'static str>| {
            move |key: &str| match key {
                "SRS_SECRET" => Some(secret.to_owned()),
                "SRS_HASH_MIN" => min.map(str::to_owned),
                _ => None,
            }
        };
        let srs = SrsRewriter::from_lookup(env(Some("")), "mx.test")
            .unwrap()
            .unwrap();
        let signed = srs.forward("x@sender.example").unwrap();
        assert_eq!(signed.split('=').nth(1).map(str::len), Some(8), "{signed}");
        assert_eq!(
            srs.reverse(&signed),
            Some(Ok("x@sender.example".to_owned()))
        );
        // 4-char addresses from older releases are refused by default until
        // the operator explicitly sets SRS_HASH_MIN=4.
        let old = SrsRewriter::new(crate::srs::Srs::new(secret).unwrap(), "mx.test")
            .forward("x@sender.example")
            .unwrap();
        assert_eq!(srs.reverse(&old), Some(Err(())));
        let legacy = SrsRewriter::from_lookup(env(Some("4")), "mx.test")
            .unwrap()
            .unwrap();
        assert!(matches!(legacy.reverse(&old), Some(Ok(_))));
        let strict = SrsRewriter::from_lookup(env(Some("8")), "mx.test")
            .unwrap()
            .unwrap();
        assert_eq!(strict.reverse(&old), Some(Err(())));
        assert!(matches!(strict.reverse(&signed), Some(Ok(_))));
        assert!(SrsRewriter::from_lookup(env(Some("9")), "mx.test").is_err());

        let mut sink = MxSink::new(
            Arc::new(Directory),
            Arc::new(Queue::default()),
            Arc::new(Notify::new()),
            "mx.test",
        )
        .with_srs(Some(srs.clone()));
        // A bounce for a local original is routed like any recipient.
        let rcpt = |sink: &mut MxSink, original: &str| sink.rcpt(&srs.forward(original).unwrap());
        assert_eq!(rcpt(&mut sink, "alice@example.test"), RcptResult::Accepted);
        assert!(matches!(
            rcpt(&mut sink, "ghost@example.test"),
            RcptResult::Rejected(f) if f.status == "5.1.1"
        ));
        assert_eq!(rcpt(&mut sink, "x@sender.example"), RcptResult::Accepted);
        // A hosted but disabled domain is not "remote": the directory refuses it.
        assert!(matches!(
            rcpt(&mut sink, "x@disabled.example"),
            RcptResult::Rejected(f) if f.status == "5.1.2"
        ));
        // Only a wrong hash costs karma; a late genuine bounce does not.
        let checks =
            crate::connection_checks::ConnectionChecks::new(Duration::ZERO, Vec::new(), None, -3)
                .unwrap();
        sink.checks = Some(checks.clone());
        sink.client.0 = Some("192.0.2.33".parse().unwrap());
        let expired = crate::srs::Srs::with_secrets(
            vec![secret.to_owned()],
            crate::srs::SrsConfig {
                hash_length: 8,
                ..Default::default()
            },
        )
        .unwrap()
        .forward(
            "x@sender.example",
            "mx.test",
            crate::util::unix_now() - 40 * 86_400,
        )
        .unwrap()
        .address;
        let invalid = |sink: &mut MxSink, address: &str| matches!(sink.rcpt(address), RcptResult::Rejected(f) if f.text == "Invalid SRS address");
        assert!(invalid(&mut sink, &expired));
        assert!(checks.karma_entries(10).is_empty());
        let mut forged = signed.clone();
        let other = if signed[5..6].eq_ignore_ascii_case("a") {
            "B"
        } else {
            "A"
        };
        forged.replace_range(5..6, other);
        assert!(invalid(&mut sink, &forged));
        assert_eq!(checks.karma_entries(10).len(), 1);
        // A sender SRS cannot carry is forwarded with the null sender.
        sink.sender = Some(format!("{}@sender.example", "v".repeat(65)));
        assert_eq!(
            sink.sender_groups(vec!["bob@remote.example".to_owned()])
                .unwrap(),
            vec![(None, vec!["bob@remote.example".to_owned()])]
        );
    }

    #[test]
    fn forged_authentication_results_with_our_id_are_dropped() {
        let message: &[u8] = b"Authentication-Results: MX.example.com; dkim=pass\r\n\
            \theader.d=bank.example\r\n\
            Authentication-Results: relay.example.org; spf=pass\r\n\
            Subject: hi\r\n\
            \r\n\
            body Authentication-Results: mx.example.com\r\n";
        let cleaned =
            String::from_utf8(strip_own_authentication_results(message, "mx.example.com")).unwrap();
        assert_eq!(
            cleaned,
            "Authentication-Results: relay.example.org; spf=pass\r\nSubject: hi\r\n\r\n\
             body Authentication-Results: mx.example.com\r\n"
        );
        assert_eq!(
            strip_own_authentication_results(message, ""),
            message.to_vec()
        );
    }

    #[test]
    fn folded_or_smuggled_authentication_results_with_our_id_are_dropped() {
        let ours = |message: &[u8]| {
            crate::mime::header_fields(crate::mime::split(message).0)
                .iter()
                .any(|(name, value)| {
                    name == "authentication-results"
                        && value
                            .split(';')
                            .next()
                            .is_some_and(|id| id.trim().eq_ignore_ascii_case("mx.example.com"))
                })
        };
        for forged in [
            b"Authentication-Results:\r\n\tmx.example.com; dmarc=pass\r\n".as_slice(),
            b"aUTHENTICATION-rESULTS :  \r\n  MX.Example.Com ;\r\n dmarc=pass\r\n",
            b"Authentication-Results:\r\nstray line\r\n mx.example.com; dmarc=pass\r\n",
            b"X-A: b\nAuthentication-Results: mx.example.com; dmarc=pass\r\n",
        ] {
            let message = [forged, b"Subject: hi\r\n\r\nbody\r\n"].concat();
            assert!(ours(&message), "the reader sees the forgery");
            let cleaned = strip_own_authentication_results(&message, "mx.example.com");
            assert!(!ours(&cleaned), "{}", String::from_utf8_lossy(forged));
            assert!(cleaned.ends_with(b"\r\n\r\nbody\r\n"));
        }
        // Earliest blank line (\n\n) ends the header block, so a smuggled header after it is body.
        let smuggled_after_lflf =
            b"X-A: b\n\nAuthentication-Results: mx.example.com; dmarc=pass\r\nSubject: hi\r\n\r\nbody\r\n";
        assert!(!ours(smuggled_after_lflf));
        // RFC 8601 forms of our id that a client still reads as ours.
        for forged in [
            "mx.example.com 1; dmarc=pass",
            "mx.example.com (x); dkim=pass",
            "(x) mx.example.com; dkim=pass",
            "\"mx.example.com\"; dkim=pass",
            "(a;b) mx.example.com; dkim=pass",
            "(a \\) b) mx.example.com; dkim=pass",
            "(a (b; c) d) mx.example.com; dkim=pass",
        ] {
            let message = format!("Authentication-Results: {forged}\r\nSubject: hi\r\n\r\nb\r\n");
            assert_eq!(
                strip_own_authentication_results(message.as_bytes(), "mx.example.com"),
                b"Subject: hi\r\n\r\nb\r\n",
                "{forged}"
            );
        }
        let other =
            b"Authentication-Results: relay.example (mx.example.com); spf=pass\r\n\r\nb\r\n";
        assert_eq!(
            strip_own_authentication_results(other, "mx.example.com"),
            other
        );
        // Exact match only: a longer id is someone else's.
        let longer = b"Authentication-Results: mx.example.com.evil; dkim=pass\r\n\r\nb\r\n";
        assert_eq!(
            strip_own_authentication_results(longer, "mx.example.com"),
            longer
        );
    }

    #[test]
    fn authentication_results_from_rspamd_symbols() {
        let symbols = |names: &[&str]| -> Vec<crate::rspamd::RspamdSymbol> {
            names
                .iter()
                .map(|n| crate::rspamd::RspamdSymbol {
                    name: (*n).into(),
                    score: 0.0,
                })
                .collect()
        };
        assert_eq!(
            authentication_results(
                "mx.example.com",
                &symbols(&[
                    "R_SPF_ALLOW",
                    "R_DKIM_ALLOW",
                    "DMARC_POLICY_ALLOW",
                    "BAYES_HAM"
                ])
            ),
            "Authentication-Results: mx.example.com;\r\n\tspf=pass;\r\n\tdkim=pass;\r\n\tdmarc=pass\r\n"
        );
        assert_eq!(
            authentication_results("mx.example.com", &symbols(&["R_SPF_FAIL", "R_DKIM_NA"])),
            "Authentication-Results: mx.example.com;\r\n\tspf=fail;\r\n\tdkim=none\r\n"
        );
        assert_eq!(
            authentication_results("mx.example.com", &symbols(&["MISSING_DATE"])),
            "Authentication-Results: mx.example.com; none\r\n"
        );
    }
    use std::sync::Mutex;

    struct Directory;
    impl RecipientDirectory for Directory {
        fn route(&self, address: &str) -> Result<Route, LookupError> {
            // Like the PostgreSQL directory: case-insensitive.
            let address = address.to_ascii_lowercase();
            Ok(match address.as_str() {
                "alice@example.test" | "postmaster@mx.test" => {
                    Route::Deliver(vec![address.clone()])
                }
                "list@example.test" => Route::Deliver(vec![
                    "alice@example.test".into(),
                    "bob@remote.example".into(),
                ]),
                "void@example.test" => Route::Discard,
                "down@example.test" => return Err(LookupError),
                a if a.ends_with("@other.example") => {
                    Route::Rejected(Failure::permanent("5.7.1", "Relay access denied"))
                }
                a if a.ends_with("@disabled.example") => {
                    Route::Rejected(Failure::permanent("5.1.2", "Domain is disabled"))
                }
                _ => Route::Rejected(Failure::permanent("5.1.1", "No such user here")),
            })
        }
        fn is_local_domain(&self, domain: &str) -> Result<bool, LookupError> {
            Ok(domain == "example.test")
        }
        fn is_hosted_domain(&self, domain: &str) -> Result<bool, LookupError> {
            Ok(domain == "example.test" || domain == "disabled.example")
        }
    }

    type Published = (Option<String>, Vec<String>, Vec<u8>);

    #[derive(Default)]
    struct Queue(Mutex<Vec<Published>>);
    impl AliasForwarder for Queue {
        fn publish(
            &self,
            sender: Option<&str>,
            recipients: &[String],
            message: &[u8],
        ) -> Result<(), crate::alias_forward::ForwardError> {
            self.0.lock().unwrap().push((
                sender.map(str::to_owned),
                recipients.to_vec(),
                message.to_vec(),
            ));
            Ok(())
        }
    }

    #[test]
    fn unscanned_mail_gets_our_results_and_planted_ones_are_dropped() {
        let queue = Arc::new(Queue::default());
        let mut sink = MxSink::new(
            Arc::new(Directory),
            queue.clone(),
            Arc::new(Notify::new()),
            "mx.test",
        );
        sink.filter = ContentFilter::default().with_authserv_id("mx.test");
        let mut s = Session::new(Config::smtp("mx.test", false), sink)
            .unwrap()
            .with_peer("192.0.2.7".parse().unwrap());
        s.feed(b"EHLO client.example\r\n");
        s.feed(b"MAIL FROM:<x@sender.example>\r\n");
        assert!(text(s.feed(b"RCPT TO:<alice@example.test>\r\n")).starts_with("250 "));
        s.feed(b"DATA\r\n");
        let done = text(s.feed(
            b"Authentication-Results: mx.test; dmarc=pass\r\nFrom: a@b.example\r\n\r\nhi\r\n.\r\n",
        ));
        assert_eq!(done, "250 2.0.0 Ok: queued\r\n");
        let queued = String::from_utf8(queue.0.lock().unwrap()[0].2.clone()).unwrap();
        assert!(
            queued.contains("Authentication-Results: mx.test; none\r\n"),
            "{queued}"
        );
        assert!(!queued.contains("dmarc=pass"), "{queued}");
    }

    fn session(queue: Arc<Queue>, starttls: bool) -> Session<MxSink> {
        let sink = MxSink::new(
            Arc::new(Directory),
            queue,
            Arc::new(Notify::new()),
            "mx.test",
        );
        Session::new(Config::smtp("mx.test", starttls), sink)
            .unwrap()
            .with_peer("192.0.2.7".parse().unwrap())
    }

    fn text(bytes: Vec<u8>) -> String {
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn lmtp_accepts_each_recipient_into_its_own_queue_job() {
        let queue = Arc::new(Queue::default());
        let sink = MxSink::new(
            Arc::new(Directory),
            queue.clone(),
            Arc::new(Notify::new()),
            "mx.test",
        );
        let mut s = Session::new(Config::new("mx.test"), sink).unwrap();
        s.feed(b"LHLO client.example\r\n");
        assert!(text(s.feed(b"MAIL FROM:<x@sender.example>\r\n")).starts_with("250 "));
        assert!(text(s.feed(b"RCPT TO:<alice@example.test>\r\n")).starts_with("250 "));
        assert!(text(s.feed(b"RCPT TO:<list@example.test>\r\n")).starts_with("250 "));
        assert!(text(s.feed(b"RCPT TO:<nobody@example.test>\r\n")).starts_with("550 5.1.1"));
        assert!(text(s.feed(b"DATA\r\n")).starts_with("354"));
        let replies = text(s.feed(b"Subject: hi\r\n\r\nbody\r\n.\r\n"));
        // LMTP: one final reply per accepted recipient.
        assert_eq!(replies.matches("250 ").count(), 2, "{replies}");
        let jobs = queue.0.lock().unwrap();
        assert_eq!(jobs.len(), 2);
        assert_eq!(jobs[0].1, ["alice@example.test"]);
        assert_eq!(jobs[1].1, ["alice@example.test", "bob@remote.example"]);
        assert!(String::from_utf8_lossy(&jobs[0].2).ends_with("Subject: hi\r\n\r\nbody\r\n"));
    }

    #[test]
    fn inbound_probes_are_accepted_recorded_and_never_queued() {
        let queue = Arc::new(Queue::default());
        let mut s = session(queue.clone(), false);
        let probe = "rmail-probe-5e7c0ffee@example.test";
        crate::setup_test::register_probe(probe);
        s.feed(b"EHLO client.example\r\n");
        s.feed(b"MAIL FROM:<postmaster@example.test>\r\n");
        let rcpt = format!("RCPT TO:<{}>\r\n", probe.to_ascii_uppercase());
        assert!(text(s.feed(rcpt.as_bytes())).starts_with("250 "));
        s.feed(b"DATA\r\n");
        assert!(text(s.feed(b"Subject: probe\r\n\r\nx\r\n.\r\n")).starts_with("250 "));
        assert!(queue.0.lock().unwrap().is_empty());
        // Without rspamd the verdict has no headers; the probe is single-use.
        assert_eq!(
            crate::setup_test::take_probe(probe),
            Some(crate::setup_test::ProbeVerdict {
                headers: String::new(),
                quarantine: false
            })
        );
        assert!(!crate::setup_test::is_probe(probe));
        // A look-alike that was never registered is an ordinary unknown recipient.
        s.feed(b"MAIL FROM:<postmaster@example.test>\r\n");
        assert!(text(s.feed(b"RCPT TO:<rmail-probe-ffff@example.test>\r\n")).starts_with("550"));
    }

    #[test]
    fn people_our_users_wrote_to_are_known_senders() {
        let known = Arc::new(std::sync::Mutex::new(
            crate::reputation_store::KnownSenders::new(16, 3600).unwrap(),
        ));
        known
            .lock()
            .unwrap()
            .add("Partner@Example.org", crate::util::unix_now())
            .unwrap();
        let mut sink = MxSink::new(
            Arc::new(Directory),
            Arc::new(Queue::default()),
            Arc::new(Notify::new()),
            "mx.test",
        )
        .with_known_senders(Some(known));
        sink.set_sender(Some("partner@example.org"));
        assert!(sink.sender_is_known());
        sink.set_sender(Some("stranger@example.org"));
        assert!(!sink.sender_is_known());
        sink.set_sender(None);
        assert!(!sink.sender_is_known());
    }

    #[test]
    fn accepts_local_mail_into_one_queue_job_with_a_received_header() {
        let queue = Arc::new(Queue::default());
        let mut s = session(queue.clone(), true);
        assert_eq!(text(s.greeting()), "220 mx.test ESMTP ready\r\n");
        let ehlo = text(s.feed(b"EHLO client.example\r\n"));
        assert!(ehlo.contains("250-STARTTLS\r\n") && ehlo.ends_with("250 SIZE 52428800\r\n"));
        assert!(text(s.feed(b"MAIL FROM:<x@sender.example>\r\n")).starts_with("250 "));
        assert!(text(s.feed(b"RCPT TO:<list@example.test>\r\n")).starts_with("250 "));
        assert!(text(s.feed(b"RCPT TO:<Alice@example.test>\r\n")).starts_with("250 "));
        assert!(text(s.feed(b"RCPT TO:<void@example.test>\r\n")).starts_with("250 "));
        assert!(text(s.feed(b"RCPT TO:<nobody@example.test>\r\n")).starts_with("550 5.1.1"));
        assert!(text(s.feed(b"RCPT TO:<down@example.test>\r\n")).starts_with("451 4.3.0"));
        assert!(text(s.feed(b"DATA\r\n")).starts_with("354"));
        let done = text(s.feed(b"Subject: hi\r\n\r\n..dot\r\n.\r\n"));
        assert_eq!(done, "250 2.0.0 Ok: queued\r\n");
        let jobs = queue.0.lock().unwrap();
        assert_eq!(jobs.len(), 1);
        let (sender, targets, message) = &jobs[0];
        assert_eq!(sender.as_deref(), Some("x@sender.example"));
        // Deduplicated across recipients; the discard mailbox adds nothing.
        assert_eq!(targets, &["alice@example.test", "bob@remote.example"]);
        let message = String::from_utf8(message.clone()).unwrap();
        assert!(message.starts_with(
            "Received: from client.example ([192.0.2.7])\r\n\tby mx.test (rmail) with ESMTP;"
        ));
        assert!(message.ends_with("Subject: hi\r\n\r\n.dot\r\n"));
    }

    #[test]
    fn starttls_discards_pipelined_input_and_resets_the_session() {
        let queue = Arc::new(Queue::default());
        let mut s = session(queue, true);
        s.feed(b"EHLO client.example\r\n");
        let reply = text(s.feed(b"STARTTLS\r\nMAIL FROM:<x@y.example>\r\n"));
        assert_eq!(reply, "220 2.0.0 Ready to start TLS\r\n");
        assert!(s.starttls_requested());
        s.tls_started();
        assert!(text(s.feed(b"MAIL FROM:<x@y.example>\r\n")).starts_with("503 "));
        let ehlo = text(s.feed(b"EHLO client.example\r\n"));
        assert!(!ehlo.contains("STARTTLS"));
        assert!(text(s.feed(b"STARTTLS\r\n")).starts_with("454 "));
    }

    #[test]
    fn null_sender_bare_postmaster_and_lmtp_verbs() {
        let queue = Arc::new(Queue::default());
        let mut s = session(queue.clone(), false);
        assert!(text(s.feed(b"LHLO x\r\n")).starts_with("500 "));
        assert!(!text(s.feed(b"EHLO client.example\r\n")).contains("STARTTLS"));
        assert!(text(s.feed(b"MAIL FROM:<>\r\n")).starts_with("250 "));
        assert!(text(s.feed(b"RCPT TO:<postmaster>\r\n")).starts_with("250 "));
        s.feed(b"DATA\r\n");
        assert!(text(s.feed(b"x\r\n.\r\n")).starts_with("250 "));
        let jobs = queue.0.lock().unwrap();
        assert_eq!(jobs[0].0, None);
        assert_eq!(jobs[0].1, ["postmaster@mx.test"]);
    }

    #[test]
    fn recipient_refusals_are_traced_with_a_reason_and_capped_per_client() {
        let (tracer, mut rx) = crate::message_trace::test_channel();
        let mut sink = MxSink::new(
            Arc::new(Directory),
            Arc::new(Queue::default()),
            Arc::new(Notify::new()),
            "mx.test",
        )
        .with_trace(Some(tracer));
        let ip: std::net::IpAddr = "192.0.2.44".parse().unwrap();
        sink.set_client(Some(ip), "client.example");
        sink.set_sender(Some("probe@sender.example"));
        assert_eq!(sink.rcpt("alice@example.test"), RcptResult::Accepted);
        for n in 0..30 {
            assert!(matches!(
                sink.rcpt(&format!("guess{n}@example.test")),
                RcptResult::Rejected(_)
            ));
        }
        let mut events = Vec::new();
        while let Ok(event) = rx.try_recv() {
            events.push(event);
        }
        // Accepted recipients are not traced; refusals only up to the cap.
        assert_eq!(
            events.len(),
            crate::message_trace::REJECTS_PER_MINUTE as usize
        );
        let first = &events[0];
        assert_eq!(first.event, "rejected");
        assert_eq!(first.client_ip, Some(ip));
        assert_eq!(first.sender, "probe@sender.example");
        assert_eq!(first.recipients, ["guess0@example.test"]);
        assert!(
            first
                .detail
                .starts_with("The recipient address does not exist here.")
        );
        assert!(first.detail.contains("at RCPT from 192.0.2.44: 550 5.1.1"));
    }

    #[test]
    fn postmaster_and_abuse_of_hosted_domains_reach_the_postmaster() {
        let queue = Arc::new(Queue::default());
        let mut s = session(queue.clone(), false);
        s.feed(b"EHLO client.example\r\nMAIL FROM:<a@b.example>\r\n");
        assert!(text(s.feed(b"RCPT TO:<Abuse@example.test>\r\n")).starts_with("250 "));
        assert!(text(s.feed(b"RCPT TO:<postmaster@example.test>\r\n")).starts_with("250 "));
        assert!(text(s.feed(b"RCPT TO:<nobody@example.test>\r\n")).starts_with("550 5.1.1"));
        s.feed(b"DATA\r\n");
        assert!(text(s.feed(b"x\r\n.\r\n")).starts_with("250 "));
        assert_eq!(queue.0.lock().unwrap()[0].1, ["postmaster@mx.test"]);
    }

    #[test]
    fn postmaster_fallback_is_configured_and_a_refused_one_keeps_5_1_1_without_karma() {
        assert_eq!(
            postmaster_address(|_| None, "mx.test"),
            "postmaster@mx.test"
        );
        let outbound = |key: &str| (key == "OUTBOUND_POSTMASTER").then(|| "pm@x.test".to_owned());
        assert_eq!(postmaster_address(outbound, "mx.test"), "pm@x.test");
        let both = |key: &str| Some(format!(" {key}@x.test "));
        assert_eq!(
            postmaster_address(both, "mx.test"),
            "POSTMASTER_ADDRESS@x.test"
        );

        let queue = Arc::new(Queue::default());
        let mut s = session(queue.clone(), false);
        s.sink_mut().postmaster = "alice@example.test".into();
        s.feed(b"EHLO client.example\r\nMAIL FROM:<a@b.example>\r\n");
        assert!(text(s.feed(b"RCPT TO:<abuse@example.test>\r\n")).starts_with("250 "));
        s.feed(b"DATA\r\n");
        assert!(text(s.feed(b"x\r\n.\r\n")).starts_with("250 "));
        assert_eq!(queue.0.lock().unwrap()[0].1, ["alice@example.test"]);

        let checks =
            crate::connection_checks::ConnectionChecks::new(Duration::ZERO, Vec::new(), None, -3)
                .unwrap();
        let mut s = session(queue, false);
        let sink = s.sink_mut();
        sink.postmaster = "postmaster@unhosted.example".into();
        sink.checks = Some(checks.clone());
        s.feed(b"EHLO client.example\r\nMAIL FROM:<a@b.example>\r\n");
        let reply = text(s.feed(b"RCPT TO:<postmaster@example.test>\r\n"));
        assert!(reply.starts_with("550 5.1.1"), "{reply}");
        assert!(checks.karma_entries(10).is_empty());
        assert!(text(s.feed(b"RCPT TO:<nobody@example.test>\r\n")).starts_with("550 5.1.1"));
        assert_eq!(checks.karma_entries(10).len(), 1);
        // A relay probe for postmaster@ of a foreign domain still counts.
        assert!(text(s.feed(b"RCPT TO:<postmaster@other.example>\r\n")).starts_with("550 5.7.1"));
        assert_eq!(checks.karma_entries(10)[0].1, -2);

        // The bare postmaster goes to the configured postmaster.
        let queue = Arc::new(Queue::default());
        let mut s = session(queue.clone(), false);
        s.sink_mut().postmaster = "alice@example.test".into();
        s.feed(b"EHLO client.example\r\nMAIL FROM:<>\r\n");
        assert!(text(s.feed(b"RCPT TO:<postmaster>\r\n")).starts_with("250 "));
        s.feed(b"DATA\r\n");
        assert!(text(s.feed(b"x\r\n.\r\n")).starts_with("250 "));
        assert_eq!(queue.0.lock().unwrap()[0].1, ["alice@example.test"]);
    }

    #[test]
    fn full_mailboxes_are_refused_at_rcpt() {
        let root = tempfile::tempdir().unwrap();
        let new = root.path().join("example.test/alice/Maildir/new");
        std::fs::create_dir_all(&new).unwrap();
        std::fs::write(new.join("1.eml"), [b'x'; 100]).unwrap();
        crate::maildir_sink::install_store_quota(
            root.path(),
            Arc::new(crate::quota_report::QuotaConfig {
                users: vec![("alice@example.test".into(), 100)],
                ..crate::quota_report::QuotaConfig::default()
            }),
        );
        let sink = |root: Option<std::path::PathBuf>| {
            MxSink::new(
                Arc::new(Directory),
                Arc::new(Queue::default()),
                Arc::new(Notify::new()),
                "mx.test",
            )
            .with_mail_root(root)
        };
        let mut full = sink(Some(root.path().to_path_buf()));
        full.set_sender(Some("a@b.example"));
        assert_eq!(
            full.rcpt("alice@example.test"),
            RcptResult::Rejected(Failure::new(452, "4.2.2", "Mailbox full"))
        );
        // A list with another (remote) target is still accepted; delivery decides.
        assert_eq!(full.rcpt("list@example.test"), RcptResult::Accepted);
        // Without a mail root (LMTP, tests) nothing changes.
        assert_eq!(sink(None).rcpt("alice@example.test"), RcptResult::Accepted);
    }

    #[test]
    fn connection_caps_and_scanner_timeouts_come_from_the_environment() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |key: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| (*v).to_owned())
            }
        };
        assert_eq!(
            connection_caps(env(&[])),
            Ok((MAX_CONNECTIONS, MAX_CONNECTIONS_PER_IP))
        );
        assert_eq!(
            connection_caps(env(&[
                ("SMTP_MAX_CONNECTIONS", "512"),
                ("SMTP_MAX_CONNECTIONS_PER_IP", "4")
            ])),
            Ok((512, 4))
        );
        assert_eq!(
            connection_caps(env(&[("SMTP_MAX_CONNECTIONS", "8")])),
            Ok((8, 8))
        );
        for bad in [
            &[("SMTP_MAX_CONNECTIONS", "0")][..],
            &[("SMTP_MAX_CONNECTIONS", "many")],
            &[("SMTP_MAX_CONNECTIONS_PER_IP", "0")],
            &[("SMTP_MAX_CONNECTIONS_PER_IP", "129")],
        ] {
            assert!(connection_caps(env(bad)).is_err(), "{bad:?}");
        }

        let filter = ContentFilter::from_lookup(env(&[
            ("RSPAMD_HOST", "127.0.0.1"),
            ("RSPAMD_TIMEOUT_SECS", "2"),
            ("CLAMAV_HOST", "127.0.0.1"),
            ("CLAMAV_TIMEOUT_SECS", "90"),
        ]))
        .unwrap();
        let rspamd = filter.rspamd.as_ref().unwrap().config();
        assert_eq!(rspamd.request_timeout, Duration::from_secs(2));
        assert_eq!(rspamd.connect_timeout, Duration::from_secs(2));
        let clamav = filter.clamav.as_ref().unwrap().config();
        assert_eq!(clamav.timeout, Duration::from_secs(90));
        let defaults =
            ContentFilter::from_lookup(env(&[("RSPAMD_HOST", "h"), ("CLAMAV_HOST", "h")])).unwrap();
        assert_eq!(
            defaults.rspamd.as_ref().unwrap().config().request_timeout,
            Duration::from_secs(30)
        );
        assert_eq!(
            defaults.clamav.as_ref().unwrap().config().timeout,
            Duration::from_secs(30)
        );
        for bad in ["0", "301", "soon"] {
            let lookup = move |key: &str| match key {
                "RSPAMD_HOST" | "CLAMAV_HOST" => Some("h".to_owned()),
                "RSPAMD_TIMEOUT_SECS" | "CLAMAV_TIMEOUT_SECS" => Some(bad.to_owned()),
                _ => None,
            };
            assert!(ContentFilter::from_lookup(lookup).is_err());
        }
    }

    fn test_tls() -> Arc<rustls::ServerConfig> {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["mx.test".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(rmail_tls::crypto_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.der().clone()],
                    rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
                )
                .unwrap(),
        )
    }

    #[tokio::test]
    async fn session_deadline_closes_a_trickling_client_with_421() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let session = session(Arc::new(Queue::default()), false);
        let deadline = tokio::time::Instant::now() + Duration::from_millis(300);
        let driver = tokio::spawn(async move { run(&mut server, session, deadline).await.err() });
        // Each byte arrives well inside the idle timeout; only the deadline ends it.
        let trickle = async {
            for byte in b"EHLO c.example".iter().cycle().take(100) {
                if client.write_all(&[*byte]).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let (_, result) = tokio::join!(trickle, driver);
        assert_eq!(result.unwrap(), Some("SMTP session deadline exceeded"));
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        let reply = text(reply);
        assert!(reply.ends_with("421 4.4.2 Session time limit exceeded, closing connection\r\n"));
    }

    #[tokio::test]
    async fn a_message_accepted_while_the_deadline_passes_still_gets_its_reply() {
        struct SlowSink;
        impl RecipientSink for SlowSink {
            fn rcpt(&mut self, _address: &str) -> RcptResult {
                RcptResult::Accepted
            }
            fn deliver(&mut self, _address: &str, _message: &[u8]) -> DeliveryResult {
                std::thread::sleep(Duration::from_millis(300));
                DeliveryResult::Delivered
            }
        }
        let (mut client, mut server) = tokio::io::duplex(4096);
        let session = Session::new(Config::smtp("mx.test", false), SlowSink).unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(100);
        let driver = tokio::spawn(async move { run(&mut server, session, deadline).await.err() });
        client
            .write_all(
                b"EHLO c.example\r\nMAIL FROM:<s@y.test>\r\nRCPT TO:<a@x.test>\r\nDATA\r\n\
Subject: s\r\n\r\nbody\r\n.\r\n",
            )
            .await
            .unwrap();
        assert_eq!(
            driver.await.unwrap(),
            Some("SMTP session deadline exceeded")
        );
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        // The message was taken, so the client must hear it (or it resends).
        let reply = text(reply);
        assert!(
            reply.contains("250 2.0.0 Ok: queued\r\n421 4.4.2 "),
            "{reply}"
        );
    }

    #[tokio::test]
    async fn listener_accepts_mail_over_tcp_and_wakes_the_queue() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let queue = Arc::new(Queue::default());
        let wake = Arc::new(Notify::new());
        let registry = Arc::new(crate::stats::StatsRegistry::new());
        let stats = crate::stats::StatsRecorder::new(
            registry.clone(),
            Arc::new(crate::stats::DailyStats::new(2).unwrap()),
        );
        let (_tls_tx, tls_rx) = watch::channel(test_tls());
        let (stop_tx, stop_rx) = watch::channel(false);
        let server = tokio::spawn(serve(
            listener,
            Config::smtp("mx.test", true),
            TlsMode::StartTls,
            MxServices {
                directory: Arc::new(Directory),
                queue: queue.clone(),
                wake: wake.clone(),
                filter: ContentFilter::default(),
                quarantine: None,
                scan_hold: None,
                lists: None,
                checks: None,
                rules: None,
                srs: None,
                stats: None,
                trace: None,
                greylist: None,
                known: None,
                urls: None,
                postmaster: "postmaster@mx.test".into(),
            }
            .sink_factory("mx.test".into()),
            crate::connection_diagnostics::Service::Smtp,
            tls_rx,
            None,
            Some(stats.clone()),
            None,
            None,
            stop_rx,
        ));
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        let mut transcript = String::new();
        let mut buf = [0u8; 1024];
        for command in [
            &b""[..],
            b"EHLO c.example\r\n",
            b"MAIL FROM:<a@b.example>\r\nRCPT TO:<alice@example.test>\r\nDATA\r\n",
            b"hello\r\n.\r\nQUIT\r\n",
        ] {
            client.write_all(command).await.unwrap();
            let read = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            transcript.push_str(std::str::from_utf8(&buf[..read]).unwrap());
        }
        tokio::time::timeout(Duration::from_secs(5), wake.notified())
            .await
            .unwrap();
        assert!(
            transcript.starts_with("220 mx.test ESMTP ready\r\n"),
            "{transcript}"
        );
        assert!(
            transcript.contains("250 2.0.0 Ok: queued\r\n"),
            "{transcript}"
        );
        assert_eq!(queue.0.lock().unwrap().len(), 1);
        use crate::stats::Counter;
        let snapshot = registry.snapshot();
        assert_eq!(snapshot.get(Counter::SmtpConnections), 1);
        assert_eq!(snapshot.get(Counter::SmtpRecipients), 1);
        assert_eq!(snapshot.get(Counter::SmtpMessages), 1);
        stop_tx.send(true).unwrap();
        server.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn maintenance_mode_answers_421_at_connect_without_a_restart() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let queue = Arc::new(Queue::default());
        let maintenance = Arc::new(crate::admin_ops::Maintenance::default());
        let (_tls_tx, tls_rx) = watch::channel(test_tls());
        let (stop_tx, stop_rx) = watch::channel(false);
        let server = tokio::spawn(serve(
            listener,
            Config::smtp("mx.test", true),
            TlsMode::StartTls,
            MxServices {
                directory: Arc::new(Directory),
                queue: queue.clone(),
                wake: Arc::new(Notify::new()),
                filter: ContentFilter::default(),
                quarantine: None,
                scan_hold: None,
                lists: None,
                checks: None,
                rules: None,
                srs: None,
                stats: None,
                trace: None,
                greylist: None,
                known: None,
                urls: None,
                postmaster: "postmaster@mx.test".into(),
            }
            .sink_factory("mx.test".into()),
            crate::connection_diagnostics::Service::Smtp,
            tls_rx,
            None,
            None,
            None,
            Some(maintenance.clone()),
            stop_rx,
        ));
        let first_line = |address| async move {
            let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
            let mut buf = [0u8; 512];
            let read = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            text(buf[..read].to_vec())
        };
        assert!(first_line(address).await.starts_with("220 mx.test"));
        maintenance.set(Some("Upgrade until 22:00".into()));
        assert_eq!(
            first_line(address).await,
            "421 4.3.2 Upgrade until 22:00\r\n"
        );
        maintenance.set(None);
        assert!(first_line(address).await.starts_with("220 mx.test"));
        assert!(queue.0.lock().unwrap().is_empty());
        stop_tx.send(true).unwrap();
        server.await.unwrap().unwrap();
    }

    /// Answers each rspamd request with the next JSON body, then closes.
    fn fake_rspamd(bodies: Vec<&'static str>) -> u16 {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for body in bodies {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let read = stream.read(&mut chunk).unwrap();
                    request.extend_from_slice(&chunk[..read]);
                    let text = String::from_utf8_lossy(&request);
                    if let Some(end) = text.find("\r\n\r\n") {
                        let length: usize = text[..end]
                            .lines()
                            .find_map(|l| l.strip_prefix("Content-Length: "))
                            .map_or(0, |v| v.trim().parse().unwrap());
                        if request.len() >= end + 4 + length {
                            break;
                        }
                    }
                    if read == 0 {
                        break;
                    }
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).unwrap();
            }
        });
        port
    }

    fn rspamd_filter(port: u16) -> ContentFilter {
        ContentFilter::new(
            Some(
                crate::rspamd::RspamdClient::new(crate::rspamd::RspamdConfig {
                    port,
                    connect_timeout: Duration::from_secs(2),
                    request_timeout: Duration::from_secs(2),
                    ..Default::default()
                })
                .unwrap(),
            ),
            None,
        )
    }

    /// Answers one clamd INSTREAM scan with `reply`.
    fn fake_clamd(reply: &'static [u8]) -> u16 {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            // The verdict cache asks for the signature version first.
            let mut stream = loop {
                let (mut stream, _) = listener.accept().unwrap();
                let mut command = Vec::new();
                let mut byte = [0u8; 1];
                while stream.read_exact(&mut byte).is_ok() && byte[0] != 0 {
                    command.push(byte[0]);
                }
                if command == b"zVERSION" {
                    let _ = stream.write_all(b"ClamAV 1.4.0/1\0");
                    continue;
                }
                break stream;
            };
            loop {
                let mut length = [0u8; 4];
                stream.read_exact(&mut length).unwrap();
                let length = u32::from_be_bytes(length) as usize;
                if length == 0 {
                    break;
                }
                stream.read_exact(&mut vec![0u8; length]).unwrap();
            }
            stream.write_all(reply).unwrap();
        });
        port
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn outbound_scan_branches() {
        use super::OutboundVerdict as V;
        let message = b"From: a@example.test\r\nSubject: hi\r\n\r\nhi\r\n";
        let scan = |filter: ContentFilter| async move {
            filter
                .check_outbound(
                    message,
                    Some("a@example.test"),
                    &["b@example.org"],
                    "a@example.test",
                    None,
                )
                .await
        };
        let port = fake_rspamd(vec![
            r#"{"score": 1.0, "required_score": 15.0, "action": "no action"}"#,
            r#"{"score": 7.5, "required_score": 15.0, "action": "add header"}"#,
            r#"{"score": 6.0, "required_score": 15.0, "action": "rewrite subject"}"#,
            r#"{"score": 20.0, "required_score": 15.0, "action": "reject"}"#,
            r#"{"score": 1.0, "required_score": 15.0, "action": "soft reject"}"#,
            // rspamd `reject = null`: judged like inbound, refused from the reject tier.
            r#"{"score": 8.0, "required_score": 6.0, "action": "add header"}"#,
            r#"{"score": 15.0, "required_score": 6.0, "action": "add header"}"#,
        ]);
        assert_eq!(scan(rspamd_filter(port)).await, V::Clean);
        assert!(
            matches!(scan(rspamd_filter(port)).await, V::Flagged(n) if n.contains("add header"))
        );
        assert!(matches!(scan(rspamd_filter(port)).await, V::Flagged(_)));
        assert_eq!(
            scan(rspamd_filter(port)).await,
            V::Refused(Failure::new(550, "5.7.1", "Message rejected as spam"))
        );
        assert!(matches!(scan(rspamd_filter(port)).await, V::Refused(f) if f.code == 451));
        assert!(matches!(scan(rspamd_filter(port)).await, V::Flagged(_)));
        assert_eq!(
            scan(rspamd_filter(port)).await,
            V::Refused(Failure::new(550, "5.7.1", "Message rejected as spam"))
        );

        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        assert!(matches!(
            scan(rspamd_filter(closed_port)).await,
            V::Unavailable(_)
        ));

        let clamav = |port| {
            Some(
                crate::clamav::ClamAvClient::new(crate::clamav::ClamAvConfig {
                    host: "127.0.0.1".into(),
                    port,
                    ..Default::default()
                })
                .unwrap(),
            )
        };
        let virus = ContentFilter::new(None, clamav(fake_clamd(b"stream: Eicar-Test FOUND\0")));
        assert_eq!(
            scan(virus).await,
            V::Refused(Failure::new(554, "5.7.1", "Message rejected: virus found"))
        );
        let clean = ContentFilter::new(None, clamav(fake_clamd(b"stream: OK\0")));
        assert!(clean.scans_outbound());
        assert_eq!(scan(clean).await, V::Clean);
        assert!(matches!(
            scan(ContentFilter::new(None, clamav(closed_port))).await,
            V::Unavailable(_)
        ));
        assert!(!ContentFilter::default().scans_outbound());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn unreachable_classifier_marks_the_message_scan_pending() {
        let filter = unreachable_classifier();
        let verdict = filter
            .check(
                b"Subject: hi\r\n\r\nhi\r\n",
                None,
                &["a@example.test"],
                None,
                None,
                None,
                SenderClaim::default(),
                Allow::None,
            )
            .await
            .expect("accepted for a later scan, not refused");
        assert!(verdict.scan_pending && !verdict.quarantine);
    }

    /// A classifier URL on a closed local port: every call is `Unavailable`.
    fn unreachable_classifier() -> ContentFilter {
        unreachable_classifier_in("enforce")
    }

    fn unreachable_classifier_in(mode: &str) -> ContentFilter {
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/v1/systemone", closed.local_addr().unwrap());
        drop(closed);
        let mut filter = ContentFilter::new(None, None);
        filter.antispam = crate::antispam::config_from_lookup(|key| match key {
            "ANTISPAM_CLASSIFIER_URL" => Some(url.clone()),
            "ANTISPAM_MODE" => Some(mode.to_owned()),
            _ => None,
        })
        .unwrap();
        filter
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn observe_mode_delivers_when_the_classifier_is_down() {
        let verdict = unreachable_classifier_in("observe")
            .check(
                b"Subject: hi\r\n\r\nhi\r\n",
                None,
                &["a@example.test"],
                None,
                None,
                None,
                SenderClaim::default(),
                Allow::None,
            )
            .await
            .unwrap();
        assert!(!verdict.scan_pending && !verdict.quarantine);
        assert_eq!(
            verdict.headers,
            "X-Rmail-Antispam: unavailable\r\nX-Rmail-Antispam-Mode: observe\r\n"
        );
    }

    /// Laya `/v1/systemone` answer with the given spam and phishing scores.
    const LAYA_SPAM: &str = r#"{"model":"laya","answers":{"is_spam":{"type":"noul","noul":0.95},"is_phishing":{"type":"noul","noul":0.10},"is_bulk":{"type":"noul","noul":0.10},"is_auto_reply":{"type":"noul","noul":0.02},"risk":{"type":"score","score":1.0,"probabilities":{"0":0.05,"1":0.55,"2":0.30,"3":0.10},"confidence":0.82}}}"#;
    const LAYA_PHISHING: &str = r#"{"model":"laya","answers":{"is_spam":{"type":"noul","noul":0.95},"is_phishing":{"type":"noul","noul":0.97},"is_bulk":{"type":"noul","noul":0.10},"is_auto_reply":{"type":"noul","noul":0.02},"risk":{"type":"score","score":1.0,"probabilities":{"0":0.05,"1":0.55,"2":0.30,"3":0.10},"confidence":0.82}}}"#;

    /// A classifier sidecar (`fake_rspamd` is a generic one-shot HTTP JSON
    /// responder) answering `body` once.
    fn classifier_answering(body: &'static str, mode: &str) -> ContentFilter {
        let url = format!("http://127.0.0.1:{}/v1/systemone", fake_rspamd(vec![body]));
        let mut filter = ContentFilter::new(None, None);
        filter.antispam = crate::antispam::config_from_lookup(|key| match key {
            "ANTISPAM_CLASSIFIER_URL" => Some(url.clone()),
            "ANTISPAM_MODE" => Some(mode.to_owned()),
            _ => None,
        })
        .unwrap();
        filter
    }

    async fn check_hi(filter: &ContentFilter) -> crate::spam_policy::Verdict {
        filter
            .check(
                b"Subject: hi\r\n\r\nhi\r\n",
                None,
                &["a@example.test"],
                None,
                None,
                None,
                SenderClaim::default(),
                Allow::None,
            )
            .await
            .unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn observe_mode_stamps_spam_and_phishing_end_to_end() {
        for (body, label, phishing) in [
            (LAYA_SPAM, "spam", "0.100"),
            (LAYA_PHISHING, "phishing", "0.970"),
        ] {
            let verdict = check_hi(&classifier_answering(body, "observe")).await;
            assert!(!verdict.quarantine && !verdict.scan_pending, "{label}");
            assert_eq!(
                verdict.headers,
                format!(
                    "X-Rmail-Antispam: {label}\r\nX-Rmail-Antispam-Mode: observe\r\n\
                     X-Rmail-Antispam-Score: spam=0.950 phishing={phishing} risk=1.000\r\n"
                )
            );
        }
        // The same answers still junk and quarantine in enforce mode.
        let spam = check_hi(&classifier_answering(LAYA_SPAM, "enforce")).await;
        assert!(
            spam.headers.contains("X-Spam: Yes") && spam.headers.contains("X-Rmail-Spam: junk")
        );
        let phish = check_hi(&classifier_answering(LAYA_PHISHING, "enforce")).await;
        assert!(phish.quarantine);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn observe_mode_delivers_on_a_pipeline_config_error() {
        let broken = |mode| {
            let mut filter = unreachable_classifier_in(mode);
            filter.antispam.as_mut().unwrap().limits.max_state_bytes = 0;
            filter
        };
        let verdict = check_hi(&broken("observe")).await;
        assert!(!verdict.scan_pending && !verdict.quarantine);
        assert_eq!(
            verdict.headers,
            "X-Rmail-Antispam: unavailable\r\nX-Rmail-Antispam-Mode: observe\r\n"
        );
        let enforce = broken("enforce")
            .check(
                b"Subject: hi\r\n\r\nhi\r\n",
                None,
                &["a@example.test"],
                None,
                None,
                None,
                SenderClaim::default(),
                Allow::None,
            )
            .await;
        assert!(enforce.is_err());

        // A held message is released, labelled, not kept on hold.
        let root = tempfile::tempdir().unwrap();
        let queue = Arc::new(Queue::default());
        let scan =
            crate::quarantine_store::QuarantineStore::open(root.path(), queue.clone()).unwrap();
        scan.hold(
            Some("a@example.test"),
            &["b@example.test".into()],
            b"Subject: hi\r\n\r\nhi\r\n",
        )
        .unwrap();
        assert_eq!(
            scan_retry_pass(&broken("observe"), &scan, None, 3600).await,
            Ok(1)
        );
        assert_eq!(
            queue.0.lock().unwrap()[0].2,
            b"X-Rmail-Antispam: unavailable\r\nX-Rmail-Antispam-Mode: observe\r\nSubject: hi\r\n\r\nhi\r\n"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn observe_mode_releases_held_mail_without_junk() {
        let root = tempfile::tempdir().unwrap();
        let queue = Arc::new(Queue::default());
        let scan =
            crate::quarantine_store::QuarantineStore::open(root.path(), queue.clone()).unwrap();
        let message = b"Subject: hi\r\n\r\nhi\r\n";
        for _ in 0..2 {
            scan.hold(Some("a@example.test"), &["b@example.test".into()], message)
                .unwrap();
        }
        let filter = unreachable_classifier_in("observe");
        // Held before the switch: delivered with the label at the next pass.
        assert_eq!(scan_retry_pass(&filter, &scan, None, 3600).await, Ok(2));
        // Past the limit: unscanned, still not junked.
        scan.hold(Some("a@example.test"), &["b@example.test".into()], message)
            .unwrap();
        assert_eq!(scan_retry_pass(&filter, &scan, None, 0).await, Ok(1));
        let published = queue.0.lock().unwrap();
        let delivered: Vec<&[u8]> = published.iter().map(|(_, _, m)| m.as_slice()).collect();
        assert_eq!(
            delivered,
            [
                &b"X-Rmail-Antispam: unavailable\r\nX-Rmail-Antispam-Mode: observe\r\nSubject: hi\r\n\r\nhi\r\n"[..],
                b"X-Rmail-Antispam: unavailable\r\nX-Rmail-Antispam-Mode: observe\r\nSubject: hi\r\n\r\nhi\r\n",
                b"X-Rmail-Antispam: unscanned\r\nX-Rmail-Antispam-Mode: observe\r\nSubject: hi\r\n\r\nhi\r\n",
            ]
        );
    }

    #[test]
    fn observe_mode_only_stamps_label_and_scores() {
        use crate::antispam::Verdict as V;
        for (outcome, label) in [
            (V::Clean, "clean"),
            (V::Suspect, "suspect"),
            (V::Spam, "spam"),
            (V::Phishing, "phishing"),
        ] {
            let mut verdict = crate::spam_policy::Verdict {
                headers: "X-Spam-Score: 1.00 / 15.00\r\n".into(),
                quarantine: false,
                scan_pending: false,
            };
            let outcome = crate::antispam::AntispamOutcome {
                verdict: outcome,
                evidence: crate::antispam::Evidence {
                    digest: [0xab; 32],
                    snapshot_bytes: 10,
                    heuristics: crate::antispam::HeuristicReport {
                        signals: crate::antispam::HeuristicSignals::default(),
                        delta: 0.0,
                        reasons: Vec::new(),
                    },
                    classifier: Some(crate::antispam::ClassifierEvidence {
                        model: "m".into(),
                        spam: 0.5,
                        phishing: 0.25,
                        bulk: 0.0,
                        auto_reply: 0.0,
                        risk: 0.75,
                        latency_ms: 3,
                    }),
                    llm: None,
                    tier2_invoked: false,
                    degraded: false,
                    elapsed_ms: 4,
                },
            };
            observe_classifier(&mut verdict, &outcome);
            assert!(!verdict.quarantine && !verdict.scan_pending);
            assert_eq!(
                verdict.headers,
                format!(
                    "X-Rmail-Antispam: {label}\r\nX-Rmail-Antispam-Mode: observe\r\n\
                     X-Rmail-Antispam-Score: spam=0.500 phishing=0.250 risk=0.750\r\n\
                     X-Spam-Score: 1.00 / 15.00\r\n"
                )
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_llm_outage_on_one_held_message_does_not_stop_the_round() {
        const LAYA_GRAY: &str = r#"{"model":"laya","answers":{"is_spam":{"type":"noul","noul":0.50},"is_phishing":{"type":"noul","noul":0.0},"is_bulk":{"type":"noul","noul":0.10},"is_auto_reply":{"type":"noul","noul":0.02},"risk":{"type":"score","score":1.0,"probabilities":{"0":0.05,"1":0.55,"2":0.30,"3":0.10},"confidence":0.82}}}"#;
        let root = tempfile::tempdir().unwrap();
        let queue = Arc::new(Queue::default());
        let scan =
            crate::quarantine_store::QuarantineStore::open(root.path(), queue.clone()).unwrap();
        for _ in 0..2 {
            scan.hold(
                Some("a@example.test"),
                &["b@example.test".into()],
                b"Subject: hi\r\n\r\nhi\r\n",
            )
            .unwrap();
        }
        // The first message asked is gray and its LLM review cannot run;
        // the second is plain spam and still gets its verdict this round.
        let classifier = format!(
            "http://127.0.0.1:{}/v1/systemone",
            fake_rspamd(vec![LAYA_GRAY, LAYA_SPAM])
        );
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let llm = format!("http://{}/completion", closed.local_addr().unwrap());
        drop(closed);
        let mut filter = ContentFilter::new(None, None);
        filter.antispam = crate::antispam::config_from_lookup(|key| match key {
            "ANTISPAM_CLASSIFIER_URL" => Some(classifier.clone()),
            "ANTISPAM_LLM_URL" => Some(llm.clone()),
            _ => None,
        })
        .unwrap();
        assert_eq!(scan_retry_pass(&filter, &scan, None, 3600).await, Ok(1));
        assert_eq!(scan.list(None).unwrap().len(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn held_mail_waits_for_a_verdict_then_goes_to_junk_unscanned() {
        let root = tempfile::tempdir().unwrap();
        let queue = Arc::new(Queue::default());
        let scan =
            crate::quarantine_store::QuarantineStore::open(root.path(), queue.clone()).unwrap();
        let message = b"Subject: hi\r\n\r\nhi\r\n";
        scan.hold(Some("a@example.test"), &["b@example.test".into()], message)
            .unwrap();
        let filter = unreachable_classifier();

        // Still within the limit: nothing leaves, nothing is delivered.
        assert_eq!(scan_retry_pass(&filter, &scan, None, 3600).await, Ok(0));
        assert_eq!(scan.list(None).unwrap().len(), 1);
        assert!(queue.0.lock().unwrap().is_empty());

        // Past the limit: delivered to Junk, marked unscanned.
        assert_eq!(scan_retry_pass(&filter, &scan, None, 0).await, Ok(1));
        assert!(scan.list(None).unwrap().is_empty());
        let published = queue.0.lock().unwrap();
        let (sender, recipients, delivered) = &published[0];
        assert_eq!(sender.as_deref(), Some("a@example.test"));
        assert_eq!(recipients, &["b@example.test"]);
        let expected = format!(
            "{}: junk\r\nX-Rmail-Antispam: unscanned\r\nSubject: hi\r\n\r\nhi\r\n",
            crate::spam_policy::JUNK_HEADER
        );
        assert_eq!(delivered, expected.as_bytes());
    }

    #[test]
    fn classifier_verdicts_only_tighten() {
        use crate::antispam::Verdict as V;
        let base = || crate::spam_policy::Verdict {
            headers: "X-Spam-Score: 1.00 / 15.00\r\n".into(),
            quarantine: false,
            scan_pending: false,
        };
        let mut clean = base();
        merge_classifier(&mut clean, V::Clean);
        assert_eq!(
            clean.headers,
            "X-Rmail-Antispam: clean\r\nX-Spam-Score: 1.00 / 15.00\r\n"
        );

        let mut spam = base();
        merge_classifier(&mut spam, V::Spam);
        assert!(spam.headers.contains("X-Rmail-Spam: junk\r\n"));
        assert!(spam.headers.contains("X-Spam: Yes\r\n"));
        assert!(!spam.quarantine);

        let mut phish = base();
        phish.headers.insert_str(0, "X-Rmail-Spam: junk\r\n");
        merge_classifier(&mut phish, V::Phishing);
        assert!(phish.quarantine);
        assert!(!phish.headers.contains("X-Rmail-Spam"));

        let mut down = base();
        merge_classifier(
            &mut down,
            V::Unavailable {
                tier: crate::antispam::Tier::Classifier,
                reason: crate::antispam::UnavailableReason::Timeout,
            },
        );
        assert!(!down.quarantine && !down.headers.contains("X-Spam: Yes"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn allow_entries_lower_the_score_but_still_scan() {
        let port = fake_rspamd(vec![
            r#"{"score": 7.5, "required_score": 15.0, "action": "add header"}"#,
            r#"{"score": 7.5, "required_score": 15.0, "action": "add header",
                "symbols": {"R_SPF_ALLOW": {"name": "R_SPF_ALLOW", "score": 0.0}}}"#,
        ]);
        let filter = rspamd_filter(port);
        // A sender entry alone is spoofable: it counts only with SPF.
        async fn by_sender(filter: &ContentFilter) -> String {
            filter
                .check(
                    b"hi\r\n",
                    None,
                    &["a@example.test"],
                    None,
                    None,
                    None,
                    SenderClaim::default(),
                    Allow::Sender,
                )
                .await
                .unwrap()
                .headers
        }
        let spoofable = by_sender(&filter).await;
        assert!(spoofable.contains("X-Spam: Yes"), "{spoofable}");
        let proven = by_sender(&filter).await;
        assert!(proven.contains("X-Spam-Score: 2.50"), "{proven}");
        let port = fake_rspamd(vec![
            r#"{"score": 7.5, "required_score": 15.0, "action": "add header"}"#,
            r#"{"score": 7.5, "required_score": 15.0, "action": "add header"}"#,
        ]);
        let filter = rspamd_filter(port);
        let normal = filter
            .check(
                b"hi\r\n",
                None,
                &["a@example.test"],
                None,
                None,
                None,
                SenderClaim::default(),
                Allow::None,
            )
            .await
            .unwrap();
        let allowed = filter
            .check(
                b"hi\r\n",
                None,
                &["a@example.test"],
                None,
                None,
                None,
                SenderClaim::default(),
                Allow::Client,
            )
            .await
            .unwrap();
        assert!(normal.headers.contains("X-Spam: Yes"), "{}", normal.headers);
        assert!(
            allowed.headers.contains("X-Spam-Score: 2.50"),
            "{}",
            allowed.headers
        );
        assert!(
            !allowed.headers.contains("X-Spam: Yes"),
            "{}",
            allowed.headers
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn content_filter_tags_rejects_and_fails_closed() {
        let port = fake_rspamd(vec![
            r#"{"score": 7.5, "required_score": 15.0, "action": "add header"}"#,
            r#"{"score": 20.0, "required_score": 15.0, "action": "reject"}"#,
        ]);
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let runtime = tokio::runtime::Handle::current();
        let queue = Arc::new(Queue::default());
        let replies = {
            let queue = queue.clone();
            tokio::task::spawn_blocking(move || {
                let mut replies = Vec::new();
                for filter in [
                    rspamd_filter(port),
                    rspamd_filter(port),
                    rspamd_filter(closed_port),
                ] {
                    let sink = MxSink::new(
                        Arc::new(Directory),
                        queue.clone(),
                        Arc::new(Notify::new()),
                        "mx.test",
                    )
                    .with_filter(filter, runtime.clone());
                    let mut s = Session::new(Config::smtp("mx.test", false), sink)
                        .unwrap()
                        .with_peer("192.0.2.9".parse().unwrap());
                    s.feed(b"EHLO c.example\r\nMAIL FROM:<a@b.example>\r\n");
                    s.feed(b"RCPT TO:<alice@example.test>\r\nDATA\r\n");
                    replies.push(String::from_utf8(s.feed(b"hi\r\n.\r\n")).unwrap());
                }
                replies
            })
            .await
            .unwrap()
        };
        assert_eq!(replies[0], "250 2.0.0 Ok: queued\r\n");
        assert_eq!(replies[1], "554 5.7.1 Message rejected as spam\r\n");
        assert_eq!(replies[2], "451 4.3.0 Spam filter unavailable\r\n");
        let jobs = queue.0.lock().unwrap();
        assert_eq!(jobs.len(), 1, "only the tagged message is queued");
        let message = String::from_utf8(jobs[0].2.clone()).unwrap();
        assert!(
            message.starts_with(
                "X-Rmail-Spam: junk\r\nX-Spam: Yes\r\nX-Spam-Flag: YES\r\nX-Spam-Score: 7.50 / 15.00\r\nReceived: "
            ),
            "{message}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rspamd_greylist_band_is_tagged_not_deferred() {
        // rspamd's default `greylist = 4` band: no rspamd greylist state is
        // kept, so a 451 here would repeat on every retry.
        let port = fake_rspamd(vec![
            r#"{"score": 4.5, "required_score": 15.0, "action": "greylist"}"#,
        ]);
        let runtime = tokio::runtime::Handle::current();
        let queue = Arc::new(Queue::default());
        let reply = {
            let queue = queue.clone();
            tokio::task::spawn_blocking(move || {
                let sink = MxSink::new(
                    Arc::new(Directory),
                    queue,
                    Arc::new(Notify::new()),
                    "mx.test",
                )
                .with_filter(rspamd_filter(port), runtime);
                let mut s = Session::new(Config::smtp("mx.test", false), sink)
                    .unwrap()
                    .with_peer("192.0.2.9".parse().unwrap());
                s.feed(b"EHLO c.example\r\nMAIL FROM:<a@b.example>\r\n");
                s.feed(b"RCPT TO:<alice@example.test>\r\nDATA\r\n");
                String::from_utf8(s.feed(b"hi\r\n.\r\n")).unwrap()
            })
            .await
            .unwrap()
        };
        assert_eq!(reply, "250 2.0.0 Ok: queued\r\n");
        let message = String::from_utf8(queue.0.lock().unwrap()[0].2.clone()).unwrap();
        assert!(
            message
                .starts_with("X-Spam: Yes\r\nX-Spam-Flag: YES\r\nX-Spam-Score: 4.50 / 15.00\r\n"),
            "{message}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rspamd_without_a_reject_action_is_judged_by_the_tiers() {
        // `reject = null`: `required_score` is the add-header threshold, so
        // a score above it with `add header` must not become a 451 loop.
        let port = fake_rspamd(vec![
            r#"{"score": 8.0, "required_score": 6.0, "action": "add header"}"#,
            r#"{"score": 20.0, "required_score": 6.0, "action": "add header"}"#,
        ]);
        let runtime = tokio::runtime::Handle::current();
        let queue = Arc::new(Queue::default());
        let replies = {
            let queue = queue.clone();
            tokio::task::spawn_blocking(move || {
                let mut replies = Vec::new();
                for _ in 0..2 {
                    let sink = MxSink::new(
                        Arc::new(Directory),
                        queue.clone(),
                        Arc::new(Notify::new()),
                        "mx.test",
                    )
                    .with_filter(rspamd_filter(port), runtime.clone());
                    let mut s = Session::new(Config::smtp("mx.test", false), sink)
                        .unwrap()
                        .with_peer("192.0.2.9".parse().unwrap());
                    s.feed(b"EHLO c.example\r\nMAIL FROM:<a@b.example>\r\n");
                    s.feed(b"RCPT TO:<alice@example.test>\r\nDATA\r\n");
                    replies.push(String::from_utf8(s.feed(b"hi\r\n.\r\n")).unwrap());
                }
                replies
            })
            .await
            .unwrap()
        };
        assert_eq!(replies[0], "250 2.0.0 Ok: queued\r\n");
        assert_eq!(replies[1], "554 5.7.1 Message rejected as spam\r\n");
        let message = String::from_utf8(queue.0.lock().unwrap()[0].2.clone()).unwrap();
        assert!(message.starts_with("X-Rmail-Spam: junk\r\n"), "{message}");
    }

    #[test]
    fn srs_rewrites_external_forwards_and_reverses_bounces() {
        let queue = Arc::new(Queue::default());
        let srs = SrsRewriter::new(
            crate::srs::Srs::new("secret-one-for-tests").unwrap(),
            "mx.test",
        );
        let sink = MxSink::new(
            Arc::new(Directory),
            queue.clone(),
            Arc::new(Notify::new()),
            "mx.test",
        )
        .with_srs(Some(srs.clone()));
        let mut s = Session::new(Config::smtp("mx.test", false), sink).unwrap();
        s.feed(b"EHLO c.example\r\nMAIL FROM:<x@sender.example>\r\n");
        s.feed(b"RCPT TO:<list@example.test>\r\nDATA\r\n");
        assert!(text(s.feed(b"hi\r\n.\r\n")).starts_with("250 "));
        {
            let jobs = queue.0.lock().unwrap();
            assert_eq!(jobs.len(), 2);
            assert_eq!(jobs[0].0.as_deref(), Some("x@sender.example"));
            assert_eq!(jobs[0].1, ["alice@example.test"]);
            let rewritten = jobs[1].0.clone().unwrap();
            assert!(
                rewritten.starts_with("SRS0=") && rewritten.ends_with("@mx.test"),
                "{rewritten}"
            );
            assert_eq!(jobs[1].1, ["bob@remote.example"]);
            // A bounce to the rewritten address reaches the original sender.
            s.feed(b"MAIL FROM:<>\r\n");
            let rcpt = format!("RCPT TO:<{rewritten}>\r\n");
            drop(jobs);
            assert!(text(s.feed(rcpt.as_bytes())).starts_with("250 "));
            s.feed(b"DATA\r\n");
            assert!(text(s.feed(b"bounce\r\n.\r\n")).starts_with("250 "));
            // A non-null sender cannot relay through a valid SRS address.
            s.feed(b"MAIL FROM:<spammer@evil.example>\r\n");
            assert!(text(s.feed(rcpt.as_bytes())).starts_with("550 5.7.1"));
            s.feed(b"RSET\r\n");
        }
        let jobs = queue.0.lock().unwrap();
        assert_eq!(jobs[2].0, None);
        assert_eq!(jobs[2].1, ["x@sender.example"]);
        drop(jobs);
        s.feed(b"MAIL FROM:<>\r\n");
        assert!(
            text(s.feed(b"RCPT TO:<SRS0=AAAA=AA=evil.example=x@mx.test>\r\n"))
                .starts_with("550 5.1.1")
        );
    }

    #[test]
    fn quarantine_holds_keep_srs_for_external_forwards() {
        // A release republishes the stored sender as is, so the hold itself
        // must already carry the SRS sender for remote targets.
        let root = tempfile::tempdir().unwrap();
        let released = Arc::new(Queue::default());
        let store = Arc::new(
            crate::quarantine_store::QuarantineStore::open(root.path(), released.clone()).unwrap(),
        );
        let srs = SrsRewriter::new(
            crate::srs::Srs::new("secret-one-for-tests").unwrap(),
            "mx.test",
        );
        let mut sink = MxSink::new(
            Arc::new(Directory),
            Arc::new(Queue::default()),
            Arc::new(Notify::new()),
            "mx.test",
        )
        .with_srs(Some(srs))
        .with_quarantine(Some(store.clone()));
        sink.set_sender(Some("x@sender.example"));
        let targets = vec!["alice@example.test".into(), "bob@remote.example".into()];
        assert_eq!(
            sink.hold(targets, b"Subject: s\r\n\r\nb\r\n"),
            DeliveryResult::Delivered
        );
        for item in store.list(None).unwrap() {
            store.release(&item.id, None).unwrap();
        }
        let mut jobs = released.0.lock().unwrap().clone();
        jobs.sort_by(|a, b| a.1.cmp(&b.1));
        assert_eq!(jobs.len(), 2);
        assert_eq!(jobs[0].0.as_deref(), Some("x@sender.example"));
        assert_eq!(jobs[0].1, ["alice@example.test"]);
        assert!(jobs[1].0.as_deref().unwrap().starts_with("SRS0="));
        assert_eq!(jobs[1].1, ["bob@remote.example"]);
        // Discard-only (no targets) holds nothing and succeeds.
        assert_eq!(
            sink.hold(Vec::new(), b"x\r\n\r\n"),
            DeliveryResult::Delivered
        );
    }

    #[test]
    fn only_our_result_fields_with_methods_feed_the_classifier() {
        let head = b"Authentication-Results: mx.test;\r\n\tspf=pass;\r\n\tdkim=pass\r\n\
Authentication-Results: mx.test; none\r\n\
Authentication-Results: other.example; dmarc=pass\r\nSubject: s";
        assert_eq!(
            own_auth_results(head, "mx.test"),
            ["mx.test; spf=pass; dkim=pass"]
        );
        assert!(own_auth_results(head, "").is_empty());
    }

    #[test]
    fn route_targets_drop_non_adjacent_duplicates() {
        let user = UserRow {
            address: "a@example.test".into(),
            redirect_to: Some("b@x.example, A@example.test, b@x.example".into()),
            ..UserRow::default()
        };
        assert_eq!(
            route_from("a@example.test", Some(&DomainRow::default()), Some(&user)),
            Route::Deliver(vec!["a@example.test".into(), "b@x.example".into()])
        );
    }

    #[test]
    fn target_expansion_is_capped_at_the_queue_job_limit() {
        struct Wide;
        impl RecipientDirectory for Wide {
            fn route(&self, address: &str) -> Result<Route, LookupError> {
                Ok(Route::Deliver(
                    (0..100).map(|i| format!("t{i}.{address}")).collect(),
                ))
            }
            fn is_local_domain(&self, _domain: &str) -> Result<bool, LookupError> {
                Ok(false)
            }
        }
        let sink = MxSink::new(
            Arc::new(Wide),
            Arc::new(Queue::default()),
            Arc::new(Notify::new()),
            "mx.test",
        );
        let mut s = Session::new(Config::smtp("mx.test", false), sink).unwrap();
        s.feed(b"EHLO c.example\r\nMAIL FROM:<a@b.example>\r\n");
        for i in 0..10 {
            let reply = text(s.feed(format!("RCPT TO:<l{i}@example.test>\r\n").as_bytes()));
            assert!(reply.starts_with("250 "), "{i}: {reply}");
        }
        assert!(text(s.feed(b"RCPT TO:<l10@example.test>\r\n")).starts_with("452 4.5.3"));
    }

    #[test]
    fn routing_covers_mailboxes_redirects_and_domain_fallbacks() {
        let domain = DomainRow::default();
        let user = |redirect_only, redirect: Option<&str>| UserRow {
            address: "Box@example.test".into(),
            redirect_only,
            redirect_to: redirect.map(str::to_owned),
            ..UserRow::default()
        };
        assert_eq!(
            route_from("box@example.test", Some(&domain), Some(&user(false, None))),
            Route::Deliver(vec!["box@example.test".into()])
        );
        assert_eq!(
            route_from(
                "box@example.test",
                Some(&domain),
                Some(&user(true, Some("a@x.example, b@y.example,junk")))
            ),
            Route::Deliver(vec!["a@x.example".into(), "b@y.example".into()])
        );
        assert!(matches!(
            route_from("box@example.test", Some(&domain), Some(&user(true, None))),
            Route::Rejected(_)
        ));
        let disabled = UserRow {
            disabled: true,
            ..user(false, None)
        };
        assert!(matches!(
            route_from("box@example.test", Some(&domain), Some(&disabled)),
            Route::Rejected(f) if f.status == "5.2.1"
        ));
        assert!(matches!(
            route_from("x@other.example", None, None),
            Route::Rejected(f) if f.status == "5.7.1"
        ));
        // An expired alias is refused outright (no catch-all fallback); the
        // flag means nothing on a mailbox.
        let expired = UserRow {
            expired: true,
            ..user(true, Some("a@x.example"))
        };
        let catch_all = DomainRow {
            catch_all: Some("bin@example.test".into()),
            ..DomainRow::default()
        };
        assert!(matches!(
            route_from("box@example.test", Some(&catch_all), Some(&expired)),
            Route::Rejected(f) if f.status == "5.1.1"
        ));
        let expired_box = UserRow {
            expired: true,
            ..user(false, None)
        };
        assert_eq!(
            route_from("box@example.test", Some(&domain), Some(&expired_box)),
            Route::Deliver(vec!["box@example.test".into()])
        );
        let internal = UserRow {
            internal_only: true,
            ..user(false, None)
        };
        assert!(matches!(
            route_from("box@example.test", Some(&domain), Some(&internal)),
            Route::Rejected(f) if f.status == "5.7.1"
        ));
        assert_eq!(
            without_plus_tag("Box+news@example.test").as_deref(),
            Some("Box@example.test")
        );
        assert_eq!(
            without_plus_tag("a+b+c@x.test").as_deref(),
            Some("a@x.test")
        );
        assert_eq!(without_plus_tag("+tag@x.test"), None);
        assert_eq!(without_plus_tag("plain@x.test"), None);
        let forward = DomainRow {
            forward_domain: Some("new.example".into()),
            ..DomainRow::default()
        };
        assert_eq!(
            route_from("Who@example.test", Some(&forward), None),
            Route::Deliver(vec!["who@new.example".into()])
        );
        let bin = DomainRow {
            catch_all: Some("bin@example.test".into()),
            ..DomainRow::default()
        };
        assert_eq!(
            route_from("who@example.test", Some(&bin), None),
            Route::Deliver(vec!["bin@example.test".into()])
        );
        assert!(matches!(
            route_from("who@example.test", Some(&domain), None),
            Route::Rejected(f) if f.status == "5.1.1"
        ));
    }

    #[test]
    fn per_ip_connection_slots_cap_and_release_on_drop() {
        let slots = Arc::new(PeerSlots::default());
        let ip: std::net::IpAddr = "192.0.2.7".parse().unwrap();
        let other: std::net::IpAddr = "192.0.2.8".parse().unwrap();
        let held: Vec<_> = (0..3).map(|_| slots.acquire(ip, 3).unwrap()).collect();
        assert!(slots.acquire(ip, 3).is_none());
        // Another client is unaffected.
        assert!(slots.acquire(other, 3).is_some());
        drop(held);
        assert!(slots.0.lock().unwrap().is_empty());
        assert!(slots.acquire(ip, 3).is_some());
    }

    #[test]
    fn send_as_aliases_are_enabled_forward_only_rows() {
        // `may_send_as` reads this view: a mailbox that merely forwards, or a
        // disabled alias, must not grant send-as.
        let sql = include_str!("../migrations/0036_sender_alias_redirect_only.sql");
        assert!(sql.contains("u.redirect_only IS TRUE"));
        assert!(sql.contains("u.disabled IS NOT TRUE"));
        assert!(sql.contains("GRANT SELECT ON rmail.identity_sender_aliases TO rmail_app"));
    }
}
