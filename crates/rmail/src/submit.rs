//! Authenticated submission (ports 587/465) on the shared SMTP session.
//!
//! AUTH PLAIN/LOGIN is verified against the imported identity credentials
//! ([`SmtpAuthenticator`]); only an authenticated, still-valid account may
//! start a transaction, and its envelope sender must be its own address, an
//! alias redirecting to it, or anything when strict-from is disabled for the
//! account. Accepted mail goes to the durable queue like the MX path; the
//! queue worker delivers local recipients locally and the rest outbound.

use std::sync::Arc;

use tokio::sync::Notify;

use crate::alias_forward::AliasForwarder;
use crate::lmtp::{AuthResult, DeliveryResult, Failure, RcptResult, RecipientSink};
use crate::mx::RecipientDirectory;
use crate::smtp_auth::{SmtpAuthError, SmtpAuthGrant, SmtpAuthenticator};

/// Shared services; [`Self::sink_factory`] makes one sink per connection.
#[derive(Clone)]
pub struct SubmitServices {
    pub auth: SmtpAuthenticator,
    pub directory: Arc<dyn RecipientDirectory>,
    pub queue: Arc<dyn AliasForwarder + Send + Sync>,
    pub wake: Arc<Notify>,
    /// Signs with the `From:` domain key before queueing (`DKIM_KEY_DIR`).
    pub dkim: Option<Arc<crate::dkim::DkimSigner>>,
    /// Failed AUTH attempts per login and per client IP, shared by all
    /// submission listeners (the session alone only limits one connection).
    pub throttle: Arc<crate::failure_throttle::FailureThrottle>,
    /// Outbound mail flow rules.
    pub rules: Option<Arc<crate::mail_rules::MailRules>>,
    /// Where an outbound rule's quarantine action holds the message.
    pub quarantine: Option<Arc<crate::quarantine_store::QuarantineStore>>,
    /// Message trace (sent / rejected).
    pub trace: Option<crate::message_trace::Tracer>,
    /// Mail root for `copyToSent` copies into the sender's Sent folder.
    pub mail_root: Option<std::path::PathBuf>,
    /// Recipients become known senders: their replies skip greylisting.
    pub known: Option<Arc<std::sync::Mutex<crate::reputation_store::KnownSenders>>>,
    /// Send connectors, to name the relay each recipient leaves through
    /// (relay day limits).
    pub routes: Option<crate::relay_admin::SharedRoutes>,
    /// rspamd/ClamAV scan before queueing (`OUTBOUND_SCAN`).
    pub scan: Option<OutboundScan>,
    /// Refused outbound mail counts as rejected / spam.
    pub stats: Option<crate::stats::StatsRecorder>,
    /// Notice mails when a sending limit refuses a message.
    pub notices: Option<LimitNotices>,
    /// The MX's authserv-id (`MAIL_HOSTNAME`): submitted copies claiming it
    /// are dropped, so no account can forge our DMARC verdict.
    pub authserv_id: String,
    /// CalDAV data root: invitations to resource mailboxes book them
    /// ([`crate::resources`]); none turns that off.
    pub dav_root: Option<std::path::PathBuf>,
}

/// Outbound scanning with the inbound rspamd/ClamAV configuration.
#[derive(Clone)]
pub struct OutboundScan {
    pub filter: crate::mx::ContentFilter,
    /// `OUTBOUND_SCAN_FAIL=accept`: send unscanned when a scanner is down.
    pub fail_open: bool,
}

impl OutboundScan {
    /// `OUTBOUND_SCAN=on|off` (default on when rspamd or ClamAV is configured),
    /// `OUTBOUND_SCAN_FAIL=defer|accept` (default defer).
    pub fn from_lookup(
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Option<Self>, &'static str> {
        let setting = |key: &str| lookup(key).map(|v| v.trim().to_ascii_lowercase());
        match setting("OUTBOUND_SCAN").as_deref() {
            None | Some("on" | "true" | "1") => {}
            Some("off" | "false" | "0") => return Ok(None),
            Some(_) => return Err("OUTBOUND_SCAN must be on or off"),
        }
        let fail_open = match setting("OUTBOUND_SCAN_FAIL").as_deref() {
            None | Some("defer") => false,
            Some("accept") => true,
            Some(_) => return Err("OUTBOUND_SCAN_FAIL must be defer or accept"),
        };
        let filter = crate::mx::ContentFilter::from_lookup(&lookup)?;
        Ok(filter
            .scans_outbound()
            .then_some(Self { filter, fail_open }))
    }
}

/// Apply the fail policy to a scan verdict: `Ok(note for the trace)` sends.
fn scan_outcome(
    verdict: crate::mx::OutboundVerdict,
    fail_open: bool,
) -> Result<Option<String>, Failure> {
    use crate::mx::OutboundVerdict as V;
    match verdict {
        V::Clean => Ok(None),
        V::Flagged(note) => Ok(Some(note)),
        V::Refused(failure) => Err(failure),
        V::Unavailable(reason) if fail_open => Ok(Some(format!("outbound scan skipped: {reason}"))),
        V::Unavailable(_) => Err(Failure::temporary(
            "4.3.0",
            "Content scanner unavailable, try again later",
        )),
    }
}

/// Limit notice mail settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimitNotices {
    /// `From: postmaster@<hostname>`.
    pub hostname: String,
    /// Copy for an admin: `LIMIT_NOTICE_ADMIN`, else `OUTBOUND_POSTMASTER`;
    /// `LIMIT_NOTICE_ADMIN=off` sends none.
    pub admin: Option<String>,
}

impl LimitNotices {
    pub fn from_lookup(
        lookup: impl Fn(&str) -> Option<String>,
        hostname: &str,
    ) -> Result<Self, &'static str> {
        let admin = match lookup("LIMIT_NOTICE_ADMIN").map(|v| v.trim().to_owned()) {
            Some(v) if v.is_empty() || v.eq_ignore_ascii_case("off") => None,
            Some(v) => Some(v),
            None => lookup("OUTBOUND_POSTMASTER")
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty()),
        };
        let invalid = |a: &str| {
            !a.contains('@')
                || a.len() > 254
                || a.chars()
                    .any(|c| c.is_whitespace() || c.is_control() || "<>\",;".contains(c))
        };
        if admin.as_deref().is_some_and(invalid) {
            return Err("LIMIT_NOTICE_ADMIN must be one mail address or off");
        }
        // `off` is a choice; an unset address silently drops the admin copy.
        if admin.is_none() && lookup("LIMIT_NOTICE_ADMIN").is_none() {
            eprintln!(
                "rmail: warning: no admin address for limit notices; set LIMIT_NOTICE_ADMIN (or OUTBOUND_POSTMASTER), or LIMIT_NOTICE_ADMIN=off"
            );
        }
        Ok(Self {
            hostname: hostname.to_owned(),
            admin,
        })
    }
}

/// The notice mail for `recipient` about `user` hitting `limit`.
fn limit_notice_message(
    hostname: &str,
    recipient: &str,
    user: &str,
    limit: &str,
    resets: &str,
    now: u64,
) -> Vec<u8> {
    notice_message(
        hostname,
        recipient,
        &format!("Sending limit reached for {user}"),
        &format!(
            "The mailbox {user} reached {limit}.\r\n\
             Messages from it are refused until the limit resets at {resets}.\r\n\
             If an administrator blocked sending for it, the block stays until it is lifted.\r\n\
             \r\n\
             This notice is sent once per limit and day.\r\n"
        ),
        now,
    )
}

pub(crate) fn notice_message(
    hostname: &str,
    recipient: &str,
    subject: &str,
    body: &str,
    now: u64,
) -> Vec<u8> {
    format!(
        "From: Mail system <postmaster@{hostname}>\r\nTo: <{recipient}>\r\n\
         Subject: {subject}\r\nDate: {}\r\n\
         Auto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\r\n{body}",
        crate::queue_dsn::rfc5322_date(now)
    )
    .into_bytes()
}

/// Outbound scan refusals per account and UTC day.
// shortcut: process memory; a restart or a second instance may send one more notice that day.
static SCAN_REFUSALS: std::sync::Mutex<std::collections::BTreeMap<String, (u64, u32)>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());
/// This many refusals in a day queue one admin notice.
const SCAN_REFUSAL_NOTICE_AT: u32 = 5;

/// Count one refusal for `user` on `day`; `true` exactly once per day, when
/// the count reaches [`SCAN_REFUSAL_NOTICE_AT`].
fn count_scan_refusal(
    counts: &std::sync::Mutex<std::collections::BTreeMap<String, (u64, u32)>>,
    user: &str,
    day: u64,
) -> bool {
    let mut counts = counts
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    counts.retain(|_, (counted, _)| *counted == day);
    let count = &mut counts
        .entry(user.to_ascii_lowercase())
        .or_insert((day, 0))
        .1;
    *count += 1;
    *count == SCAN_REFUSAL_NOTICE_AT
}

/// `(recipient, once-per-day claim scope)` of each limit notice `flags` ask
/// for. The admin and domain admin get one copy per domain (relay: per
/// route) and limit, not one per mailbox; domain admins have no address of
/// their own, so theirs goes to `postmaster@<domain>`.
fn notice_targets(
    flags: crate::smtp_auth::NoticeFlags,
    kind: &str,
    user: &str,
    admin: Option<&str>,
) -> Vec<(String, String)> {
    let domain = user.rsplit_once('@').map_or("", |(_, domain)| domain);
    // A relay limit is one counter for every domain.
    let group = if kind.starts_with("relay|") {
        "*"
    } else {
        domain
    };
    let mut targets = Vec::new();
    if flags.user {
        targets.push((user.to_owned(), format!("user|{kind}|{user}")));
    }
    if flags.admin
        && let Some(admin) = admin
    {
        targets.push((admin.to_owned(), format!("admin|{kind}|{group}")));
    }
    if flags.domain_admin && !domain.is_empty() {
        targets.push((
            format!("postmaster@{domain}"),
            format!("domain-admin|{kind}|{domain}"),
        ));
    }
    targets
}

/// Recipients that leave this server, counted per outbound relay: the host of
/// the send connector for their domain, or `direct` for normal MX delivery.
fn relay_groups(
    recipients: &[String],
    mut is_local: impl FnMut(&str) -> bool,
    route: impl Fn(&str) -> Option<String>,
) -> Vec<(String, usize)> {
    let mut groups = std::collections::BTreeMap::<String, usize>::new();
    for recipient in recipients {
        let Some((_, domain)) = recipient.rsplit_once('@') else {
            continue;
        };
        if is_local(domain) {
            continue;
        }
        let relay = route(domain).unwrap_or_else(|| "direct".to_owned());
        *groups.entry(relay).or_default() += 1;
    }
    groups.into_iter().collect()
}

/// 10 failures per login or client IP within 15 minutes.
pub fn default_throttle() -> Arc<crate::failure_throttle::FailureThrottle> {
    Arc::new(
        crate::failure_throttle::FailureThrottle::new(10, std::time::Duration::from_secs(900))
            .expect("valid static throttle limits"),
    )
}

impl SubmitServices {
    /// Submit one message for an already authenticated grant (webmail) with
    /// the same sender, sending-limit, rule and DKIM checks as SMTP
    /// submission. Blocks: call from a blocking thread inside `runtime`.
    pub fn submit_as(
        &self,
        runtime: tokio::runtime::Handle,
        grant: Arc<SmtpAuthGrant>,
        sender: &str,
        recipients: &[String],
        message: &[u8],
    ) -> Result<(), Failure> {
        self.submit_scheduled(runtime, grant, sender, recipients, message, None)
    }

    /// [`Self::submit_as`], with the queued job held until `send_at` (unix
    /// seconds) when given: every check and the limit charge happen now, only
    /// delivery waits. The job is owned by the grant's mailbox.
    pub fn submit_scheduled(
        &self,
        runtime: tokio::runtime::Handle,
        grant: Arc<SmtpAuthGrant>,
        sender: &str,
        recipients: &[String],
        message: &[u8],
        send_at: Option<u64>,
    ) -> Result<(), Failure> {
        let prepared = line_ending_failure(message).map_or_else(
            || self.prepared_sink(runtime, grant, sender, recipients, message.len()),
            Err,
        );
        let mut sink = match prepared {
            Ok(sink) => SubmitSink { send_at, ..sink },
            Err(failure) => {
                crate::message_trace::record(self.trace.as_ref(), || {
                    crate::message_trace::Event::about(
                        crate::message_trace::Direction::Outbound,
                        "rejected",
                        Some(sender),
                        recipients,
                        message,
                        &format!("{} {} {}", failure.code, failure.status, failure.text),
                    )
                });
                return Err(failure);
            }
        };
        match sink.accept(recipients, message) {
            DeliveryResult::Delivered => Ok(()),
            DeliveryResult::Failed(failure) => Err(failure),
        }
    }

    /// The sink for [`Self::submit_as`] once sender and limits passed.
    fn prepared_sink(
        &self,
        runtime: tokio::runtime::Handle,
        grant: Arc<SmtpAuthGrant>,
        sender: &str,
        recipients: &[String],
        message_bytes: usize,
    ) -> Result<SubmitSink, Failure> {
        if let Some(failure) = size_failure(recipients.len(), message_bytes) {
            return Err(failure);
        }
        if !recipients
            .iter()
            .all(|r| crate::queue_spool::valid_recipient(r))
        {
            return Err(Failure::new(553, "5.1.3", "Bad recipient address syntax"));
        }
        let mut sink = SubmitSink {
            services: self.clone(),
            runtime,
            account: None,
            sender: None,
            peer: None,
            // Webmail and ActiveSync file their own Sent copy.
            caller_files_sent: true,
            scan_note: None,
            send_at: None,
        };
        match sink.bind(grant) {
            AuthResult::Accepted => {}
            AuthResult::Rejected => {
                return Err(Failure::new(
                    535,
                    "5.7.8",
                    "Credentials are no longer valid",
                ));
            }
            AuthResult::Unavailable => {
                return Err(Failure::temporary(
                    "4.3.0",
                    "Authentication service unavailable",
                ));
            }
        }
        if let Some(failure) = sink.check_mail(Some(sender)) {
            return Err(failure);
        }
        sink.set_sender(Some(sender));
        if let Some(failure) = sink.check_data(recipients) {
            return Err(failure);
        }
        Ok(sink)
    }

    /// Must be called inside the Tokio runtime that serves the sessions.
    pub fn sink_factory(self) -> impl Fn() -> SubmitSink + Send + Sync + 'static {
        let runtime = tokio::runtime::Handle::current();
        move || SubmitSink {
            services: self.clone(),
            runtime: runtime.clone(),
            account: None,
            sender: None,
            peer: None,
            caller_files_sent: false,
            scan_note: None,
            send_at: None,
        }
    }
}

/// The SMTP session refuses bare CR/LF; API-submitted MIME must not carry
/// them either, or a lenient remote MTA may see a smuggled second message.
fn line_ending_failure(message: &[u8]) -> Option<Failure> {
    let bare = message.iter().enumerate().any(|(i, &byte)| match byte {
        b'\r' => message.get(i + 1) != Some(&b'\n'),
        b'\n' => i == 0 || message[i - 1] != b'\r',
        _ => false,
    });
    bare.then(|| Failure::permanent("5.6.0", "Message contains a bare CR or LF"))
}

/// The null sender is for automatic mail only (RFC 3834 `Auto-Submitted`).
fn null_sender_allowed(message: &[u8]) -> bool {
    let (head, _) = crate::mime::split(message);
    let fields = crate::mime::header_fields(head);
    crate::mime::header(&fields, "auto-submitted")
        .and_then(|value| {
            value
                .split([' ', '\t', '(', ';'])
                .find(|token| !token.is_empty())
        })
        .is_some_and(|keyword| !keyword.eq_ignore_ascii_case("no"))
}

/// Webmail and ActiveSync messages get the limits SMTP submission enforces in
/// its session (`lmtp::Limits::default()`), so no path can send more.
fn size_failure(recipients: usize, message_bytes: usize) -> Option<Failure> {
    let limits = crate::lmtp::Limits::default();
    if recipients > limits.max_recipients {
        return Some(Failure::new(550, "5.5.3", "Too many recipients"));
    }
    if message_bytes > limits.max_message_bytes {
        return Some(Failure::new(
            552,
            "5.3.4",
            "Message size exceeds fixed maximum message size",
        ));
    }
    None
}

/// Strict From (the default, independent of any policy row): exactly one
/// `From:` that the account owns (its address or a send-as alias, `owns`),
/// unless strict-from is disabled for it. `Ok(true)` when the message may get
/// this server's DKIM signature for the From domain: an owned address, or a
/// free From in the account's own domain; any other domain goes out unsigned.
fn check_from(
    account: &str,
    any_sender: bool,
    message: &[u8],
    owns: impl FnOnce(&str) -> Result<bool, ()>,
) -> Result<bool, Failure> {
    // Clients may show the first From while DKIM signs the last.
    if crate::dkim::from_count(message) > 1 {
        return Err(Failure::new(550, "5.7.1", "Multiple From headers"));
    }
    if crate::dkim::from_has_multiple_mailboxes(message) {
        return Err(Failure::new(550, "5.7.1", "Multiple From addresses"));
    }
    let Some(from) = crate::dkim::from_address(message) else {
        let text = if crate::dkim::from_count(message) == 0 {
            "Missing From header"
        } else {
            "Invalid From header"
        };
        return Err(Failure::new(550, "5.7.1", text));
    };
    let owned = from.eq_ignore_ascii_case(account)
        || owns(&from).map_err(|()| Failure::temporary("4.3.0", "Sender lookup unavailable"))?;
    if owned {
        return Ok(true);
    }
    if !any_sender {
        return Err(Failure::new(
            550,
            "5.7.1",
            "From header not owned by the authenticated user",
        ));
    }
    let own_domain = account.rsplit_once('@').map(|(_, domain)| domain);
    Ok(crate::dkim::from_domain(message)
        .is_some_and(|domain| own_domain.is_some_and(|own| own.eq_ignore_ascii_case(&domain))))
}

/// Sharded per-sender lock so parallel 50 MiB submissions from different users
/// do not serialize globally.
// shortcut: process-local shards; multi-instance strict daily limits need a SQL check-and-charge.
static LIMIT_LOCKS: [std::sync::Mutex<()>; 64] = [const { std::sync::Mutex::new(()) }; 64];

fn limit_lock_for(sender: &str) -> &'static std::sync::Mutex<()> {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in sender.to_ascii_lowercase().bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    &LIMIT_LOCKS[(hash as usize) % LIMIT_LOCKS.len()]
}

/// Check, publish and charge as one step under `lock`. Nothing is charged
/// when the check or the publish fails; the charge itself cannot refuse an
/// already durable message.
fn reserve_and_publish(
    lock: &std::sync::Mutex<()>,
    check: impl FnOnce() -> Option<Failure>,
    publish: impl FnOnce() -> Result<(), Failure>,
    charge: impl FnOnce(),
) -> Result<(), Failure> {
    let _held = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(failure) = check() {
        return Err(failure);
    }
    publish()?;
    charge();
    Ok(())
}

struct Account {
    grant: Arc<SmtpAuthGrant>,
    address: String,
    any_sender: bool,
}

pub struct SubmitSink {
    services: SubmitServices,
    runtime: tokio::runtime::Handle,
    account: Option<Account>,
    sender: Option<String>,
    peer: Option<std::net::IpAddr>,
    caller_files_sent: bool,
    /// Outbound scan remark for the trace of the message being accepted.
    scan_note: Option<String>,
    /// Scheduled send: the queued job waits until then.
    send_at: Option<u64>,
}

impl SubmitSink {
    /// Best effort: a failed Sent copy never fails the send.
    fn copy_to_sent(&self, message: &[u8]) {
        let (Some(account), Some(root)) = (self.account.as_ref(), self.services.mail_root.as_ref())
        else {
            return;
        };
        if self.caller_files_sent
            || !matches!(
                self.services.directory.copy_to_sent(&account.address),
                Ok(true)
            )
        {
            return;
        }
        if crate::webmail::file_copy(root, &account.address, "Sent", message, &['S']).is_err() {
            eprintln!(
                "submission: could not file the Sent copy for {}",
                account.address
            );
        }
    }

    /// Read the account's sender policy for a proven grant.
    fn bind(&mut self, grant: Arc<SmtpAuthGrant>) -> AuthResult {
        match self
            .runtime
            .block_on(self.services.auth.read_sender_policy_context(&grant, None))
        {
            Ok(Some(policy)) if policy.account().disabled() != Some(true) => {
                let context = policy.account();
                crate::last_seen::touch(context.address(), "smtp");
                self.account = Some(Account {
                    address: context.address().to_owned(),
                    any_sender: context.strict_from_disabled() == Some(true),
                    grant,
                });
                AuthResult::Accepted
            }
            Ok(_) => AuthResult::Rejected,
            Err(_) => AuthResult::Unavailable,
        }
    }

    fn sender_allowed(&self, account: &Account, sender: &str) -> Result<bool, ()> {
        if account.any_sender || sender.eq_ignore_ascii_case(&account.address) {
            return Ok(true);
        }
        self.services
            .directory
            .may_send_as(sender, &account.address)
            .map_err(|_| ())
    }

    /// External recipients per outbound relay. A failed local-domain lookup
    /// counts the recipient as external, so a limit is never skipped.
    fn relays(
        &self,
        recipients: &[String],
    ) -> Vec<(crate::submission_relay_limits::RelayIdentifier, usize)> {
        let routes = self.services.routes.as_ref();
        let mut local_cache = std::collections::HashMap::<String, bool>::new();
        relay_groups(
            recipients,
            |domain| {
                let key = domain.to_ascii_lowercase();
                *local_cache.entry(key).or_insert_with(|| {
                    self.services
                        .directory
                        .is_local_domain(domain)
                        .unwrap_or(false)
                })
            },
            |domain| {
                routes?
                    .read()
                    .ok()?
                    .route_for_domain(domain)
                    .map(|route| route.relay_host.clone())
            },
        )
        .into_iter()
        .filter_map(|(relay, count)| {
            Some((
                crate::submission_relay_limits::RelayIdentifier::parse(&relay).ok()?,
                count,
            ))
        })
        .collect()
    }

    /// Box/domain day-limit verdict for the whole message, then the relay day
    /// limit of each outbound route (no charge).
    fn limit_failure(&self, recipients: &[String]) -> Option<Failure> {
        let mut checks = vec![(None, recipients.len())];
        checks.extend(
            self.relays(recipients)
                .into_iter()
                .map(|(relay, n)| (Some(relay), n)),
        );
        checks
            .into_iter()
            .find_map(|(relay, count)| self.limit_verdict(count, relay.as_ref()))
    }

    fn limit_verdict(
        &self,
        recipients: usize,
        relay: Option<&crate::submission_relay_limits::RelayIdentifier>,
    ) -> Option<Failure> {
        use crate::smtp_auth::SubmissionLimitDecision as Decision;
        let account = self.account.as_ref()?;
        let verdict = self.runtime.block_on(self.services.auth.submission_limit(
            &account.grant,
            recipients,
            relay,
        ));
        if let Ok(Some(decision)) = verdict {
            self.limit_notice(account, decision, relay);
        }
        // Wording for the box/domain/relay day limits.
        match verdict {
            Ok(None | Some(Decision::Allowed)) => None,
            Ok(Some(Decision::DeniedBox(_))) => Some(Failure::new(
                554,
                "5.7.1",
                "Please contact your system administrator. This email account sent too many emails.",
            )),
            Ok(Some(Decision::DeniedDomain(_))) => Some(Failure::new(
                554,
                "5.7.1",
                "Please contact your system administrator. This domain sent too many emails.",
            )),
            Ok(Some(Decision::DeniedRelay(_))) => Some(Failure::new(
                554,
                "5.7.1",
                "Please contact your system administrator. The sending limit for this route is reached.",
            )),
            Err(_) => Some(Failure::new(
                451,
                "4.3.2",
                "Sending limits service unavailable",
            )),
        }
    }

    /// Mail the recipients the denying rule's notify flags name, each once
    /// per limit and local day, when `decision` refused a message. Best
    /// effort: never changes the reply.
    fn limit_notice(
        &self,
        account: &Account,
        decision: crate::smtp_auth::SubmissionLimitDecision,
        relay: Option<&crate::submission_relay_limits::RelayIdentifier>,
    ) {
        use crate::smtp_auth::SubmissionLimitDecision as Decision;
        let Some(notices) = self.services.notices.as_ref() else {
            return;
        };
        let user = &account.address;
        let (kind, limit, flags) = match decision {
            Decision::Allowed => return,
            Decision::DeniedBox(flags) => (
                "box".to_owned(),
                "its daily sending limit".to_owned(),
                flags,
            ),
            Decision::DeniedDomain(flags) => (
                "domain".to_owned(),
                "the daily sending limit of its domain".to_owned(),
                flags,
            ),
            Decision::DeniedRelay(flags) => {
                let relay = relay.map_or("direct", |r| r.as_str());
                (
                    format!("relay|{relay}"),
                    format!("the daily sending limit of the outbound route {relay}"),
                    flags,
                )
            }
        };
        let now = crate::util::unix_now();
        let mut queued = false;
        for (recipient, scope) in notice_targets(flags, &kind, user, notices.admin.as_deref()) {
            let resets = match self.runtime.block_on(
                self.services
                    .auth
                    .claim_limit_notice(&account.grant, &scope),
            ) {
                Ok(Some(resets)) => resets,
                Ok(None) => continue,
                Err(error) => {
                    eprintln!("submission limit notice for {user} skipped: {error}");
                    return;
                }
            };
            let message =
                limit_notice_message(&notices.hostname, &recipient, user, &limit, &resets, now);
            // Null sender: a notice never bounces back into a loop.
            if self
                .services
                .queue
                .publish(None, std::slice::from_ref(&recipient), &message)
                .is_err()
            {
                eprintln!("submission limit notice to {recipient} could not be queued");
            }
            queued = true;
        }
        if queued {
            self.services.wake.notify_one();
        }
    }

    /// Tell the limit-notice admin, once per mailbox and day, when the
    /// outbound scan keeps refusing an account's mail (likely compromised).
    /// Best effort: never changes the reply.
    fn scan_refusal_notice(&self) {
        let (Some(account), Some(notices)) =
            (self.account.as_ref(), self.services.notices.as_ref())
        else {
            return;
        };
        let Some(admin) = notices.admin.as_deref() else {
            return;
        };
        let now = crate::util::unix_now();
        if !count_scan_refusal(&SCAN_REFUSALS, &account.address, now / 86_400) {
            return;
        }
        let user = &account.address;
        let message = notice_message(
            &notices.hostname,
            admin,
            &format!("Outbound mail refused repeatedly for {user}"),
            &format!(
                "The outbound scan refused {SCAN_REFUSAL_NOTICE_AT} messages from the mailbox {user} today as spam or malware.\r\n\
                 The account may be compromised; check it and change its password if needed.\r\n\
                 \r\n\
                 This notice is sent once per mailbox and day.\r\n"
            ),
            now,
        );
        // Null sender: a notice never bounces back into a loop.
        if self
            .services
            .queue
            .publish(None, &[admin.to_owned()], &message)
            .is_err()
        {
            eprintln!("submission scan notice to {admin} could not be queued");
            return;
        }
        self.services.wake.notify_one();
    }

    /// Charge the day counters once the message is durably queued; the mail
    /// is already accepted, so a failed charge is logged, not refused.
    fn charge(&self, recipients: &[String]) {
        let Some(account) = self.account.as_ref() else {
            return;
        };
        if let Err(error) = self.runtime.block_on(
            self.services
                .auth
                .charge_submission(&account.grant, recipients.len()),
        ) {
            eprintln!("submission counter charge failed: {error:?}");
        }
        for (relay, count) in self.relays(recipients) {
            if let Err(error) = self
                .runtime
                .block_on(
                    self.services
                        .auth
                        .charge_relay_recipients(&account.grant, &relay, count),
                )
            {
                eprintln!("relay counter charge failed: {error:?}");
            }
        }
    }
}

impl RecipientSink for SubmitSink {
    fn auth_offered(&self) -> bool {
        true
    }

    fn set_client(&mut self, peer: Option<std::net::IpAddr>, _helo: &str) {
        self.peer = peer;
    }

    fn authenticate(&mut self, login: &str, password: &[u8]) -> AuthResult {
        let throttle = self.services.throttle.clone();
        // Per (client, login), per client, and a higher per-account cap, so a
        // stranger cannot lock the owner out.
        let keys = crate::failure_throttle::LoginKeys::new(self.peer, login);
        let now = crate::failure_throttle::now_ms();
        // Throttled attempts get 454 without touching the password backend.
        if self
            .runtime
            .block_on(throttle.reserve_login_shared(&keys, now))
            .is_err()
        {
            return AuthResult::Unavailable;
        }
        let release = || throttle.release_login(&keys);
        let auth = &self.services.auth;
        let grant = match self
            .runtime
            .block_on(auth.authenticate_mail_client(login, password))
        {
            Ok(Some(grant)) => grant,
            // Size or cost limits: no password verdict, not counted as spraying.
            Err(SmtpAuthError::LimitExceeded) => {
                release();
                return AuthResult::Rejected;
            }
            Ok(None) | Err(SmtpAuthError::InvalidInput | SmtpAuthError::UnsupportedCredential) => {
                throttle.fail_login(&keys);
                return AuthResult::Rejected;
            }
            Err(_) => {
                release();
                return AuthResult::Unavailable;
            }
        };
        let bound = self.bind(Arc::new(grant));
        match bound {
            AuthResult::Accepted => throttle.succeed_login(&keys),
            AuthResult::Unavailable => release(),
            AuthResult::Rejected => {}
        }
        bound
    }

    fn check_mail(&mut self, sender: Option<&str>) -> Option<Failure> {
        let Some(account) = self.account.as_ref() else {
            return Some(Failure::new(530, "5.7.0", "Authentication required"));
        };
        // A disabled account or changed password ends sending at once.
        match self
            .runtime
            .block_on(self.services.auth.revalidate(&account.grant))
        {
            Ok(true) => {}
            Ok(false) => {
                self.account = None;
                return Some(Failure::new(
                    535,
                    "5.7.8",
                    "Credentials are no longer valid",
                ));
            }
            Err(_) => {
                return Some(Failure::temporary(
                    "4.3.0",
                    "Authentication service unavailable",
                ));
            }
        }
        // The null sender (bounces) needs no ownership check.
        let sender = sender?;
        match self.sender_allowed(account, sender) {
            Ok(true) => None,
            Ok(false) => Some(Failure::new(
                553,
                "5.7.1",
                "Sender address rejected: not owned by the authenticated user",
            )),
            Err(()) => Some(Failure::temporary("4.3.0", "Sender lookup unavailable")),
        }
    }

    fn set_sender(&mut self, sender: Option<&str>) {
        self.sender = sender.filter(|s| !s.is_empty()).map(str::to_owned);
    }

    fn check_data(&mut self, recipients: &[String]) -> Option<Failure> {
        self.limit_failure(recipients)
    }

    fn rcpt(&mut self, address: &str) -> RcptResult {
        // MAIL already required a valid account; submission relays anywhere.
        if self.account.is_none() {
            return RcptResult::Rejected(Failure::new(530, "5.7.0", "Authentication required"));
        }
        // Refused here, not as a 451 for the whole message at DATA.
        if !crate::queue_spool::valid_recipient(address) {
            return RcptResult::Rejected(Failure::new(
                553,
                "5.1.3",
                "Bad recipient address syntax",
            ));
        }
        RcptResult::Accepted
    }

    fn deliver(&mut self, _address: &str, _message: &[u8]) -> DeliveryResult {
        DeliveryResult::Failed(Failure::temporary(
            "4.3.0",
            "Per-recipient delivery unsupported",
        ))
    }

    fn accept(&mut self, recipients: &[String], message: &[u8]) -> DeliveryResult {
        self.scan_note = None;
        let result = self.accept_inner(recipients, message);
        crate::message_trace::record(self.services.trace.as_ref(), || {
            let (event, detail) = match &result {
                DeliveryResult::Delivered => ("sent", self.scan_note.clone().unwrap_or_default()),
                DeliveryResult::Failed(failure) => (
                    "rejected",
                    format!("{} {} {}", failure.code, failure.status, failure.text),
                ),
            };
            crate::message_trace::Event::about(
                crate::message_trace::Direction::Outbound,
                event,
                self.sender.as_deref(),
                recipients,
                message,
                &detail,
            )
        });
        result
    }
}

impl SubmitSink {
    fn accept_inner(&mut self, recipients: &[String], message: &[u8]) -> DeliveryResult {
        // A user must not be able to route a colleague's copy into Junk.
        let stripped =
            crate::spam_policy::strip_spam_and_own_auth(message, &self.services.authserv_id);
        let message = stripped.as_ref();
        let Some(account) = self.account.as_ref() else {
            return DeliveryResult::Failed(Failure::new(530, "5.7.0", "Authentication required"));
        };
        // MAIL FROM:<> skips the ownership check, so only automatic mail may use it.
        if self.sender.is_none() && !null_sender_allowed(message) {
            return DeliveryResult::Failed(Failure::new(
                553,
                "5.7.1",
                "Null sender is only allowed with an Auto-Submitted header",
            ));
        }
        let may_sign = match check_from(&account.address, account.any_sender, message, |from| {
            self.services
                .directory
                .may_send_as(from, &account.address)
                .map_err(|_| ())
        }) {
            Ok(may_sign) => may_sign,
            Err(failure) => return DeliveryResult::Failed(failure),
        };
        if let Some(scan) = &self.services.scan {
            let rcpts: Vec<&str> = recipients.iter().map(String::as_str).collect();
            let verdict = self.runtime.block_on(scan.filter.check_outbound(
                message,
                self.sender.as_deref(),
                &rcpts,
                &account.address,
                self.peer,
            ));
            let spam = matches!(&verdict, crate::mx::OutboundVerdict::Refused(f) if f.code == 550);
            // Malware and spam refusals only: rspamd's ratelimit answers 451,
            // which is a busy sender, not a sign of a compromised account.
            let refused =
                matches!(&verdict, crate::mx::OutboundVerdict::Refused(f) if f.code >= 500);
            match scan_outcome(verdict, scan.fail_open) {
                Ok(note) => self.scan_note = note,
                Err(failure) => {
                    if refused {
                        self.scan_refusal_notice();
                    }
                    if let Some(stats) = &self.services.stats {
                        stats.add(crate::stats::Counter::SmtpRejected, 1);
                        if spam {
                            stats.add(crate::stats::Counter::SmtpSpam, 1);
                        }
                    }
                    return DeliveryResult::Failed(failure);
                }
            }
        }
        let mut targets: Vec<String> = Vec::with_capacity(recipients.len());
        for recipient in recipients {
            let recipient = recipient.to_ascii_lowercase();
            if !targets.contains(&recipient) {
                targets.push(recipient);
            }
        }
        let ruled;
        let mut message = message;
        if let Some(rules) = &self.services.rules {
            // Never loaded (database down since start): defer like inbound.
            let Some(active) = rules.for_direction(false) else {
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
                let mut held = prefix.into_bytes();
                held.extend_from_slice(message);
                ruled = held;
                message = &ruled;
            }
            if outcome.quarantine {
                // shortcut: held outbound mail is queued unsigned on release; sign before holding if DKIM matters for held mail.
                return match self
                    .services
                    .quarantine
                    .as_ref()
                    .map(|store| store.hold(self.sender.as_deref(), &targets, message))
                {
                    Some(Ok(_)) => DeliveryResult::Delivered,
                    Some(Err(_)) => DeliveryResult::Failed(Failure::temporary(
                        "4.3.0",
                        "Quarantine unavailable",
                    )),
                    None => DeliveryResult::Failed(Failure::permanent(
                        "5.7.1",
                        "Message held by policy",
                    )),
                };
            }
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        // A broken key goes out unsigned (noted in the message trace) unless
        // DKIM_REQUIRED, which defers instead. A domain without a key is no failure.
        let signed = match self
            .services
            .dkim
            .as_ref()
            .filter(|_| may_sign)
            .map(|dkim| (dkim.is_required(), dkim.sign(message, now)))
        {
            Some((_, Ok(Some(signed)))) => Some(signed),
            Some((required, Err(error))) => {
                eprintln!("DKIM signing failed: {error}");
                if required {
                    return DeliveryResult::Failed(Failure::temporary(
                        "4.7.5",
                        "DKIM signing failed, try again later",
                    ));
                }
                let note = format!("DKIM signing failed ({error}), sent unsigned");
                self.scan_note = Some(match self.scan_note.take() {
                    Some(scan) => format!("{scan}; {note}"),
                    None => note,
                });
                None
            }
            _ => None,
        };
        let message = signed.as_deref().unwrap_or(message);
        if targets.is_empty() {
            return DeliveryResult::Delivered;
        }
        // The final limit check and the charge bracket the publish under the
        // sender's shard lock so distinct users never serialize globally.
        let lock = limit_lock_for(self.account.as_ref().map_or("", |a| a.address.as_str()));
        let published = reserve_and_publish(
            lock,
            || self.limit_failure(&targets),
            || {
                match self.send_at {
                    Some(at) => self.services.queue.publish_scheduled(
                        self.sender.as_deref(),
                        &targets,
                        message,
                        at,
                        self.account.as_ref().map_or("", |a| a.address.as_str()),
                    ),
                    None => self
                        .services
                        .queue
                        .publish(self.sender.as_deref(), &targets, message),
                }
                .map_err(|_| Failure::temporary("4.3.0", "Queue unavailable"))
            },
            || self.charge(&targets),
        );
        if let Err(failure) = published {
            return DeliveryResult::Failed(failure);
        }
        self.services.wake.notify_one();
        if let Some(known) = self.services.known.as_ref()
            && let Ok(mut known) = known.lock()
        {
            let now = crate::util::unix_now();
            for recipient in recipients {
                let _ = known.add(recipient, now);
            }
        }
        self.copy_to_sent(message);
        self.book_resources(&targets, message);
        DeliveryResult::Delivered
    }

    /// Resource mailboxes invited by the queued `message` answer for
    /// themselves; their REPLYs are queued to the organiser. The identity is
    /// this session's grant, never a header. Best effort: the mail is sent.
    fn book_resources(&self, recipients: &[String], message: &[u8]) {
        let (Some(root), Some(account)) = (&self.services.dav_root, &self.account) else {
            return;
        };
        // A scheduled send (also the undo-send hold) books when the queue
        // releases it (`queue_service::LocalRoute`), so cancelling it books nothing.
        if self.send_at.is_some() {
            return;
        }
        let directory = &self.services.directory;
        let bookings = crate::resources::book_submitted(
            root,
            &account.address,
            |a| matches!(directory.may_send_as(a, &account.address), Ok(true)),
            recipients,
            |a| matches!(directory.is_resource(a), Ok(true)),
            message,
            crate::util::unix_now(),
        );
        for booking in &bookings {
            let to = [booking.organizer.clone()];
            if self
                .services
                .queue
                .publish(Some(&booking.resource), &to, &booking.reply)
                .is_err()
            {
                eprintln!(
                    "submission: reply of resource {} not queued",
                    booking.resource
                );
            }
        }
        if !bookings.is_empty() {
            self.services.wake.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::lmtp::{
        AuthResult, Config, DeliveryResult, Failure, RcptResult, RecipientSink, Session,
    };

    /// Protocol-level AUTH behaviour with a fake credential check.
    #[derive(Default)]
    struct Fake {
        authenticated: bool,
        accepted: Vec<Vec<u8>>,
    }
    impl RecipientSink for Fake {
        fn auth_offered(&self) -> bool {
            true
        }
        fn authenticate(&mut self, login: &str, password: &[u8]) -> AuthResult {
            match (login, password) {
                ("user@example.test", b"secret") => {
                    self.authenticated = true;
                    AuthResult::Accepted
                }
                ("down@example.test", _) => AuthResult::Unavailable,
                _ => AuthResult::Rejected,
            }
        }
        fn check_mail(&mut self, sender: Option<&str>) -> Option<Failure> {
            if !self.authenticated {
                return Some(Failure::new(530, "5.7.0", "Authentication required"));
            }
            (sender != Some("user@example.test") && sender.is_some())
                .then(|| Failure::new(553, "5.7.1", "not owned"))
        }
        fn rcpt(&mut self, _address: &str) -> RcptResult {
            RcptResult::Accepted
        }
        fn deliver(&mut self, _address: &str, _message: &[u8]) -> DeliveryResult {
            DeliveryResult::Delivered
        }
        fn accept(&mut self, _recipients: &[String], message: &[u8]) -> DeliveryResult {
            self.accepted.push(message.to_vec());
            DeliveryResult::Delivered
        }
    }

    #[test]
    fn external_recipients_are_counted_per_outbound_relay() {
        let recipients: Vec<String> = [
            "a@local.test",
            "b@partner.example",
            "c@partner.example",
            "d@other.example",
            "no-domain",
        ]
        .map(String::from)
        .to_vec();
        let groups = super::relay_groups(
            &recipients,
            |domain| domain == "local.test",
            |domain| (domain == "partner.example").then(|| "smarthost.example".to_owned()),
        );
        assert_eq!(
            groups,
            [
                ("direct".to_owned(), 1),
                ("smarthost.example".to_owned(), 2)
            ]
        );
    }

    fn session() -> Session<Fake> {
        Session::new(Config::smtp("mx.test", true), Fake::default()).unwrap()
    }

    fn text(bytes: Vec<u8>) -> String {
        String::from_utf8(bytes).unwrap()
    }

    fn b64(value: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(value)
    }

    #[test]
    fn auth_is_only_offered_over_tls_and_gates_mail() {
        let mut s = session();
        assert!(!text(s.feed(b"EHLO c\r\n")).contains("AUTH"));
        assert!(
            text(s.feed(b"AUTH PLAIN AHVzZXJAZXhhbXBsZS50ZXN0AHNlY3JldA==\r\n"))
                .starts_with("538 ")
        );
        assert!(text(s.feed(b"MAIL FROM:<user@example.test>\r\n")).starts_with("530 "));
        s.feed(b"STARTTLS\r\n");
        s.tls_started();
        assert!(text(s.feed(b"EHLO c\r\n")).contains("250-AUTH PLAIN LOGIN\r\n"));
        let plain = format!("AUTH PLAIN {}\r\n", b64(b"\0user@example.test\0secret"));
        assert_eq!(
            text(s.feed(plain.as_bytes())),
            "235 2.7.0 Authentication successful\r\n"
        );
        assert!(!text(s.feed(b"EHLO c\r\n")).contains("AUTH"));
        assert!(text(s.feed(b"AUTH PLAIN x\r\n")).starts_with("503 "));
        assert!(text(s.feed(b"MAIL FROM:<other@example.test>\r\n")).starts_with("553 5.7.1"));
        assert!(text(s.feed(b"MAIL FROM:<user@example.test>\r\n")).starts_with("250 "));
        assert!(text(s.feed(b"RCPT TO:<x@remote.example>\r\n")).starts_with("250 "));
        s.feed(b"DATA\r\n");
        assert!(text(s.feed(b"hi\r\n.\r\n")).starts_with("250 "));
        let message = String::from_utf8(s.sink().accepted[0].clone()).unwrap();
        assert!(message.contains("with ESMTPSA;"), "{message}");
    }

    #[test]
    fn authenticated_client_is_left_out_of_received_when_hidden() {
        let mut config = Config::smtp("mx.test", true);
        config.hide_authenticated_client = true;
        let mut s = Session::new(config, Fake::default()).unwrap();
        s.tls_started();
        s.feed(b"EHLO home-pc.lan\r\n");
        let plain = format!("AUTH PLAIN {}\r\n", b64(b"\0user@example.test\0secret"));
        assert!(text(s.feed(plain.as_bytes())).starts_with("235 "));
        s.feed(b"MAIL FROM:<user@example.test>\r\n");
        s.feed(b"RCPT TO:<x@remote.example>\r\n");
        s.feed(b"DATA\r\n");
        assert!(text(s.feed(b"hi\r\n.\r\n")).starts_with("250 "));
        let message = String::from_utf8(s.sink().accepted[0].clone()).unwrap();
        assert!(
            message.starts_with("Received: by mx.test (rmail) with ESMTPSA;\r\n\t"),
            "{message}"
        );
        assert!(!message.contains("home-pc.lan"), "{message}");
    }

    #[test]
    fn login_mechanism_cancel_and_failure_limit() {
        let mut s = session();
        s.tls_started();
        s.feed(b"EHLO c\r\n");
        assert_eq!(text(s.feed(b"AUTH LOGIN\r\n")), "334 VXNlcm5hbWU6\r\n");
        assert_eq!(
            text(s.feed(b"*\r\n")),
            "501 5.0.0 Authentication cancelled\r\n"
        );
        assert_eq!(text(s.feed(b"AUTH LOGIN\r\n")), "334 VXNlcm5hbWU6\r\n");
        let user = format!("{}\r\n", b64(b"down@example.test"));
        assert_eq!(text(s.feed(user.as_bytes())), "334 UGFzc3dvcmQ6\r\n");
        let password = format!("{}\r\n", b64(b"x"));
        assert!(text(s.feed(password.as_bytes())).starts_with("454 4.7.0"));
        for attempt in 1..=3 {
            let bad = format!("AUTH PLAIN {}\r\n", b64(b"\0user@example.test\0wrong"));
            let reply = text(s.feed(bad.as_bytes()));
            assert!(reply.starts_with("535 5.7.8"), "{reply}");
            assert_eq!(reply.contains("421 "), attempt == 3);
        }
        assert!(s.is_closed());
        // A foreign authorization identity is refused even with a good password.
        let mut s = session();
        s.tls_started();
        s.feed(b"EHLO c\r\n");
        let other = format!(
            "AUTH PLAIN {}\r\n",
            b64(b"admin\0user@example.test\0secret")
        );
        assert!(text(s.feed(other.as_bytes())).starts_with("535 "));
    }

    #[test]
    fn strict_from_needs_one_owned_from_and_dkim_only_for_owned_domains() {
        use super::check_from;
        let alias = |from: &str| Ok(from == "sales@example.test");
        let status = |result: Result<bool, Failure>| result.unwrap_err().text;
        // Own address and a send-as alias are signed.
        assert_eq!(
            check_from(
                "alice@example.test",
                false,
                b"From: Alice <Alice@Example.TEST>\r\n\r\nx",
                alias
            ),
            Ok(true)
        );
        assert_eq!(
            check_from(
                "alice@example.test",
                false,
                b"From: sales@example.test\r\n\r\nx",
                alias
            ),
            Ok(true)
        );
        // Strict From always applies, policy row or not.
        assert_eq!(
            status(check_from(
                "alice@example.test",
                false,
                b"From: ceo@bank.example\r\n\r\nx",
                alias
            )),
            "From header not owned by the authenticated user"
        );
        assert_eq!(
            status(check_from(
                "alice@example.test",
                true,
                b"Subject: s\r\n\r\nx",
                alias
            )),
            "Missing From header"
        );
        assert_eq!(
            status(check_from(
                "alice@example.test",
                true,
                b"From: Alice alice@example.test\r\n\r\nx",
                alias
            )),
            "Invalid From header"
        );
        assert_eq!(
            status(check_from(
                "alice@example.test",
                true,
                b"From: alice@example.test\r\nFrom: ceo@bank.example\r\n\r\nx",
                alias
            )),
            "Multiple From headers"
        );
        // One From field naming several mailboxes (or a group) is refused:
        // a client may show the first while only the last is checked.
        for from in [
            &b"From: ceo@victim.example, Alice <alice@example.test>\r\n\r\nx"[..],
            b"From: ceo@victim.example,alice@example.test\r\n\r\nx",
            b"From: undisclosed:;\r\n\r\nx",
            b"From: team: alice@example.test;\r\n\r\nx",
            b"From: \"unterminated <alice@example.test>\r\n\r\nx",
        ] {
            assert_eq!(
                status(check_from("alice@example.test", false, from, alias)),
                "Multiple From addresses"
            );
        }
        // A comma inside a quoted display name or a comment is one mailbox.
        assert_eq!(
            check_from(
                "alice@example.test",
                false,
                b"From: \"Doe, Alice\" <alice@example.test>\r\n\r\nx",
                alias
            ),
            Ok(true)
        );
        assert_eq!(
            check_from(
                "alice@example.test",
                false,
                b"From: alice@example.test (Doe, Alice)\r\n\r\nx",
                alias
            ),
            Ok(true)
        );
        // An angle-addr inside a display name or comment is text, not the
        // mailbox: the real addr-spec is foreign, so these are refused.
        for from in [
            &b"From: ceo@bank.example (Alice <alice@example.test>)\r\n\r\nx"[..],
            b"From: \"Alice <alice@example.test>\" <ceo@bank.example>\r\n\r\nx",
            b"From: ceo@bank.example (\"<alice@example.test>\")\r\n\r\nx",
        ] {
            assert_eq!(
                status(check_from("alice@example.test", false, from, alias)),
                "From header not owned by the authenticated user"
            );
        }
        assert_eq!(
            check_from(
                "alice@example.test",
                false,
                b"From: alice@example.test (CEO <ceo@bank.example>)\r\n\r\nx",
                alias
            ),
            Ok(true)
        );
        // Strict-from disabled: any From is accepted, but only the account's
        // own domain gets our signature; a foreign domain goes out unsigned.
        assert_eq!(
            check_from(
                "alice@example.test",
                true,
                b"From: ceo@bank.example\r\n\r\nx",
                alias
            ),
            Ok(false)
        );
        assert_eq!(
            check_from(
                "alice@example.test",
                true,
                b"From: team@example.test\r\n\r\nx",
                alias
            ),
            Ok(true)
        );
        assert_eq!(
            check_from(
                "alice@example.test",
                false,
                b"From: x@y.example\r\n\r\nx",
                |_| Err(())
            ),
            Err(Failure::temporary("4.3.0", "Sender lookup unavailable"))
        );
    }

    #[test]
    fn api_messages_with_bare_cr_or_lf_are_refused() {
        use super::line_ending_failure;
        assert_eq!(line_ending_failure(b"Subject: x\r\n\r\nbody\r\n"), None);
        for bad in [
            &b"Subject: x\r\n\r\na\r.\r\nMAIL FROM:<x@y>\r\n"[..],
            b"Subject: x\n\nbody\n",
            b"Subject: x\r\n\r\nbody\r",
            b"\nSubject: x\r\n\r\n",
        ] {
            let failure = line_ending_failure(bad).unwrap();
            assert_eq!((failure.code, failure.status.as_str()), (550, "5.6.0"));
        }
    }

    #[test]
    fn null_sender_needs_an_auto_submitted_header() {
        use super::null_sender_allowed;
        assert!(null_sender_allowed(
            b"Auto-Submitted: auto-replied\r\n\r\nx"
        ));
        assert!(null_sender_allowed(
            b"auto-submitted: auto-generated (notice)\r\n\r\nx"
        ));
        assert!(!null_sender_allowed(b"Auto-Submitted: no\r\n\r\nx"));
        assert!(!null_sender_allowed(
            b"Auto-Submitted: No (comment)\r\n\r\nx"
        ));
        assert!(!null_sender_allowed(
            b"Subject: x\r\n\r\nAuto-Submitted: auto-replied\r\n"
        ));
    }

    #[test]
    fn webmail_and_activesync_get_the_smtp_session_limits() {
        let limits = crate::lmtp::Limits::default();
        assert_eq!(
            super::size_failure(limits.max_recipients, limits.max_message_bytes),
            None
        );
        assert_eq!(
            super::size_failure(limits.max_recipients + 1, 10).map(|f| f.status),
            Some("5.5.3".to_owned())
        );
        assert_eq!(
            super::size_failure(1, limits.max_message_bytes + 1).map(|f| f.code),
            Some(552)
        );
    }

    #[test]
    fn parallel_submissions_cannot_overrun_the_day_limit() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let lock = std::sync::Mutex::new(());
        let charged = AtomicUsize::new(0);
        let published = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..16 {
                scope.spawn(|| {
                    let _ = super::reserve_and_publish(
                        &lock,
                        || {
                            (charged.load(Ordering::SeqCst) >= 3)
                                .then(|| Failure::new(554, "5.7.1", "limit"))
                        },
                        || {
                            // Widen the race window between check and charge.
                            std::thread::sleep(std::time::Duration::from_millis(5));
                            published.fetch_add(1, Ordering::SeqCst);
                            Ok(())
                        },
                        || {
                            charged.fetch_add(1, Ordering::SeqCst);
                        },
                    );
                });
            }
        });
        assert_eq!(published.load(Ordering::SeqCst), 3);
        assert_eq!(charged.load(Ordering::SeqCst), 3);
        // A failed publish charges nothing.
        let failed = super::reserve_and_publish(
            &lock,
            || None,
            || Err(Failure::temporary("4.3.0", "Queue unavailable")),
            || panic!("charged without a queued message"),
        );
        assert!(failed.is_err());
    }

    #[test]
    fn outbound_scan_verdicts_follow_the_fail_policy() {
        use super::scan_outcome;
        use crate::mx::OutboundVerdict as V;
        assert_eq!(scan_outcome(V::Clean, false), Ok(None));
        assert_eq!(
            scan_outcome(V::Flagged("rspamd add header".into()), false),
            Ok(Some("rspamd add header".into()))
        );
        let virus = Failure::new(554, "5.7.1", "Message rejected: virus found");
        assert_eq!(scan_outcome(V::Refused(virus.clone()), true), Err(virus));
        let spam = Failure::new(550, "5.7.1", "Message rejected as spam");
        assert_eq!(scan_outcome(V::Refused(spam.clone()), false), Err(spam));
        let deferred = scan_outcome(V::Unavailable("spam filter unavailable"), false).unwrap_err();
        assert_eq!((deferred.code, deferred.status.as_str()), (451, "4.3.0"));
        assert_eq!(
            scan_outcome(V::Unavailable("spam filter unavailable"), true),
            Ok(Some(
                "outbound scan skipped: spam filter unavailable".into()
            ))
        );
    }

    #[test]
    fn outbound_scan_configuration() {
        use super::OutboundScan;
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |key: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| (*v).to_owned())
            }
        };
        // No scanner configured: nothing to scan with.
        assert!(OutboundScan::from_lookup(env(&[])).unwrap().is_none());
        let scan = OutboundScan::from_lookup(env(&[("RSPAMD_HOST", "127.0.0.1")]))
            .unwrap()
            .expect("on by default with a scanner");
        assert!(!scan.fail_open);
        assert!(
            OutboundScan::from_lookup(env(&[
                ("CLAMAV_HOST", "127.0.0.1"),
                ("OUTBOUND_SCAN_FAIL", "accept")
            ]))
            .unwrap()
            .unwrap()
            .fail_open
        );
        assert!(
            OutboundScan::from_lookup(env(&[
                ("RSPAMD_HOST", "127.0.0.1"),
                ("OUTBOUND_SCAN", "off")
            ]))
            .unwrap()
            .is_none()
        );
        assert!(OutboundScan::from_lookup(env(&[("OUTBOUND_SCAN", "maybe")])).is_err());
        assert!(OutboundScan::from_lookup(env(&[("OUTBOUND_SCAN_FAIL", "drop")])).is_err());
    }

    #[test]
    fn limit_notice_settings_and_text() {
        use super::LimitNotices;
        let lookup = |pairs: Vec<(&'static str, &'static str)>| {
            move |key: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| (*v).to_owned())
            }
        };
        let admin = |pairs| LimitNotices::from_lookup(lookup(pairs), "mx.test").map(|n| n.admin);
        assert_eq!(admin(vec![]), Ok(None));
        assert_eq!(
            admin(vec![("OUTBOUND_POSTMASTER", "pm@example.test")]),
            Ok(Some("pm@example.test".into()))
        );
        assert_eq!(
            admin(vec![
                ("OUTBOUND_POSTMASTER", "pm@example.test"),
                ("LIMIT_NOTICE_ADMIN", "boss@example.org")
            ]),
            Ok(Some("boss@example.org".into()))
        );
        assert_eq!(
            admin(vec![
                ("OUTBOUND_POSTMASTER", "pm@example.test"),
                ("LIMIT_NOTICE_ADMIN", "off")
            ]),
            Ok(None)
        );
        assert!(admin(vec![("LIMIT_NOTICE_ADMIN", "a@b, c@d")]).is_err());

        let text = String::from_utf8(super::limit_notice_message(
            "mx.test",
            "alice@example.test",
            "alice@example.test",
            "its daily sending limit",
            "2026-11-18 00:00 Europe/Vienna",
            0,
        ))
        .unwrap();
        assert!(
            text.starts_with(
                "From: Mail system <postmaster@mx.test>\r\nTo: <alice@example.test>\r\n"
            )
        );
        assert!(text.contains("\r\nAuto-Submitted: auto-generated\r\n"));
        assert!(text.contains("reached its daily sending limit."));
        assert!(text.contains("resets at 2026-11-18 00:00 Europe/Vienna."));
    }

    #[test]
    fn scan_refusals_notify_once_per_mailbox_and_day() {
        let counts = std::sync::Mutex::new(std::collections::BTreeMap::new());
        let fired = |user: &str, day| super::count_scan_refusal(&counts, user, day);
        let first: Vec<bool> = (0..7).map(|_| fired("Al@ex.test", 1)).collect();
        assert_eq!(first, [false, false, false, false, true, false, false]);
        assert!(!fired("bo@ex.test", 1));
        // A new day starts the count again and drops yesterday's entries.
        assert!(!(0..4).any(|_| fired("al@ex.test", 2)));
        assert!(fired("al@ex.test", 2));
        assert_eq!(counts.lock().unwrap().len(), 1);
    }

    #[test]
    fn limit_notices_follow_the_rule_flags() {
        use crate::smtp_auth::NoticeFlags;
        let all = NoticeFlags {
            user: true,
            admin: true,
            domain_admin: true,
        };
        let targets =
            |flags, kind, user| super::notice_targets(flags, kind, user, Some("boss@x.org"));
        assert_eq!(
            targets(all, "box", "al@ex.test"),
            [
                ("al@ex.test".to_owned(), "user|box|al@ex.test".to_owned()),
                ("boss@x.org".to_owned(), "admin|box|ex.test".to_owned()),
                (
                    "postmaster@ex.test".to_owned(),
                    "domain-admin|box|ex.test".to_owned()
                ),
            ]
        );
        // The admin copy is claimed per domain and limit, not per mailbox.
        assert_eq!(targets(all, "box", "bo@ex.test")[1].1, "admin|box|ex.test");
        assert_eq!(
            targets(all, "relay|smtp.relay", "al@ex.test")[1].1,
            "admin|relay|smtp.relay|*"
        );
        assert!(targets(NoticeFlags::default(), "box", "al@ex.test").is_empty());
        // A block without a rule: the admin only.
        assert_eq!(
            targets(NoticeFlags::ADMIN, "box", "al@ex.test"),
            [("boss@x.org".to_owned(), "admin|box|ex.test".to_owned())]
        );
        assert!(super::notice_targets(NoticeFlags::ADMIN, "box", "al@ex.test", None).is_empty());
    }
}
