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
        let mut sink = SubmitSink {
            services: self.clone(),
            runtime,
            account: None,
            sender: None,
            peer: None,
            // Webmail and ActiveSync file their own Sent copy.
            caller_files_sent: true,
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
        match sink.accept(recipients, message) {
            DeliveryResult::Delivered => Ok(()),
            DeliveryResult::Failed(failure) => Err(failure),
        }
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
        }
    }
}

struct Account {
    grant: Arc<SmtpAuthGrant>,
    address: String,
    any_sender: bool,
    /// The imported sender policy is enabled: the `From:` header must also
    /// belong to the account (Legacy strict-from).
    check_header: bool,
}

pub struct SubmitSink {
    services: SubmitServices,
    runtime: tokio::runtime::Handle,
    account: Option<Account>,
    sender: Option<String>,
    peer: Option<std::net::IpAddr>,
    caller_files_sent: bool,
}

impl SubmitSink {
    /// Best effort (as in the legacy server): a failed Sent copy never fails the send.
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
        let Some((user, domain)) = account.address.split_once('@') else {
            return;
        };
        let home = crate::user_mailbox::user_maildir_path(
            root,
            &crate::imap::AuthenticatedUser {
                username: user.to_owned(),
                domain: Some(domain.to_owned()),
            },
        );
        let filed = home.map(|home| crate::webmail::file_copy(&home, "Sent", message, &['S']));
        if !matches!(filed, Ok(Ok(()))) {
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
                let any_sender = context.strict_from_disabled() == Some(true);
                self.account = Some(Account {
                    address: context.address().to_owned(),
                    check_header: !any_sender
                        && policy.settings().is_some_and(|settings| settings.enabled()),
                    any_sender,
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
        let login_key = format!("login:{}", login.to_ascii_lowercase());
        let ip_key = self.peer.map(|ip| format!("ip:{ip}"));
        let now = crate::failure_throttle::now_ms();
        // Throttled attempts get 454 without touching the password backend.
        if throttle.reserve(&login_key, now).is_err() {
            return AuthResult::Unavailable;
        }
        if let Some(ip_key) = &ip_key
            && throttle.reserve(ip_key, now).is_err()
        {
            throttle.release(&login_key);
            return AuthResult::Unavailable;
        }
        let release = || {
            throttle.release(&login_key);
            if let Some(ip_key) = &ip_key {
                throttle.release(ip_key);
            }
        };
        let auth = &self.services.auth;
        let grant = match self
            .runtime
            .block_on(auth.authenticate_grant(login, password))
        {
            Ok(Some(grant)) => grant,
            Ok(None)
            | Err(
                SmtpAuthError::InvalidInput
                | SmtpAuthError::LimitExceeded
                | SmtpAuthError::UnsupportedCredential,
            ) => {
                return AuthResult::Rejected;
            }
            Err(_) => {
                release();
                return AuthResult::Unavailable;
            }
        };
        // Success clears the account counter; the IP keeps earlier failures.
        throttle.clear(&login_key);
        if let Some(ip_key) = &ip_key {
            throttle.release(ip_key);
        }
        self.bind(Arc::new(grant))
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
        use crate::smtp_auth::SubmissionLimitDecision as Decision;
        let account = self.account.as_ref()?;
        let verdict = self.runtime.block_on(
            self.services
                .auth
                .submission_limit(&account.grant, recipients.len()),
        );
        // the legacy server's wording for the box/domain day limits.
        match verdict {
            Ok(None | Some(Decision::Allowed)) => None,
            Ok(Some(Decision::DeniedBox)) => Some(Failure::new(
                554,
                "5.7.1",
                "Please contact your system administrator. This email account sent too many emails.",
            )),
            Ok(Some(Decision::DeniedDomain)) => Some(Failure::new(
                554,
                "5.7.1",
                "Please contact your system administrator. This domain sent too many emails.",
            )),
            Err(_) => Some(Failure::new(
                451,
                "4.3.2",
                "Sending limits service unavailable",
            )),
        }
    }

    fn rcpt(&mut self, _address: &str) -> RcptResult {
        // MAIL already required a valid account; submission relays anywhere.
        if self.account.is_none() {
            return RcptResult::Rejected(Failure::new(530, "5.7.0", "Authentication required"));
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
        let result = self.accept_inner(recipients, message);
        crate::message_trace::record(self.services.trace.as_ref(), || {
            let (event, detail) = match &result {
                DeliveryResult::Delivered => ("sent", String::new()),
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
        let stripped = crate::spam_policy::strip_spam_headers(message);
        let message = stripped.as_slice();
        if let Some(account) = self.account.as_ref().filter(|account| account.check_header) {
            // Only one From may exist: clients may show the first while the
            // check below and DKIM look at the last.
            if crate::dkim::from_count(message) > 1 {
                return DeliveryResult::Failed(Failure::new(550, "5.7.1", "Multiple From headers"));
            }
            let Some(from) = crate::dkim::from_address(message) else {
                return DeliveryResult::Failed(Failure::new(550, "5.7.1", "Missing From header"));
            };
            match self.sender_allowed(account, &from) {
                Ok(true) => {}
                Ok(false) => {
                    return DeliveryResult::Failed(Failure::new(
                        550,
                        "5.7.1",
                        "From header not owned by the authenticated user",
                    ));
                }
                Err(()) => {
                    return DeliveryResult::Failed(Failure::temporary(
                        "4.3.0",
                        "Sender lookup unavailable",
                    ));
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
            let outcome = crate::mail_rules::evaluate(
                &rules.for_direction(false),
                &crate::mail_rules::MessageFacts {
                    sender: self.sender.as_deref(),
                    recipients,
                    message,
                },
            );
            if let Some(failure) = outcome.reject {
                return DeliveryResult::Failed(failure);
            }
            targets = outcome.recipients(&targets);
            let mut prefix = outcome.headers.clone();
            if outcome.junk {
                prefix.insert_str(0, &format!("{}: junk\r\n", crate::spam_policy::JUNK_HEADER));
            }
            let mut held = prefix.into_bytes();
            held.extend_from_slice(message);
            ruled = held;
            message = &ruled;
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
        // A broken key must not stop mail: it goes out unsigned and is logged.
        let signed = match self
            .services
            .dkim
            .as_ref()
            .map(|dkim| dkim.sign(message, now))
        {
            Some(Ok(Some(signed))) => Some(signed),
            Some(Err(error)) => {
                eprintln!("DKIM signing skipped: {error}");
                None
            }
            _ => None,
        };
        let message = signed.as_deref().unwrap_or(message);
        if self
            .services
            .queue
            .publish(self.sender.as_deref(), &targets, message)
            .is_err()
        {
            return DeliveryResult::Failed(Failure::temporary("4.3.0", "Queue unavailable"));
        }
        self.services.wake.notify_one();
        self.copy_to_sent(message);
        // Charge only after the durable publish; the mail is already accepted,
        // so a failed charge is logged instead of refusing it.
        if let Some(account) = self.account.as_ref()
            && let Err(error) = self.runtime.block_on(
                self.services
                    .auth
                    .charge_submission(&account.grant, recipients.len()),
            )
        {
            eprintln!("submission counter charge failed: {error:?}");
        }
        DeliveryResult::Delivered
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
}
