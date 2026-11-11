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
}

impl SubmitServices {
    /// Must be called inside the Tokio runtime that serves the sessions.
    pub fn sink_factory(self) -> impl Fn() -> SubmitSink + Send + Sync + 'static {
        let runtime = tokio::runtime::Handle::current();
        move || SubmitSink {
            services: self.clone(),
            runtime: runtime.clone(),
            account: None,
            sender: None,
        }
    }
}

struct Account {
    grant: SmtpAuthGrant,
    address: String,
    any_sender: bool,
}

pub struct SubmitSink {
    services: SubmitServices,
    runtime: tokio::runtime::Handle,
    account: Option<Account>,
    sender: Option<String>,
}

impl SubmitSink {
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

    fn authenticate(&mut self, login: &str, password: &[u8]) -> AuthResult {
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
            Err(_) => return AuthResult::Unavailable,
        };
        match self.runtime.block_on(auth.read_sender_context(&grant)) {
            Ok(Some(context)) if context.disabled() != Some(true) => {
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
        let mut targets: Vec<String> = Vec::with_capacity(recipients.len());
        for recipient in recipients {
            let recipient = recipient.to_ascii_lowercase();
            if !targets.contains(&recipient) {
                targets.push(recipient);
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
