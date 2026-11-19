//! Bounded POP3 (RFC 1939) session and response foundation.
//!
//! This module owns protocol state, command parsing and response encoding only.
//! It does not open a socket, perform TLS, read PostgreSQL or persist a
//! maildrop. A listener supplies complete lines and writes the returned bytes.
//!
//! Supported commands: `CAPA`, `USER`, `PASS`, `STAT`, `LIST`, `UIDL`, `RETR`,
//! `TOP`, `DELE`, `RSET`, `NOOP` and `QUIT`. `APOP` is deliberately not
//! supported: a correct implementation needs a server secret and an APOP
//! timestamp in the greeting, neither of which exists in this foundation.
//! `APOP` returns `-ERR`, and [`CAPA`] never advertises it.
//!
//! Stores hand back canonical CRLF messages. `RETR` and `TOP` re-terminate
//! every line with CRLF and dot-stuff leading dots; bare CR or LF in stored
//! message data is a contract violation and produces `-ERR`, not ambiguous
//! framing.
//!
//! [`CAPA`]: https://www.rfc-editor.org/rfc/rfc2449

use std::collections::BTreeSet;
use std::fmt;
use zeroize::Zeroizing;

/// Greeting for the authorization state. It has no APOP timestamp because
/// `APOP` is not implemented.
pub const GREETING: &[u8] = b"+OK rmail POP3 server ready\r\n";

const CRLF: &[u8] = b"\r\n";
const MAX_UID_BYTES: usize = 70;
const MAX_COMMAND_LINE_CEILING: usize = 4 * 1024;
const MAX_USERNAME_CEILING: usize = 1024;
const MAX_PASSWORD_CEILING: usize = 8 * 1024;
const MAX_COUNT_CEILING: usize = 1_000_000;
const MAX_MESSAGE_BYTES_CEILING: usize = 64 * 1024 * 1024;
const MAX_RESPONSE_BYTES_CEILING: usize = 128 * 1024 * 1024;
/// Fixed replies (greeting, QUIT, login, CAPA, metadata lines) fit in 128
/// bytes even at the largest configured counts. Data-bearing replies are
/// still bounded by the operator's larger value.
const MIN_RESPONSE_BYTES: usize = 128;

/// Effective session limits.
///
/// `max_command_line_bytes` excludes the terminating CRLF. All other byte
/// limits are inclusive ceilings. Values are validated when the session is
/// created; hard ceilings prevent an operator or caller from configuring an
/// effectively unbounded allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pop3Limits {
    pub max_command_line_bytes: usize,
    pub max_username_bytes: usize,
    pub max_password_bytes: usize,
    pub max_messages: usize,
    pub max_message_bytes: usize,
    pub max_message_lines: usize,
    /// Largest accepted `TOP` body-line argument. `TOP n 0` remains valid.
    pub max_top_lines: usize,
    pub max_response_bytes: usize,
}

impl Default for Pop3Limits {
    fn default() -> Self {
        Self {
            // Room for `PASS`/`AUTH PLAIN` with a 1024-byte password.
            max_command_line_bytes: 2048,
            max_username_bytes: 255,
            max_password_bytes: 1024,
            // Match delivery/IMAP: a listed message must also be retrievable.
            max_messages: 100_000,
            max_message_bytes: 64 * 1024 * 1024,
            max_message_lines: 1_000_000,
            max_top_lines: 10_000,
            max_response_bytes: 65 * 1024 * 1024,
        }
    }
}

impl Pop3Limits {
    /// Reject zero, inverted or absurd limits before a session exists.
    pub fn validate(&self) -> Result<(), Pop3LimitsError> {
        if !(1..=MAX_COMMAND_LINE_CEILING).contains(&self.max_command_line_bytes) {
            return Err(Pop3LimitsError::CommandLine);
        }
        if !(1..=MAX_USERNAME_CEILING).contains(&self.max_username_bytes) {
            return Err(Pop3LimitsError::Username);
        }
        if !(1..=MAX_PASSWORD_CEILING).contains(&self.max_password_bytes) {
            return Err(Pop3LimitsError::Password);
        }
        if !(1..=MAX_COUNT_CEILING).contains(&self.max_messages) {
            return Err(Pop3LimitsError::Messages);
        }
        if !(1..=MAX_MESSAGE_BYTES_CEILING).contains(&self.max_message_bytes) {
            return Err(Pop3LimitsError::MessageBytes);
        }
        if !(1..=MAX_COUNT_CEILING).contains(&self.max_message_lines) {
            return Err(Pop3LimitsError::MessageLines);
        }
        if self.max_top_lines > MAX_COUNT_CEILING {
            return Err(Pop3LimitsError::TopLines);
        }
        if !(MIN_RESPONSE_BYTES..=MAX_RESPONSE_BYTES_CEILING).contains(&self.max_response_bytes) {
            return Err(Pop3LimitsError::ResponseBytes);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pop3LimitsError {
    CommandLine,
    Username,
    Password,
    Messages,
    MessageBytes,
    MessageLines,
    TopLines,
    ResponseBytes,
}

impl fmt::Display for Pop3LimitsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "POP3 limits: {self:?}")
    }
}

impl std::error::Error for Pop3LimitsError {}

/// Maildrop metadata returned by a store. `uid` must stay stable for the
/// lifetime of that message and be unique within the authenticated maildrop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredMessage {
    pub uid: String,
    /// Canonical CRLF octet count used by STAT and LIST.
    pub octets: u64,
}

impl StoredMessage {
    pub fn new(uid: impl Into<String>, octets: u64) -> Self {
        Self {
            uid: uid.into(),
            octets,
        }
    }
}

/// Backend used by a session. Implementations must honor every `max_bytes`
/// parameter and must not return more than `limit` maildrop entries.
///
/// Message bytes are canonical CRLF text, including the final CRLF, and
/// `StoredMessage::octets` must equal the byte length returned by
/// `read_message`. `commit_deletions` is called for every successful `QUIT`
/// in the transaction state, including with an empty slice, so a database
/// implementation can commit atomically and release its maildrop view. It must
/// be idempotent: a retry after an error must not delete a message twice.
pub trait MessageStore {
    type Error: fmt::Display;

    /// Bind per-user storage after a successful asynchronous login. The default
    /// keeps the pre-authentication store (deterministic test doubles).
    fn activate(&mut self, _user: &crate::imap::AuthenticatedUser) -> Result<(), Self::Error> {
        Ok(())
    }

    /// Bind a per-login `identity_userdb.home` override before [`activate`].
    fn set_home_override(
        &mut self,
        _user: &crate::imap::AuthenticatedUser,
        _home: Option<&std::path::Path>,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    /// Verify the raw `PASS` octets against the UTF-8 username.
    fn authenticate(&self, username: &str, password: &[u8]) -> Result<bool, Self::Error>;

    /// Return every message in ascending message-number order. If the
    /// maildrop contains more than `limit` entries, return an error rather
    /// than silently truncating it.
    fn list_messages(
        &mut self,
        username: &str,
        limit: usize,
    ) -> Result<Vec<StoredMessage>, Self::Error>;

    /// Return the full canonical message. `None` means the message vanished.
    fn read_message(
        &self,
        username: &str,
        uid: &str,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, Self::Error>;

    /// Return the headers, the header/body separator and at most `body_lines`
    /// body lines, all CRLF-terminated. `None` means the message vanished.
    fn read_top(
        &self,
        username: &str,
        uid: &str,
        body_lines: usize,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, Self::Error>;

    /// Commit the marked UIDs and release the maildrop view.
    fn commit_deletions(&mut self, username: &str, uids: &[String]) -> Result<(), Self::Error>;
}

/// One encoded server reply. Multiline replies include their terminating
/// `.\r\n`; the caller writes the bytes unchanged. No `Debug` or `Display`
/// implementation is provided because a reply can contain message bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct Reply {
    bytes: Vec<u8>,
    closes: bool,
}

impl Reply {
    fn new(bytes: Vec<u8>, closes: bool) -> Self {
        Self { bytes, closes }
    }

    fn closing(mut self) -> Self {
        self.closes = true;
        self
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// True for a successful `QUIT` and after too many failed logins.
    pub fn closes(&self) -> bool {
        self.closes
    }

    pub fn is_ok(&self) -> bool {
        self.bytes.starts_with(b"+OK")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionState {
    Authorization,
    Transaction,
    Update,
    Closed,
}

struct MaildropMessage {
    uid: String,
    octets: u64,
    deleted: bool,
}

/// POP3 state machine for one connection.
///
/// The store is borrowed for the session lifetime. Command lines passed to
/// [`Pop3Session::handle_command`] exclude CRLF; [`Pop3Session::handle_wire_line`]
/// additionally enforces exactly one terminating CRLF.
pub struct Pop3Session<'a, S: MessageStore> {
    store: &'a mut S,
    limits: Pop3Limits,
    state: SessionState,
    username: Option<String>,
    maildrop: Vec<MaildropMessage>,
    secure: bool,
    require_tls: bool,
    starttls_available: bool,
    starttls_pending: bool,
    defer_auth: bool,
    deferred_login: Option<DeferredPop3Login>,
    stats: Option<std::sync::Arc<crate::dovecot_stats::DovecotStats>>,
    auth_failures: u32,
}

/// Failed logins after which the connection is closed (IMAP allows 10).
const MAX_AUTH_FAILURES: u32 = 3;

/// One POP3 login waiting for an asynchronous passdb decision.
pub struct DeferredPop3Login {
    username: String,
    password: zeroize::Zeroizing<Vec<u8>>,
}

impl DeferredPop3Login {
    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn password(&self) -> &[u8] {
        &self.password
    }
}

impl std::fmt::Debug for DeferredPop3Login {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DeferredPop3Login")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Result supplied by the listener after an asynchronous passdb lookup.
pub enum DeferredPop3Result {
    Approved(crate::imap::AuthenticatedUser),
    Rejected,
    Unavailable,
    /// Valid login, but the user has too many connections from this IP.
    TooManyConnections,
}

impl<'a, S: MessageStore> Pop3Session<'a, S> {
    pub fn new(store: &'a mut S, limits: Pop3Limits) -> Result<Self, Pop3LimitsError> {
        limits.validate()?;
        Ok(Self {
            store,
            limits,
            state: SessionState::Authorization,
            username: None,
            maildrop: Vec::new(),
            secure: false,
            require_tls: false,
            starttls_available: false,
            starttls_pending: false,
            defer_auth: false,
            deferred_login: None,
            stats: None,
            auth_failures: 0,
        })
    }

    /// Attach the shared service statistics.
    pub fn with_stats(mut self, stats: std::sync::Arc<crate::dovecot_stats::DovecotStats>) -> Self {
        self.stats = Some(stats);
        self
    }

    fn record_login(&self, outcome: crate::dovecot_stats::AuthOutcome) {
        if let Some(stats) = &self.stats {
            stats.record_login(crate::dovecot_stats::Service::Pop3, outcome);
        }
    }

    /// Let the listener authenticate asynchronously. `PASS` stops after syntax
    /// validation and surfaces a [`DeferredPop3Login`].
    pub fn with_deferred_auth(mut self, deferred: bool) -> Self {
        self.defer_auth = deferred;
        self
    }

    /// True once the connection is inside TLS.
    pub fn is_secure(&self) -> bool {
        self.secure
    }

    /// Take the login that is waiting for an asynchronous passdb decision.
    pub fn take_deferred_login(&mut self) -> Option<DeferredPop3Login> {
        self.deferred_login.take()
    }

    /// Bind a per-login home override before the store is activated.
    pub fn set_home_override(
        &mut self,
        user: &crate::imap::AuthenticatedUser,
        home: Option<&std::path::Path>,
    ) -> Result<(), S::Error> {
        self.store.set_home_override(user, home)
    }

    /// Apply the listener's passdb decision to the pending login.
    pub fn complete_deferred_login(&mut self, result: DeferredPop3Result) -> Reply {
        if self.state != SessionState::Authorization {
            return self.error("command not valid in this state");
        }
        if self.username.is_none() {
            return self.error("USER required first");
        }
        match result {
            DeferredPop3Result::Approved(user) => {
                if self.store.activate(&user).is_err() {
                    self.record_login(crate::dovecot_stats::AuthOutcome::Unavailable);
                    self.username = None;
                    return self.error("maildrop unavailable");
                }
                self.record_login(crate::dovecot_stats::AuthOutcome::Success);
                let username = user.username;
                self.username = Some(username.clone());
                self.begin_maildrop(&username)
            }
            DeferredPop3Result::Rejected => {
                self.record_login(crate::dovecot_stats::AuthOutcome::Failure);
                self.authentication_failure()
            }
            DeferredPop3Result::Unavailable => {
                self.record_login(crate::dovecot_stats::AuthOutcome::Unavailable);
                self.username = None;
                self.error("authentication unavailable")
            }
            DeferredPop3Result::TooManyConnections => {
                self.record_login(crate::dovecot_stats::AuthOutcome::Unavailable);
                self.username = None;
                self.error("[SYS/TEMP] too many connections for this user from your address")
            }
        }
    }

    /// Apply the connection's transport policy. With `require_tls`, USER and
    /// PASS are refused outside TLS.
    pub fn with_tls_policy(mut self, secure: bool, require_tls: bool) -> Self {
        self.secure = secure;
        self.require_tls = require_tls;
        self
    }

    /// Advertise STLS on a plaintext connection.
    pub fn with_starttls(mut self, available: bool) -> Self {
        self.starttls_available = available;
        self
    }

    pub fn take_starttls(&mut self) -> bool {
        std::mem::take(&mut self.starttls_pending)
    }

    pub fn tls_established(&mut self) {
        self.secure = true;
        self.starttls_available = false;
        self.starttls_pending = false;
    }

    fn cleartext_auth_refused(&self) -> bool {
        self.require_tls && !self.secure
    }

    pub fn state(&self) -> SessionState {
        self.state
    }

    pub fn limits(&self) -> Pop3Limits {
        self.limits
    }

    pub fn store(&self) -> &S {
        self.store
    }

    /// Process one CRLF-terminated wire line. Bare LF, a missing terminator,
    /// embedded control bytes and overlong lines are rejected without
    /// changing session state.
    pub fn handle_wire_line(&mut self, wire: &[u8]) -> Reply {
        let max_wire = self.limits.max_command_line_bytes.saturating_add(2);
        if wire.len() > max_wire {
            return self.error("command line too long");
        }
        let Some(line) = wire.strip_suffix(CRLF) else {
            return self.error("invalid command line");
        };
        self.handle_command(line)
    }

    /// Process one command line without its CRLF terminator.
    pub fn handle_command(&mut self, line: &[u8]) -> Reply {
        if matches!(self.state, SessionState::Update | SessionState::Closed) {
            return self.error("session closed");
        }
        if line.len() > self.limits.max_command_line_bytes {
            return self.error("command line too long");
        }
        if line.iter().any(|&byte| byte < 0x20 || byte == 0x7f) {
            return self.error("invalid command line");
        }

        let (command, argument) = split_command(line);
        if command.is_empty() || !command.iter().all(|byte| byte.is_ascii_alphabetic()) {
            return self.error("unknown command");
        }

        if command.eq_ignore_ascii_case(b"CAPA") {
            return self.capa(argument);
        }
        if command.eq_ignore_ascii_case(b"STLS") {
            return self.stls(argument);
        }
        if self.cleartext_auth_refused()
            && (command.eq_ignore_ascii_case(b"USER") || command.eq_ignore_ascii_case(b"PASS"))
        {
            return self.error("TLS required");
        }
        if command.eq_ignore_ascii_case(b"USER") {
            return self.user(argument);
        }
        if command.eq_ignore_ascii_case(b"PASS") {
            return self.pass(argument);
        }
        if command.eq_ignore_ascii_case(b"STAT") {
            return self.stat(argument);
        }
        if command.eq_ignore_ascii_case(b"LIST") {
            return self.list(argument);
        }
        if command.eq_ignore_ascii_case(b"UIDL") {
            return self.uidl(argument);
        }
        if command.eq_ignore_ascii_case(b"RETR") {
            return self.retr(argument);
        }
        if command.eq_ignore_ascii_case(b"TOP") {
            return self.top(argument);
        }
        if command.eq_ignore_ascii_case(b"DELE") {
            return self.dele(argument);
        }
        if command.eq_ignore_ascii_case(b"RSET") {
            return self.rset(argument);
        }
        if command.eq_ignore_ascii_case(b"NOOP") {
            return self.noop(argument);
        }
        if command.eq_ignore_ascii_case(b"QUIT") {
            return self.quit(argument);
        }
        if command.eq_ignore_ascii_case(b"APOP") {
            return self.error("APOP not supported");
        }
        self.error("unknown command")
    }

    fn capa(&self, argument: Option<&[u8]>) -> Reply {
        if argument.is_some() {
            return self.error("syntax error");
        }
        let mut out = ReplyBuilder::new(self.limits.max_response_bytes);
        let build: Result<(), ()> = (|| {
            out.header(b"Capability list follows")?;
            out.push(b"TOP\r\n")?;
            if self.starttls_available && !self.secure {
                out.push(b"STLS\r\n")?;
            }
            if self.state == SessionState::Authorization && !self.cleartext_auth_refused() {
                out.push(b"USER\r\n")?;
            }
            out.push(b"UIDL\r\n")?;
            out.push(b"IMPLEMENTATION rmail\r\n")?;
            out.push(b".\r\n")
        })();
        self.finish_multiline(out, build)
    }

    fn stls(&mut self, argument: Option<&[u8]>) -> Reply {
        if argument.is_some() {
            return self.error("syntax error");
        }
        if self.secure {
            return self.error("TLS already active");
        }
        if self.state != SessionState::Authorization {
            return self.error("command not valid in this state");
        }
        if !self.starttls_available {
            return self.error("STLS not available");
        }
        self.starttls_pending = true;
        self.ok("Begin TLS negotiation")
    }

    fn user(&mut self, argument: Option<&[u8]>) -> Reply {
        if self.state != SessionState::Authorization {
            return self.error("command not valid in this state");
        }
        let Some(argument) = argument else {
            return self.error("syntax error");
        };
        if argument.is_empty() {
            return self.error("syntax error");
        }
        if argument.len() > self.limits.max_username_bytes {
            return self.error("username too long");
        }
        let Ok(username) = std::str::from_utf8(argument) else {
            return self.error("invalid username");
        };
        self.username = Some(username.to_owned());
        self.ok("user accepted")
    }

    fn pass(&mut self, argument: Option<&[u8]>) -> Reply {
        if self.state != SessionState::Authorization {
            return self.error("command not valid in this state");
        }
        let Some(password) = argument else {
            return self.error("syntax error");
        };
        if password.is_empty() {
            return self.error("syntax error");
        }
        if password.len() > self.limits.max_password_bytes {
            return self.error("password too long");
        }
        let Some(username) = self.username.clone() else {
            return self.error("USER required first");
        };

        if self.defer_auth {
            self.deferred_login = Some(DeferredPop3Login {
                username,
                password: zeroize::Zeroizing::new(password.to_vec()),
            });
            return Reply::new(Vec::new(), false);
        }

        let authenticated = matches!(self.store.authenticate(&username, password), Ok(true));
        if !authenticated {
            self.record_login(crate::dovecot_stats::AuthOutcome::Failure);
            return self.authentication_failure();
        }
        self.record_login(crate::dovecot_stats::AuthOutcome::Success);

        self.begin_maildrop(&username)
    }

    fn authentication_failure(&mut self) -> Reply {
        self.username = None;
        self.auth_failures = self.auth_failures.saturating_add(1);
        if self.auth_failures >= MAX_AUTH_FAILURES {
            return self.error("too many failed logins").closing();
        }
        self.error("authentication failed")
    }

    fn begin_maildrop(&mut self, username: &str) -> Reply {
        let messages = match self.store.list_messages(username, self.limits.max_messages) {
            Ok(messages) => messages,
            Err(_) => {
                self.username = None;
                return self.error("maildrop unavailable");
            }
        };
        let maildrop = match validate_maildrop(messages, &self.limits) {
            Ok(maildrop) => maildrop,
            Err(()) => {
                self.username = None;
                return self.error("maildrop unavailable");
            }
        };
        let Some((count, octets)) = totals(&maildrop) else {
            self.username = None;
            return self.error("maildrop unavailable");
        };

        self.maildrop = maildrop;
        self.state = SessionState::Transaction;
        self.ok_maildrop(count, octets)
    }

    fn stat(&self, argument: Option<&[u8]>) -> Reply {
        if let Some(reply) = self.transaction_only(argument) {
            return reply;
        }
        let Some((count, octets)) = totals(&self.maildrop) else {
            return self.error("maildrop unavailable");
        };
        self.ok_pair(count as u64, octets)
    }

    fn list(&self, argument: Option<&[u8]>) -> Reply {
        if self.state != SessionState::Transaction {
            return self.error("not authenticated");
        }
        match argument {
            Some(argument) => {
                let index = match self.message_index_arg(argument) {
                    Ok(index) => index,
                    Err(reply) => return reply,
                };
                let message = &self.maildrop[index];
                if message.deleted {
                    return self.error("message deleted");
                }
                self.ok_pair(index as u64 + 1, message.octets)
            }
            None => self.list_multiline(false),
        }
    }

    fn uidl(&self, argument: Option<&[u8]>) -> Reply {
        if self.state != SessionState::Transaction {
            return self.error("not authenticated");
        }
        match argument {
            Some(argument) => {
                let index = match self.message_index_arg(argument) {
                    Ok(index) => index,
                    Err(reply) => return reply,
                };
                let message = &self.maildrop[index];
                if message.deleted {
                    return self.error("message deleted");
                }
                let mut out = ReplyBuilder::new(self.limits.max_response_bytes);
                let build: Result<(), ()> = (|| {
                    out.push(b"+OK ")?;
                    push_u64(&mut out, index as u64 + 1)?;
                    out.push(b" ")?;
                    out.push(message.uid.as_bytes())?;
                    out.push(CRLF)
                })();
                self.finish_single(out, build)
            }
            None => self.list_multiline(true),
        }
    }

    fn list_multiline(&self, unique: bool) -> Reply {
        let header = if unique {
            b"unique-id listing follows".as_slice()
        } else {
            b"scan listing follows".as_slice()
        };
        let mut out = ReplyBuilder::new(self.limits.max_response_bytes);
        let build: Result<(), ()> = (|| {
            out.header(header)?;
            for (index, message) in self.maildrop.iter().enumerate() {
                if message.deleted {
                    continue;
                }
                push_u64(&mut out, index as u64 + 1)?;
                out.push(b" ")?;
                if unique {
                    out.push(message.uid.as_bytes())?;
                } else {
                    push_u64(&mut out, message.octets)?;
                }
                out.push(CRLF)?;
            }
            out.push(b".\r\n")
        })();
        self.finish_multiline(out, build)
    }

    fn retr(&self, argument: Option<&[u8]>) -> Reply {
        if self.state != SessionState::Transaction {
            return self.error("not authenticated");
        }
        let Some(argument) = argument else {
            return self.error("syntax error");
        };
        let index = match self.message_index_arg(argument) {
            Ok(index) => index,
            Err(reply) => return reply,
        };
        let message = &self.maildrop[index];
        if message.deleted {
            return self.error("message deleted");
        }
        let octets = message.octets;
        if octets > self.limits.max_message_bytes as u64 {
            return self.error("message too large");
        }
        let Some(username) = self.username.as_deref() else {
            return self.error("not authenticated");
        };
        let data =
            match self
                .store
                .read_message(username, &message.uid, self.limits.max_message_bytes)
            {
                Ok(Some(data)) => data,
                _ => return self.error("maildrop unavailable"),
            };
        if data.len() > self.limits.max_message_bytes || data.len() as u64 != octets {
            return self.error("maildrop unavailable");
        }
        self.message_reply(MessageHeader::Retr(octets), &data)
    }

    fn top(&self, argument: Option<&[u8]>) -> Reply {
        if self.state != SessionState::Transaction {
            return self.error("not authenticated");
        }
        let Some(argument) = argument else {
            return self.error("syntax error");
        };
        let Some((number, body_lines)) = parse_top(argument) else {
            return self.error("syntax error");
        };
        if body_lines > self.limits.max_top_lines as u64 {
            return self.error("line count too large");
        }
        let Some(index) = self.message_index(number) else {
            return self.error("no such message");
        };
        let message = &self.maildrop[index];
        if message.deleted {
            return self.error("message deleted");
        }
        let Some(username) = self.username.as_deref() else {
            return self.error("not authenticated");
        };
        let data = match self.store.read_top(
            username,
            &message.uid,
            body_lines as usize,
            self.limits.max_message_bytes,
        ) {
            Ok(Some(data)) => data,
            _ => return self.error("maildrop unavailable"),
        };
        if data.len() > self.limits.max_message_bytes {
            return self.error("message too large");
        }
        self.message_reply(MessageHeader::Top, &data)
    }

    fn dele(&mut self, argument: Option<&[u8]>) -> Reply {
        if self.state != SessionState::Transaction {
            return self.error("not authenticated");
        }
        let Some(argument) = argument else {
            return self.error("syntax error");
        };
        let index = match self.message_index_arg(argument) {
            Ok(index) => index,
            Err(reply) => return reply,
        };
        if self.maildrop[index].deleted {
            return self.error("message deleted");
        }
        self.maildrop[index].deleted = true;
        self.ok_number(b"message", index as u64 + 1, b"deleted")
    }

    fn rset(&mut self, argument: Option<&[u8]>) -> Reply {
        if let Some(reply) = self.transaction_only(argument) {
            return reply;
        }
        for message in &mut self.maildrop {
            message.deleted = false;
        }
        let Some((count, octets)) = totals(&self.maildrop) else {
            return self.error("maildrop unavailable");
        };
        self.ok_maildrop(count, octets)
    }

    fn noop(&self, argument: Option<&[u8]>) -> Reply {
        if let Some(reply) = self.transaction_only(argument) {
            return reply;
        }
        self.ok("")
    }

    fn quit(&mut self, argument: Option<&[u8]>) -> Reply {
        if argument.is_some() {
            return self.error("syntax error");
        }
        match self.state {
            SessionState::Authorization => {
                let reply = self.ok("rmail POP3 server signing off");
                self.state = SessionState::Closed;
                reply.closing()
            }
            SessionState::Transaction => {
                let Some(username) = self.username.clone() else {
                    return self.error("not authenticated");
                };
                let uids: Vec<String> = self
                    .maildrop
                    .iter()
                    .filter(|message| message.deleted)
                    .map(|message| message.uid.clone())
                    .collect();
                if self.store.commit_deletions(&username, &uids).is_err() {
                    return self.error("unable to update maildrop");
                }
                let reply = self.ok("rmail POP3 server signing off");
                self.state = SessionState::Update;
                self.username = None;
                self.maildrop.clear();
                reply.closing()
            }
            SessionState::Update | SessionState::Closed => self.error("session closed"),
        }
    }

    fn message_index_arg(&self, argument: &[u8]) -> Result<usize, Reply> {
        let Some(number) = parse_decimal(trim_spaces(argument)) else {
            return Err(self.error("invalid message number"));
        };
        self.message_index(number)
            .ok_or_else(|| self.error("no such message"))
    }

    fn message_index(&self, number: u64) -> Option<usize> {
        if number == 0 {
            return None;
        }
        let index = usize::try_from(number).ok()?.checked_sub(1)?;
        (index < self.maildrop.len()).then_some(index)
    }

    fn transaction_only(&self, argument: Option<&[u8]>) -> Option<Reply> {
        if self.state != SessionState::Transaction {
            return Some(self.error("not authenticated"));
        }
        if argument.is_some() {
            return Some(self.error("syntax error"));
        }
        None
    }

    fn message_reply(&self, header: MessageHeader, payload: &[u8]) -> Reply {
        let mut out = ReplyBuilder::new(self.limits.max_response_bytes);
        let build: Result<(), MessageReplyError> = (|| {
            match header {
                MessageHeader::Retr(octets) => {
                    out.push(b"+OK ").map_err(|_| MessageReplyError::Response)?;
                    push_u64(&mut out, octets).map_err(|_| MessageReplyError::Response)?;
                    out.push(b" octets\r\n")
                        .map_err(|_| MessageReplyError::Response)?;
                }
                MessageHeader::Top => out
                    .header(b"top of message follows")
                    .map_err(|_| MessageReplyError::Response)?,
            }
            append_stuffed(&mut out, payload, &self.limits)
        })();
        match build {
            Ok(()) => Reply::new(out.into_bytes(), false),
            Err(MessageReplyError::Malformed) => self.error("maildrop unavailable"),
            Err(MessageReplyError::TooManyLines) => self.error("message too large"),
            Err(MessageReplyError::Response) => self.error("response too large"),
        }
    }

    fn ok(&self, text: &str) -> Reply {
        single_reply(b"+OK", text, self.limits.max_response_bytes)
    }

    fn error(&self, text: &str) -> Reply {
        single_reply(b"-ERR", text, self.limits.max_response_bytes)
    }

    fn ok_pair(&self, first: u64, second: u64) -> Reply {
        let mut out = ReplyBuilder::new(self.limits.max_response_bytes);
        let build: Result<(), ()> = (|| {
            out.push(b"+OK ")?;
            push_u64(&mut out, first)?;
            out.push(b" ")?;
            push_u64(&mut out, second)?;
            out.push(CRLF)
        })();
        self.finish_single(out, build)
    }

    fn ok_maildrop(&self, count: usize, octets: u64) -> Reply {
        let mut out = ReplyBuilder::new(self.limits.max_response_bytes);
        let build: Result<(), ()> = (|| {
            out.push(b"+OK maildrop has ")?;
            push_u64(&mut out, count as u64)?;
            out.push(b" messages (")?;
            push_u64(&mut out, octets)?;
            out.push(b" octets)\r\n")
        })();
        self.finish_single(out, build)
    }

    fn ok_number(&self, prefix: &[u8], number: u64, suffix: &[u8]) -> Reply {
        let mut out = ReplyBuilder::new(self.limits.max_response_bytes);
        let build: Result<(), ()> = (|| {
            out.push(b"+OK ")?;
            out.push(prefix)?;
            out.push(b" ")?;
            push_u64(&mut out, number)?;
            out.push(b" ")?;
            out.push(suffix)?;
            out.push(CRLF)
        })();
        self.finish_single(out, build)
    }

    fn finish_single(&self, out: ReplyBuilder, build: Result<(), ()>) -> Reply {
        match build {
            Ok(()) => Reply::new(out.into_bytes(), false),
            Err(()) => Reply::new(b"-ERR response too large\r\n".to_vec(), false),
        }
    }

    fn finish_multiline(&self, out: ReplyBuilder, build: Result<(), ()>) -> Reply {
        match build {
            Ok(()) => Reply::new(out.into_bytes(), false),
            Err(()) => self.error("response too large"),
        }
    }
}

enum MessageHeader {
    Retr(u64),
    Top,
}

enum MessageReplyError {
    Malformed,
    TooManyLines,
    Response,
}

struct ReplyBuilder {
    bytes: Vec<u8>,
    limit: usize,
}

impl ReplyBuilder {
    fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            limit,
        }
    }

    fn header(&mut self, text: &[u8]) -> Result<(), ()> {
        self.push(b"+OK ")?;
        self.push(text)?;
        self.push(CRLF)
    }

    fn push(&mut self, data: &[u8]) -> Result<(), ()> {
        let next = self.bytes.len().checked_add(data.len()).ok_or(())?;
        if next > self.limit {
            return Err(());
        }
        self.bytes.try_reserve_exact(data.len()).map_err(|_| ())?;
        self.bytes.extend_from_slice(data);
        Ok(())
    }

    fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

fn single_reply(prefix: &[u8], text: &str, limit: usize) -> Reply {
    let mut out = ReplyBuilder::new(limit);
    let build: Result<(), ()> = (|| {
        out.push(prefix)?;
        if !text.is_empty() {
            out.push(b" ")?;
            out.push(text.as_bytes())?;
        }
        out.push(CRLF)
    })();
    match build {
        Ok(()) => Reply::new(out.into_bytes(), false),
        Err(()) => Reply::new(b"-ERR response too large\r\n".to_vec(), false),
    }
}

fn push_u64(out: &mut ReplyBuilder, value: u64) -> Result<(), ()> {
    let mut digits = [0u8; 20];
    let mut position = digits.len();
    let mut remaining = value;
    loop {
        position = position.checked_sub(1).ok_or(())?;
        digits[position] = b'0' + (remaining % 10) as u8;
        remaining /= 10;
        if remaining == 0 {
            break;
        }
    }
    out.push(&digits[position..])
}

fn split_command(line: &[u8]) -> (&[u8], Option<&[u8]>) {
    match line.iter().position(|&byte| byte == b' ') {
        Some(position) => (&line[..position], Some(&line[position + 1..])),
        None => (line, None),
    }
}

fn trim_spaces(mut input: &[u8]) -> &[u8] {
    while input.first() == Some(&b' ') {
        input = &input[1..];
    }
    while input.last() == Some(&b' ') {
        input = &input[..input.len() - 1];
    }
    input
}

fn parse_decimal(input: &[u8]) -> Option<u64> {
    if input.is_empty() || input.len() > 20 {
        return None;
    }
    let mut value = 0u64;
    for &byte in input {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u64::from(byte - b'0'))?;
    }
    Some(value)
}

fn parse_top(argument: &[u8]) -> Option<(u64, u64)> {
    let mut parts = argument
        .split(|&byte| byte == b' ')
        .filter(|part| !part.is_empty());
    let number = parse_decimal(parts.next()?)?;
    let lines = parse_decimal(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some((number, lines))
}

fn totals(maildrop: &[MaildropMessage]) -> Option<(usize, u64)> {
    let mut count = 0usize;
    let mut octets = 0u64;
    for message in maildrop {
        if message.deleted {
            continue;
        }
        count = count.checked_add(1)?;
        octets = octets.checked_add(message.octets)?;
    }
    Some((count, octets))
}

fn valid_uid(uid: &str) -> bool {
    !uid.is_empty()
        && uid.len() <= MAX_UID_BYTES
        && uid.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

fn validate_maildrop(
    messages: Vec<StoredMessage>,
    limits: &Pop3Limits,
) -> Result<Vec<MaildropMessage>, ()> {
    if messages.len() > limits.max_messages {
        return Err(());
    }
    let mut maildrop = Vec::new();
    maildrop.try_reserve_exact(messages.len()).map_err(|_| ())?;
    let mut uids = BTreeSet::new();
    for message in messages {
        if !valid_uid(&message.uid) || !uids.insert(message.uid.clone()) {
            return Err(());
        }
        maildrop.push(MaildropMessage {
            uid: message.uid,
            octets: message.octets,
            deleted: false,
        });
    }
    Ok(maildrop)
}

enum LineError {
    BareCarriageReturn,
    BareLineFeed,
    TooManyLines,
}

struct CanonicalLines<'a> {
    data: &'a [u8],
    position: usize,
    emitted: usize,
    max_lines: usize,
}

impl<'a> CanonicalLines<'a> {
    fn new(data: &'a [u8], max_lines: usize) -> Self {
        Self {
            data,
            position: 0,
            emitted: 0,
            max_lines,
        }
    }

    fn next_line(&mut self) -> Result<Option<&'a [u8]>, LineError> {
        if self.position >= self.data.len() {
            return Ok(None);
        }
        let start = self.position;
        let mut index = start;
        while index < self.data.len() {
            match self.data[index] {
                b'\r' => {
                    if self.data.get(index + 1) != Some(&b'\n') {
                        return Err(LineError::BareCarriageReturn);
                    }
                    let line = &self.data[start..index];
                    self.book_line()?;
                    self.position = index + 2;
                    return Ok(Some(line));
                }
                b'\n' => return Err(LineError::BareLineFeed),
                _ => index += 1,
            }
        }
        let line = &self.data[start..];
        self.book_line()?;
        self.position = self.data.len();
        Ok(Some(line))
    }

    fn book_line(&mut self) -> Result<(), LineError> {
        if self.emitted == self.max_lines {
            return Err(LineError::TooManyLines);
        }
        self.emitted += 1;
        Ok(())
    }
}

fn append_stuffed(
    out: &mut ReplyBuilder,
    data: &[u8],
    limits: &Pop3Limits,
) -> Result<(), MessageReplyError> {
    if !data.is_empty() && !data.ends_with(CRLF) {
        return Err(MessageReplyError::Malformed);
    }
    let mut lines = CanonicalLines::new(data, limits.max_message_lines);
    loop {
        match lines.next_line() {
            Ok(Some(line)) => {
                if line.first() == Some(&b'.') {
                    out.push(b".").map_err(|_| MessageReplyError::Response)?;
                }
                out.push(line).map_err(|_| MessageReplyError::Response)?;
                out.push(CRLF).map_err(|_| MessageReplyError::Response)?;
            }
            Ok(None) => break,
            Err(LineError::TooManyLines) => return Err(MessageReplyError::TooManyLines),
            Err(LineError::BareCarriageReturn | LineError::BareLineFeed) => {
                return Err(MessageReplyError::Malformed);
            }
        }
    }
    out.push(b".\r\n").map_err(|_| MessageReplyError::Response)
}

/// Test-oriented in-memory account and maildrop store.
///
/// UIDs are a monotonic 16-digit hexadecimal sequence and are never reused by
/// a store instance, including after deletion. Persistence across process
/// restarts is explicitly out of scope. No `Debug` implementation is provided
/// because accounts contain passwords.
pub struct MemoryStore {
    accounts: std::collections::BTreeMap<String, MemoryAccount>,
    next_uid: u64,
    limits: MemoryStoreLimits,
}

struct MemoryAccount {
    password: Zeroizing<Vec<u8>>,
    messages: Vec<MemoryMessage>,
}

struct MemoryMessage {
    uid: String,
    data: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryStoreLimits {
    pub max_accounts: usize,
    pub max_messages_per_account: usize,
    pub max_message_bytes: usize,
    pub max_message_lines: usize,
    pub max_username_bytes: usize,
    pub max_password_bytes: usize,
}

impl Default for MemoryStoreLimits {
    fn default() -> Self {
        Self {
            max_accounts: 100,
            max_messages_per_account: 10_000,
            max_message_bytes: 10 * 1024 * 1024,
            max_message_lines: 100_000,
            max_username_bytes: 255,
            max_password_bytes: 1024,
        }
    }
}

impl MemoryStoreLimits {
    pub fn validate(&self) -> Result<(), MemoryStoreError> {
        if !(1..=MAX_COUNT_CEILING).contains(&self.max_accounts)
            || !(1..=MAX_COUNT_CEILING).contains(&self.max_messages_per_account)
            || !(1..=MAX_MESSAGE_BYTES_CEILING).contains(&self.max_message_bytes)
            || !(1..=MAX_COUNT_CEILING).contains(&self.max_message_lines)
            || !(1..=MAX_USERNAME_CEILING).contains(&self.max_username_bytes)
            || !(1..=MAX_PASSWORD_CEILING).contains(&self.max_password_bytes)
        {
            return Err(MemoryStoreError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryStoreError {
    InvalidLimits,
    InvalidUsername,
    InvalidPassword,
    AccountExists,
    AccountMissing,
    AccountLimit,
    MessageLimit,
    MessageTooLarge,
    TooManyLines,
    BareCarriageReturn,
    MessageCorrupt,
    UidExhausted,
}

impl fmt::Display for MemoryStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "POP3 memory store: {self:?}")
    }
}

impl std::error::Error for MemoryStoreError {}

impl MemoryStore {
    pub fn new(limits: MemoryStoreLimits) -> Result<Self, MemoryStoreError> {
        limits.validate()?;
        Ok(Self {
            accounts: std::collections::BTreeMap::new(),
            next_uid: 1,
            limits,
        })
    }

    pub fn add_account(&mut self, username: &str, password: &[u8]) -> Result<(), MemoryStoreError> {
        if username.is_empty()
            || username.len() > self.limits.max_username_bytes
            || username.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
        {
            return Err(MemoryStoreError::InvalidUsername);
        }
        if password.is_empty() || password.len() > self.limits.max_password_bytes {
            return Err(MemoryStoreError::InvalidPassword);
        }
        if self.accounts.contains_key(username) {
            return Err(MemoryStoreError::AccountExists);
        }
        if self.accounts.len() >= self.limits.max_accounts {
            return Err(MemoryStoreError::AccountLimit);
        }
        self.accounts.insert(
            username.to_owned(),
            MemoryAccount {
                password: Zeroizing::new(password.to_vec()),
                messages: Vec::new(),
            },
        );
        Ok(())
    }

    /// Add a message. LF-only input is canonicalized to CRLF; a bare CR is
    /// rejected. Returns the stable UID assigned to the message.
    pub fn add_message(&mut self, username: &str, data: &[u8]) -> Result<String, MemoryStoreError> {
        let count = self
            .accounts
            .get(username)
            .map(|account| account.messages.len())
            .ok_or(MemoryStoreError::AccountMissing)?;
        if count >= self.limits.max_messages_per_account {
            return Err(MemoryStoreError::MessageLimit);
        }
        let data = canonicalize_message(data, &self.limits)?;
        let uid = self.next_uid()?;
        let account = self
            .accounts
            .get_mut(username)
            .ok_or(MemoryStoreError::AccountMissing)?;
        account.messages.push(MemoryMessage {
            uid: uid.clone(),
            data,
        });
        Ok(uid)
    }

    pub fn message_count(&self, username: &str) -> Option<usize> {
        self.accounts
            .get(username)
            .map(|account| account.messages.len())
    }

    fn next_uid(&mut self) -> Result<String, MemoryStoreError> {
        let value = self.next_uid;
        self.next_uid = value.checked_add(1).ok_or(MemoryStoreError::UidExhausted)?;
        Ok(format!("{value:016x}"))
    }
}

impl MessageStore for MemoryStore {
    type Error = MemoryStoreError;

    fn authenticate(&self, username: &str, password: &[u8]) -> Result<bool, Self::Error> {
        if username.len() > self.limits.max_username_bytes
            || password.len() > self.limits.max_password_bytes
        {
            return Ok(false);
        }
        let Some(account) = self.accounts.get(username) else {
            let _ = constant_time_eq(password, b"rmail-missing-account");
            return Ok(false);
        };
        Ok(constant_time_eq(password, account.password.as_slice()))
    }

    fn list_messages(
        &mut self,
        username: &str,
        limit: usize,
    ) -> Result<Vec<StoredMessage>, Self::Error> {
        let account = self
            .accounts
            .get(username)
            .ok_or(MemoryStoreError::AccountMissing)?;
        if account.messages.len() > limit {
            return Err(MemoryStoreError::MessageLimit);
        }
        let mut messages = Vec::new();
        messages
            .try_reserve_exact(account.messages.len())
            .map_err(|_| MemoryStoreError::MessageLimit)?;
        for message in &account.messages {
            messages.push(StoredMessage {
                uid: message.uid.clone(),
                octets: message.data.len() as u64,
            });
        }
        Ok(messages)
    }

    fn read_message(
        &self,
        username: &str,
        uid: &str,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, Self::Error> {
        let account = self
            .accounts
            .get(username)
            .ok_or(MemoryStoreError::AccountMissing)?;
        let Some(message) = account.messages.iter().find(|message| message.uid == uid) else {
            return Ok(None);
        };
        if message.data.len() > max_bytes {
            return Err(MemoryStoreError::MessageTooLarge);
        }
        Ok(Some(message.data.clone()))
    }

    fn read_top(
        &self,
        username: &str,
        uid: &str,
        body_lines: usize,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, Self::Error> {
        let account = self
            .accounts
            .get(username)
            .ok_or(MemoryStoreError::AccountMissing)?;
        let Some(message) = account.messages.iter().find(|message| message.uid == uid) else {
            return Ok(None);
        };
        Ok(Some(top_view(&message.data, body_lines, max_bytes)?))
    }

    fn commit_deletions(&mut self, username: &str, uids: &[String]) -> Result<(), Self::Error> {
        let account = self
            .accounts
            .get_mut(username)
            .ok_or(MemoryStoreError::AccountMissing)?;
        let mut remove = BTreeSet::new();
        for uid in uids {
            remove.insert(uid.as_str());
        }
        account
            .messages
            .retain(|message| !remove.contains(message.uid.as_str()));
        Ok(())
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let mut difference = left.len() ^ right.len();
    let length = left.len().max(right.len());
    for index in 0..length {
        let left_byte = left.get(index).copied().unwrap_or(0);
        let right_byte = right.get(index).copied().unwrap_or(0);
        difference |= usize::from(left_byte ^ right_byte);
    }
    difference == 0
}

fn append_checked(out: &mut Vec<u8>, bytes: &[u8], limit: usize) -> Result<(), MemoryStoreError> {
    let next = out
        .len()
        .checked_add(bytes.len())
        .filter(|length| *length <= limit)
        .ok_or(MemoryStoreError::MessageTooLarge)?;
    out.try_reserve_exact(next - out.len())
        .map_err(|_| MemoryStoreError::MessageTooLarge)?;
    out.extend_from_slice(bytes);
    Ok(())
}

fn canonicalize_message(
    data: &[u8],
    limits: &MemoryStoreLimits,
) -> Result<Vec<u8>, MemoryStoreError> {
    if data.len() > limits.max_message_bytes {
        return Err(MemoryStoreError::MessageTooLarge);
    }
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut index = 0usize;
    let mut lines = 0usize;
    while index < data.len() {
        match data[index] {
            b'\r' => {
                if data.get(index + 1) != Some(&b'\n') {
                    return Err(MemoryStoreError::BareCarriageReturn);
                }
                append_checked(&mut out, &data[start..index], limits.max_message_bytes)?;
                append_checked(&mut out, CRLF, limits.max_message_bytes)?;
                index += 2;
                start = index;
                lines += 1;
                if lines > limits.max_message_lines {
                    return Err(MemoryStoreError::TooManyLines);
                }
            }
            b'\n' => {
                append_checked(&mut out, &data[start..index], limits.max_message_bytes)?;
                append_checked(&mut out, CRLF, limits.max_message_bytes)?;
                index += 1;
                start = index;
                lines += 1;
                if lines > limits.max_message_lines {
                    return Err(MemoryStoreError::TooManyLines);
                }
            }
            _ => index += 1,
        }
    }
    if start < data.len() {
        append_checked(&mut out, &data[start..], limits.max_message_bytes)?;
        append_checked(&mut out, CRLF, limits.max_message_bytes)?;
        lines += 1;
        if lines > limits.max_message_lines {
            return Err(MemoryStoreError::TooManyLines);
        }
    }
    Ok(out)
}

fn top_view(data: &[u8], body_lines: usize, max_bytes: usize) -> Result<Vec<u8>, MemoryStoreError> {
    let mut out = Vec::new();
    let mut lines = CanonicalLines::new(data, usize::MAX);
    let mut in_body = false;
    let mut body_seen = 0usize;
    loop {
        match lines.next_line() {
            Ok(Some(line)) => {
                if in_body && body_seen >= body_lines {
                    break;
                }
                append_checked(&mut out, line, max_bytes)?;
                append_checked(&mut out, CRLF, max_bytes)?;
                if in_body {
                    body_seen += 1;
                } else if line.is_empty() {
                    in_body = true;
                }
            }
            Ok(None) => break,
            Err(_) => return Err(MemoryStoreError::MessageCorrupt),
        }
    }
    Ok(out)
}

fn session_permits() -> std::sync::Arc<tokio::sync::Semaphore> {
    static SESSIONS: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    SESSIONS
        .get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(128)))
        .clone()
}

/// Serve POP3 connections on the provided TCP listener until `stop` fires.
/// Supports both plain POP3 (port 110) and implicit TLS POP3S (port 995).
#[allow(clippy::too_many_arguments)]
pub async fn serve(
    listener: tokio::net::TcpListener,
    implicit_tls: bool,
    require_tls: bool,
    passdb: Option<crate::login_passdb::PassdbAuth>,
    mail_root: Option<std::path::PathBuf>,
    auditor: Option<std::sync::Arc<crate::login_audit::LoginAuditor>>,
    home_lookup: Option<std::sync::Arc<crate::mail_home_db::HomeLookup>>,
    stats: Option<std::sync::Arc<crate::dovecot_stats::DovecotStats>>,
    registry: Option<std::sync::Arc<crate::connection_registry::ConnectionRegistry>>,
    tls: tokio::sync::watch::Receiver<std::sync::Arc<rustls::ServerConfig>>,
    throttle: Option<std::sync::Arc<crate::failure_throttle::FailureThrottle>>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(), &'static str> {
    let mut sessions = tokio::task::JoinSet::new();
    let permits = session_permits();
    let slots = std::sync::Arc::new(crate::imap::ConnectionSlots::default());

    loop {
        if *stop.borrow() {
            break;
        }
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    break;
                }
            }
            joined = sessions.join_next(), if !sessions.is_empty() => {
                // A panicked session is contained; the listener keeps serving.
                // Panic text may carry session data, so only the event is logged.
                if matches!(joined, Some(Err(_))) {
                    eprintln!("pop3 session panicked");
                }
            }
            accepted = listener.accept() => {
                // accept() also reports per-connection network errors and
                // EMFILE; one bad client must not stop the listener.
                let Ok((stream, peer)) = accepted else {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                };
                // Addresses with too many failed logins are refused for a while.
                if auditor.as_ref().is_some_and(|a| a.is_blocked(peer.ip())) {
                    continue;
                }
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    continue;
                };
                let Some(slot) = crate::imap::LoginSlot::acquire(&slots, peer.ip()) else {
                    if !implicit_tls {
                        let mut stream = stream;
                        let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, b"-ERR [SYS/TEMP] too many connections from your address\r\n").await;
                    }
                    continue;
                };
                let tls = tls.clone();
                let passdb = passdb.clone();
                let mail_root = mail_root.clone();
                let auditor = auditor.clone();
                let home_lookup = home_lookup.clone();
                let stats = stats.clone();
                let registry = registry.clone();
                let throttle = throttle.clone();
                sessions.spawn(async move {
                    let _permit = permit;
                    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(300);
                    let _ = tokio::time::timeout_at(deadline, handle_pop3_session(stream, implicit_tls, require_tls, passdb, mail_root, auditor, home_lookup, stats, registry, tls, throttle, slot, deadline)).await;
                });
            }
        }
    }

    sessions.abort_all();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while sessions.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

enum Pop3LoopEnd {
    Closed,
    StartTls,
}

#[allow(clippy::too_many_arguments)]
async fn handle_pop3_session(
    stream: tokio::net::TcpStream,
    implicit_tls: bool,
    require_tls: bool,
    passdb: Option<crate::login_passdb::PassdbAuth>,
    mail_root: Option<std::path::PathBuf>,
    auditor: Option<std::sync::Arc<crate::login_audit::LoginAuditor>>,
    home_lookup: Option<std::sync::Arc<crate::mail_home_db::HomeLookup>>,
    stats: Option<std::sync::Arc<crate::dovecot_stats::DovecotStats>>,
    registry: Option<std::sync::Arc<crate::connection_registry::ConnectionRegistry>>,
    tls: tokio::sync::watch::Receiver<std::sync::Arc<rustls::ServerConfig>>,
    throttle: Option<std::sync::Arc<crate::failure_throttle::FailureThrottle>>,
    mut slot: crate::imap::LoginSlot,
    deadline: tokio::time::Instant,
) -> Result<(), &'static str> {
    let _stats_guard = stats.as_ref().map(|stats| {
        crate::dovecot_stats::ConnectionGuard::open(
            stats.clone(),
            crate::dovecot_stats::Service::Pop3,
        )
    });
    let peer = stream
        .peer_addr()
        .map(|address| address.ip())
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    let registry_guard = registry.as_ref().and_then(|registry| {
        registry.open(
            crate::connection_diagnostics::Service::Pop3,
            peer,
            implicit_tls,
        )
    });
    let mut store = match mail_root {
        Some(root) => {
            let store = crate::maildir_pop3::MaildirMessageStore::new(
                root,
                crate::maildir_pop3::MaildirStoreLimits::default(),
            )
            .map_err(|_| "pop3 maildir store is unavailable")?;
            let store = match &home_lookup {
                Some(lookup) => store.with_allowed_home_roots(lookup.roots().to_vec()),
                None => store,
            };
            crate::maildir_pop3::ServedPop3Store::Maildir(store)
        }
        None => crate::maildir_pop3::ServedPop3Store::Memory(
            MemoryStore::new(MemoryStoreLimits::default())
                .map_err(|_| "pop3 store creation failed")?,
        ),
    };
    let session = Pop3Session::new(&mut store, Pop3Limits::default())
        .map_err(|_| "pop3 session creation failed")?
        .with_tls_policy(implicit_tls, require_tls)
        .with_deferred_auth(passdb.is_some());
    let session = match stats {
        Some(stats) => session.with_stats(stats),
        None => session,
    };

    if implicit_tls {
        let acceptor = tokio_rustls::TlsAcceptor::from(tls.borrow().clone());
        let tls_stream = acceptor
            .accept(stream)
            .await
            .map_err(|_| "pop3 tls handshake failed")?;
        if let Some(tracked) = &registry_guard {
            tracked.set_tls(true);
        }
        let mut session = session;
        run_pop3_session(
            tls_stream,
            &mut session,
            deadline,
            true,
            passdb.as_ref(),
            peer,
            home_lookup.as_deref(),
            registry_guard.as_ref(),
            auditor.as_deref(),
            throttle.as_deref(),
            &mut slot,
        )
        .await?;
        return Ok(());
    }

    let mut stream = stream;
    let mut session = session.with_starttls(true);
    let outcome = run_pop3_session(
        &mut stream,
        &mut session,
        deadline,
        true,
        passdb.as_ref(),
        peer,
        home_lookup.as_deref(),
        registry_guard.as_ref(),
        auditor.as_deref(),
        throttle.as_deref(),
        &mut slot,
    )
    .await?;
    let Pop3LoopEnd::StartTls = outcome else {
        return Ok(());
    };
    let acceptor = tokio_rustls::TlsAcceptor::from(tls.borrow().clone());
    let tls_stream = acceptor
        .accept(stream)
        .await
        .map_err(|_| "pop3 starttls handshake failed")?;
    if let Some(tracked) = &registry_guard {
        tracked.set_tls(true);
    }
    session.tls_established();
    run_pop3_session(
        tls_stream,
        &mut session,
        deadline,
        false,
        passdb.as_ref(),
        peer,
        home_lookup.as_deref(),
        registry_guard.as_ref(),
        auditor.as_deref(),
        throttle.as_deref(),
        &mut slot,
    )
    .await?;
    Ok(())
}

/// Run synchronous Maildir scans/reads/deletions off the async worker.
///
/// The session borrows its store, so it cannot move into `spawn_blocking`;
/// `block_in_place` hands this worker's other tasks to another thread instead.
/// A current-thread runtime (tests) has no other worker and runs inline.
fn blocking_io<R>(work: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current().map(|handle| handle.runtime_flavor()) {
        Ok(tokio::runtime::RuntimeFlavor::MultiThread) => tokio::task::block_in_place(work),
        _ => work(),
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_pop3_session<T>(
    mut stream: T,
    session: &mut Pop3Session<'_, crate::maildir_pop3::ServedPop3Store>,
    deadline: tokio::time::Instant,
    greet: bool,
    passdb: Option<&crate::login_passdb::PassdbAuth>,
    peer: std::net::IpAddr,
    home_lookup: Option<&crate::mail_home_db::HomeLookup>,
    tracked: Option<&crate::connection_registry::TrackedConnection>,
    auditor: Option<&crate::login_audit::LoginAuditor>,
    throttle: Option<&crate::failure_throttle::FailureThrottle>,
    slot: &mut crate::imap::LoginSlot,
) -> Result<Pop3LoopEnd, &'static str>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    if greet {
        stream
            .write_all(b"+OK rmail POP3 server ready\r\n")
            .await
            .map_err(|_| "pop3 write greeting failed")?;
        stream
            .flush()
            .await
            .map_err(|_| "pop3 flush greeting failed")?;
    }

    let max_line = session.limits().max_command_line_bytes.saturating_add(2);
    let mut line_buf = Vec::with_capacity(512);
    let mut read_buf = [0u8; 1024];

    'session: loop {
        if matches!(session.state(), SessionState::Update | SessionState::Closed) {
            break;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let read_result = tokio::time::timeout(
            std::time::Duration::from_secs(60).min(remaining),
            stream.read(&mut read_buf),
        )
        .await;

        let Ok(Ok(n)) = read_result else {
            break;
        };
        if n == 0 {
            break;
        }

        for &b in &read_buf[..n] {
            line_buf.push(b);
            if line_buf.len() > max_line {
                let reply = blocking_io(|| session.handle_wire_line(&line_buf));
                stream
                    .write_all(reply.bytes())
                    .await
                    .map_err(|_| "pop3 write failed")?;
                stream.flush().await.map_err(|_| "pop3 flush failed")?;
                break 'session;
            }
            if line_buf.ends_with(b"\r\n") {
                let reply = blocking_io(|| session.handle_wire_line(&line_buf));
                let closes = reply.closes();
                stream
                    .write_all(reply.bytes())
                    .await
                    .map_err(|_| "pop3 write failed")?;
                stream.flush().await.map_err(|_| "pop3 flush failed")?;
                line_buf.clear();
                if let Some(login) = session.take_deferred_login() {
                    let username = login.username().to_owned();
                    let secure = session.is_secure();
                    // Same shared failure budget as SMTP AUTH; a throttled attempt
                    // fails without reaching the passdb.
                    let keys = crate::failure_throttle::LoginKeys::new(Some(peer), &username);
                    let check = async {
                        match passdb {
                            Some(passdb) => match passdb
                                .authenticate(login.username(), login.password(), secure)
                                .await
                            {
                                Ok(crate::login_passdb::LoginCheck::Verified {
                                    username,
                                    domain,
                                }) => {
                                    if let Some(tracked) = tracked {
                                        let name = match domain.as_deref() {
                                            Some(domain) => format!("{username}@{domain}"),
                                            None => username.clone(),
                                        };
                                        tracked.set_user(&name);
                                    }
                                    let user = crate::imap::AuthenticatedUser { username, domain };
                                    match home_lookup {
                                        Some(lookup) => match lookup.lookup(&user).await {
                                            Ok(home) => {
                                                if session
                                                    .set_home_override(&user, home.as_deref())
                                                    .is_err()
                                                {
                                                    DeferredPop3Result::Unavailable
                                                } else {
                                                    DeferredPop3Result::Approved(user)
                                                }
                                            }
                                            Err(_) => DeferredPop3Result::Unavailable,
                                        },
                                        None => DeferredPop3Result::Approved(user),
                                    }
                                }
                                Ok(crate::login_passdb::LoginCheck::Rejected) => {
                                    DeferredPop3Result::Rejected
                                }
                                Err(crate::login_passdb::PassdbError::TlsRequired) => {
                                    DeferredPop3Result::Rejected
                                }
                                Err(_) => DeferredPop3Result::Unavailable,
                            },
                            None => DeferredPop3Result::Unavailable,
                        }
                    };
                    let result = crate::failure_throttle::guarded_login(
                        throttle,
                        &keys,
                        check,
                        DeferredPop3Result::Rejected,
                        |result| match result {
                            DeferredPop3Result::Approved(_) => {
                                crate::failure_throttle::Verdict::Success
                            }
                            DeferredPop3Result::Rejected => {
                                crate::failure_throttle::Verdict::Failure
                            }
                            DeferredPop3Result::Unavailable
                            | DeferredPop3Result::TooManyConnections => {
                                crate::failure_throttle::Verdict::Unavailable
                            }
                        },
                    )
                    .await;
                    let (result, reserved) = match result {
                        DeferredPop3Result::Approved(user) => match slot.reserve(&user) {
                            Some(reserved) => (DeferredPop3Result::Approved(user), Some(reserved)),
                            None => (DeferredPop3Result::TooManyConnections, None),
                        },
                        result => (result, None),
                    };
                    if let Some(auditor) = auditor {
                        let outcome = match &result {
                            DeferredPop3Result::Approved(_) => {
                                crate::login_audit::LoginOutcome::Success
                            }
                            DeferredPop3Result::Rejected => {
                                crate::login_audit::LoginOutcome::Failure
                            }
                            DeferredPop3Result::Unavailable
                            | DeferredPop3Result::TooManyConnections => {
                                crate::login_audit::LoginOutcome::Unavailable
                            }
                        };
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        let line = auditor.record(
                            crate::login_audit::LoginService::Pop3,
                            outcome,
                            &username,
                            peer,
                            secure,
                            now,
                        );
                        eprintln!("{line}");
                    }
                    let reply = blocking_io(|| session.complete_deferred_login(result));
                    // A locked or unavailable maildrop fails the login: the slot moves only on success.
                    if let Some(reserved) = reserved
                        && session.state() == SessionState::Transaction
                    {
                        slot.commit(reserved);
                    }
                    let closes = reply.closes();
                    stream
                        .write_all(reply.bytes())
                        .await
                        .map_err(|_| "pop3 write failed")?;
                    stream.flush().await.map_err(|_| "pop3 flush failed")?;
                    if closes {
                        break 'session;
                    }
                }
                if session.take_starttls() {
                    // Pipelined cleartext after STLS is discarded.
                    return Ok(Pop3LoopEnd::StartTls);
                }
                if closes {
                    break 'session;
                }
            }
        }
    }
    Ok(Pop3LoopEnd::Closed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_failed_logins_close_the_connection() {
        let mut store = MemoryStore::new(MemoryStoreLimits::default()).unwrap();
        store.add_account("alice", b"secret").unwrap();
        let mut session = Pop3Session::new(&mut store, Pop3Limits::default()).unwrap();
        for _ in 1..MAX_AUTH_FAILURES {
            assert!(session.handle_command(b"USER alice").is_ok());
            let reply = session.handle_command(b"PASS wrong");
            assert_eq!(reply.bytes(), b"-ERR authentication failed\r\n");
            assert!(!reply.closes());
        }
        assert!(session.handle_command(b"USER alice").is_ok());
        let reply = session.handle_command(b"PASS wrong");
        assert_eq!(reply.bytes(), b"-ERR too many failed logins\r\n");
        assert!(reply.closes());
    }
}
