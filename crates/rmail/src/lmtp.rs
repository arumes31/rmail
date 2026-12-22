//! Bounded LMTP (RFC 2033) session subset with an in-memory recipient sink.
//!
//! The module implements the LMTP command/data framing needed to exercise
//! delivery semantics without opening a socket:
//!
//! * `LHLO`, `MAIL FROM`, `RCPT TO`, `DATA`, `RSET`, `NOOP` and `QUIT`;
//! * dot-unstuffing and per-recipient replies after the final dot;
//! * command-line, message-size, data-line and recipient-count limits.
//!
//! It deliberately does not implement BDAT/CHUNKING, DSN, SMTPUTF8, PIPELINING
//! reordering, a network listener, a delivery queue, or Dovecot integration.
//! [`RecipientSink`] is the seam where a real local delivery agent belongs.
//! A `250` after `DATA` is only produced when the sink accepted responsibility;
//! message-level failures return one failure reply per accepted recipient.

use std::fmt;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

pub const DEFAULT_MAX_COMMAND_LINE_BYTES: usize = 510;
pub const DEFAULT_MAX_MESSAGE_BYTES: usize = 52_428_800; // 50 MiB, SMTP SIZE
pub const DEFAULT_MAX_LINE_BYTES: usize = 998;
pub const DEFAULT_MAX_RECIPIENTS: usize = 100;

/// Upper bound for an envelope path, including angle brackets.
const MAX_PATH_BYTES: usize = 320;
/// Bound human-readable reply text obtained from the sink.
const MAX_REPLY_TEXT_BYTES: usize = 256;

/// Explicit local resource policy, separate from the LMTP grammar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Command octets, excluding CRLF.
    pub max_command_line_bytes: usize,
    /// Message octets after dot-unstuffing, including CRLF line endings.
    pub max_message_bytes: usize,
    /// Data octets per line, excluding CRLF.
    pub max_line_bytes: usize,
    /// Successful `RCPT TO` commands per transaction.
    pub max_recipients: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_command_line_bytes: DEFAULT_MAX_COMMAND_LINE_BYTES,
            max_message_bytes: DEFAULT_MAX_MESSAGE_BYTES,
            max_line_bytes: DEFAULT_MAX_LINE_BYTES,
            max_recipients: DEFAULT_MAX_RECIPIENTS,
        }
    }
}

impl Limits {
    pub fn validate(self) -> Result<(), ConfigError> {
        if !(16..=65_536).contains(&self.max_command_line_bytes)
            || !(1..=1_073_741_824).contains(&self.max_message_bytes)
            || !(16..=65_536).contains(&self.max_line_bytes)
            || !(1..=16_384).contains(&self.max_recipients)
        {
            return Err(ConfigError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub hostname: String,
    pub limits: Limits,
    /// Speak SMTP (EHLO/HELO, one final DATA reply) instead of LMTP.
    pub smtp: bool,
    /// SMTP only: offer STARTTLS until TLS is active.
    pub starttls: bool,
    /// SMTP only: AUTH is offered and accepted only over TLS.
    pub auth_requires_tls: bool,
    /// Leave the client's HELO name and IP out of `Received` for
    /// authenticated senders (their home or mobile address).
    pub hide_authenticated_client: bool,
    /// `(directory, reserve bytes)`: refuse `MAIL` and the final SMTP DATA
    /// with 452 4.3.1 while that filesystem has less than the reserve plus
    /// one maximum-size message free, so intake never fills the data volume.
    pub storage_reserve: Option<(std::path::PathBuf, u64)>,
    /// DATA bytes all sessions of this process may buffer at once; a new
    /// `DATA` (or a message that would cross it) gets 451 4.3.2. At least
    /// `limits.max_message_bytes`. Unauthenticated SMTP sessions leave one
    /// maximum-size message of it to authenticated ones, and one client IP
    /// may hold at most [`PEER_DATA_MESSAGES`] maximum-size messages of it.
    pub max_inflight_data_bytes: usize,
    /// SMTP listeners ([`crate::mx::serve`]): concurrent sessions in total
    /// and per client IP.
    pub max_connections: usize,
    pub max_connections_per_ip: usize,
}

/// Free space kept on the data volume beyond one maximum-size message.
pub const STORAGE_RESERVE_BYTES: u64 = 256 * 1024 * 1024;
/// Default [`Config::max_inflight_data_bytes`]: five maximum-size messages,
/// well inside the 2 GiB container limit even with the per-message copies.
pub const DEFAULT_MAX_INFLIGHT_DATA_BYTES: usize = 5 * DEFAULT_MAX_MESSAGE_BYTES;
/// Rejected (5xx) recipients plus unknown commands after which an SMTP
/// session is closed with 421, so one connection cannot harvest addresses.
const MAX_SESSION_ERRORS: u8 = 10;

/// DATA bytes buffered right now by all sessions of this process.
static INFLIGHT_DATA_BYTES: AtomicUsize = AtomicUsize::new(0);
/// DATA bytes buffered right now per unauthenticated SMTP client address,
/// and per IPv6 /64 ([`crate::failure_throttle::client_bucket`]).
static INFLIGHT_PEER_BYTES: std::sync::Mutex<std::collections::BTreeMap<String, usize>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());
/// Maximum-size messages one unauthenticated client may buffer at once,
/// so a few trickling sessions of one host cannot fill the process budget.
pub const PEER_DATA_MESSAGES: usize = 2;
/// One IPv6 /64 together may hold this many times a single address's share:
/// large providers send from many hosts inside one prefix.
pub const PREFIX_SHARE: usize = 4;
/// An unauthenticated SMTP client holding more than [`SLOW_DATA_HELD`] must
/// send [`SLOW_DATA_BYTES`] per [`SLOW_DATA_WINDOW`], or it gets 421: a
/// buffered message is not parked in the budget by a trickle.
const SLOW_DATA_HELD: usize = 1024 * 1024;
const SLOW_DATA_BYTES: usize = 64 * 1024;
const SLOW_DATA_WINDOW: std::time::Duration = std::time::Duration::from_secs(30);
/// From the 354 to the final dot; a trickling client gets 421 after it.
const DATA_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10 * 60);
/// Bytes per second a declared `SIZE` is granted on top of [`DATA_DEADLINE`].
const MIN_DATA_RATE: u64 = 64 * 1024;

fn peer_bytes() -> std::sync::MutexGuard<'static, std::collections::BTreeMap<String, usize>> {
    INFLIGHT_PEER_BYTES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// `SMTP_MAX_INFLIGHT_DATA_MB` (50..=16384 MiB, at least one maximum-size
/// message): [`Config::max_inflight_data_bytes`]; unset keeps the default.
pub fn inflight_data_budget(
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<usize, &'static str> {
    let Some(value) = lookup("SMTP_MAX_INFLIGHT_DATA_MB") else {
        return Ok(DEFAULT_MAX_INFLIGHT_DATA_BYTES);
    };
    value
        .trim()
        .parse::<usize>()
        .ok()
        .filter(|mb| (50..=16_384).contains(mb))
        .map(|mb| mb * 1024 * 1024)
        .ok_or("SMTP_MAX_INFLIGHT_DATA_MB must be 50 to 16384")
}

impl Config {
    pub fn new(hostname: impl Into<String>) -> Self {
        Self {
            hostname: hostname.into(),
            limits: Limits::default(),
            smtp: false,
            starttls: false,
            auth_requires_tls: true,
            hide_authenticated_client: false,
            storage_reserve: None,
            max_inflight_data_bytes: DEFAULT_MAX_INFLIGHT_DATA_BYTES,
            max_connections: crate::mx::MAX_CONNECTIONS,
            max_connections_per_ip: crate::mx::MAX_CONNECTIONS_PER_IP,
        }
    }

    /// Inbound SMTP (MX) profile of the same bounded session.
    pub fn smtp(hostname: impl Into<String>, starttls: bool) -> Self {
        Self {
            smtp: true,
            starttls,
            ..Self::new(hostname)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    InvalidHostname,
    InvalidLimits,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "LMTP configuration: {self:?}")
    }
}

impl std::error::Error for ConfigError {}

/// A per-recipient SMTP/LMTP failure. `code` should be a 4xx or 5xx reply;
/// the session normalizes anything else to 451.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub code: u16,
    pub status: String,
    pub text: String,
}

impl Failure {
    pub fn new(code: u16, status: impl Into<String>, text: impl Into<String>) -> Self {
        Self {
            code,
            status: status.into(),
            text: text.into(),
        }
    }

    pub fn temporary(status: impl Into<String>, text: impl Into<String>) -> Self {
        Self::new(451, status, text)
    }

    pub fn permanent(status: impl Into<String>, text: impl Into<String>) -> Self {
        Self::new(550, status, text)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RcptResult {
    Accepted,
    Rejected(Failure),
}

/// Result of an SMTP AUTH attempt checked by the sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthResult {
    Accepted,
    Rejected,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryResult {
    Delivered,
    Failed(Failure),
}

/// Delivery seam used by `RCPT TO` and the final `DATA` replies. Implementors
/// must not retain or report a message after returning `Failed`.
pub trait RecipientSink {
    fn rcpt(&mut self, address: &str) -> RcptResult;
    fn deliver(&mut self, address: &str, message: &[u8]) -> DeliveryResult;
    /// The accepted envelope sender for the current transaction, if the sink
    /// needs it (for example to forward copies). Default no-op for sinks that
    /// only deliver locally.
    fn set_sender(&mut self, _sender: Option<&str>) {}
    /// SMTP: whether this sink offers AUTH (submission).
    fn auth_offered(&self) -> bool {
        false
    }
    /// SMTP: verify one AUTH attempt.
    fn authenticate(&mut self, _login: &str, _password: &[u8]) -> AuthResult {
        AuthResult::Unavailable
    }
    /// SMTP: accept or refuse `MAIL FROM` (`None` is the null sender) before
    /// [`Self::set_sender`]; e.g. authentication and sender ownership.
    fn check_mail(&mut self, _sender: Option<&str>) -> Option<Failure> {
        None
    }
    /// SMTP: refuse `DATA` for this recipient set (e.g. sending limits).
    fn check_data(&mut self, _recipients: &[String]) -> Option<Failure> {
        None
    }
    /// SMTP: the connecting client after each EHLO/HELO (for content filters).
    fn set_client(&mut self, _peer: Option<std::net::IpAddr>, _helo: &str) {}
    /// SMTP mode: accept the whole transaction with one reply. The default
    /// delivers per recipient and reports the first failure.
    fn accept(&mut self, recipients: &[String], message: &[u8]) -> DeliveryResult {
        for recipient in recipients {
            if let DeliveryResult::Failed(failure) = self.deliver(recipient, message) {
                return DeliveryResult::Failed(failure);
            }
        }
        DeliveryResult::Delivered
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveredMessage {
    pub recipient: String,
    pub content: Vec<u8>,
}

/// In-memory recipient sink for tests. Known recipients are accepted; unknown
/// recipients are rejected. Delivery can be failed per recipient.
#[derive(Debug, Default)]
pub struct InMemorySink {
    users: Vec<String>,
    failures: Vec<(String, Failure)>,
    delivered: Vec<DeliveredMessage>,
}

impl InMemorySink {
    pub fn new<I, S>(users: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            users: users.into_iter().map(Into::into).collect(),
            failures: Vec::new(),
            delivered: Vec::new(),
        }
    }

    pub fn fail_delivery(&mut self, recipient: impl Into<String>, failure: Failure) {
        self.failures.push((recipient.into(), failure));
    }

    pub fn delivered(&self) -> &[DeliveredMessage] {
        &self.delivered
    }
}

impl RecipientSink for InMemorySink {
    fn rcpt(&mut self, address: &str) -> RcptResult {
        if self.users.iter().any(|user| user == address) {
            RcptResult::Accepted
        } else {
            RcptResult::Rejected(Failure::permanent("5.1.1", "No such user here"))
        }
    }

    fn deliver(&mut self, address: &str, message: &[u8]) -> DeliveryResult {
        if let Some((_, failure)) = self
            .failures
            .iter()
            .find(|(recipient, _)| recipient == address)
        {
            return DeliveryResult::Failed(failure.clone());
        }
        if !self.users.iter().any(|user| user == address) {
            return DeliveryResult::Failed(Failure::permanent("5.1.1", "No such user here"));
        }
        self.delivered.push(DeliveredMessage {
            recipient: address.to_owned(),
            content: message.to_vec(),
        });
        DeliveryResult::Delivered
    }
}

#[derive(Debug, Clone, Default)]
struct Transaction {
    mail_from: Option<String>,
    recipients: Vec<String>,
    /// `SIZE=` from MAIL FROM: a large declared message gets more DATA time.
    declared_size: Option<u64>,
}

#[derive(Debug)]
struct DataState {
    message: Vec<u8>,
    line: Vec<u8>,
    line_cr: bool,
    bare_line_ending: bool,
    too_large: bool,
    line_too_long: bool,
    /// The process-wide DATA budget ran out while buffering.
    over_budget: bool,
    /// Bytes already charged to global [`INFLIGHT_DATA_BYTES`] / [`INFLIGHT_PEER_BYTES`].
    charged: usize,
    /// Unflushed bytes since the last 64 KiB batch charge.
    pending_charge: usize,
    /// Process budget this session may fill: [`Session::data_budget`].
    budget: usize,
    /// Unauthenticated SMTP client: its address and, for IPv6, its /64,
    /// each with its cap. Empty for every other session.
    peers: Vec<(String, usize)>,
    /// Octets received since `window` began: [`SLOW_DATA_WINDOW`].
    window: std::time::Instant,
    window_bytes: usize,
    started: std::time::Instant,
    /// [`DATA_DEADLINE`] plus the declared size at [`MIN_DATA_RATE`].
    deadline: std::time::Duration,
}

impl Drop for DataState {
    fn drop(&mut self) {
        self.release();
    }
}

impl DataState {
    /// Give the buffered message and its share of the budgets back: at the
    /// end, and as soon as the message can only be refused.
    fn release(&mut self) {
        self.message = Vec::new();
        INFLIGHT_DATA_BYTES.fetch_sub(self.charged, Ordering::Relaxed);
        if !self.peers.is_empty() {
            let mut held = peer_bytes();
            for (peer, _) in &self.peers {
                if let Some(bytes) = held.get_mut(peer) {
                    *bytes = bytes.saturating_sub(self.charged);
                    if *bytes == 0 {
                        held.remove(peer);
                    }
                }
            }
        }
        self.charged = 0;
        self.pending_charge = 0;
    }

    fn new(budget: usize, peers: Vec<(String, usize)>) -> Self {
        Self {
            message: Vec::new(),
            line: Vec::new(),
            line_cr: false,
            bare_line_ending: false,
            too_large: false,
            line_too_long: false,
            over_budget: false,
            charged: 0,
            pending_charge: 0,
            budget,
            peers,
            window: std::time::Instant::now(),
            window_bytes: 0,
            started: std::time::Instant::now(),
            deadline: DATA_DEADLINE,
        }
    }

    fn flush_charge(&mut self, extra: usize) -> bool {
        let bytes = self.pending_charge + extra;
        if bytes == 0 {
            return true;
        }
        if INFLIGHT_DATA_BYTES.fetch_add(bytes, Ordering::Relaxed) + bytes > self.budget {
            INFLIGHT_DATA_BYTES.fetch_sub(bytes, Ordering::Relaxed);
            return false;
        }
        if !self.peers.is_empty() {
            let mut held = peer_bytes();
            let full = self
                .peers
                .iter()
                .any(|(peer, cap)| held.get(peer).copied().unwrap_or(0) + bytes > *cap);
            if full {
                drop(held);
                INFLIGHT_DATA_BYTES.fetch_sub(bytes, Ordering::Relaxed);
                return false;
            }
            for (peer, _) in &self.peers {
                if let Some(used) = held.get_mut(peer) {
                    *used += bytes;
                } else {
                    held.insert(peer.clone(), bytes);
                }
            }
        }
        self.charged += bytes;
        self.pending_charge = 0;
        true
    }

    fn append_line(&mut self, line: &[u8], limits: Limits) {
        // A message that can only be refused holds no memory or budget.
        if self.over_budget || self.too_large || self.line_too_long {
            return;
        }
        let line = if line.first() == Some(&b'.') {
            &line[1..]
        } else {
            line
        };
        if line.len() > limits.max_line_bytes {
            self.line_too_long = true;
            return self.release();
        }
        if self.message.len() + line.len() + 2 > limits.max_message_bytes {
            self.too_large = true;
            return self.release();
        }
        let bytes = line.len() + 2;
        if self.pending_charge + bytes >= 64 * 1024 {
            if !self.flush_charge(bytes) {
                self.over_budget = true;
                return self.release();
            }
        } else {
            self.pending_charge += bytes;
        }
        self.message.extend_from_slice(line);
        self.message.extend_from_slice(b"\r\n");
    }
}

/// Bounded LMTP session. The caller owns the transport, calls
/// [`Session::greeting`] once, and passes received octets to [`Session::feed`].
pub struct Session<S> {
    config: Config,
    sink: S,
    saw_lhlo: bool,
    transaction: Transaction,
    data: Option<DataState>,
    line: Vec<u8>,
    line_cr: bool,
    closed: bool,
    stats: Option<std::sync::Arc<crate::dovecot_stats::DovecotStats>>,
    /// SMTP: peer address and HELO name for the Received trace header.
    peer: Option<std::net::IpAddr>,
    helo: String,
    tls: bool,
    starttls_pending: bool,
    authenticated: bool,
    auth_account: Option<String>,
    auth_step: Option<AuthStep>,
    auth_failures: u8,
    /// SMTP: rejected (5xx) recipients and unknown commands so far.
    errors: u8,
    recorder: Option<crate::stats::StatsRecorder>,
}

#[derive(Debug)]
enum AuthStep {
    Plain,
    LoginUser,
    LoginPassword(String),
}

/// Failed AUTH attempts before the connection is closed.
const MAX_AUTH_FAILURES: u8 = 3;

impl<S> Session<S>
where
    S: RecipientSink,
{
    pub fn new(config: Config, sink: S) -> Result<Self, ConfigError> {
        config.limits.validate()?;
        validate_hostname(&config.hostname)?;
        // A smaller budget could never take one maximum-size message.
        if config.max_inflight_data_bytes < config.limits.max_message_bytes
            || config.max_connections == 0
            || config.max_connections_per_ip == 0
        {
            return Err(ConfigError::InvalidLimits);
        }
        Ok(Self {
            config,
            sink,
            saw_lhlo: false,
            transaction: Transaction::default(),
            data: None,
            line: Vec::with_capacity(DEFAULT_MAX_COMMAND_LINE_BYTES),
            line_cr: false,
            closed: false,
            stats: None,
            peer: None,
            helo: String::new(),
            tls: false,
            starttls_pending: false,
            authenticated: false,
            auth_account: None,
            auth_step: None,
            auth_failures: 0,
            errors: 0,
            recorder: None,
        })
    }

    /// SMTP: count recipients, messages, rejects, AUTH and TLS sessions.
    pub fn with_recorder(mut self, recorder: crate::stats::StatsRecorder) -> Self {
        self.recorder = Some(recorder);
        self
    }

    fn count(&self, counter: crate::stats::Counter) {
        if let Some(recorder) = &self.recorder {
            recorder.add(counter, 1);
        }
    }

    /// SMTP: record the connecting peer for the Received header.
    pub fn with_peer(mut self, peer: std::net::IpAddr) -> Self {
        self.peer = Some(peer);
        self
    }

    /// True once a `220` STARTTLS reply was produced: the caller writes the
    /// pending replies, runs the TLS handshake and calls [`Self::tls_started`].
    pub fn starttls_requested(&self) -> bool {
        self.starttls_pending
    }

    /// True while inside DATA body accumulation (used to avoid per-chunk blocking hops).
    pub(crate) fn in_data_body(&self) -> bool {
        self.data.is_some()
    }

    /// TLS is active (implicit or after STARTTLS); RFC 3207 resets the state.
    pub fn tls_started(&mut self) {
        self.starttls_pending = false;
        self.tls = true;
        self.count(crate::stats::Counter::TlsSessions);
        self.saw_lhlo = false;
        self.authenticated = false;
        self.auth_account = None;
        self.auth_step = None;
        self.transaction = Transaction::default();
        self.line.clear();
        self.line_cr = false;
    }

    /// Attach the shared service statistics; final `DATA` replies then count
    /// delivered, deferred (4xx) and rejected (5xx) recipients.
    pub fn with_stats(mut self, stats: std::sync::Arc<crate::dovecot_stats::DovecotStats>) -> Self {
        self.stats = Some(stats);
        self
    }

    pub fn greeting(&self) -> Vec<u8> {
        let protocol = if self.config.smtp { "ESMTP" } else { "LMTP" };
        format!("220 {} {protocol} ready\r\n", self.config.hostname).into_bytes()
    }

    /// Consume received octets and return octets to send. At most one command
    /// line, one data line and one bounded message are retained.
    pub fn feed(&mut self, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        if self
            .data
            .as_ref()
            .is_some_and(|data| data.started.elapsed() > data.deadline)
        {
            reply(
                &mut out,
                421,
                "4.4.2",
                "DATA time limit exceeded, closing connection",
            );
            self.closed = true;
            self.data = None;
            self.transaction = Transaction::default();
            return out;
        }
        if let Some(data) = self.data.as_mut().filter(|data| !data.peers.is_empty())
            && data.window.elapsed() >= SLOW_DATA_WINDOW
        {
            if data.charged > SLOW_DATA_HELD && data.window_bytes < SLOW_DATA_BYTES {
                reply(&mut out, 421, "4.4.2", "DATA too slow, closing connection");
                self.closed = true;
                self.data = None;
                self.transaction = Transaction::default();
                return out;
            }
            data.window = std::time::Instant::now();
            data.window_bytes = 0;
        }
        for &byte in input {
            // STARTTLS ends cleartext parsing; pipelined bytes are discarded.
            if self.closed || self.starttls_pending {
                break;
            }
            if let Some(data) = self.data.as_mut() {
                // Counted here, so a body pipelined behind DATA counts too.
                data.window_bytes = data.window_bytes.saturating_add(1);
                self.consume_data_byte(byte, &mut out);
            } else {
                self.consume_command_byte(byte, &mut out);
            }
        }
        // Flush any remaining sub-batch bytes once per read chunk (exact accounting, low lock contention).
        if let Some(data) = self.data.as_mut()
            && !data.over_budget
            && !data.too_large
            && !data.line_too_long
            && !data.flush_charge(0)
        {
            data.over_budget = true;
            data.release();
        }
        out
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// How long the transport may wait for the next read: `idle`, but only
    /// [`SLOW_DATA_WINDOW`] while an unauthenticated client holds more than
    /// [`SLOW_DATA_HELD`], so a silent one cannot park its buffer.
    pub fn read_timeout(&self, idle: std::time::Duration) -> std::time::Duration {
        match &self.data {
            Some(data) if !data.peers.is_empty() && data.charged > SLOW_DATA_HELD => {
                idle.min(SLOW_DATA_WINDOW)
            }
            _ => idle,
        }
    }

    pub fn sink(&self) -> &S {
        &self.sink
    }

    pub fn sink_mut(&mut self) -> &mut S {
        &mut self.sink
    }

    fn consume_command_byte(&mut self, byte: u8, out: &mut Vec<u8>) {
        if self.line_cr {
            self.line_cr = false;
            if byte != b'\n' {
                self.fail_and_close(out, "Bare CR in command line.");
                return;
            }
            let line = std::mem::take(&mut self.line);
            self.handle_command(&line, out);
            return;
        }
        match byte {
            b'\r' => self.line_cr = true,
            b'\n' => self.fail_and_close(out, "Bare LF in command line."),
            _ => {
                if self.line.len() >= self.command_line_limit() {
                    self.fail_and_close(out, "Command line too long.");
                    return;
                }
                self.line.push(byte);
            }
        }
    }

    /// RFC 4954 4: an `AUTH` command and the responses to its challenges may
    /// be up to 12288 octets (a long password in base64); other commands keep
    /// the configured limit.
    fn command_line_limit(&self) -> usize {
        const AUTH_LINE_BYTES: usize = 12_288;
        let auth = self.config.smtp
            && (self.auth_step.is_some()
                || self
                    .line
                    .get(..5)
                    .is_some_and(|verb| verb.eq_ignore_ascii_case(b"AUTH ")));
        if auth {
            AUTH_LINE_BYTES.max(self.config.limits.max_command_line_bytes)
        } else {
            self.config.limits.max_command_line_bytes
        }
    }

    fn handle_command(&mut self, line: &[u8], out: &mut Vec<u8>) {
        let Ok(text) = std::str::from_utf8(line) else {
            reply(out, 501, "5.5.4", "Command line is not valid UTF-8");
            return;
        };
        if self.auth_step.is_some() {
            return self.handle_auth_line(text, out);
        }
        if text.is_empty() {
            self.unrecognized(out);
            return;
        }
        let (verb, rest) = match text.find(' ') {
            Some(index) => (&text[..index], text[index + 1..].trim_start_matches(' ')),
            None => (text, ""),
        };
        if !verb.is_ascii() {
            self.unrecognized(out);
            return;
        }
        match verb.to_ascii_uppercase().as_str() {
            "LHLO" if !self.config.smtp => self.handle_lhlo(rest, out),
            "MAIL" => self.handle_mail(rest, out),
            "RCPT" => self.handle_rcpt(rest, out),
            "DATA" => self.handle_data(out),
            "RSET" => self.handle_rset(out),
            "NOOP" => reply(out, 250, "2.0.0", "Ok"),
            "QUIT" => {
                reply(
                    out,
                    221,
                    "2.0.0",
                    &format!("{} closing connection", self.config.hostname),
                );
                self.closed = true;
                self.line.clear();
                self.transaction = Transaction::default();
            }
            "HELO" | "EHLO" if self.config.smtp => {
                self.handle_ehlo(rest, verb.eq_ignore_ascii_case("EHLO"), out)
            }
            "STARTTLS" if self.config.smtp => self.handle_starttls(rest, out),
            "AUTH" if self.config.smtp => self.handle_auth(rest, out),
            "HELO" | "EHLO" => {
                reply(out, 500, "5.5.1", "This service requires LHLO");
            }
            _ => self.unrecognized(out),
        }
    }

    fn handle_lhlo(&mut self, domain: &str, out: &mut Vec<u8>) {
        if domain.is_empty() {
            reply(out, 501, "5.5.4", "LHLO requires a domain");
            return;
        }
        if domain.len() > 255 || domain.chars().any(|character| character.is_control()) {
            reply(out, 501, "5.5.4", "Invalid LHLO domain");
            return;
        }
        self.saw_lhlo = true;
        self.transaction = Transaction::default();
        out.extend_from_slice(format!("250-{}\r\n", self.config.hostname).as_bytes());
        out.extend_from_slice(b"250-PIPELINING\r\n");
        out.extend_from_slice(b"250-ENHANCEDSTATUSCODES\r\n");
        out.extend_from_slice(b"250-8BITMIME\r\n");
        out.extend_from_slice(
            format!("250 SIZE {}\r\n", self.config.limits.max_message_bytes).as_bytes(),
        );
    }

    fn handle_ehlo(&mut self, domain: &str, extended: bool, out: &mut Vec<u8>) {
        if domain.is_empty()
            || domain.len() > 255
            || domain.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            reply(out, 501, "5.5.4", "Invalid HELO domain");
            return;
        }
        self.saw_lhlo = true;
        self.helo = domain.to_owned();
        self.transaction = Transaction::default();
        self.sink.set_client(self.peer, domain);
        if !extended {
            out.extend_from_slice(format!("250 {}\r\n", self.config.hostname).as_bytes());
            return;
        }
        out.extend_from_slice(format!("250-{}\r\n", self.config.hostname).as_bytes());
        out.extend_from_slice(b"250-PIPELINING\r\n");
        out.extend_from_slice(b"250-ENHANCEDSTATUSCODES\r\n");
        out.extend_from_slice(b"250-8BITMIME\r\n");
        if self.config.starttls && !self.tls {
            out.extend_from_slice(b"250-STARTTLS\r\n");
        }
        if self.auth_available() && !self.authenticated {
            out.extend_from_slice(b"250-AUTH PLAIN LOGIN\r\n");
        }
        out.extend_from_slice(
            format!("250 SIZE {}\r\n", self.config.limits.max_message_bytes).as_bytes(),
        );
    }

    fn handle_starttls(&mut self, rest: &str, out: &mut Vec<u8>) {
        if !rest.is_empty() {
            reply(out, 501, "5.5.4", "STARTTLS takes no parameters");
        } else if !self.config.starttls || self.tls {
            reply(out, 454, "4.7.0", "TLS not available");
        } else {
            reply(out, 220, "2.0.0", "Ready to start TLS");
            self.starttls_pending = true;
        }
    }

    fn auth_available(&self) -> bool {
        self.sink.auth_offered() && (self.tls || !self.config.auth_requires_tls)
    }

    fn handle_auth(&mut self, rest: &str, out: &mut Vec<u8>) {
        if !self.saw_lhlo {
            return reply(out, 503, "5.5.1", self.greet_first());
        }
        if self.authenticated {
            return reply(out, 503, "5.5.1", "Already authenticated");
        }
        if self.transaction.mail_from.is_some() {
            return reply(out, 503, "5.5.1", "AUTH not permitted during a transaction");
        }
        if !self.sink.auth_offered() {
            return reply(out, 502, "5.5.1", "AUTH not available");
        }
        if !self.auth_available() {
            return reply(
                out,
                538,
                "5.7.11",
                "Encryption required for requested authentication mechanism",
            );
        }
        let (mechanism, initial) = match rest.split_once(' ') {
            Some((mechanism, initial)) => (mechanism, Some(initial)),
            None => (rest, None),
        };
        match (mechanism.to_ascii_uppercase().as_str(), initial) {
            ("PLAIN", Some(initial)) => self.finish_plain(initial, out),
            ("PLAIN", None) => {
                self.auth_step = Some(AuthStep::Plain);
                out.extend_from_slice(b"334 \r\n");
            }
            ("LOGIN", None) => {
                self.auth_step = Some(AuthStep::LoginUser);
                out.extend_from_slice(b"334 VXNlcm5hbWU6\r\n");
            }
            ("LOGIN", Some(user)) => match decode_base64(user) {
                Some(user) => {
                    self.auth_step = Some(AuthStep::LoginPassword(user));
                    out.extend_from_slice(b"334 UGFzc3dvcmQ6\r\n");
                }
                None => reply(out, 501, "5.5.2", "Invalid base64 data"),
            },
            _ => reply(out, 504, "5.5.4", "Unrecognized authentication mechanism"),
        }
    }

    fn handle_auth_line(&mut self, line: &str, out: &mut Vec<u8>) {
        let step = self.auth_step.take();
        if line == "*" {
            return reply(out, 501, "5.0.0", "Authentication cancelled");
        }
        match step {
            Some(AuthStep::Plain) => self.finish_plain(line, out),
            Some(AuthStep::LoginUser) => match decode_base64(line) {
                Some(user) => {
                    self.auth_step = Some(AuthStep::LoginPassword(user));
                    out.extend_from_slice(b"334 UGFzc3dvcmQ6\r\n");
                }
                None => reply(out, 501, "5.5.2", "Invalid base64 data"),
            },
            Some(AuthStep::LoginPassword(user)) => {
                use base64::Engine as _;
                match base64::engine::general_purpose::STANDARD.decode(line) {
                    Ok(password) => self.finish_auth(&user, &password, out),
                    Err(_) => reply(out, 501, "5.5.2", "Invalid base64 data"),
                }
            }
            None => {}
        }
    }

    fn finish_plain(&mut self, encoded: &str, out: &mut Vec<u8>) {
        use base64::Engine as _;
        let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded) else {
            return reply(out, 501, "5.5.2", "Invalid base64 data");
        };
        // RFC 4616: authzid NUL authcid NUL password; a differing authzid is refused.
        let mut parts = decoded.splitn(3, |byte| *byte == 0);
        let (Some(authzid), Some(login), Some(password)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return reply(out, 501, "5.5.2", "Invalid PLAIN credentials");
        };
        let Ok(login) = std::str::from_utf8(login) else {
            return reply(out, 501, "5.5.2", "Invalid PLAIN credentials");
        };
        if !authzid.is_empty() && authzid != login.as_bytes() {
            return self.auth_failed(out);
        }
        let login = login.to_owned();
        self.finish_auth(&login, password, out);
    }

    fn finish_auth(&mut self, login: &str, password: &[u8], out: &mut Vec<u8>) {
        match self.sink.authenticate(login, password) {
            AuthResult::Accepted => {
                self.authenticated = true;
                self.auth_account = Some(login.to_ascii_lowercase());
                self.count(crate::stats::Counter::AuthSuccess);
                reply(out, 235, "2.7.0", "Authentication successful");
            }
            AuthResult::Rejected => self.auth_failed(out),
            AuthResult::Unavailable => reply(out, 454, "4.7.0", "Temporary authentication failure"),
        }
    }

    fn auth_failed(&mut self, out: &mut Vec<u8>) {
        self.auth_failures += 1;
        self.count(crate::stats::Counter::AuthFailure);
        reply(out, 535, "5.7.8", "Authentication credentials invalid");
        if self.auth_failures >= MAX_AUTH_FAILURES {
            reply(out, 421, "4.7.0", "Too many authentication failures");
            self.closed = true;
        }
    }

    fn unrecognized(&mut self, out: &mut Vec<u8>) {
        reply(out, 500, "5.5.1", "Command unrecognized");
        self.session_error(out);
    }

    /// SMTP: count one session error; at the cap, 421 and close. Temporary
    /// (4xx) refusals do not count, so greylisting or a full mailbox never
    /// cuts off a legitimate sender.
    fn session_error(&mut self, out: &mut Vec<u8>) {
        if !self.config.smtp || self.closed {
            return;
        }
        self.errors = self.errors.saturating_add(1);
        if self.errors >= MAX_SESSION_ERRORS {
            reply(out, 421, "4.7.0", "Too many errors, closing connection");
            self.closed = true;
            self.transaction = Transaction::default();
        }
    }

    fn handle_mail(&mut self, rest: &str, out: &mut Vec<u8>) {
        if !self.saw_lhlo {
            reply(out, 503, "5.5.1", self.greet_first());
            return;
        }
        if self.transaction.mail_from.is_some() {
            reply(out, 503, "5.5.1", "Nested MAIL command");
            return;
        }
        let parsed = match parse_path(rest, PathKind::Mail) {
            Ok(parsed) => parsed,
            Err(error) => {
                error.reply(out);
                return;
            }
        };
        if parsed
            .declared_size
            .is_some_and(|size| size > self.config.limits.max_message_bytes as u64)
        {
            reply(
                out,
                552,
                "5.3.4",
                "Message size exceeds fixed maximum message size",
            );
            return;
        }
        if self.storage_low() {
            return reply(out, 452, "4.3.1", "Insufficient system storage");
        }
        if let Some(failure) = self
            .sink
            .check_mail(Some(parsed.address.as_str()).filter(|a| !a.is_empty()))
        {
            reply(out, failure.code, &failure.status, &failure.text);
            if (500..600).contains(&failure.code) {
                self.session_error(out);
            }
            return;
        }
        self.transaction.mail_from = Some(parsed.address);
        self.transaction.declared_size = parsed.declared_size;
        self.sink.set_sender(self.transaction.mail_from.as_deref());
        self.transaction.recipients.clear();
        reply(out, 250, "2.1.0", "Ok");
    }

    fn handle_rcpt(&mut self, rest: &str, out: &mut Vec<u8>) {
        if !self.saw_lhlo {
            reply(out, 503, "5.5.1", self.greet_first());
            return;
        }
        if self.transaction.mail_from.is_none() {
            reply(out, 503, "5.5.1", "Need MAIL before RCPT");
            return;
        }
        let parsed = match parse_path(rest, PathKind::Rcpt) {
            Ok(parsed) => parsed,
            Err(error) => {
                error.reply(out);
                return;
            }
        };
        if self.transaction.recipients.len() >= self.config.limits.max_recipients {
            reply(out, 452, "4.5.3", "Too many recipients");
            return;
        }
        match self.sink.rcpt(&parsed.address) {
            RcptResult::Accepted => {
                self.count(crate::stats::Counter::SmtpRecipients);
                self.transaction.recipients.push(parsed.address);
                reply(out, 250, "2.1.5", "Ok");
            }
            RcptResult::Rejected(failure) => {
                self.count(crate::stats::Counter::SmtpRejected);
                write_failure(out, &failure, &parsed.address);
                if (500..600).contains(&failure.code) {
                    self.session_error(out);
                }
            }
        }
    }

    fn handle_data(&mut self, out: &mut Vec<u8>) {
        if !self.saw_lhlo {
            reply(out, 503, "5.5.1", self.greet_first());
            return;
        }
        if self.transaction.mail_from.is_none() {
            reply(out, 503, "5.5.1", "Need MAIL before DATA");
            return;
        }
        if self.transaction.recipients.is_empty() {
            reply(out, 503, "5.5.1", "No valid recipients");
            return;
        }
        let budget = self.data_budget();
        let peers = self.data_peers();
        let held = peer_bytes();
        let peer_full = peers
            .iter()
            .any(|(peer, cap)| held.get(peer).is_some_and(|held| held >= cap));
        drop(held);
        if INFLIGHT_DATA_BYTES.load(Ordering::Relaxed) >= budget || peer_full {
            self.transaction = Transaction::default();
            return reply(out, 451, "4.3.2", "System busy, try again later");
        }
        if let Some(failure) = self.sink.check_data(&self.transaction.recipients) {
            self.transaction = Transaction::default();
            self.count(crate::stats::Counter::SmtpRejected);
            return reply(out, failure.code, &failure.status, &failure.text);
        }
        let mut data = DataState::new(budget, peers);
        // A slow but honest uplink still gets a declared large message in.
        data.deadline += std::time::Duration::from_secs(
            self.transaction.declared_size.unwrap_or(0) / MIN_DATA_RATE,
        );
        self.data = Some(data);
        out.extend_from_slice(b"354 Start mail input; end with <CRLF>.<CRLF>\r\n");
    }

    /// Authenticated SMTP and LMTP may fill the whole process budget;
    /// unauthenticated SMTP leaves one maximum-size message of it free.
    fn data_budget(&self) -> usize {
        let budget = self.config.max_inflight_data_bytes;
        if self.authenticated || !self.config.smtp {
            return budget;
        }
        budget
            .saturating_sub(self.config.limits.max_message_bytes)
            .max(self.config.limits.max_message_bytes)
    }

    /// The DATA caps of an SMTP client: unauthenticated clients are capped
    /// per IP (and IPv6 /64); signed-in accounts are capped to two maximum-size
    /// messages so one account cannot exhaust the process-wide DATA budget.
    fn data_peers(&self) -> Vec<(String, usize)> {
        if !self.config.smtp {
            return Vec::new();
        }
        if self.authenticated {
            return self
                .auth_account
                .as_deref()
                .map(|account| {
                    let cap = self
                        .config
                        .limits
                        .max_message_bytes
                        .saturating_mul(2)
                        .min(self.data_budget());
                    vec![(format!("user:{account}"), cap)]
                })
                .unwrap_or_default();
        }
        let cap = PEER_DATA_MESSAGES.saturating_mul(self.config.limits.max_message_bytes);
        let Some(ip) = self.peer else {
            return Vec::new();
        };
        let ip = ip.to_canonical();
        let mut peers = vec![(ip.to_string(), cap)];
        if ip.is_ipv6() {
            let prefix = crate::failure_throttle::client_bucket(ip);
            peers.push((prefix, cap.saturating_mul(PREFIX_SHARE)));
        }
        peers
    }

    fn handle_rset(&mut self, out: &mut Vec<u8>) {
        self.transaction = Transaction::default();
        reply(out, 250, "2.0.0", "Ok");
    }

    fn consume_data_byte(&mut self, byte: u8, out: &mut Vec<u8>) {
        let mut complete_line = false;
        let mut terminate = false;
        {
            let Some(data) = self.data.as_mut() else {
                return;
            };
            if data.line_cr {
                data.line_cr = false;
                if byte == b'\n' {
                    complete_line = true;
                } else {
                    data.bare_line_ending = true;
                }
            }
            if !complete_line {
                match byte {
                    b'\r' => data.line_cr = true,
                    b'\n' => {
                        data.bare_line_ending = true;
                        complete_line = true;
                    }
                    _ => {
                        // The limit is on the line without its stuffed dot.
                        let stuffed = usize::from(data.line.first() == Some(&b'.'));
                        if data.line.len() >= self.config.limits.max_line_bytes + stuffed {
                            if !data.line_too_long {
                                data.line_too_long = true;
                                data.release();
                            }
                        } else {
                            data.line.push(byte);
                        }
                    }
                }
            }
            if complete_line {
                let line = std::mem::take(&mut data.line);
                if line == b"." {
                    terminate = true;
                } else {
                    data.append_line(&line, self.config.limits);
                }
            }
        }
        if terminate && let Some(data) = self.data.take() {
            let bare = data.bare_line_ending;
            self.finish_data(data, out);
            if bare {
                // A "." beside a bare CR/LF may not end DATA at the next hop
                // (SMTP smuggling): the bytes after it are never commands.
                self.closed = true;
                self.line.clear();
                self.transaction = Transaction::default();
            }
        }
    }

    fn greet_first(&self) -> &'static str {
        if self.config.smtp {
            "Send EHLO first"
        } else {
            "Send LHLO first"
        }
    }

    fn finish_data(&mut self, data: DataState, out: &mut Vec<u8>) {
        if self.config.smtp {
            return self.finish_smtp_data(data, out);
        }
        let recipients = std::mem::take(&mut self.transaction.recipients);
        self.transaction.mail_from = None;
        if data.bare_line_ending {
            for recipient in &recipients {
                write_message_failure(
                    out,
                    recipient,
                    "550 5.5.2",
                    "Message content contains bare CR or LF",
                );
            }
            return;
        }
        if data.too_large {
            for recipient in &recipients {
                write_message_failure(
                    out,
                    recipient,
                    "552 5.3.4",
                    "Message size exceeds fixed maximum message size",
                );
            }
            return;
        }
        if data.line_too_long {
            for recipient in &recipients {
                write_message_failure(out, recipient, "550 5.5.2", "Message line too long");
            }
            return;
        }
        if data.over_budget {
            for recipient in &recipients {
                write_message_failure(out, recipient, "451 4.3.2", "System busy, try again later");
            }
            return;
        }
        for recipient in &recipients {
            match self.sink.deliver(recipient, &data.message) {
                DeliveryResult::Delivered => {
                    if let Some(stats) = &self.stats {
                        stats.increment(
                            crate::dovecot_stats::Service::Lmtp,
                            crate::dovecot_stats::Counter::Delivered,
                            1,
                        );
                    }
                    out.extend_from_slice(format!("250 2.1.5 <{}> Ok\r\n", recipient).as_bytes());
                }
                DeliveryResult::Failed(failure) => {
                    if let Some(stats) = &self.stats {
                        let counter = if failure.code / 100 == 4 {
                            crate::dovecot_stats::Counter::Deferred
                        } else {
                            crate::dovecot_stats::Counter::Rejected
                        };
                        stats.increment(crate::dovecot_stats::Service::Lmtp, counter, 1);
                    }
                    write_failure(out, &failure, recipient);
                }
            }
        }
    }

    /// SMTP has one final reply for the whole transaction.
    fn finish_smtp_data(&mut self, data: DataState, out: &mut Vec<u8>) {
        let before = out.len();
        self.finish_smtp_transaction(data, out);
        let counter = if out[before..].starts_with(b"250 ") {
            crate::stats::Counter::SmtpMessages
        } else {
            crate::stats::Counter::SmtpRejected
        };
        self.count(counter);
    }

    fn finish_smtp_transaction(&mut self, mut data: DataState, out: &mut Vec<u8>) {
        let recipients = std::mem::take(&mut self.transaction.recipients);
        self.transaction.mail_from = None;
        if data.bare_line_ending {
            return reply(out, 550, "5.5.2", "Message content contains bare CR or LF");
        }
        if !data.over_budget
            && !data.too_large
            && !data.line_too_long
            && !data.flush_charge(0)
        {
            data.over_budget = true;
            data.release();
        }
        if data.over_budget {
            return reply(out, 451, "4.3.2", "System busy, try again later");
        }
        let mut message = self.received_header().into_bytes();
        if data.too_large
            || message.len() + data.message.len() > self.config.limits.max_message_bytes
        {
            return reply(
                out,
                552,
                "5.3.4",
                "Message size exceeds fixed maximum message size",
            );
        }
        if data.line_too_long {
            return reply(out, 550, "5.5.2", "Message line too long");
        }
        // Checked again: sessions that passed MAIL together may have used it up.
        // shortcut: concurrent publishes can still race past this by a few
        // messages; move the check into the spool's publish under a lock if not enough.
        if self.storage_low() {
            return reply(out, 452, "4.3.1", "Insufficient system storage");
        }
        let mut body = std::mem::take(&mut data.message);
        // Move the body out before splice so we don't keep two 50 MiB copies live during accept.
        if message.is_empty() {
            message = body;
        } else {
            body.splice(0..0, message);
            message = body;
        }
        drop(data);
        match self.sink.accept(&recipients, &message) {
            DeliveryResult::Delivered => reply(out, 250, "2.0.0", "Ok: queued"),
            DeliveryResult::Failed(failure) => {
                reply(out, failure.code, &failure.status, &failure.text)
            }
        }
    }

    /// statvfs is one cheap syscall, so it is not cached. An unreadable
    /// filesystem (or a non-Unix build) is not treated as full.
    fn storage_low(&self) -> bool {
        let Some((dir, reserve)) = self.config.storage_reserve.as_ref() else {
            return false;
        };
        let needed = reserve.saturating_add(self.config.limits.max_message_bytes as u64);
        let Ok(free) = crate::ops_checks::free_space(dir) else {
            return false;
        };
        if free.available_bytes >= needed {
            return false;
        }
        // At most one log line a minute across all sessions.
        static LAST_LOG: AtomicU64 = AtomicU64::new(0);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        let last = LAST_LOG.load(Ordering::Relaxed);
        if now >= last.saturating_add(60)
            && LAST_LOG
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            eprintln!(
                "rmail: refusing new mail with 452 4.3.1: {} has {} bytes free, below the {needed} byte reserve",
                dir.display(),
                free.available_bytes,
            );
        }
        true
    }

    fn received_header(&self) -> String {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let peer = self
            .peer
            .map_or_else(|| "unknown".to_owned(), |ip| ip.to_string());
        let with = match (self.tls, self.authenticated) {
            (true, true) => "ESMTPSA",
            (false, true) => "ESMTPA",
            (true, false) => "ESMTPS",
            (false, false) => "ESMTP",
        };
        if self.authenticated && self.config.hide_authenticated_client {
            return format!(
                "Received: by {} (rmail) with {with};\r\n\t{}\r\n",
                self.config.hostname,
                crate::queue_dsn::rfc5322_date(now)
            );
        }
        format!(
            "Received: from {} ([{peer}])\r\n\tby {} (rmail) with {with};\r\n\t{}\r\n",
            sanitize_reply_text(&self.helo),
            self.config.hostname,
            crate::queue_dsn::rfc5322_date(now)
        )
    }

    fn fail_and_close(&mut self, out: &mut Vec<u8>, message: &str) {
        reply(out, 500, "5.5.2", message);
        self.closed = true;
        self.line.clear();
        self.data = None;
        self.transaction = Transaction::default();
    }
}

#[derive(Clone, Copy)]
enum PathKind {
    Mail,
    Rcpt,
}

struct ParsedPath {
    address: String,
    declared_size: Option<u64>,
}

enum PathError {
    Syntax,
    Unsupported,
}

impl PathError {
    fn reply(&self, out: &mut Vec<u8>) {
        match self {
            Self::Syntax => reply(out, 501, "5.5.4", "Syntax error in parameters or arguments"),
            Self::Unsupported => reply(out, 555, "5.5.4", "Unsupported option"),
        }
    }
}

fn parse_path(rest: &str, kind: PathKind) -> Result<ParsedPath, PathError> {
    let prefix = match kind {
        PathKind::Mail => "FROM:",
        PathKind::Rcpt => "TO:",
    };
    rest.get(..prefix.len())
        .filter(|candidate| candidate.eq_ignore_ascii_case(prefix))
        .ok_or(PathError::Syntax)?;
    let after_prefix = rest[prefix.len()..].trim_start_matches(' ');
    if !after_prefix.starts_with('<') {
        return Err(PathError::Syntax);
    }
    let close = after_prefix.find('>').ok_or(PathError::Syntax)?;
    let address = &after_prefix[1..close];
    if address.len() + 2 > MAX_PATH_BYTES || !address.is_ascii() {
        return Err(PathError::Syntax);
    }
    if address.bytes().any(|byte| {
        !byte.is_ascii_graphic()
            || matches!(byte, b'<' | b'>' | b'\\' | b'"' | b'(' | b')' | b',' | b';')
    }) {
        return Err(PathError::Syntax);
    }
    let at_count = address.bytes().filter(|byte| *byte == b'@').count();
    match kind {
        PathKind::Mail => {
            if !address.is_empty() && at_count != 1 {
                return Err(PathError::Syntax);
            }
        }
        PathKind::Rcpt => {
            if address.is_empty() || at_count > 1 {
                return Err(PathError::Syntax);
            }
        }
    }
    if at_count == 1 {
        let (local, domain) = address.split_once('@').ok_or(PathError::Syntax)?;
        // One trailing root dot is fine; `a@.` or `a@b..c` names no host.
        let domain = domain.strip_suffix('.').unwrap_or(domain);
        if local.is_empty() || domain.split('.').any(str::is_empty) {
            return Err(PathError::Syntax);
        }
    }
    let mut declared_size = None;
    for token in after_prefix[close + 1..].split_whitespace() {
        if matches!(kind, PathKind::Rcpt) {
            return Err(PathError::Unsupported);
        }
        let (key, value) = token.split_once('=').ok_or(PathError::Syntax)?;
        if key.eq_ignore_ascii_case("SIZE") {
            if declared_size.is_some() {
                return Err(PathError::Syntax);
            }
            declared_size = Some(value.parse().map_err(|_| PathError::Syntax)?);
        } else if key.eq_ignore_ascii_case("BODY") {
            if !value.eq_ignore_ascii_case("7BIT") && !value.eq_ignore_ascii_case("8BITMIME") {
                return Err(PathError::Unsupported);
            }
        } else {
            return Err(PathError::Unsupported);
        }
    }
    Ok(ParsedPath {
        address: address.to_owned(),
        declared_size,
    })
}

fn decode_base64(value: &str) -> Option<String> {
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(value)
        .ok()?;
    String::from_utf8(bytes).ok()
}

fn validate_hostname(hostname: &str) -> Result<(), ConfigError> {
    if hostname.is_empty()
        || hostname.len() > 255
        || !hostname.is_ascii()
        || hostname.chars().any(|character| {
            character.is_ascii_control() || character == ' ' || matches!(character, '<' | '>' | '"')
        })
    {
        return Err(ConfigError::InvalidHostname);
    }
    Ok(())
}

fn sanitize_reply_text(text: &str) -> String {
    let mut out = String::new();
    for character in text.chars() {
        let replacement = if character.is_control() {
            ' '
        } else {
            character
        };
        if out.len() + replacement.len_utf8() > MAX_REPLY_TEXT_BYTES {
            break;
        }
        out.push(replacement);
    }
    out
}

fn reply(out: &mut Vec<u8>, code: u16, status: &str, text: &str) {
    out.extend_from_slice(
        format!(
            "{code} {} {}\r\n",
            sanitize_reply_text(status),
            sanitize_reply_text(text)
        )
        .as_bytes(),
    );
}

fn write_failure(out: &mut Vec<u8>, failure: &Failure, recipient: &str) {
    let code = if (400..=599).contains(&failure.code) {
        failure.code
    } else {
        451
    };
    out.extend_from_slice(
        format!(
            "{code} {} <{}> {}\r\n",
            sanitize_reply_text(&failure.status),
            recipient,
            sanitize_reply_text(&failure.text)
        )
        .as_bytes(),
    );
}

fn write_message_failure(out: &mut Vec<u8>, recipient: &str, code_status: &str, text: &str) {
    out.extend_from_slice(
        format!(
            "{code_status} <{recipient}> {}\r\n",
            sanitize_reply_text(text)
        )
        .as_bytes(),
    );
}

#[cfg(test)]
mod auth_line_tests {
    use super::*;
    use base64::Engine as _;

    /// Accepts one login with any password of the right length.
    struct LongPassword(usize);

    impl RecipientSink for LongPassword {
        fn rcpt(&mut self, _: &str) -> RcptResult {
            RcptResult::Accepted
        }
        fn deliver(&mut self, _: &str, _: &[u8]) -> DeliveryResult {
            DeliveryResult::Delivered
        }
        fn auth_offered(&self) -> bool {
            true
        }
        fn authenticate(&mut self, login: &str, password: &[u8]) -> AuthResult {
            if login == "ann@example.test" && password.len() == self.0 {
                AuthResult::Accepted
            } else {
                AuthResult::Rejected
            }
        }
    }

    #[test]
    fn auth_lines_carry_a_1024_byte_password_but_other_commands_stay_bounded() {
        let config = Config {
            auth_requires_tls: false,
            ..Config::smtp("mx.test", false)
        };
        let password = "p".repeat(1024);
        let plain = base64::engine::general_purpose::STANDARD
            .encode(format!("\0ann@example.test\0{password}"));
        let mut session = Session::new(config.clone(), LongPassword(1024)).unwrap();
        session.feed(b"EHLO c.example\r\n");
        let reply = session.feed(format!("AUTH PLAIN {plain}\r\n").as_bytes());
        assert_eq!(
            String::from_utf8(reply).unwrap(),
            "235 2.7.0 Authentication successful\r\n"
        );

        // Same via the 334 continuation line.
        let mut session = Session::new(config.clone(), LongPassword(1024)).unwrap();
        session.feed(b"EHLO c.example\r\nAUTH PLAIN\r\n");
        let reply = session.feed(format!("{plain}\r\n").as_bytes());
        assert!(String::from_utf8(reply).unwrap().starts_with("235 "));

        let mut session = Session::new(config, LongPassword(1024)).unwrap();
        session.feed(b"EHLO c.example\r\n");
        let reply = session.feed(format!("NOOP {}\r\n", "x".repeat(600)).as_bytes());
        assert!(
            String::from_utf8(reply)
                .unwrap()
                .starts_with("500 5.5.2 Command line too long")
        );
    }
}

#[cfg(test)]
mod session_limit_tests {
    use super::*;

    fn text(bytes: Vec<u8>) -> String {
        String::from_utf8(bytes).unwrap()
    }

    fn open(config: &Config) -> Session<InMemorySink> {
        let mut session = Session::new(config.clone(), InMemorySink::new(["a@x.test"])).unwrap();
        let greeting: &[u8] = if config.smtp {
            b"EHLO c.example\r\n"
        } else {
            b"LHLO c.example\r\n"
        };
        session.feed(greeting);
        session.feed(b"MAIL FROM:<s@y.test>\r\nRCPT TO:<a@x.test>\r\n");
        session
    }

    #[test]
    fn a_full_length_line_may_start_with_a_dot() {
        let max = Limits::default().max_line_bytes;
        let send = |line: String| {
            let mut session = open(&Config::smtp("mx.test", false));
            session.feed(b"DATA\r\n");
            text(session.feed(format!("Subject: s\r\n\r\n{line}\r\n.\r\n").as_bytes()))
        };
        // On the wire the dot is doubled: one byte more than the limit.
        let reply = send(format!("..{}", "x".repeat(max - 1)));
        assert!(reply.starts_with("250 "), "{reply}");
        let reply = send(format!("..{}", "x".repeat(max)));
        assert!(reply.starts_with("5"), "{reply}");
    }

    #[test]
    fn a_domain_without_a_label_is_a_syntax_error() {
        for bad in ["bob@.", "bob@a..test", "bob@.test"] {
            let mut session = open(&Config::smtp("mx.test", false));
            let reply = text(session.feed(format!("RCPT TO:<{bad}>\r\n").as_bytes()));
            assert!(reply.starts_with("501 "), "{bad}: {reply}");
        }
        assert!(parse_path("TO:<a@x.test.>", PathKind::Rcpt).is_ok());
    }

    #[test]
    fn ten_rejected_recipients_or_unknown_commands_close_with_421() {
        let mut session = open(&Config::smtp("mx.test", false));
        for n in 1..=8 {
            let reply = text(session.feed(format!("RCPT TO:<n{n}@x.test>\r\n").as_bytes()));
            assert!(reply.starts_with("550 "), "{reply}");
        }
        assert!(text(session.feed(b"BOGUS\r\n")).starts_with("500 "));
        assert!(!session.is_closed());
        let reply = text(session.feed(b"RCPT TO:<n9@x.test>\r\n"));
        assert!(
            reply.ends_with("421 4.7.0 Too many errors, closing connection\r\n"),
            "{reply}"
        );
        assert!(session.is_closed());

        // LMTP (local, trusted) keeps no cap.
        let mut session = open(&Config::new("mx.test"));
        for n in 0..20 {
            session.feed(format!("RCPT TO:<n{n}@x.test>\r\n").as_bytes());
        }
        assert!(!session.is_closed());
    }

    /// The DATA budget tests share the process-wide counters.
    static BUDGET: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn one_peer_at_its_cap_stops_neither_other_peers_nor_authenticated_sessions() {
        let _serial = BUDGET
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let peer = |config: &Config, ip: [u8; 4], authenticated: bool| {
            let mut session = open(config);
            session.peer = Some(std::net::IpAddr::from(ip));
            session.authenticated = authenticated;
            assert!(text(session.feed(b"DATA\r\n")).starts_with("354 "));
            session
        };
        let line = format!("{}\r\n", "x".repeat(8_998));
        // Cap per IP: two 10,000-byte messages.
        let roomy = Config {
            limits: Limits {
                max_message_bytes: 10_000,
                max_line_bytes: 9_000,
                ..Limits::default()
            },
            ..Config::smtp("mx.test", false)
        };
        let mut first = peer(&roomy, [192, 0, 2, 1], false);
        let mut second = peer(&roomy, [192, 0, 2, 1], false);
        first.feed(line.as_bytes());
        second.feed(line.as_bytes());
        let mut third = peer(&roomy, [192, 0, 2, 1], false);
        third.feed(line.as_bytes());
        assert_eq!(
            text(third.feed(b".\r\n")),
            "451 4.3.2 System busy, try again later\r\n"
        );
        let mut other = peer(&roomy, [192, 0, 2, 2], false);
        other.feed(line.as_bytes());
        assert!(text(other.feed(b".\r\n")).starts_with("250 "));
        let mut submitter = peer(&roomy, [192, 0, 2, 1], true);
        submitter.feed(line.as_bytes());
        assert!(text(submitter.feed(b".\r\n")).starts_with("250 "));
        drop((first, second));

        // Unauthenticated sessions leave one message of the budget free.
        let tight = Config {
            max_inflight_data_bytes: 20_000,
            ..roomy
        };
        let mut holder = peer(&tight, [192, 0, 2, 3], false);
        holder.feed(line.as_bytes());
        let mut stranger = peer(&tight, [192, 0, 2, 4], false);
        stranger.feed(line.as_bytes());
        assert!(text(stranger.feed(b".\r\n")).starts_with("451 "));
        let mut submitter = peer(&tight, [192, 0, 2, 4], true);
        submitter.feed(line.as_bytes());
        assert!(text(submitter.feed(b".\r\n")).starts_with("250 "));
    }

    #[test]
    fn data_phase_has_a_deadline() {
        let mut session = open(&Config::smtp("mx.test", false));
        assert!(text(session.feed(b"DATA\r\n")).starts_with("354 "));
        session.data.as_mut().unwrap().started = std::time::Instant::now()
            .checked_sub(DATA_DEADLINE + std::time::Duration::from_secs(1))
            .unwrap();
        assert!(text(session.feed(b"x\r\n")).starts_with("421 4.4.2"));
        assert!(session.is_closed());

        // A declared 50 MiB message gets its size at 64 KiB/s on top.
        let mut session = open(&Config::smtp("mx.test", false));
        session.transaction.declared_size = Some(50 * 1024 * 1024);
        assert!(text(session.feed(b"DATA\r\n")).starts_with("354 "));
        let deadline = session.data.as_ref().unwrap().deadline;
        assert_eq!(
            deadline,
            DATA_DEADLINE + std::time::Duration::from_secs(800)
        );
        session.data.as_mut().unwrap().started = std::time::Instant::now()
            .checked_sub(DATA_DEADLINE + std::time::Duration::from_secs(1))
            .unwrap();
        assert!(!text(session.feed(b"x\r\n")).starts_with("421"));
    }

    #[test]
    fn doomed_and_trickling_data_gives_its_budget_back() {
        let _serial = BUDGET
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let config = Config {
            limits: Limits {
                max_message_bytes: 10_000,
                max_line_bytes: 9_000,
                ..Limits::default()
            },
            ..Config::smtp("mx.test", false)
        };
        let line = format!("{}\r\n", "x".repeat(8_998));
        let mut session = open(&config);
        // One /64 is one client.
        session.peer = Some("2001:db8::1".parse().unwrap());
        assert!(text(session.feed(b"DATA\r\n")).starts_with("354 "));
        session.feed(line.as_bytes());
        assert_eq!(peer_bytes().get("2001:db8:0:0::/64"), Some(&9_000));
        // Too large: nothing stays buffered while the client keeps sending.
        session.feed(line.as_bytes());
        let data = session.data.as_ref().unwrap();
        assert!(data.too_large && data.message.is_empty() && data.charged == 0);
        assert!(peer_bytes().get("2001:db8:0:0::/64").is_none());
        assert!(text(session.feed(b".\r\n")).starts_with("552 "));

        // Hosts of one /64 each have their own share; together PREFIX_SHARE
        // times one share (8 × 9,000 fits 80,000, a ninth message does not).
        let hosts: Vec<_> = (1..=9)
            .map(|n| {
                let mut session = open(&config);
                session.peer = Some(format!("2001:db8::{n}").parse().unwrap());
                assert!(text(session.feed(b"DATA\r\n")).starts_with("354 "));
                session.feed(line.as_bytes());
                session
            })
            .collect();
        let refused: Vec<bool> = hosts
            .iter()
            .map(|s| s.data.as_ref().unwrap().over_budget)
            .collect();
        assert_eq!(
            refused,
            [false, false, false, false, false, false, false, false, true]
        );
        assert_eq!(peer_bytes().get("2001:db8:0:0::/64"), Some(&72_000));
        assert_eq!(peer_bytes().get("2001:db8::1"), Some(&9_000));
        drop(hosts);
        assert!(peer_bytes().get("2001:db8:0:0::/64").is_none());
        assert!(peer_bytes().get("2001:db8::1").is_none());

        // Past SLOW_DATA_HELD, a window with too few octets ends the session;
        // a body pipelined behind DATA counts as progress.
        let mut session = open(&Config::smtp("mx.test", false));
        session.peer = Some("192.0.2.9".parse().unwrap());
        let stale = |session: &mut Session<InMemorySink>| {
            session.data.as_mut().unwrap().window = std::time::Instant::now()
                .checked_sub(SLOW_DATA_WINDOW)
                .unwrap();
        };
        let megabyte = format!("{}\r\n", "x".repeat(900)).repeat(1_200);
        let idle = std::time::Duration::from_secs(300);
        assert_eq!(session.read_timeout(idle), idle);
        let pipelined = [b"DATA\r\n".as_slice(), megabyte.as_bytes()].concat();
        assert!(text(session.feed(&pipelined)).starts_with("354 "));
        // A silent client holding the megabyte is cut off after one window.
        assert_eq!(session.read_timeout(idle), SLOW_DATA_WINDOW);
        stale(&mut session);
        // The window that brought the megabyte counts as progress.
        assert!(session.feed(b"x\r\n").is_empty());
        stale(&mut session);
        assert!(text(session.feed(b"x\r\n")).starts_with("421 4.4.2"));
        assert!(session.is_closed() && peer_bytes().get("192.0.2.9").is_none());
    }

    #[test]
    fn inflight_budget_comes_from_the_environment() {
        let env = |value: &'static str| move |_: &str| Some(value.to_owned());
        assert_eq!(
            inflight_data_budget(|_| None),
            Ok(DEFAULT_MAX_INFLIGHT_DATA_BYTES)
        );
        assert_eq!(inflight_data_budget(env("100")), Ok(100 * 1024 * 1024));
        assert!(inflight_data_budget(env("49")).is_err());
        assert!(inflight_data_budget(env("lots")).is_err());
    }

    #[test]
    fn data_over_the_process_budget_is_deferred() {
        let _serial = BUDGET
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tight = Config {
            limits: Limits {
                max_message_bytes: 100,
                ..Limits::default()
            },
            max_inflight_data_bytes: 100,
            ..Config::smtp("mx.test", false)
        };
        let below_one_message = Config {
            max_inflight_data_bytes: 99,
            ..tight.clone()
        };
        assert!(Session::new(below_one_message, InMemorySink::new(["a@x.test"])).is_err());
        // `small` enters DATA before another session buffers 200 bytes.
        let mut small = open(&tight);
        assert!(text(small.feed(b"DATA\r\n")).starts_with("354 "));
        let mut big = open(&Config::smtp("mx.test", false));
        big.feed(b"DATA\r\n");
        big.feed(format!("{}\r\n", "x".repeat(198)).as_bytes());
        // Over budget: a new DATA and a message that would cross it get 451.
        assert_eq!(
            text(open(&tight).feed(b"DATA\r\n")),
            "451 4.3.2 System busy, try again later\r\n"
        );
        assert_eq!(
            text(small.feed(b"hi\r\n.\r\n")),
            "451 4.3.2 System busy, try again later\r\n"
        );
        assert!(text(big.feed(b".\r\n")).starts_with("250 "));
    }

    #[test]
    fn signed_in_user_has_bounded_inflight_data_budget() {
        let _serial = BUDGET
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cfg = Config {
            limits: Limits {
                max_message_bytes: 1_000,
                ..Limits::default()
            },
            max_inflight_data_bytes: 10_000,
            ..Config::smtp("submit.test", false)
        };
        let mut sessions = Vec::new();
        for _ in 0..3 {
            let mut s = Session::new(cfg.clone(), InMemorySink::new(["a@x.test"])).unwrap();
            s.authenticated = true;
            s.auth_account = Some("alice@x.test".into());
            s.saw_lhlo = true;
            s.transaction.mail_from = Some("alice@x.test".into());
            s.transaction.recipients = vec!["a@x.test".into()];
            assert!(text(s.feed(b"DATA\r\n")).starts_with("354 "));
            s.feed(format!("{}\r\n", "x".repeat(990)).as_bytes());
            sessions.push(s);
        }
        assert!(!sessions[0].data.as_ref().unwrap().over_budget);
        assert!(!sessions[1].data.as_ref().unwrap().over_budget);
        assert!(sessions[2].data.as_ref().unwrap().over_budget);
        assert_eq!(peer_bytes().get("user:alice@x.test"), Some(&1_984));
        drop(sessions);
        assert!(peer_bytes().get("user:alice@x.test").is_none());
    }
}
