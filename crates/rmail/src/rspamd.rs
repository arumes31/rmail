//! Bounded Rspamd `/checkv2` HTTP client and typed action policy.
//!
//! This is a standalone library adapter for one Rspamd-compatible `/checkv2`
//! endpoint. It does not start, configure or supervise Rspamd, it keeps no
//! greylist state, and it is not wired into the SMTP data path. Callers decide
//! where a verdict is consulted and how the policy is enforced.
//!
//! # Transport
//!
//! Only plain HTTP/1.1 over TCP is implemented. TLS is deliberately not
//! implemented: point the client at a loopback or otherwise trusted network
//! path, or terminate TLS in a local proxy. The request is a single `POST`
//! with a `Host`, `Content-Length` and `Connection: close` header. The connect
//! phase and the complete request/response exchange are time-bounded, the
//! request size and response size are bounded, and the response header block
//! is bounded by both byte count and field count.
//!
//! # Fail-closed policy
//!
//! Rspamd action names are mapped to [`RspamdPolicy`]. Unknown, missing or
//! malformed actions become [`RspamdPolicy::Unavailable`], never `Accept`.
//! [`RspamdClient::check_policy`] additionally converts every transport,
//! protocol and parsing error into `Unavailable`, which callers should treat
//! as a temporary failure rather than an accept.
//!
//! The parsed `score` and `required_score` are informational for the caller.
//! [`RspamdResult::effective_policy`] rejects a contradictory verdict whose
//! action is weaker than `reject` while its score meets the advertised reject
//! threshold.

use serde_json::{Map, Value};
use std::{fmt, net::IpAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

const MAX_HOST_BYTES: usize = 253;
const MAX_HOST_LABEL_BYTES: usize = 63;
const MAX_PATH_BYTES: usize = 512;
const MAX_CONNECT_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_REQUEST_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_REQUEST_BYTES: usize = 64 * 1024 * 1024;
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_HEADERS: usize = 256;
const MAX_CONTEXT_VALUE_BYTES: usize = 1024;
const MAX_RECIPIENTS: usize = 100;
/// Parsed symbol/message lists are informational; these caps stop a bounded
/// response from amplifying into an unbounded allocation.
const MAX_SYMBOLS: usize = 512;
const MAX_MESSAGES: usize = 512;

/// Endpoint, timeout and size limits for [`RspamdClient`].
///
/// The defaults target a local Rspamd instance (`127.0.0.1:11333/checkv2`).
/// [`RspamdConfig::validate`] is called by [`RspamdClient::new`]; constructing
/// the struct directly cannot bypass validation because no I/O happens until a
/// client exists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RspamdConfig {
    /// IP literal or DNS hostname. Must be ASCII, at most 253 bytes, and must
    /// not contain whitespace, control characters or URL delimiters.
    pub host: String,
    /// TCP port. Zero is rejected.
    pub port: u16,
    /// Absolute request path, normally `/checkv2`. Must begin with `/` and
    /// contain only visible ASCII.
    pub path: String,
    /// Bound for establishing the TCP connection (including name resolution).
    /// Must be non-zero, at most 120 s and no longer than `request_timeout`.
    pub connect_timeout: Duration,
    /// Bound for the complete write/read exchange after connecting. Must be
    /// non-zero and at most 300 s.
    pub request_timeout: Duration,
    /// Maximum size of the serialized HTTP request, including headers and the
    /// message body. Must be non-zero and at most 64 MiB.
    pub max_request_bytes: usize,
    /// Maximum size of the complete HTTP response, including headers. Must be
    /// non-zero and at most 8 MiB.
    pub max_response_bytes: usize,
    /// Maximum size of the response header block, including the terminating
    /// `CRLF CRLF`. Must be non-zero, at most 64 KiB and no larger than
    /// `max_response_bytes`.
    pub max_header_bytes: usize,
    /// Maximum number of response header fields. Must be in `1..=256`.
    pub max_headers: usize,
}

impl Default for RspamdConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_owned(),
            port: 11_333,
            path: "/checkv2".to_owned(),
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(30),
            // A 50 MiB message plus headers must fit, or the check fails closed.
            max_request_bytes: 60 * 1024 * 1024,
            max_response_bytes: 1024 * 1024,
            max_header_bytes: 32 * 1024,
            max_headers: 64,
        }
    }
}

impl RspamdConfig {
    /// Validate the endpoint, timeouts and size/header bounds.
    ///
    /// This performs no I/O and never resolves the host.
    pub fn validate(&self) -> Result<(), RspamdConfigError> {
        validate_host(&self.host)?;
        if self.port == 0 {
            return Err(RspamdConfigError::InvalidPort);
        }
        if self.path.is_empty()
            || !self.path.starts_with('/')
            || !self.path.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(RspamdConfigError::InvalidPath);
        }
        if self.path.len() > MAX_PATH_BYTES {
            return Err(RspamdConfigError::PathTooLong);
        }
        if self.connect_timeout.is_zero() {
            return Err(RspamdConfigError::ZeroTimeout {
                field: "connect_timeout",
            });
        }
        if self.request_timeout.is_zero() {
            return Err(RspamdConfigError::ZeroTimeout {
                field: "request_timeout",
            });
        }
        if self.connect_timeout > MAX_CONNECT_TIMEOUT {
            return Err(RspamdConfigError::TimeoutLimitExceeded {
                field: "connect_timeout",
            });
        }
        if self.request_timeout > MAX_REQUEST_TIMEOUT {
            return Err(RspamdConfigError::TimeoutLimitExceeded {
                field: "request_timeout",
            });
        }
        if self.connect_timeout > self.request_timeout {
            return Err(RspamdConfigError::ConnectTimeoutExceedsRequest);
        }
        validate_limit(
            "max_request_bytes",
            self.max_request_bytes,
            MAX_REQUEST_BYTES,
        )?;
        validate_limit(
            "max_response_bytes",
            self.max_response_bytes,
            MAX_RESPONSE_BYTES,
        )?;
        validate_limit("max_header_bytes", self.max_header_bytes, MAX_HEADER_BYTES)?;
        validate_limit("max_headers", self.max_headers, MAX_HEADERS)?;
        if self.max_header_bytes > self.max_response_bytes {
            return Err(RspamdConfigError::HeaderBudgetExceedsResponse);
        }
        Ok(())
    }

    /// Value for the HTTP `Host` header and the TCP connect target.
    pub fn authority(&self) -> String {
        match self.host.parse::<IpAddr>() {
            Ok(IpAddr::V6(address)) => format!("[{address}]:{}", self.port),
            _ => format!("{}:{}", self.host, self.port),
        }
    }
}

fn validate_limit(
    field: &'static str,
    value: usize,
    maximum: usize,
) -> Result<(), RspamdConfigError> {
    if value == 0 {
        return Err(RspamdConfigError::ZeroLimit { field });
    }
    if value > maximum {
        return Err(RspamdConfigError::LimitExceeded { field });
    }
    Ok(())
}

fn validate_host(host: &str) -> Result<(), RspamdConfigError> {
    if host.is_empty() {
        return Err(RspamdConfigError::EmptyHost);
    }
    if host.len() > MAX_HOST_BYTES {
        return Err(RspamdConfigError::HostTooLong);
    }
    if host.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    if !host.is_ascii() {
        return Err(RspamdConfigError::InvalidHost);
    }
    // A single trailing dot is the valid fully-qualified spelling.
    let hostname = host.strip_suffix('.').unwrap_or(host);
    if hostname.is_empty() {
        return Err(RspamdConfigError::InvalidHost);
    }
    for label in hostname.split('.') {
        if label.is_empty()
            || label.len() > MAX_HOST_LABEL_BYTES
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(RspamdConfigError::InvalidHost);
        }
    }
    Ok(())
}

/// Invalid [`RspamdConfig`] value. Contains no endpoint detail beyond the
/// field name so it is safe to log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RspamdConfigError {
    EmptyHost,
    HostTooLong,
    InvalidHost,
    InvalidPort,
    InvalidPath,
    PathTooLong,
    ZeroTimeout { field: &'static str },
    TimeoutLimitExceeded { field: &'static str },
    ConnectTimeoutExceedsRequest,
    ZeroLimit { field: &'static str },
    LimitExceeded { field: &'static str },
    HeaderBudgetExceedsResponse,
}

impl fmt::Display for RspamdConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyHost => write!(formatter, "rspamd endpoint host must not be empty"),
            Self::HostTooLong => write!(
                formatter,
                "rspamd endpoint host must not exceed {MAX_HOST_BYTES} bytes"
            ),
            Self::InvalidHost => write!(
                formatter,
                "rspamd endpoint host must be an IP literal or a valid ASCII hostname"
            ),
            Self::InvalidPort => write!(formatter, "rspamd endpoint port must not be zero"),
            Self::InvalidPath => write!(
                formatter,
                "rspamd endpoint path must start with '/' and contain only visible ASCII"
            ),
            Self::PathTooLong => write!(
                formatter,
                "rspamd endpoint path must not exceed {MAX_PATH_BYTES} bytes"
            ),
            Self::ZeroTimeout { field } => write!(formatter, "rspamd {field} must be non-zero"),
            Self::TimeoutLimitExceeded { field } => {
                write!(formatter, "rspamd {field} exceeds its maximum")
            }
            Self::ConnectTimeoutExceedsRequest => write!(
                formatter,
                "rspamd connect_timeout must not exceed request_timeout"
            ),
            Self::ZeroLimit { field } => write!(formatter, "rspamd {field} must be non-zero"),
            Self::LimitExceeded { field } => {
                write!(formatter, "rspamd {field} exceeds its maximum")
            }
            Self::HeaderBudgetExceedsResponse => write!(
                formatter,
                "rspamd max_header_bytes must not exceed max_response_bytes"
            ),
        }
    }
}

impl std::error::Error for RspamdConfigError {}

/// Typed policy derived from the Rspamd verdict.
///
/// `Unavailable` means no trustworthy verdict exists. Callers must not treat
/// it as an accept: defer, queue, or apply their own temporary-failure policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RspamdPolicy {
    /// Rspamd reported `no action`.
    Accept,
    /// Rspamd reported `add header` or `rewrite subject`; the caller tags.
    AddHeader,
    /// Rspamd reported `greylist`; deferral state is owned by the caller.
    Greylist,
    /// Rspamd reported `soft reject`.
    SoftReject,
    /// Rspamd reported `reject`.
    Reject,
    /// Unknown/malformed action, or a transport/protocol failure.
    Unavailable,
}

impl RspamdPolicy {
    /// Map the server's `action` string.
    ///
    /// Matching is exact, mirroring Rspamd's own tokens. Any other value --
    /// including case variants, whitespace and future actions -- fails closed
    /// to [`RspamdPolicy::Unavailable`].
    pub fn from_server_action(action: &str) -> Self {
        match action {
            "no action" => Self::Accept,
            // Both tag-and-deliver actions; the caller decides how to tag.
            "add header" | "rewrite subject" => Self::AddHeader,
            "greylist" => Self::Greylist,
            "soft reject" => Self::SoftReject,
            "reject" => Self::Reject,
            _ => Self::Unavailable,
        }
    }

    /// Stable lowercase token, useful for logs and metrics.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::AddHeader => "add header",
            Self::Greylist => "greylist",
            Self::SoftReject => "soft reject",
            Self::Reject => "reject",
            Self::Unavailable => "unavailable",
        }
    }
}

impl fmt::Display for RspamdPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// One triggered Rspamd symbol. Informational only: no rule semantics are
/// interpreted here.
#[derive(Clone, Debug, PartialEq)]
pub struct RspamdSymbol {
    pub name: String,
    pub score: f64,
}

/// One symbol message from the Rspamd response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RspamdMessage {
    pub symbol: String,
    pub message: String,
}

/// Parsed `/checkv2` verdict.
#[derive(Clone, Debug, PartialEq)]
pub struct RspamdResult {
    pub score: f64,
    pub required_score: f64,
    /// Direct mapping of the server's `action`; unknown values are
    /// [`RspamdPolicy::Unavailable`].
    pub action: RspamdPolicy,
    /// Best-effort symbol list; malformed entries are skipped.
    pub symbols: Vec<RspamdSymbol>,
    /// Best-effort symbol messages; non-string values are skipped.
    pub messages: Vec<RspamdMessage>,
}

impl RspamdResult {
    /// Whether the reported score meets the server's stated reject threshold.
    pub fn score_at_or_above_required(&self) -> bool {
        self.score.is_finite()
            && self.required_score.is_finite()
            && self.score >= self.required_score
    }

    /// Policy after a consistency check.
    ///
    /// Rspamd derives `action` from its own thresholds and `required_score` is
    /// its reject threshold, so an action weaker than `reject` at or above that
    /// threshold is contradictory. Such a verdict, or non-finite scores, fails
    /// closed to [`RspamdPolicy::Unavailable`]. Otherwise the parsed action is
    /// returned unchanged.
    pub fn effective_policy(&self) -> RspamdPolicy {
        if !self.score.is_finite() || !self.required_score.is_finite() {
            return RspamdPolicy::Unavailable;
        }
        if self.score_at_or_above_required()
            && matches!(
                self.action,
                RspamdPolicy::Accept
                    | RspamdPolicy::AddHeader
                    | RspamdPolicy::Greylist
                    | RspamdPolicy::SoftReject
            )
        {
            return RspamdPolicy::Unavailable;
        }
        self.action
    }
}

/// Envelope context and message body sent to `/checkv2`.
///
/// Context values are placed in Rspamd request headers (`From`, `Rcpt`,
/// `Helo`, `IP`) and must be single-line. They are not parsed or normalized
/// here; callers must pass values from their already-normalized envelope.
#[derive(Clone, Copy, Debug)]
pub struct CheckRequest<'a> {
    /// Raw message bytes. Sent verbatim as the POST body.
    pub message: &'a [u8],
    pub sender: Option<&'a str>,
    /// At most 100 entries; each is sent as one `Rcpt` header.
    pub recipients: &'a [&'a str],
    pub helo: Option<&'a str>,
    pub client_ip: Option<IpAddr>,
    /// The client's forward-confirmed reverse DNS name (`Hostname` header).
    /// Without it rspamd scores every sender as having no rDNS.
    pub hostname: Option<&'a str>,
    /// Authenticated submitter (`User` header): rspamd applies its outbound
    /// rules to the message instead of the inbound ones.
    pub user: Option<&'a str>,
}

impl<'a> CheckRequest<'a> {
    /// A body-only request with no envelope context.
    pub fn new(message: &'a [u8]) -> Self {
        Self {
            message,
            sender: None,
            recipients: &[],
            helo: None,
            client_ip: None,
            hostname: None,
            user: None,
        }
    }
}

/// Runtime failure of a `/checkv2` exchange.
///
/// Every variant is a temporary failure from the caller's perspective. Use
/// [`RspamdClient::check_policy`] when a single fail-closed decision is
/// wanted; use [`RspamdClient::check`] when the failure must be logged.
#[derive(Debug)]
pub enum RspamdError {
    /// Serialized request (headers plus body) exceeded `max_request_bytes`.
    RequestTooLarge {
        size: usize,
        limit: usize,
    },
    /// A context value was empty, oversized, or contained control characters.
    InvalidRequestHeader {
        field: &'static str,
    },
    ConnectTimeout,
    RequestTimeout,
    Connect(std::io::Error),
    Io(std::io::Error),
    ResponseTooLarge {
        limit: usize,
    },
    HeaderBlockTooLarge {
        limit: usize,
    },
    TooManyHeaders {
        limit: usize,
    },
    MalformedResponse(&'static str),
    HttpStatus(u16),
}

impl fmt::Display for RspamdError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RequestTooLarge { size, limit } => write!(
                formatter,
                "rspamd request is {size} bytes, exceeding the {limit}-byte limit"
            ),
            Self::InvalidRequestHeader { field } => write!(
                formatter,
                "rspamd request header {field} is empty, oversized or contains control characters"
            ),
            Self::ConnectTimeout => {
                write!(formatter, "timed out connecting to the rspamd endpoint")
            }
            Self::RequestTimeout => {
                write!(formatter, "timed out waiting for the rspamd response")
            }
            Self::Connect(error) => {
                write!(
                    formatter,
                    "failed to connect to the rspamd endpoint: {error}"
                )
            }
            Self::Io(error) => write!(formatter, "rspamd transport error: {error}"),
            Self::ResponseTooLarge { limit } => {
                write!(formatter, "rspamd response exceeds the {limit}-byte limit")
            }
            Self::HeaderBlockTooLarge { limit } => write!(
                formatter,
                "rspamd response header block exceeds the {limit}-byte limit"
            ),
            Self::TooManyHeaders { limit } => {
                write!(
                    formatter,
                    "rspamd response exceeds the {limit}-header limit"
                )
            }
            Self::MalformedResponse(reason) => {
                write!(formatter, "malformed rspamd response: {reason}")
            }
            Self::HttpStatus(status) => {
                write!(formatter, "rspamd endpoint returned HTTP status {status}")
            }
        }
    }
}

impl std::error::Error for RspamdError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Connect(error) | Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

/// Reusable client for one validated endpoint.
///
/// The client holds no connection and no state; every [`check`] opens a fresh
/// TCP connection and closes it after the response.
///
/// [`check`]: RspamdClient::check
#[derive(Clone, Debug)]
pub struct RspamdClient {
    config: RspamdConfig,
}

impl RspamdClient {
    /// Validate `config` and build a client.
    pub fn new(config: RspamdConfig) -> Result<Self, RspamdConfigError> {
        config.validate()?;
        Ok(Self { config })
    }

    pub fn config(&self) -> &RspamdConfig {
        &self.config
    }

    /// Perform one bounded `/checkv2` exchange.
    ///
    /// The returned [`RspamdResult`] still needs [`RspamdResult::effective_policy`]
    /// if the caller wants the consistency guard applied.
    pub async fn check(&self, request: &CheckRequest<'_>) -> Result<RspamdResult, RspamdError> {
        let payload = self.build_request(request)?;
        parse_result(&self.send(&payload).await?)
    }

    /// Train the classifier through the controller (`/learnspam` or
    /// `/learnham`); the endpoint must be the controller port.
    pub async fn learn(
        &self,
        message: &[u8],
        spam: bool,
        password: Option<&str>,
    ) -> Result<(), RspamdError> {
        let path = if spam { "/learnspam" } else { "/learnham" };
        let mut head = format!(
            "POST {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n",
            self.config.authority(),
            message.len()
        );
        if let Some(password) = password {
            validate_context_value("Password", password)?;
            push_context(&mut head, "Password", password);
        }
        head.push_str("\r\n");
        let size = head.len().saturating_add(message.len());
        if size > self.config.max_request_bytes {
            return Err(RspamdError::RequestTooLarge {
                size,
                limit: self.config.max_request_bytes,
            });
        }
        let mut payload = head.into_bytes();
        payload.extend_from_slice(message);
        self.send(&payload).await.map(drop)
    }

    /// `GET /stat` on the controller: statistics (Bayes statfiles, learn
    /// counts) as raw JSON.
    pub async fn stat(&self, password: Option<&str>) -> Result<Vec<u8>, RspamdError> {
        let mut head = format!(
            "GET /stat HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            self.config.authority()
        );
        if let Some(password) = password {
            validate_context_value("Password", password)?;
            push_context(&mut head, "Password", password);
        }
        head.push_str("\r\n");
        self.send(head.as_bytes()).await
    }

    /// `GET /ping` on this endpoint answers 2xx.
    pub async fn ping(&self) -> bool {
        let request = format!(
            "GET /ping HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            self.config.authority()
        );
        self.send(request.as_bytes()).await.is_ok()
    }

    /// One bounded exchange on a fresh connection; returns the body of a 2xx.
    async fn send(&self, payload: &[u8]) -> Result<Vec<u8>, RspamdError> {
        let authority = self.config.authority();
        let stream = match timeout(
            self.config.connect_timeout,
            TcpStream::connect(authority.as_str()),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => return Err(RspamdError::Connect(error)),
            Err(_) => return Err(RspamdError::ConnectTimeout),
        };

        match timeout(self.config.request_timeout, self.exchange(stream, payload)).await {
            Ok(result) => result,
            Err(_) => Err(RspamdError::RequestTimeout),
        }
    }

    /// Fail-closed convenience wrapper: any error becomes
    /// [`RspamdPolicy::Unavailable`].
    ///
    /// Logging should happen around [`RspamdClient::check`] when failure
    /// detail matters.
    pub async fn check_policy(&self, request: &CheckRequest<'_>) -> RspamdPolicy {
        match self.check(request).await {
            Ok(result) => result.effective_policy(),
            Err(_) => RspamdPolicy::Unavailable,
        }
    }

    fn build_request(&self, request: &CheckRequest<'_>) -> Result<Vec<u8>, RspamdError> {
        if request.recipients.len() > MAX_RECIPIENTS {
            return Err(RspamdError::InvalidRequestHeader {
                field: "recipients",
            });
        }
        if let Some(sender) = request.sender {
            validate_context_value("From", sender)?;
        }
        if let Some(helo) = request.helo {
            validate_context_value("Helo", helo)?;
        }
        if let Some(hostname) = request.hostname {
            validate_context_value("Hostname", hostname)?;
        }
        for recipient in request.recipients {
            validate_context_value("Rcpt", recipient)?;
        }
        if let Some(user) = request.user {
            validate_context_value("User", user)?;
        }

        let mut head = String::new();
        head.push_str("POST ");
        head.push_str(&self.config.path);
        head.push_str(" HTTP/1.1\r\nHost: ");
        head.push_str(&self.config.authority());
        head.push_str("\r\nContent-Type: application/octet-stream\r\nContent-Length: ");
        head.push_str(&request.message.len().to_string());
        head.push_str("\r\nConnection: close\r\n");
        if let Some(sender) = request.sender {
            push_context(&mut head, "From", sender);
        }
        for recipient in request.recipients {
            push_context(&mut head, "Rcpt", recipient);
        }
        if let Some(helo) = request.helo {
            push_context(&mut head, "Helo", helo);
        }
        if let Some(client_ip) = request.client_ip {
            push_context(&mut head, "IP", &client_ip.to_string());
        }
        if let Some(hostname) = request.hostname {
            push_context(&mut head, "Hostname", hostname);
        }
        if let Some(user) = request.user {
            push_context(&mut head, "User", user);
        }
        // rspamd autolearns only messages that carry a queue id.
        if let Some(id) = crate::util::random_hex(8) {
            push_context(&mut head, "Queue-Id", &id);
        }
        head.push_str("\r\n");

        let size = head.len().saturating_add(request.message.len());
        if size > self.config.max_request_bytes {
            return Err(RspamdError::RequestTooLarge {
                size,
                limit: self.config.max_request_bytes,
            });
        }
        let mut payload = Vec::with_capacity(size);
        payload.extend_from_slice(head.as_bytes());
        payload.extend_from_slice(request.message);
        Ok(payload)
    }

    async fn exchange(
        &self,
        mut stream: TcpStream,
        payload: &[u8],
    ) -> Result<Vec<u8>, RspamdError> {
        stream.write_all(payload).await.map_err(RspamdError::Io)?;
        read_response(&mut stream, &self.config).await
    }
}

fn push_context(head: &mut String, name: &str, value: &str) {
    head.push_str(name);
    head.push_str(": ");
    head.push_str(value);
    head.push_str("\r\n");
}

fn validate_context_value(field: &'static str, value: &str) -> Result<(), RspamdError> {
    if value.is_empty()
        || value.len() > MAX_CONTEXT_VALUE_BYTES
        || value
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == 0x7f)
    {
        return Err(RspamdError::InvalidRequestHeader { field });
    }
    Ok(())
}

#[derive(Debug)]
struct ResponseHead {
    status: u16,
    content_length: Option<usize>,
}

async fn read_response(
    stream: &mut TcpStream,
    config: &RspamdConfig,
) -> Result<Vec<u8>, RspamdError> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut head: Option<ResponseHead> = None;
    let mut body_start = 0usize;

    loop {
        if let Some(parsed) = head.as_ref()
            && let Some(length) = parsed.content_length
        {
            let total = body_start
                .checked_add(length)
                .ok_or(RspamdError::ResponseTooLarge {
                    limit: config.max_response_bytes,
                })?;
            if total > config.max_response_bytes {
                return Err(RspamdError::ResponseTooLarge {
                    limit: config.max_response_bytes,
                });
            }
            if buffer.len() >= total {
                buffer.truncate(total);
                return Ok(buffer.split_off(body_start));
            }
        }

        let read = stream.read(&mut chunk).await.map_err(RspamdError::Io)?;
        if read == 0 {
            let Some(parsed) = head else {
                return Err(RspamdError::MalformedResponse(
                    "incomplete response headers",
                ));
            };
            if let Some(length) = parsed.content_length {
                let total =
                    body_start
                        .checked_add(length)
                        .ok_or(RspamdError::ResponseTooLarge {
                            limit: config.max_response_bytes,
                        })?;
                if buffer.len() < total {
                    return Err(RspamdError::MalformedResponse("truncated response body"));
                }
                buffer.truncate(total);
            }
            return Ok(buffer.split_off(body_start));
        }
        if buffer.len().saturating_add(read) > config.max_response_bytes {
            return Err(RspamdError::ResponseTooLarge {
                limit: config.max_response_bytes,
            });
        }
        buffer.extend_from_slice(&chunk[..read]);

        if head.is_none()
            && let Some(end) = find_header_end(&buffer)
        {
            if end > config.max_header_bytes {
                return Err(RspamdError::HeaderBlockTooLarge {
                    limit: config.max_header_bytes,
                });
            }
            let parsed = parse_response_head(&buffer[..end - 2], config.max_headers)?;
            if !(200..=299).contains(&parsed.status) {
                return Err(RspamdError::HttpStatus(parsed.status));
            }
            body_start = end;
            head = Some(parsed);
        }
    }
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|position| position + 4)
}

fn parse_response_head(block: &[u8], max_headers: usize) -> Result<ResponseHead, RspamdError> {
    let mut lines = block.split(|byte| *byte == b'\n');
    let status_line = lines
        .next()
        .and_then(|line| line.strip_suffix(b"\r"))
        .ok_or(RspamdError::MalformedResponse(
            "missing or malformed status line",
        ))?;
    let mut parts = status_line.split(|byte| *byte == b' ');
    let version = parts.next().unwrap_or_default();
    if version != b"HTTP/1.1" && version != b"HTTP/1.0" {
        return Err(RspamdError::MalformedResponse("unsupported HTTP version"));
    }
    let status = parts
        .next()
        .ok_or(RspamdError::MalformedResponse("missing HTTP status code"))?;
    if status.len() != 3 || !status.iter().all(u8::is_ascii_digit) {
        return Err(RspamdError::MalformedResponse("invalid HTTP status code"));
    }
    let status = u16::from(status[0] - b'0') * 100
        + u16::from(status[1] - b'0') * 10
        + u16::from(status[2] - b'0');

    let mut count = 0usize;
    let mut content_length = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let line = line
            .strip_suffix(b"\r")
            .ok_or(RspamdError::MalformedResponse("header line without CRLF"))?;
        count += 1;
        if count > max_headers {
            return Err(RspamdError::TooManyHeaders { limit: max_headers });
        }
        if matches!(line.first(), Some(b' ' | b'\t')) {
            return Err(RspamdError::MalformedResponse(
                "folded response header is not supported",
            ));
        }
        let colon = line
            .iter()
            .position(|byte| *byte == b':')
            .ok_or(RspamdError::MalformedResponse("header line without colon"))?;
        let name = &line[..colon];
        if name.is_empty() || !name.iter().all(|byte| is_token_byte(*byte)) {
            return Err(RspamdError::MalformedResponse("invalid header name"));
        }
        let value = trim_ows(&line[colon + 1..]);
        if !value.iter().all(|byte| is_header_value_byte(*byte)) {
            return Err(RspamdError::MalformedResponse("invalid header value"));
        }
        if name.eq_ignore_ascii_case(b"content-length") {
            if content_length.is_some() {
                return Err(RspamdError::MalformedResponse("duplicate content-length"));
            }
            content_length = Some(
                parse_decimal(value)
                    .ok_or(RspamdError::MalformedResponse("invalid content-length"))?,
            );
        } else if name.eq_ignore_ascii_case(b"transfer-encoding")
            && !value.eq_ignore_ascii_case(b"identity")
        {
            return Err(RspamdError::MalformedResponse(
                "unsupported transfer-encoding",
            ));
        }
    }

    Ok(ResponseHead {
        status,
        content_length,
    })
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn is_header_value_byte(byte: u8) -> bool {
    byte == b'\t' || (0x20..=0x7e).contains(&byte)
}

fn trim_ows(value: &[u8]) -> &[u8] {
    let start = value
        .iter()
        .position(|byte| !matches!(byte, b' ' | b'\t'))
        .unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|byte| !matches!(byte, b' ' | b'\t'))
        .map_or(start, |position| position + 1);
    &value[start..end]
}

fn parse_decimal(value: &[u8]) -> Option<usize> {
    if value.is_empty() {
        return None;
    }
    let mut parsed = 0usize;
    for &byte in value {
        if !byte.is_ascii_digit() {
            return None;
        }
        parsed = parsed
            .checked_mul(10)?
            .checked_add(usize::from(byte - b'0'))?;
    }
    Some(parsed)
}

fn parse_result(body: &[u8]) -> Result<RspamdResult, RspamdError> {
    let document: Value = serde_json::from_slice(body)
        .map_err(|_| RspamdError::MalformedResponse("response body is not valid JSON"))?;
    let object = document.as_object().ok_or(RspamdError::MalformedResponse(
        "response body is not a JSON object",
    ))?;

    let score = parse_number(object, "score")?;
    let required_score = parse_number(object, "required_score")?;
    if required_score < 0.0 {
        return Err(RspamdError::MalformedResponse(
            "required_score must not be negative",
        ));
    }

    // Unknown, missing and non-string actions all fail closed.
    let action = match object.get("action") {
        Some(Value::String(action)) => RspamdPolicy::from_server_action(action),
        _ => RspamdPolicy::Unavailable,
    };

    let symbols = object
        .get("symbols")
        .and_then(Value::as_object)
        .map(parse_symbols)
        .unwrap_or_default();
    let messages = object
        .get("messages")
        .and_then(Value::as_object)
        .map(parse_messages)
        .unwrap_or_default();

    Ok(RspamdResult {
        score,
        required_score,
        action,
        symbols,
        messages,
    })
}

fn parse_number(object: &Map<String, Value>, field: &'static str) -> Result<f64, RspamdError> {
    match object.get(field) {
        Some(Value::Number(number)) => {
            number
                .as_f64()
                .filter(|value| value.is_finite())
                .ok_or(RspamdError::MalformedResponse(
                    "score field is out of range",
                ))
        }
        _ => Err(RspamdError::MalformedResponse(
            "missing or non-numeric score field",
        )),
    }
}

fn parse_symbols(symbols: &Map<String, Value>) -> Vec<RspamdSymbol> {
    symbols
        .iter()
        .filter_map(|(name, value)| {
            let score = value.get("score")?.as_f64()?;
            if !score.is_finite() {
                return None;
            }
            let name = value
                .get("name")
                .and_then(Value::as_str)
                .filter(|name| !name.is_empty())
                .unwrap_or(name);
            Some(RspamdSymbol {
                name: name.to_owned(),
                score,
            })
        })
        .take(MAX_SYMBOLS)
        .collect()
}

fn parse_messages(messages: &Map<String, Value>) -> Vec<RspamdMessage> {
    messages
        .iter()
        .filter_map(|(symbol, message)| {
            Some(RspamdMessage {
                symbol: symbol.clone(),
                message: message.as_str()?.to_owned(),
            })
        })
        .take(MAX_MESSAGES)
        .collect()
}
