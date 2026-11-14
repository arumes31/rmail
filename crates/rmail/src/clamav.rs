//! Bounded ClamAV `clamd` INSTREAM client.
//!
//! This module implements only the wire exchange with a daemon that is already
//! running: connect, send `zINSTREAM\0`, send big-endian length-prefixed
//! chunks, send a zero-length terminator, and parse one bounded reply. It does
//! not start or supervise `clamd`, update signature databases, or decide
//! delivery policy.
//!
//! Every outcome other than [`ScanResult::Clean`] must be treated as fail
//! closed by the caller: infected mail, daemon errors, malformed replies and
//! transport failures are explicit and mutually distinguishable.

use std::{fmt, net::IpAddr, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

/// NUL-terminated `zINSTREAM` command. The `z` prefix selects NUL framing for
/// both the command and the reply.
const COMMAND: &[u8] = b"zINSTREAM\0";

const MAX_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_MESSAGE_BYTES: usize = 1024 * 1024 * 1024;
const MAX_CHUNK_BYTES: usize = 16 * 1024 * 1024;
const MAX_WIRE_BYTES: usize = MAX_MESSAGE_BYTES + 1024 * 1024;
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_SIGNATURE_BYTES: usize = 256;
const MIN_RESPONSE_BYTES: usize = 4;

/// Validated connection and size limits for one scan.
///
/// The daemon's own `StreamMaxLength` (25 MB by default in ClamAV) is a
/// separate limit: the compose files raise it to 64M to match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClamAvConfig {
    /// DNS host name or IP literal, without brackets for IPv6.
    pub host: String,
    /// `clamd` TCP port, normally 3310.
    pub port: u16,
    /// Deadline for the whole exchange: connect, send and reply.
    pub timeout: Duration,
    /// Maximum number of message bytes accepted for one scan.
    pub max_message_bytes: usize,
    /// Maximum payload per INSTREAM chunk. Longer messages are split.
    pub max_chunk_bytes: usize,
    /// Maximum bytes written to the socket, including command and framing.
    pub max_wire_bytes: usize,
    /// Maximum reply bytes read before the terminating `\n` or NUL.
    pub max_response_bytes: usize,
}

impl Default for ClamAvConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".into(),
            port: 3310,
            timeout: Duration::from_secs(30),
            // Above the 50 MiB SMTP limit plus added headers; larger would fail closed.
            max_message_bytes: 64 * 1024 * 1024,
            max_chunk_bytes: 64 * 1024,
            max_wire_bytes: 64 * 1024 * 1024 + 64 * 1024,
            max_response_bytes: 4096,
        }
    }
}

impl ClamAvConfig {
    /// Rejects empty or malformed destinations and zero, oversized or
    /// inconsistent limits. Valid configuration is required before a client
    /// can be constructed.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.host.is_empty() {
            return Err(ConfigError::EmptyHost);
        }
        if !valid_host(&self.host) {
            return Err(ConfigError::InvalidHost);
        }
        if self.port == 0 {
            return Err(ConfigError::InvalidPort);
        }
        if self.timeout.is_zero() || self.timeout > MAX_TIMEOUT {
            return Err(ConfigError::InvalidTimeout);
        }
        if self.max_message_bytes == 0
            || self.max_message_bytes > MAX_MESSAGE_BYTES
            || self.max_chunk_bytes == 0
            || self.max_chunk_bytes > MAX_CHUNK_BYTES
            || self.max_wire_bytes < self.max_message_bytes
            || self.max_wire_bytes > MAX_WIRE_BYTES
            || self.max_response_bytes < MIN_RESPONSE_BYTES
            || self.max_response_bytes > MAX_RESPONSE_BYTES
        {
            return Err(ConfigError::InvalidLimits);
        }
        Ok(())
    }
}

/// Why a configuration cannot be used. `ClamAvClient::new` returns this type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    EmptyHost,
    InvalidHost,
    InvalidPort,
    InvalidTimeout,
    InvalidLimits,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyHost => formatter.write_str("ClamAV host is empty"),
            Self::InvalidHost => formatter.write_str("ClamAV host is not a valid name or IP"),
            Self::InvalidPort => formatter.write_str("ClamAV port must not be zero"),
            Self::InvalidTimeout => formatter.write_str("ClamAV timeout is zero or too large"),
            Self::InvalidLimits => formatter.write_str("ClamAV size limits are zero or invalid"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// A configured, validated INSTREAM client. Scans are independent: every call
/// opens its own connection and closes it after one reply.
#[derive(Clone, Debug)]
pub struct ClamAvClient {
    config: ClamAvConfig,
}

impl ClamAvClient {
    pub fn new(config: ClamAvConfig) -> Result<Self, ConfigError> {
        config.validate()?;
        Ok(Self { config })
    }

    pub fn config(&self) -> &ClamAvConfig {
        &self.config
    }

    /// Sends one message and returns the daemon's verdict or an explicit
    /// failure. A message over the configured limits never opens a connection.
    pub async fn scan(&self, message: &[u8]) -> ScanResult {
        if let Err(error) = self.check_limits(message.len()) {
            return ScanResult::Error(error);
        }
        match timeout(self.config.timeout, self.exchange(message)).await {
            Ok(result) => result,
            Err(_) => ScanResult::Unavailable(UnavailableReason::TimedOut),
        }
    }

    /// The daemon's `VERSION` line (engine and signature database), or `None`
    /// when it cannot be reached.
    pub async fn version(&self) -> Option<String> {
        let exchange = async {
            let mut stream = TcpStream::connect((self.config.host.as_str(), self.config.port))
                .await
                .ok()?;
            stream.write_all(b"zVERSION\0").await.ok()?;
            let reply = read_reply(&mut stream, self.config.max_response_bytes)
                .await
                .ok()?;
            let text = String::from_utf8_lossy(&reply);
            Some(
                text.trim_end_matches('\0')
                    .trim()
                    .chars()
                    .take(200)
                    .collect(),
            )
        };
        timeout(self.config.timeout, exchange).await.ok().flatten()
    }

    fn check_limits(&self, message_bytes: usize) -> Result<(), ScanError> {
        if message_bytes > self.config.max_message_bytes {
            return Err(ScanError::MessageTooLarge);
        }
        let chunks = message_bytes.div_ceil(self.config.max_chunk_bytes);
        let wire_bytes = 4usize
            .checked_mul(chunks)
            .and_then(|framing| framing.checked_add(COMMAND.len()))
            .and_then(|bytes| bytes.checked_add(4))
            .and_then(|overhead| message_bytes.checked_add(overhead))
            .ok_or(ScanError::WireLimit)?;
        if wire_bytes > self.config.max_wire_bytes {
            return Err(ScanError::WireLimit);
        }
        Ok(())
    }

    async fn exchange(&self, message: &[u8]) -> ScanResult {
        let mut stream =
            match TcpStream::connect((self.config.host.as_str(), self.config.port)).await {
                Ok(stream) => stream,
                Err(_) => return ScanResult::Unavailable(UnavailableReason::ConnectFailed),
            };
        if stream.write_all(COMMAND).await.is_err() {
            return ScanResult::Unavailable(UnavailableReason::WriteFailed);
        }
        for chunk in message.chunks(self.config.max_chunk_bytes) {
            let Ok(length) = u32::try_from(chunk.len()) else {
                return ScanResult::Error(ScanError::WireLimit);
            };
            if stream.write_all(&length.to_be_bytes()).await.is_err()
                || stream.write_all(chunk).await.is_err()
            {
                return ScanResult::Unavailable(UnavailableReason::WriteFailed);
            }
        }
        if stream.write_all(&[0u8; 4]).await.is_err() || stream.flush().await.is_err() {
            return ScanResult::Unavailable(UnavailableReason::WriteFailed);
        }
        match read_reply(&mut stream, self.config.max_response_bytes).await {
            Ok(reply) => parse_reply(&reply),
            Err(result) => result,
        }
    }
}

/// Outcome of one INSTREAM scan. Only [`ScanResult::Clean`] may be treated as
/// a clean message; every other variant must fail closed at the delivery
/// decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScanResult {
    /// The daemon replied `OK`.
    Clean,
    /// The daemon replied `FOUND <signature>`.
    Infected(String),
    /// The local request or the daemon reply could not produce a verdict that
    /// was understood, including daemon `ERROR` replies.
    Error(ScanError),
    /// The daemon could not be reached or did not answer before the deadline.
    Unavailable(UnavailableReason),
}

impl ScanResult {
    pub fn is_clean(&self) -> bool {
        matches!(self, Self::Clean)
    }

    /// The signature name for an infected verdict, without interpreting it.
    pub fn infected_signature(&self) -> Option<&str> {
        match self {
            Self::Infected(signature) => Some(signature),
            _ => None,
        }
    }
}

impl fmt::Display for ScanResult {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Clean => formatter.write_str("clean"),
            Self::Infected(signature) => write!(formatter, "infected: {signature}"),
            Self::Error(error) => write!(formatter, "scan error: {error}"),
            Self::Unavailable(reason) => write!(formatter, "scanner unavailable: {reason}"),
        }
    }
}

/// Explicit failure to produce a verdict from the daemon or the local request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScanError {
    /// The daemon answered `ERROR ...`; the payload is its bounded message.
    Daemon { message: String },
    /// The message exceeded `max_message_bytes`; nothing was sent.
    MessageTooLarge,
    /// Command, chunk framing and payload would exceed `max_wire_bytes`.
    WireLimit,
    /// The reply exceeded `max_response_bytes`.
    ResponseTooLarge,
    /// The reply was not a recognised, well-formed verdict line.
    MalformedReply,
}

impl fmt::Display for ScanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Daemon { message } if message.is_empty() => {
                formatter.write_str("daemon reported an error")
            }
            Self::Daemon { message } => write!(formatter, "daemon reported an error: {message}"),
            Self::MessageTooLarge => formatter.write_str("message exceeds the configured limit"),
            Self::WireLimit => formatter.write_str("wire size exceeds the configured limit"),
            Self::ResponseTooLarge => formatter.write_str("reply exceeds the configured limit"),
            Self::MalformedReply => formatter.write_str("malformed daemon reply"),
        }
    }
}

impl std::error::Error for ScanError {}

/// Transport-level reason no verdict could be obtained. These are deliberately
/// separate from [`ScanError`]: no reply was understood at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnavailableReason {
    ConnectFailed,
    WriteFailed,
    ReadFailed,
    TimedOut,
    Closed,
}

impl fmt::Display for UnavailableReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConnectFailed => formatter.write_str("connect failed"),
            Self::WriteFailed => formatter.write_str("write failed"),
            Self::ReadFailed => formatter.write_str("read failed"),
            Self::TimedOut => formatter.write_str("operation timed out"),
            Self::Closed => formatter.write_str("connection closed without a reply"),
        }
    }
}

impl std::error::Error for UnavailableReason {}

/// Reads until `\n` or NUL, keeping at most `limit` bytes before the
/// terminator. EOF before any byte means the daemon closed without a verdict;
/// EOF after partial bytes is a malformed reply.
async fn read_reply(stream: &mut TcpStream, limit: usize) -> Result<Vec<u8>, ScanResult> {
    let mut reply = Vec::with_capacity(limit.min(256));
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte).await {
            Ok(0) if reply.is_empty() => {
                return Err(ScanResult::Unavailable(UnavailableReason::Closed));
            }
            Ok(0) => return Err(ScanResult::Error(ScanError::MalformedReply)),
            Ok(_) => (),
            Err(_) => return Err(ScanResult::Unavailable(UnavailableReason::ReadFailed)),
        }
        if byte[0] == b'\n' || byte[0] == 0 {
            return Ok(reply);
        }
        if reply.len() == limit {
            return Err(ScanResult::Error(ScanError::ResponseTooLarge));
        }
        reply.push(byte[0]);
    }
}

fn parse_reply(reply: &[u8]) -> ScanResult {
    let reply = reply.strip_suffix(b"\r").unwrap_or(reply);
    let Ok(line) = std::str::from_utf8(reply) else {
        return ScanResult::Error(ScanError::MalformedReply);
    };
    // Real clamd answers INSTREAM as "stream: OK" / "stream: <sig> FOUND".
    let line = line.strip_prefix("stream: ").unwrap_or(line);
    if line == "OK" {
        return ScanResult::Clean;
    }
    if let Some(signature) = line
        .strip_prefix("FOUND ")
        .or_else(|| line.strip_suffix(" FOUND"))
    {
        return if valid_signature(signature) {
            ScanResult::Infected(signature.to_owned())
        } else {
            ScanResult::Error(ScanError::MalformedReply)
        };
    }
    if line == "ERROR" {
        return ScanResult::Error(ScanError::Daemon {
            message: String::new(),
        });
    }
    if let Some(message) = line.strip_prefix("ERROR ") {
        return if valid_detail(message) {
            ScanResult::Error(ScanError::Daemon {
                message: message.to_owned(),
            })
        } else {
            ScanResult::Error(ScanError::MalformedReply)
        };
    }
    // clamd reports its own stream limit as e.g.
    // "INSTREAM size limit exceeded. ERROR".
    if line.ends_with(" ERROR") {
        let detail = line.strip_suffix(" ERROR").unwrap_or_default();
        return if valid_detail(detail) {
            ScanResult::Error(ScanError::Daemon {
                message: line.to_owned(),
            })
        } else {
            ScanResult::Error(ScanError::MalformedReply)
        };
    }
    ScanResult::Error(ScanError::MalformedReply)
}

fn valid_signature(signature: &str) -> bool {
    !signature.is_empty()
        && signature.len() <= MAX_SIGNATURE_BYTES
        && signature.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

fn valid_detail(detail: &str) -> bool {
    detail
        .bytes()
        .all(|byte| byte == b'\t' || (0x20..=0x7e).contains(&byte))
}

fn valid_host(host: &str) -> bool {
    if host.len() > 253 {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    if host
        .chars()
        .any(|character| character.is_control() || character.is_whitespace() || character == '/')
        || host.contains('\\')
    {
        return false;
    }
    let name = host.strip_suffix('.').unwrap_or(host);
    !name.is_empty()
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}
