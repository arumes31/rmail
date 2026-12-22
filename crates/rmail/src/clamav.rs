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
    io::AsyncWriteExt,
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
    /// Clean attachments for [`Self::scan_message`], shared by clones.
    cache: std::sync::Arc<ScanCache>,
}

impl ClamAvClient {
    pub fn new(config: ClamAvConfig) -> Result<Self, ConfigError> {
        config.validate()?;
        Ok(Self {
            config,
            cache: Default::default(),
        })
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
        let _ = stream.set_nodelay(true);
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

/// Cache of clean verdicts for [`ClamAvClient::scan_message`].
///
/// Clean verdicts are kept by SHA-256 of the exact message bytes scanned,
/// for [`CACHE_TTL_SECS`], at most [`CACHE_ENTRIES`] (least recently used
/// dropped first), in memory only. Identical messages (one message to many
/// recipients, resends, retries after a deferral) are scanned once. Infected
/// results and errors are never cached, and the whole cache is dropped when
/// the daemon's `VERSION` (engine and signature database), checked every
/// [`VERSION_CHECK_SECS`], changes or cannot be read.
///
/// Why not per attachment: ClamAV has mail-context signatures (they match
/// on headers, MIME structure or several parts together), so a clean verdict
/// for an attachment scanned on its own says nothing about the message it
/// travels in. Every byte of every message is therefore scanned at least
/// once per signature version; only a byte-identical message is skipped.
#[derive(Debug, Default)]
pub struct ScanCache {
    state: std::sync::Mutex<CacheState>,
}

#[derive(Debug, Default)]
struct CacheState {
    /// Daemon version the entries belong to, and when it was last read.
    version: Option<String>,
    checked_at: u64,
    /// Bumped on every clear; a scan started before is not stored.
    generation: u64,
    /// SHA-256 -> (stored at, last used tick).
    entries: std::collections::HashMap<[u8; 32], (u64, u64)>,
    tick: u64,
}

pub const CACHE_TTL_SECS: u64 = 24 * 3600;
pub const CACHE_ENTRIES: usize = 10_000;
pub const VERSION_CHECK_SECS: u64 = 600;

impl ScanCache {
    fn hit(&self, hash: &[u8; 32], now: u64) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        state.tick += 1;
        let tick = state.tick;
        match state.entries.get_mut(hash) {
            Some((stored, used)) if now.saturating_sub(*stored) < CACHE_TTL_SECS => {
                *used = tick;
                true
            }
            Some(_) => {
                state.entries.remove(hash);
                false
            }
            None => false,
        }
    }

    /// Store a clean verdict made under `generation`.
    fn insert(&self, hash: [u8; 32], generation: u64, now: u64) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        if state.generation != generation {
            return;
        }
        if state.entries.len() >= CACHE_ENTRIES && !state.entries.contains_key(&hash) {
            // shortcut: O(n) eviction of the least recently used; fine at 10k entries.
            if let Some(oldest) = state
                .entries
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(key, _)| *key)
            {
                state.entries.remove(&oldest);
            }
        }
        state.tick += 1;
        let tick = state.tick;
        state.entries.insert(hash, (now, tick));
    }

    /// The generation to store under while the daemon runs `version`;
    /// a different (or unknown) version clears the cache first.
    fn set_version(&self, version: Option<String>, now: u64) -> Option<u64> {
        let mut state = self.state.lock().ok()?;
        state.checked_at = now;
        if state.version != version || version.is_none() {
            state.entries.clear();
            state.generation += 1;
            state.version = version.clone();
        }
        version.map(|_| state.generation)
    }

    /// The current generation when the version check is not due.
    fn fresh(&self, now: u64) -> Option<Option<u64>> {
        let state = self.state.lock().ok()?;
        (state.checked_at != 0 && now.saturating_sub(state.checked_at) < VERSION_CHECK_SECS)
            .then(|| state.version.as_ref().map(|_| state.generation))
    }
}

impl ClamAvClient {
    /// [`Self::scan`] of a whole message, skipping a byte-identical message
    /// found clean under the same signature version (see [`ScanCache`]).
    pub async fn scan_message(&self, message: &[u8]) -> ScanResult {
        self.scan_message_at(message, crate::util::unix_now()).await
    }

    async fn scan_message_at(&self, message: &[u8], now: u64) -> ScanResult {
        use sha2::{Digest, Sha256};
        // Limits first: an oversized message is an error, cached or not.
        if let Err(error) = self.check_limits(message.len()) {
            return ScanResult::Error(error);
        }
        let generation = match self.cache.fresh(now) {
            Some(generation) => generation,
            None => {
                let version = self.version().await;
                self.cache.set_version(version, now)
            }
        };
        // Version unknown: no cache at all.
        let Some(generation) = generation else {
            return self.scan(message).await;
        };
        let hash: [u8; 32] = Sha256::digest(message).into();
        if self.cache.hit(&hash, now) {
            return ScanResult::Clean;
        }
        let verdict = self.scan(message).await;
        if verdict == ScanResult::Clean {
            self.cache.insert(hash, generation, now);
        }
        verdict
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
    use tokio::io::{AsyncBufReadExt as _, BufReader};
    let mut reader = BufReader::new(stream);
    let mut reply = Vec::with_capacity(limit.min(256));
    loop {
        let available = match reader.fill_buf().await {
            Ok([]) if reply.is_empty() => {
                return Err(ScanResult::Unavailable(UnavailableReason::Closed));
            }
            Ok([]) => return Err(ScanResult::Error(ScanError::MalformedReply)),
            Ok(buf) => buf,
            Err(_) => return Err(ScanResult::Unavailable(UnavailableReason::ReadFailed)),
        };
        if let Some(pos) = available.iter().position(|&b| b == b'\n' || b == 0) {
            if reply.len() + pos > limit {
                return Err(ScanResult::Error(ScanError::ResponseTooLarge));
            }
            reply.extend_from_slice(&available[..pos]);
            reader.consume(pos + 1);
            return Ok(reply);
        }
        let len = available.len();
        if reply.len() + len > limit {
            return Err(ScanResult::Error(ScanError::ResponseTooLarge));
        }
        reply.extend_from_slice(available);
        reader.consume(len);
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
    let bytes = signature.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_SIGNATURE_BYTES
        && bytes[0] != b' '
        && bytes[bytes.len() - 1] != b' '
        && bytes.iter().all(|byte| (0x20..=0x7e).contains(byte))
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::AsyncReadExt;

    /// A fake clamd: answers VERSION with `version` (empty: closes) and
    /// INSTREAM with FOUND for "EICAR", ERROR for "BROKEN", else OK; keeps
    /// every scanned payload.
    struct Fake {
        version: Arc<Mutex<String>>,
        scanned: Arc<Mutex<Vec<Vec<u8>>>>,
        client: ClamAvClient,
    }

    async fn fake() -> Fake {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let version = Arc::new(Mutex::new("ClamAV 1.4.0/27000".to_owned()));
        let scanned = Arc::new(Mutex::new(Vec::new()));
        let (v, s) = (version.clone(), scanned.clone());
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let (v, s) = (v.clone(), s.clone());
                tokio::spawn(async move {
                    let mut command = Vec::new();
                    let mut byte = [0u8; 1];
                    while socket.read_exact(&mut byte).await.is_ok() && byte[0] != 0 {
                        command.push(byte[0]);
                    }
                    if command == b"zVERSION" {
                        let version = v.lock().unwrap().clone();
                        if !version.is_empty() {
                            let _ = socket.write_all(format!("{version}\0").as_bytes()).await;
                        }
                        return;
                    }
                    let mut payload = Vec::new();
                    loop {
                        let mut length = [0u8; 4];
                        if socket.read_exact(&mut length).await.is_err() {
                            return;
                        }
                        let length = u32::from_be_bytes(length) as usize;
                        if length == 0 {
                            break;
                        }
                        let mut chunk = vec![0u8; length];
                        if socket.read_exact(&mut chunk).await.is_err() {
                            return;
                        }
                        payload.extend_from_slice(&chunk);
                    }
                    let has = |needle: &[u8]| payload.windows(needle.len()).any(|w| w == needle);
                    let reply: &[u8] = if has(b"EICAR") {
                        b"stream: Eicar-Test FOUND\0"
                    } else if has(b"BROKEN") {
                        b"stream: broken ERROR\0"
                    } else {
                        b"stream: OK\0"
                    };
                    s.lock().unwrap().push(payload);
                    let _ = socket.write_all(reply).await;
                });
            }
        });
        let client = ClamAvClient::new(ClamAvConfig {
            port,
            timeout: Duration::from_secs(5),
            ..ClamAvConfig::default()
        })
        .unwrap();
        Fake {
            version,
            scanned,
            client,
        }
    }

    fn message(text: &str) -> Vec<u8> {
        format!("Subject: s\r\nMessage-ID: <a@b>\r\n\r\n{text}\r\n").into_bytes()
    }

    fn scans(scanned: &Mutex<Vec<Vec<u8>>>) -> usize {
        scanned.lock().unwrap().len()
    }

    #[tokio::test]
    async fn an_identical_clean_message_is_scanned_once_per_day() {
        let Fake {
            scanned, client, ..
        } = fake().await;
        let first = message("hello");
        assert_eq!(
            client.scan_message_at(&first, 1_000).await,
            ScanResult::Clean
        );
        assert_eq!(
            scanned.lock().unwrap()[0],
            first,
            "the whole message is scanned"
        );
        // The same bytes again (another recipient, a resend): no scan.
        assert_eq!(
            client.scan_message_at(&first, 1_100).await,
            ScanResult::Clean
        );
        assert_eq!(scans(&scanned), 1);
        // One byte different: scanned in full.
        let other = message("hellp");
        client.scan_message_at(&other, 1_200).await;
        assert_eq!(scans(&scanned), 2);
        assert_eq!(scanned.lock().unwrap()[1], other);
        // After 24 hours the entry has expired.
        client.scan_message_at(&first, 1_000 + CACHE_TTL_SECS).await;
        assert_eq!(scans(&scanned), 3);
    }

    #[tokio::test]
    async fn infected_or_failed_scans_are_never_cached() {
        let Fake {
            scanned, client, ..
        } = fake().await;
        for text in ["EICAR", "BROKEN"] {
            let bad = message(text);
            for _ in 0..2 {
                assert_ne!(client.scan_message_at(&bad, 1).await, ScanResult::Clean);
            }
        }
        assert_eq!(scans(&scanned), 4, "every attempt was scanned");
        assert!(client.cache.state.lock().unwrap().entries.is_empty());
        assert!(valid_signature("Eicar-Test-Signature"));
        assert!(valid_signature("Unofficial Phishing Sig"));
        assert!(!valid_signature(" leading"));
        assert!(!valid_signature("trailing "));
    }

    #[tokio::test]
    async fn oversized_messages_fail_before_the_cache() {
        let Fake {
            scanned, client, ..
        } = fake().await;
        let small = ClamAvClient {
            config: ClamAvConfig {
                max_message_bytes: 16,
                ..client.config.clone()
            },
            cache: client.cache.clone(),
        };
        let big = message("far more than sixteen bytes");
        assert_eq!(
            small.scan_message_at(&big, 1).await,
            ScanResult::Error(ScanError::MessageTooLarge)
        );
        // A cached clean verdict for the same bytes does not bypass the limit.
        client.scan_message_at(&big, 1).await;
        assert_eq!(
            small.scan_message_at(&big, 2).await,
            ScanResult::Error(ScanError::MessageTooLarge)
        );
        assert_eq!(scans(&scanned), 1);
    }

    #[tokio::test]
    async fn a_new_signature_version_clears_the_cache() {
        let Fake {
            version,
            scanned,
            client,
        } = fake().await;
        let mail = message("hi");
        client.scan_message_at(&mail, 1_000).await;
        client.scan_message_at(&mail, 1_100).await;
        assert_eq!(scans(&scanned), 1, "same version: a hit");
        *version.lock().unwrap() = "ClamAV 1.4.0/27001".to_owned();
        // Not yet re-checked: still the old entry.
        client.scan_message_at(&mail, 1_200).await;
        assert_eq!(scans(&scanned), 1);
        // Re-checked: the new database clears the cache.
        client
            .scan_message_at(&mail, 1_000 + VERSION_CHECK_SECS)
            .await;
        assert_eq!(scans(&scanned), 2);
        // A daemon that cannot tell its version: no cache use at all.
        *version.lock().unwrap() = String::new();
        let later = 1_000 + 3 * VERSION_CHECK_SECS;
        client.scan_message_at(&mail, later).await;
        client.scan_message_at(&mail, later + 1).await;
        assert_eq!(scans(&scanned), 4);
        assert!(client.cache.state.lock().unwrap().entries.is_empty());
        assert!(valid_signature("Eicar-Test-Signature"));
        assert!(valid_signature("Unofficial Phishing Sig"));
        assert!(!valid_signature(" leading"));
        assert!(!valid_signature("trailing "));
    }
}
