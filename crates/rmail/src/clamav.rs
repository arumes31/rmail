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

/// Attachment scan cache for [`ClamAvClient::scan_message`].
///
/// Clean verdicts of attachments are kept by SHA-256 of their decoded bytes
/// for [`CACHE_TTL_SECS`], at most [`CACHE_ENTRIES`] (least recently used
/// dropped first), in memory only. Infected results and errors are never
/// cached, and the whole cache is dropped when the daemon's `VERSION`
/// (engine and signature database), checked every [`VERSION_CHECK_SECS`],
/// changes or cannot be read.
///
/// A hit saves work only when every cacheable attachment of a message is a
/// hit: then the message is scanned with those attachment bodies cut out
/// (headers, text and HTML parts and any other part stay). Otherwise the
/// whole message is scanned as before, and after a clean verdict the
/// uncached attachments are scanned once more on their own, in the
/// background, to fill the cache.
///
/// Trade-off: a repeated attachment costs one extra scan the first time it
/// is seen and none for 24 hours after that (newsletters, invoices and
/// forwards repeat the same files). What is not rescanned is exactly bytes
/// ClamAV already found clean with the same signatures; a signature added
/// for them within the day is missed until the database version changes,
/// which clears the cache. Only canonical base64 bodies of at least
/// [`MIN_CACHED_BYTES`] qualify, so our decoding cannot differ from a mail
/// client's; any parse doubt (overlapping or foreign ranges) scans the
/// whole message.
#[derive(Debug)]
pub struct ScanCache {
    state: std::sync::Mutex<CacheState>,
    /// Background attachment scans running at once (fills are skipped beyond).
    fills: std::sync::Arc<tokio::sync::Semaphore>,
}

impl Default for ScanCache {
    fn default() -> Self {
        Self {
            state: Default::default(),
            fills: std::sync::Arc::new(tokio::sync::Semaphore::new(FILLS)),
        }
    }
}

#[derive(Debug, Default)]
struct CacheState {
    /// Daemon version the entries belong to, and when it was last read.
    version: Option<String>,
    checked_at: u64,
    /// Bumped on every clear; a fill started before is not stored.
    generation: u64,
    /// SHA-256 -> (stored at, last used tick).
    entries: std::collections::HashMap<[u8; 32], (u64, u64)>,
    tick: u64,
}

pub const CACHE_TTL_SECS: u64 = 24 * 3600;
pub const CACHE_ENTRIES: usize = 10_000;
pub const VERSION_CHECK_SECS: u64 = 600;
/// Smaller attachments stay in the scanned message: caching them saves little.
pub const MIN_CACHED_BYTES: usize = 16 * 1024;
const FILLS: usize = 2;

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

    /// The generation to fill under when the daemon still runs `version`;
    /// a different version clears the cache first.
    fn set_version(&self, version: Option<String>, now: u64) -> Option<u64> {
        let mut state = self.state.lock().ok()?;
        state.checked_at = now;
        if state.version != version {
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

/// A cacheable attachment: its raw body's byte range in the message and the
/// SHA-256 and bytes of its decoded content.
struct Attachment {
    range: std::ops::Range<usize>,
    hash: [u8; 32],
    decoded: Vec<u8>,
}

/// Canonical base64 (only the alphabet and line breaks, correct padding,
/// no trailing bits), else `None`: one meaning for every decoder.
fn strict_base64(body: &[u8]) -> Option<Vec<u8>> {
    use base64::Engine as _;
    let compact: Vec<u8> = body
        .iter()
        .copied()
        .filter(|b| *b != b'\r' && *b != b'\n')
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(compact)
        .ok()
}

/// The cacheable attachments of `message` in order, or `None` when there is
/// none or the structure is in doubt (then the whole message is scanned).
fn cacheable_attachments(message: &[u8]) -> Option<Vec<Attachment>> {
    use sha2::{Digest, Sha256};
    let mut found = Vec::new();
    let mut doubt = false;
    let start = message.as_ptr() as usize;
    crate::mime::deep_leaves(message, &mut |headers, media_type, body| {
        let encoding = crate::mime::header(headers, "content-transfer-encoding").unwrap_or("");
        if !encoding.trim().eq_ignore_ascii_case("base64")
            || media_type.starts_with("text/")
            || media_type.starts_with("message/")
            || media_type.starts_with("multipart/")
            || body.len() < MIN_CACHED_BYTES
        {
            return;
        }
        let Some(decoded) = strict_base64(body) else {
            return;
        };
        let offset = (body.as_ptr() as usize).wrapping_sub(start);
        if offset
            .checked_add(body.len())
            .is_none_or(|end| end > message.len())
        {
            doubt = true;
            return;
        }
        found.push(Attachment {
            range: offset..offset + body.len(),
            hash: Sha256::digest(&decoded).into(),
            decoded,
        });
    });
    found.sort_by_key(|a| a.range.start);
    let overlapping = found.windows(2).any(|w| w[0].range.end > w[1].range.start);
    (!doubt && !overlapping && !found.is_empty()).then_some(found)
}

/// `message` without the bytes of `attachments` (sorted, disjoint).
fn without(message: &[u8], attachments: &[Attachment]) -> Vec<u8> {
    let mut reduced = Vec::with_capacity(message.len());
    let mut at = 0;
    for attachment in attachments {
        reduced.extend_from_slice(&message[at..attachment.range.start]);
        at = attachment.range.end;
    }
    reduced.extend_from_slice(&message[at..]);
    reduced
}

impl ClamAvClient {
    /// [`Self::scan`] of a whole message, using the attachment cache (see
    /// [`ScanCache`]). Same verdicts; any cache or parse doubt scans the
    /// whole message.
    pub async fn scan_message(&self, message: &[u8]) -> ScanResult {
        self.scan_message_at(message, crate::util::unix_now()).await
    }

    async fn scan_message_at(&self, message: &[u8], now: u64) -> ScanResult {
        let Some(attachments) = cacheable_attachments(message) else {
            return self.scan(message).await;
        };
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
        let misses: Vec<Attachment> = attachments
            .iter()
            .filter(|a| !self.cache.hit(&a.hash, now))
            .map(|a| Attachment {
                range: a.range.clone(),
                hash: a.hash,
                decoded: a.decoded.clone(),
            })
            .collect();
        if misses.is_empty() {
            return self.scan(&without(message, &attachments)).await;
        }
        let verdict = self.scan(message).await;
        // Fill only after a clean whole-message verdict, and only with what
        // an attachment's own scan finds clean.
        if verdict == ScanResult::Clean
            && let Ok(permit) = self.cache.fills.clone().try_acquire_owned()
        {
            let client = self.clone();
            tokio::spawn(async move {
                let _permit = permit;
                for attachment in misses {
                    if client.scan(&attachment.decoded).await == ScanResult::Clean {
                        client.cache.insert(attachment.hash, generation, now);
                    }
                }
            });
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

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

    fn base64_lines(data: &[u8]) -> String {
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::STANDARD.encode(data);
        encoded
            .as_bytes()
            .chunks(76)
            .map(|line| format!("{}\r\n", std::str::from_utf8(line).unwrap()))
            .collect()
    }

    fn with_attachment(text: &str, attachment: &str) -> Vec<u8> {
        format!(
            "Subject: s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
             --b\r\nContent-Type: text/plain\r\n\r\n{text}\r\n\
             --b\r\nContent-Type: application/pdf; name=\"a.pdf\"\r\nContent-Disposition: attachment; filename=\"a.pdf\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{attachment}--b--\r\n"
        )
        .into_bytes()
    }

    fn pdf(marker: &[u8]) -> Vec<u8> {
        let mut data = vec![b'%'; MIN_CACHED_BYTES + 100];
        data[10..10 + marker.len()].copy_from_slice(marker);
        data
    }

    /// Wait until the background fill stored `count` entries.
    async fn filled(client: &ClamAvClient, count: usize) {
        for _ in 0..200 {
            if client.cache.state.lock().unwrap().entries.len() >= count {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("cache not filled");
    }

    #[tokio::test]
    async fn a_cached_clean_attachment_is_not_scanned_again() {
        let Fake {
            scanned, client, ..
        } = fake().await;
        let attachment = pdf(b"report");
        let first = with_attachment("hello", &base64_lines(&attachment));
        // Miss: the whole message as before, then the attachment on its own.
        assert_eq!(
            client.scan_message_at(&first, 1_000).await,
            ScanResult::Clean
        );
        filled(&client, 1).await;
        assert_eq!(scanned.lock().unwrap()[0], first);
        assert_eq!(scanned.lock().unwrap()[1], attachment);
        // Hit: another message with the same file scans only the rest.
        let second = with_attachment("other text with EICAR", &base64_lines(&attachment));
        let verdict = client.scan_message_at(&second, 2_000).await;
        assert_eq!(
            verdict,
            ScanResult::Infected("Eicar-Test".into()),
            "the text is still scanned"
        );
        let reduced = scanned.lock().unwrap().last().unwrap().clone();
        assert!(reduced.len() < 1_000, "{}", reduced.len());
        assert!(String::from_utf8_lossy(&reduced).contains("Content-Disposition: attachment"));
        // After 24 hours the entry has expired: the whole message again.
        let count = scanned.lock().unwrap().len();
        client.scan_message_at(&first, 1_000 + CACHE_TTL_SECS).await;
        assert_eq!(scanned.lock().unwrap()[count], first);
    }

    #[tokio::test]
    async fn infected_or_failed_scans_are_never_cached() {
        let Fake {
            scanned, client, ..
        } = fake().await;
        let settle = || tokio::time::sleep(Duration::from_millis(200));
        // The fake does not decode MIME, so these whole messages pass; the
        // attachments' own scans find the virus / fail, and stay uncached.
        for marker in [b"EICAR".as_slice(), b"BROKEN"] {
            let message = with_attachment("hi", &base64_lines(&pdf(marker)));
            assert_eq!(client.scan_message_at(&message, 1).await, ScanResult::Clean);
        }
        settle().await;
        assert_eq!(scanned.lock().unwrap().len(), 4);
        assert!(client.cache.state.lock().unwrap().entries.is_empty());
        // An infected whole message fills nothing.
        let infected = with_attachment("EICAR", &base64_lines(&pdf(b"fine")));
        assert!(matches!(
            client.scan_message_at(&infected, 1).await,
            ScanResult::Infected(_)
        ));
        settle().await;
        assert_eq!(scanned.lock().unwrap().len(), 5);
        assert!(client.cache.state.lock().unwrap().entries.is_empty());
    }

    #[tokio::test]
    async fn a_new_signature_version_clears_the_cache() {
        let Fake {
            version,
            scanned,
            client,
        } = fake().await;
        let message = with_attachment("hi", &base64_lines(&pdf(b"x")));
        client.scan_message_at(&message, 1_000).await;
        filled(&client, 1).await;
        // Same version within the check interval: a hit.
        client.scan_message_at(&message, 1_100).await;
        assert_ne!(*scanned.lock().unwrap().last().unwrap(), message);
        *version.lock().unwrap() = "ClamAV 1.4.0/27001".to_owned();
        // Not yet re-checked: still the old entries.
        client.scan_message_at(&message, 1_200).await;
        assert_ne!(*scanned.lock().unwrap().last().unwrap(), message);
        // Re-checked: the new database clears the cache, the whole message is scanned.
        let count = scanned.lock().unwrap().len();
        client
            .scan_message_at(&message, 1_000 + VERSION_CHECK_SECS)
            .await;
        assert_eq!(scanned.lock().unwrap()[count], message);
        // A daemon that cannot tell its version: no cache use at all.
        *version.lock().unwrap() = String::new();
        filled(&client, 1).await;
        let count = scanned.lock().unwrap().len();
        client
            .scan_message_at(&message, 1_000 + 3 * VERSION_CHECK_SECS)
            .await;
        assert_eq!(scanned.lock().unwrap()[count], message);
        assert!(client.cache.state.lock().unwrap().entries.is_empty());
    }

    #[test]
    fn only_canonical_large_base64_parts_are_cacheable() {
        let big = base64_lines(&pdf(b"x"));
        let message = with_attachment("hi", &big);
        let found = cacheable_attachments(&message).unwrap();
        assert_eq!(found.len(), 1);
        // The raw body, without the line break that belongs to the boundary.
        assert_eq!(&message[found[0].range.clone()], big.trim_end().as_bytes());
        // The reduced message keeps every header and the text part.
        let reduced = without(&message, &found);
        assert!(reduced.starts_with(b"Subject: s\r\n"));
        assert!(String::from_utf8_lossy(&reduced).contains("\r\nhi\r\n"));
        // Non-canonical base64 (a stray byte), small parts and plain text: none.
        let stray = format!("!{big}");
        assert!(cacheable_attachments(&with_attachment("hi", &stray)).is_none());
        assert!(cacheable_attachments(&with_attachment("hi", "aGVsbG8=\r\n")).is_none());
        assert!(cacheable_attachments(b"Subject: x\r\n\r\nplain\r\n").is_none());
    }
}
