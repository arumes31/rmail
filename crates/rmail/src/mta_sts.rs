//! MTA-STS (RFC 8461): verified TLS for outbound SMTP when the recipient
//! domain asks for it.
//!
//! A domain publishes `_mta-sts.<domain> TXT "v=STSv1; id=..."` and a policy at
//! `https://mta-sts.<domain>/.well-known/mta-sts.txt`. [`MtaSts::policy`]
//! returns the current policy, cached for its `max_age` and refetched when the
//! TXT `id` changes. The outbound client ([`crate::outbound_smtp`]) applies it:
//! `enforce` requires certificate-verified TLS to an MX matching the policy and
//! defers instead of falling back to cleartext; `testing` only logs.
//!
//! The DNS and HTTPS sides sit behind [`PolicySource`], so tests inject a fake.

use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::dns::DnsResolver;

/// RFC 8461 §3.2 upper bound for `max_age` (about one year).
pub const MAX_MAX_AGE_SECS: u64 = 31_557_600;
/// Policy bodies larger than this are refused (RFC 8461 §3.3 suggests 64 KiB).
pub const MAX_POLICY_BYTES: usize = 64 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_MX_PATTERNS: usize = 64;
const MAX_CACHED_DOMAINS: usize = 10_000;
const MAX_CACHE_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// `MTA_STS_MODE` for the policy rmail serves for its own domains:
/// `testing` (default), `enforce` or `none`.
pub fn serving_mode(lookup: impl Fn(&str) -> Option<String>) -> Result<&'static str, &'static str> {
    match lookup("MTA_STS_MODE").as_deref().map(str::trim) {
        None | Some("") | Some("testing") => Ok("testing"),
        Some("enforce") => Ok("enforce"),
        Some("none") => Ok("none"),
        Some(_) => Err("MTA_STS_MODE must be testing, enforce or none"),
    }
}

/// The policy served at `/.well-known/mta-sts.txt` (RFC 8461 §3.2, CRLF lines).
pub fn own_policy(mode: &str, mx: &str) -> String {
    let max_age = if mode == "enforce" { 604_800 } else { 86_400 };
    format!(
        "version: STSv1\r\nmode: {mode}\r\nmx: {}\r\nmax_age: {max_age}\r\n",
        mx.trim_end_matches('.')
    )
}

/// The `id` for `_mta-sts` TXT: derived from the policy, so it changes
/// exactly when the policy does (1-32 alphanumerics, RFC 8461 §3.1).
pub fn policy_id(policy: &str) -> String {
    ring::digest::digest(&ring::digest::SHA256, policy.as_bytes())
        .as_ref()
        .iter()
        .take(10)
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Enforce,
    Testing,
    None,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub mode: Mode,
    /// MX patterns: exact host names or `*.domain` (one leftmost label).
    pub mx: Vec<String>,
    pub max_age: u64,
}

impl Policy {
    /// Whether MX host `host` is allowed by this policy.
    pub fn allows(&self, host: &str) -> bool {
        self.mx.iter().any(|pattern| mx_matches(pattern, host))
    }
}

/// Parse a policy body (RFC 8461 §3.2). Unknown keys are ignored.
pub fn parse_policy(text: &str) -> Option<Policy> {
    let (mut version, mut mode, mut max_age, mut mx) = (None, None, None, Vec::new());
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let (key, value) = line.split_once(':')?;
        let value = value.trim();
        match key.trim() {
            "version" => version = Some(value),
            "mode" => {
                mode = Some(match value {
                    "enforce" => Mode::Enforce,
                    "testing" => Mode::Testing,
                    "none" => Mode::None,
                    _ => return None,
                })
            }
            "max_age" => {
                // Up to 10 digits; larger values are clamped to the maximum.
                if value.is_empty()
                    || value.len() > 10
                    || !value.bytes().all(|b| b.is_ascii_digit())
                {
                    return None;
                }
                max_age = Some(value.parse::<u64>().ok()?.min(MAX_MAX_AGE_SECS));
            }
            "mx" => {
                // A fully qualified `mx1.example.com.` is valid: drop one root dot first.
                let value = value.strip_suffix('.').unwrap_or(value);
                if mx.len() >= MAX_MX_PATTERNS || !valid_pattern(value) {
                    return None;
                }
                mx.push(value.to_ascii_lowercase());
            }
            _ => {}
        }
    }
    let mode = mode?;
    if version != Some("STSv1") || (mode != Mode::None && mx.is_empty()) {
        return None;
    }
    Some(Policy {
        mode,
        mx,
        max_age: max_age?,
    })
}

fn valid_pattern(value: &str) -> bool {
    let host = value.strip_prefix("*.").unwrap_or(value);
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// RFC 8461 §4.1: `*.example.com` matches exactly one extra leftmost label.
pub fn mx_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.trim_end_matches('.');
    let host = host.trim_end_matches('.');
    match pattern.strip_prefix("*.") {
        Some(suffix) => host
            .split_once('.')
            .is_some_and(|(label, rest)| !label.is_empty() && rest.eq_ignore_ascii_case(suffix)),
        None => host.eq_ignore_ascii_case(pattern),
    }
}

/// The `id` of the single `v=STSv1` TXT record (RFC 8461 §3.1); several such
/// records, or a malformed one, mean "no policy".
pub fn parse_record_id(records: &[String]) -> Option<String> {
    let mut sts = records.iter().filter(|record| {
        record
            .trim_start()
            .strip_prefix("v=STSv1")
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(';') || rest.starts_with(' '))
    });
    let record = sts.next()?;
    if sts.next().is_some() {
        return None;
    }
    record.split(';').find_map(|field| {
        let id = field.trim().strip_prefix("id=")?;
        (!id.is_empty() && id.len() <= 32 && id.bytes().all(|b| b.is_ascii_alphanumeric()))
            .then(|| id.to_owned())
    })
}

pub type StsFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Where policies come from: DNS for the TXT record, HTTPS for the body.
pub trait PolicySource: Send + Sync {
    /// The TXT record `id` for `domain`, or `None` when absent or invalid.
    fn record_id<'a>(&'a self, domain: &'a str) -> StsFuture<'a, Option<String>>;
    /// The policy body, or `None` on any fetch failure.
    fn fetch<'a>(&'a self, domain: &'a str) -> StsFuture<'a, Option<String>>;
}

/// Production source: TXT via the outbound resolver, policy over HTTPS with
/// webpki verification, SSRF IP vetting, a short timeout, a size limit and no
/// redirects.
pub struct HttpsPolicySource {
    resolver: Arc<dyn DnsResolver>,
    tls: Arc<rustls::ClientConfig>,
}

impl HttpsPolicySource {
    pub fn new(resolver: Arc<dyn DnsResolver>) -> Result<Self, String> {
        let tls = crate::outbound_smtp::SmtpClient::webpki_tls()
            .map_err(|_| "cannot build webpki TLS config".to_owned())?;
        Ok(Self { resolver, tls })
    }
}

impl PolicySource for HttpsPolicySource {
    fn record_id<'a>(&'a self, domain: &'a str) -> StsFuture<'a, Option<String>> {
        Box::pin(async move {
            let records = self
                .resolver
                .txt(&format!("_mta-sts.{domain}"))
                .await
                .ok()?;
            parse_record_id(&records)
        })
    }

    fn fetch<'a>(&'a self, domain: &'a str) -> StsFuture<'a, Option<String>> {
        Box::pin(async move {
            use tokio::io::AsyncWriteExt as _;
            let host = format!("mta-sts.{domain}");
            let fetch = async {
                let mut addresses = Vec::new();
                for record_type in [crate::dns::RecordType::A, crate::dns::RecordType::Aaaa] {
                    if let Ok(records) = self.resolver.lookup(&host, record_type).await {
                        for record in records {
                            let ip = match record {
                                crate::dns::Record::A(ip) => std::net::IpAddr::V4(ip),
                                crate::dns::Record::Aaaa(ip) => std::net::IpAddr::V6(ip),
                                _ => continue,
                            };
                            if !crate::util::forbidden_ip(ip) {
                                addresses.push(std::net::SocketAddr::new(ip, 443));
                            }
                        }
                    }
                }
                if addresses.is_empty() {
                    return None;
                }
                let tcp = tokio::net::TcpStream::connect(addresses.as_slice())
                    .await
                    .ok()?;
                let name = rustls::pki_types::ServerName::try_from(host.clone()).ok()?;
                let mut tls = tokio_rustls::TlsConnector::from(self.tls.clone())
                    .connect(name, tcp)
                    .await
                    .ok()?;
                let req = format!(
                    "GET /.well-known/mta-sts.txt HTTP/1.1\r\nHost: {host}\r\n\
                     User-Agent: rmail/{}\r\nConnection: close\r\n\r\n",
                    crate::VERSION
                );
                tls.write_all(req.as_bytes()).await.ok()?;
                tls.flush().await.ok()?;
                read_http_200_body(&mut tls, MAX_POLICY_BYTES).await
            };
            tokio::time::timeout(FETCH_TIMEOUT, fetch).await.ok()?
        })
    }
}

/// Read an HTTP/1.1 200 body incrementally, stopping as soon as
/// `Content-Length` bytes or a chunked terminator arrives, and treating TLS
/// `UnexpectedEof` as clean EOF when framing is complete or absent.
async fn read_http_200_body<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    max_bytes: usize,
) -> Option<String> {
    use tokio::io::AsyncReadExt as _;
    let max_total = max_bytes + 16 * 1024;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    loop {
        match stream.read(&mut chunk).await {
            Ok(0) => break,
            Ok(read) => {
                if raw.len().checked_add(read)? > max_total {
                    return None;
                }
                raw.extend_from_slice(&chunk[..read]);
            }
            // Some CDNs close TCP without TLS close_notify after sending the body.
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                header_end?;
                if let Some(len) = content_length
                    && raw.len() < header_end.unwrap() + len
                {
                    return None;
                }
                if chunked && !chunked_complete(&raw[header_end.unwrap()..]) {
                    return None;
                }
                break;
            }
            Err(_) => return None,
        }
        if header_end.is_none()
            && let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let head = std::str::from_utf8(&raw[..split]).ok()?;
            let mut lines = head.split("\r\n");
            if lines.next()?.split_whitespace().nth(1)? != "200" {
                return None;
            }
            for line in lines {
                let Some((k, v)) = line.split_once(':') else {
                    continue;
                };
                let key = k.trim();
                let val = v.trim();
                if key.eq_ignore_ascii_case("transfer-encoding")
                    && val.to_ascii_lowercase().contains("chunked")
                {
                    chunked = true;
                } else if key.eq_ignore_ascii_case("content-length") {
                    let parsed = val.parse::<usize>().ok()?;
                    if parsed > max_bytes {
                        return None;
                    }
                    content_length = Some(parsed);
                }
            }
            header_end = Some(split + 4);
        }
        if let Some(start) = header_end {
            let body = &raw[start..];
            if let Some(len) = content_length {
                if body.len() >= len {
                    return String::from_utf8(body[..len].to_vec()).ok();
                }
            } else if chunked && chunked_complete(body) {
                return parse_http_200_body(&raw, max_bytes);
            }
        }
    }
    if let Some(start) = header_end
        && let Some(len) = content_length
    {
        let body = &raw[start..];
        if body.len() < len {
            return None;
        }
        return String::from_utf8(body[..len].to_vec()).ok();
    }
    parse_http_200_body(&raw, max_bytes)
}

fn chunked_complete(rest: &[u8]) -> bool {
    let mut at = 0;
    loop {
        let Some(line_end) = rest[at..].windows(2).position(|w| w == b"\r\n") else {
            return false;
        };
        let Ok(size_str) = std::str::from_utf8(&rest[at..at + line_end]) else {
            return false;
        };
        let Some(size_str) = size_str.split(';').next() else {
            return false;
        };
        let Ok(size) = usize::from_str_radix(size_str.trim(), 16) else {
            return false;
        };
        at += line_end + 2;
        if size == 0 {
            return rest[at..].starts_with(b"\r\n")
                || rest[at..].windows(4).any(|w| w == b"\r\n\r\n");
        }
        let Some(next) = at.checked_add(size).and_then(|n| n.checked_add(2)) else {
            return false;
        };
        if next > rest.len() {
            return false;
        }
        at = next;
    }
}

/// Extract the body of an HTTP 200 response (identity or chunked encoding),
/// rejecting redirects, other statuses and bodies larger than `max_bytes`.
fn parse_http_200_body(raw: &[u8], max_bytes: usize) -> Option<String> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..split]).ok()?;
    let mut lines = head.split("\r\n");
    let status = lines.next()?.split_whitespace().nth(1)?;
    if status != "200" {
        return None;
    }
    let chunked = lines.any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    let rest = &raw[split + 4..];
    let body = if chunked {
        let mut out = Vec::new();
        let mut at = 0;
        loop {
            let line_end = rest[at..].windows(2).position(|w| w == b"\r\n")?;
            let size_str = std::str::from_utf8(&rest[at..at + line_end])
                .ok()?
                .split(';')
                .next()?
                .trim();
            let size = usize::from_str_radix(size_str, 16).ok()?;
            at += line_end + 2;
            if size == 0 {
                break;
            }
            if out.len().checked_add(size)? > max_bytes || at + size + 2 > rest.len() {
                return None;
            }
            out.extend_from_slice(&rest[at..at + size]);
            at += size + 2;
        }
        out
    } else {
        if rest.len() > max_bytes {
            return None;
        }
        rest.to_vec()
    };
    String::from_utf8(body).ok()
}

struct Cached {
    id: String,
    policy: Policy,
    /// Unix seconds: the cache outlives the process.
    expires: u64,
}

/// Per-domain policy cache in front of a [`PolicySource`].
pub struct MtaSts {
    source: Arc<dyn PolicySource>,
    cache: Mutex<HashMap<String, Cached>>,
    /// Per-domain single-flight lock so concurrent misses fetch once.
    in_flight: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Where the cache is kept across restarts.
    file: Option<PathBuf>,
    write_lock: tokio::sync::Mutex<()>,
}

impl std::fmt::Debug for MtaSts {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("MtaSts").finish_non_exhaustive()
    }
}

impl MtaSts {
    pub fn new(source: Arc<dyn PolicySource>) -> Self {
        Self {
            source,
            cache: Mutex::new(HashMap::new()),
            in_flight: Mutex::new(HashMap::new()),
            file: None,
            write_lock: tokio::sync::Mutex::new(()),
        }
    }

    /// Keep the cache in `file` and load what it holds. Without this a
    /// restart forgets every policy, and whoever can then answer the DNS
    /// lookup with "no record" downgrades an `enforce` domain (RFC 8461
    /// §10.2). An unreadable file starts an empty cache.
    pub fn with_cache_file(mut self, file: PathBuf) -> Self {
        use std::io::Read as _;
        // A full cache is about 10 000 lines of a few hundred bytes at most.
        let mut text = String::new();
        let _ = std::fs::File::open(&file)
            .and_then(|opened| opened.take(MAX_CACHE_FILE_BYTES).read_to_string(&mut text));
        let now = crate::util::unix_now();
        let loaded = text
            .lines()
            .filter_map(parse_cache_line)
            .filter(|(_, entry)| entry.expires > now)
            // A clock that went back must not stretch a policy past max_age.
            .map(|(domain, mut entry)| {
                entry.expires = entry.expires.min(now.saturating_add(MAX_MAX_AGE_SECS));
                (domain, entry)
            })
            .take(MAX_CACHED_DOMAINS);
        self.cache = Mutex::new(loaded.collect());
        self.file = Some(file);
        self
    }

    /// The policy in force for `domain`, or `None` (deliver as configured).
    /// A cached policy stays valid until `max_age` runs out, even if the TXT
    /// record disappears or a refetch fails (RFC 8461 §5.1).
    pub async fn policy(&self, domain: &str) -> Option<Policy> {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        if !crate::smtp_checks::valid_hostname(&domain) {
            return None;
        }
        let now = crate::util::unix_now();
        let cached = self.cached(&domain, now);
        let id = self.source.record_id(&domain).await;
        match (&cached, id) {
            (Some((_, policy)), None) => return Some(policy.clone()),
            (Some((cached_id, policy)), Some(id)) if *cached_id == id => {
                return Some(policy.clone());
            }
            (None, None) => return None,
            (_, Some(id)) => {
                let gate = self
                    .in_flight
                    .lock()
                    .ok()
                    .map(|mut map| {
                        map.retain(|_, lock| Arc::strong_count(lock) > 1);
                        map.entry(domain.clone())
                            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                            .clone()
                    });
                let _guard = match &gate {
                    Some(lock) => Some(lock.lock().await),
                    None => None,
                };
                if let Some((cached_id, policy)) = self.cached(&domain, crate::util::unix_now())
                    && cached_id == id
                {
                    return Some(policy);
                }
                if let Some(policy) = self
                    .source
                    .fetch(&domain)
                    .await
                    .and_then(|text| parse_policy(&text))
                {
                    if policy.max_age > 0 {
                        self.store(domain, id, policy.clone(), crate::util::unix_now());
                        self.save().await;
                    }
                    return Some(policy);
                }
            }
        }
        cached.map(|(_, policy)| policy)
    }

    fn cached(&self, domain: &str, now: u64) -> Option<(String, Policy)> {
        let cache = self.cache.lock().ok()?;
        let entry = cache.get(domain).filter(|entry| entry.expires > now)?;
        Some((entry.id.clone(), entry.policy.clone()))
    }

    /// Write the cache file. The snapshot is taken under the write lock, so
    /// a slow earlier write can never land after, and undo, a newer one.
    async fn save(&self) {
        let Some(file) = self.file.clone() else {
            return;
        };
        let _writing = self.write_lock.lock().await;
        let Ok(text) = self.cache.lock().map(|cache| {
            cache
                .iter()
                .map(|(domain, entry)| cache_line(domain, entry))
                .collect::<String>()
        }) else {
            return;
        };
        let written = tokio::task::spawn_blocking(move || {
            crate::util::write_atomic(&file, text.as_bytes(), 0o600)
        })
        .await;
        if !matches!(written, Ok(Ok(()))) {
            eprintln!("mta-sts: cannot save the policy cache");
        }
    }

    fn store(&self, domain: String, id: String, policy: Policy, now: u64) {
        let Ok(mut cache) = self.cache.lock() else {
            return;
        };
        if cache.len() >= MAX_CACHED_DOMAINS && !cache.contains_key(&domain) {
            cache.retain(|_, entry| entry.expires > now);
            // Full of live policies: only the one closest to its end goes.
            // Dropping them all would let a flood of throwaway policy
            // domains erase every `enforce` policy at once.
            if cache.len() >= MAX_CACHED_DOMAINS {
                let soonest = cache
                    .iter()
                    .min_by_key(|(_, entry)| entry.expires)
                    .map(|(domain, _)| domain.clone());
                if let Some(soonest) = soonest {
                    cache.remove(&soonest);
                }
            }
        }
        let expires = now.saturating_add(policy.max_age);
        cache.insert(
            domain,
            Cached {
                id,
                policy,
                expires,
            },
        );
    }
}

/// `domain id expires mode max_age mx,mx` (none of them can hold a space).
fn cache_line(domain: &str, entry: &Cached) -> String {
    let mode = match entry.policy.mode {
        Mode::Enforce => "enforce",
        Mode::Testing => "testing",
        Mode::None => "none",
    };
    format!(
        "{domain} {} {} {mode} {} {}\n",
        entry.id,
        entry.expires,
        entry.policy.max_age,
        entry.policy.mx.join(",")
    )
}

/// The file is this server's own, but a damaged line must not loosen or
/// invent a policy: anything unexpected drops the line.
fn parse_cache_line(line: &str) -> Option<(String, Cached)> {
    let mut fields = line.split(' ');
    let domain = fields.next()?;
    let id = fields.next()?.to_owned();
    let expires = fields.next()?.parse().ok()?;
    let mode = match fields.next()? {
        "enforce" => Mode::Enforce,
        "testing" => Mode::Testing,
        "none" => Mode::None,
        _ => return None,
    };
    let max_age = fields.next()?.parse::<u64>().ok()?.min(MAX_MAX_AGE_SECS);
    let mx: Vec<String> = fields
        .next()?
        .split(',')
        .filter(|pattern| !pattern.is_empty())
        .map(str::to_owned)
        .collect();
    let valid = fields.next().is_none()
        && crate::smtp_checks::valid_hostname(domain)
        && mx.len() <= MAX_MX_PATTERNS
        && mx.iter().all(|pattern| valid_pattern(pattern))
        && (mode == Mode::None || !mx.is_empty());
    let policy = Policy { mode, mx, max_age };
    valid.then(|| {
        (
            domain.to_owned(),
            Cached {
                id,
                policy,
                expires,
            },
        )
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn own_policy_parses_back_and_its_id_follows_the_content() {
        let env =
            |mode: &'static str| move |k: &str| (k == "MTA_STS_MODE").then(|| mode.to_owned());
        assert_eq!(serving_mode(|_| None), Ok("testing"));
        assert_eq!(serving_mode(env("enforce")), Ok("enforce"));
        assert!(serving_mode(env("strict")).is_err());
        let testing = own_policy("testing", "mail.example.com.");
        assert_eq!(
            testing,
            "version: STSv1\r\nmode: testing\r\nmx: mail.example.com\r\nmax_age: 86400\r\n"
        );
        let enforce = own_policy("enforce", "mail.example.com");
        let parsed = parse_policy(&enforce).unwrap();
        assert_eq!(
            (parsed.mode, parsed.max_age, parsed.mx),
            (Mode::Enforce, 604_800, vec!["mail.example.com".to_owned()])
        );
        let id = policy_id(&testing);
        assert!(id.len() <= 32 && id.bytes().all(|b| b.is_ascii_alphanumeric()));
        assert_eq!(id, policy_id(&testing));
        assert_ne!(id, policy_id(&enforce));
    }

    /// Fake source: a fixed TXT id and policy body, counting fetches.
    pub(crate) struct FakeSource {
        pub id: Mutex<Option<String>>,
        pub body: Mutex<Option<String>>,
        pub fetches: AtomicUsize,
    }

    impl FakeSource {
        pub(crate) fn new(id: Option<&str>, body: Option<&str>) -> Arc<Self> {
            Arc::new(Self {
                id: Mutex::new(id.map(str::to_owned)),
                body: Mutex::new(body.map(str::to_owned)),
                fetches: AtomicUsize::new(0),
            })
        }
    }

    impl PolicySource for FakeSource {
        fn record_id<'a>(&'a self, _: &'a str) -> StsFuture<'a, Option<String>> {
            let id = self.id.lock().unwrap().clone();
            Box::pin(async move { id })
        }
        fn fetch<'a>(&'a self, _: &'a str) -> StsFuture<'a, Option<String>> {
            self.fetches.fetch_add(1, Ordering::SeqCst);
            let body = self.body.lock().unwrap().clone();
            Box::pin(async move { body })
        }
    }

    const ENFORCE: &str = "version: STSv1\r\nmode: enforce\r\nmx: mail.example.com\r\nmx: *.example.net\r\nmax_age: 86400\r\n";

    #[test]
    fn fully_qualified_mx_patterns_keep_the_policy() {
        let policy = parse_policy(
            "version: STSv1\r\nmode: enforce\r\nmx: MX1.example.com.\r\nmx: *.example.net.\r\nmax_age: 60\r\n",
        )
        .unwrap();
        assert_eq!(policy.mx, vec!["mx1.example.com", "*.example.net"]);
        assert!(
            parse_policy("version: STSv1\r\nmode: enforce\r\nmx: a..\r\nmax_age: 60\r\n").is_none()
        );
    }

    #[test]
    fn parses_policies_and_rejects_malformed_ones() {
        let policy = parse_policy(ENFORCE).unwrap();
        assert_eq!(policy.mode, Mode::Enforce);
        assert_eq!(policy.mx, vec!["mail.example.com", "*.example.net"]);
        assert_eq!(policy.max_age, 86_400);
        // LF line endings, unknown keys, clamped max_age.
        let testing = parse_policy(
            "version: STSv1\nmode: testing\nfoo: bar\nmx: mx.example.org\nmax_age: 9999999999\n",
        )
        .unwrap();
        assert_eq!(testing.mode, Mode::Testing);
        assert_eq!(testing.max_age, MAX_MAX_AGE_SECS);
        assert_eq!(
            parse_policy("version: STSv1\nmode: none\nmax_age: 0\n")
                .unwrap()
                .mode,
            Mode::None
        );
        for bad in [
            "",
            "version: STSv2\nmode: enforce\nmx: a.b\nmax_age: 1\n",
            "version: STSv1\nmode: strict\nmx: a.b\nmax_age: 1\n",
            "version: STSv1\nmode: enforce\nmax_age: 1\n",
            "version: STSv1\nmode: enforce\nmx: a.b\n",
            "version: STSv1\nmode: enforce\nmx: a.b\nmax_age: -1\n",
            "version: STSv1\nmode: enforce\nmx: a b\nmax_age: 1\n",
            "<html>not a policy</html>",
        ] {
            assert_eq!(parse_policy(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn txt_record_needs_exactly_one_valid_sts_record() {
        let id = |records: &[&str]| {
            parse_record_id(&records.iter().map(|r| r.to_string()).collect::<Vec<_>>())
        };
        assert_eq!(
            id(&["v=STSv1; id=20160831085700Z;"]).as_deref(),
            Some("20160831085700Z")
        );
        assert_eq!(
            id(&["v=spf1 -all", "v=STSv1;id=abc"]).as_deref(),
            Some("abc")
        );
        assert_eq!(id(&["v=STSv1; id=a", "v=STSv1; id=b"]), None);
        assert_eq!(id(&["v=STSv1; id=bad-id!"]), None);
        assert_eq!(id(&["v=STSv10; id=a"]), None);
        assert_eq!(id(&[]), None);
    }

    #[test]
    fn mx_wildcards_match_one_label_only() {
        assert!(mx_matches("mail.example.com", "MAIL.example.com."));
        assert!(mx_matches("*.example.net", "mx1.example.net"));
        assert!(!mx_matches("*.example.net", "a.b.example.net"));
        assert!(!mx_matches("*.example.net", "example.net"));
        assert!(!mx_matches("mail.example.com", "evilmail.example.com"));
        let policy = parse_policy(ENFORCE).unwrap();
        assert!(policy.allows("mx9.example.net"));
        assert!(!policy.allows("mx.attacker.test"));
    }

    #[tokio::test]
    async fn policies_are_cached_and_refetched_only_when_the_id_changes() {
        let source = FakeSource::new(Some("one"), Some(ENFORCE));
        let sts = MtaSts::new(source.clone());
        assert_eq!(
            sts.policy("Example.com.").await.unwrap().mode,
            Mode::Enforce
        );
        assert_eq!(sts.policy("example.com").await.unwrap().mode, Mode::Enforce);
        assert_eq!(source.fetches.load(Ordering::SeqCst), 1);
        // TXT removed: the cached policy still holds until max_age.
        *source.id.lock().unwrap() = None;
        assert!(sts.policy("example.com").await.is_some());
        // New id with a failing fetch: keep the cached policy.
        *source.id.lock().unwrap() = Some("two".into());
        *source.body.lock().unwrap() = None;
        assert!(sts.policy("example.com").await.is_some());
        assert_eq!(source.fetches.load(Ordering::SeqCst), 2);
        // New id and body: switch over.
        *source.body.lock().unwrap() =
            Some("version: STSv1\nmode: testing\nmx: x.test\nmax_age: 60\n".into());
        assert_eq!(sts.policy("example.com").await.unwrap().mode, Mode::Testing);
        // No record and nothing cached: no policy; invalid names never fetch.
        let none = MtaSts::new(FakeSource::new(None, Some(ENFORCE)));
        assert_eq!(none.policy("example.org").await, None);
        assert_eq!(sts.policy("bad/name").await, None);
    }

    #[tokio::test]
    async fn cache_survives_a_restart_and_drops_damaged_lines() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("mta-sts-cache");
        let source = FakeSource::new(Some("one"), Some(ENFORCE));
        let sts = MtaSts::new(source).with_cache_file(file.clone());
        assert!(sts.policy("example.com").await.is_some());

        // After a restart the TXT record is gone (or hidden): still enforced.
        let source = FakeSource::new(None, None);
        let restarted = MtaSts::new(source.clone()).with_cache_file(file.clone());
        let policy = restarted.policy("example.com").await.unwrap();
        assert_eq!(policy, parse_policy(ENFORCE).unwrap());
        assert_eq!(source.fetches.load(Ordering::SeqCst), 0);

        let future = crate::util::unix_now() + 1_000;
        std::fs::write(
            &file,
            format!(
                "old.test one 1 enforce 60 mx.old.test\n\
                 loose.test one {future} enforce 60 \n\
                 odd.test one {future} strict 60 mx.odd.test\n\
                 bad/name one {future} enforce 60 mx.bad.test\n\
                 extra.test one {future} enforce 60 mx.extra.test more\n\
                 good.test one {future} testing 60 *.good.test\n"
            ),
        )
        .unwrap();
        let loaded = MtaSts::new(FakeSource::new(None, None)).with_cache_file(file.clone());
        assert_eq!(loaded.cache.lock().unwrap().len(), 1);
        assert_eq!(
            loaded.policy("good.test").await.unwrap().mode,
            Mode::Testing
        );

        // An expiry beyond any max_age (clock set back) is cut to the maximum.
        std::fs::write(&file, "far.test one 99999999999 enforce 60 mx.far.test\n").unwrap();
        let loaded = MtaSts::new(FakeSource::new(None, None)).with_cache_file(file);
        let expires = loaded.cache.lock().unwrap()["far.test"].expires;
        assert!(expires <= crate::util::unix_now() + MAX_MAX_AGE_SECS);
    }

    #[tokio::test]
    async fn concurrent_saves_keep_every_policy() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("mta-sts-cache");
        let sts =
            MtaSts::new(FakeSource::new(Some("one"), Some(ENFORCE))).with_cache_file(file.clone());
        let domains: Vec<String> = (0..20).map(|n| format!("d{n}.test")).collect();
        futures_util::future::join_all(domains.iter().map(|domain| sts.policy(domain))).await;
        let reloaded = MtaSts::new(FakeSource::new(None, None)).with_cache_file(file);
        assert_eq!(reloaded.cache.lock().unwrap().len(), 20);
    }

    #[test]
    fn a_full_cache_gives_up_only_its_soonest_expiring_policy() {
        let sts = MtaSts::new(FakeSource::new(None, None));
        let policy = |max_age| Policy {
            mode: Mode::Enforce,
            mx: vec!["mx.example.com".into()],
            max_age,
        };
        sts.store("first.test".into(), "id".into(), policy(50), 100);
        for n in 1..MAX_CACHED_DOMAINS {
            sts.store(format!("d{n}.test"), "id".into(), policy(1_000), 100);
        }
        sts.store("new.test".into(), "id".into(), policy(1_000), 100);
        assert_eq!(sts.cache.lock().unwrap().len(), MAX_CACHED_DOMAINS);
        assert!(sts.cached("first.test", 100).is_none());
        assert!(sts.cached("d1.test", 100).is_some());
        assert!(sts.cached("new.test", 100).is_some());
    }

    #[test]
    fn http_200_body_decodes_identity_and_chunked_and_refuses_redirects() {
        assert_eq!(
            parse_http_200_body(b"HTTP/1.1 200 OK\r\n\r\nhello", 64).as_deref(),
            Some("hello")
        );
        assert_eq!(
            parse_http_200_body(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n3;ext\r\nbye\r\n0\r\n\r\n",
                64
            )
            .as_deref(),
            Some("hibye")
        );
        assert!(
            parse_http_200_body(b"HTTP/1.1 301 Moved\r\nLocation: https://x/\r\n\r\n", 64)
                .is_none()
        );
        assert!(parse_http_200_body(b"HTTP/1.1 200 OK\r\n\r\ntoolong", 3).is_none());
    }

    struct EofAfterBody {
        data: &'static [u8],
        sent: bool,
        eof_err: bool,
    }
    impl tokio::io::AsyncRead for EofAfterBody {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if !self.sent {
                self.sent = true;
                buf.put_slice(self.data);
                return std::task::Poll::Ready(Ok(()));
            }
            if self.eof_err {
                return std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "no close_notify",
                )));
            }
            std::task::Poll::Pending
        }
    }

    #[tokio::test]
    async fn read_http_200_body_handles_unexpected_eof_content_length_and_chunked() {
        let mut eof = EofAfterBody {
            data: b"HTTP/1.1 200 OK\r\n\r\nversion: STSv1\n",
            sent: false,
            eof_err: true,
        };
        assert_eq!(
            read_http_200_body(&mut eof, 128).await.as_deref(),
            Some("version: STSv1\n")
        );
        let mut cl = EofAfterBody {
            data: b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
            sent: false,
            eof_err: false,
        };
        assert_eq!(read_http_200_body(&mut cl, 128).await.as_deref(), Some("hello"));
        let mut ch = EofAfterBody {
            data: b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nworld\r\n0\r\n\r\n",
            sent: false,
            eof_err: false,
        };
        assert_eq!(read_http_200_body(&mut ch, 128).await.as_deref(), Some("world"));
        let mut trunc = EofAfterBody {
            data: b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhi",
            sent: false,
            eof_err: true,
        };
        assert!(read_http_200_body(&mut trunc, 128).await.is_none());
    }
}
