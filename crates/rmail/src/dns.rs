//! Bounded DNS client for mail policy and outbound delivery.
//!
//! This module implements a small stub resolver: it encodes A, AAAA, MX, TXT
//! and CNAME queries, sends them over UDP, retries timeouts, and falls back to
//! TCP when a response is truncated. It also provides a [`MemoryResolver`] for
//! tests and a [`DnsResolver`] trait that mirrors the queries used by the SPF
//! and DMARC modules (`txt`, `a`, `aaaa`, `mx`).
//!
//! # Explicitly out of scope
//!
//! - **No DNSSEC.** Responses are not authenticated. A validating resolver or
//!   a local trust boundary is required when authenticity matters.
//! - **No EDNS0.** Queries advertise the classic 512-byte UDP payload; larger
//!   answers are expected to set the truncation bit and arrive over TCP.
//! - **No system configuration.** `/etc/resolv.conf`, search domains, DNS over
//!   TLS/HTTPS, caching and negative caching are not implemented. The caller
//!   supplies one server address per resolver; [`FailoverResolver`] chains several.
//! - **No IDNA.** Names must already be ASCII A-labels; non-ASCII input is
//!   rejected rather than silently converted.
//! - **Only A, AAAA, MX, TXT, PTR and CNAME.** Other record types in an answer are
//!   skipped; other record types cannot be queried through the trait.
//! - **No DNAME processing.** CNAME chains are followed by issuing follow-up
//!   queries, bounded by [`ResolverConfig::max_cname_depth`].
//! - **Only basic RFC 5452 spoofing resistance.** Every UDP attempt uses a
//!   fresh cryptographically random 16-bit query ID and a fresh socket bound to
//!   port 0, so the OS picks a random ephemeral source port. The socket is
//!   connected to the configured server, and a datagram is only accepted when
//!   both its ID and its question section match the query; anything else is
//!   discarded while waiting for the deadline. Without DNSSEC or 0x20 case
//!   randomization this still leaves roughly 32 bits of entropy per query.
//!
//! # Bounds
//!
//! Names are limited to 253 textual bytes with 63-byte labels; UDP responses to
//! [`ResolverConfig::max_udp_response_bytes`], TCP responses to
//! [`ResolverConfig::max_tcp_response_bytes`], answer records to
//! [`ResolverConfig::max_records`], MX exchanges to
//! [`ResolverConfig::max_mx_exchanges`] and CNAME chains to
//! [`ResolverConfig::max_cname_depth`]. Every limit is validated up front by
//! [`UdpTcpResolver::new`].

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

/// Maximum textual length of a domain name (RFC 1035 wire format is 255 bytes).
pub const MAX_NAME_LEN: usize = 253;
/// Maximum length of one domain-name label.
pub const MAX_LABEL_LEN: usize = 63;

/// Default deadline for one UDP or TCP exchange attempt.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);
/// Default number of retries after a timed-out UDP attempt (one retry).
pub const DEFAULT_RETRIES: u8 = 1;
/// Default receive buffer for one UDP response.
pub const DEFAULT_MAX_UDP_RESPONSE_BYTES: usize = 1232;
/// Default maximum length-prefixed TCP response.
pub const DEFAULT_MAX_TCP_RESPONSE_BYTES: usize = 65_535;
/// Default maximum number of records in one answer section.
pub const DEFAULT_MAX_RECORDS: usize = 64;
/// Default maximum number of MX records returned by [`DnsResolver::mx`].
pub const DEFAULT_MAX_MX_EXCHANGES: usize = 20;
/// Default maximum number of CNAME links followed by [`DnsResolver::lookup`].
pub const DEFAULT_MAX_CNAME_DEPTH: usize = 8;

/// Largest accepted configured timeout.
pub const MAX_TIMEOUT: Duration = Duration::from_secs(30);
/// Largest accepted retry count.
pub const MAX_RETRIES: u8 = 5;
/// Smallest sensible UDP receive buffer.
pub const MIN_UDP_RESPONSE_BYTES: usize = 512;
/// Largest accepted UDP receive buffer.
pub const MAX_UDP_RESPONSE_BYTES: usize = 4096;
/// Smallest sensible TCP response bound.
pub const MIN_TCP_RESPONSE_BYTES: usize = 512;
/// Largest possible TCP response (the length prefix is 16 bits).
pub const MAX_TCP_RESPONSE_BYTES: usize = 65_535;
/// Largest accepted answer-record bound.
pub const MAX_RECORDS: usize = 256;
/// Largest accepted CNAME depth.
pub const MAX_CNAME_DEPTH: usize = 16;

const DNS_HEADER_LEN: usize = 12;
const MAX_COMPRESSION_JUMPS: u8 = 32;
const MAX_TXT_BYTES: usize = 8192;
const CLASS_IN: u16 = 1;
const RCODE_NXDOMAIN: u8 = 3;
const RCODE_SERVFAIL: u8 = 2;
const RCODE_REFUSED: u8 = 5;

/// Query type supported by this client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecordType {
    A,
    Aaaa,
    Cname,
    Mx,
    Txt,
    Ptr,
}

impl RecordType {
    /// Numeric DNS type code.
    pub const fn code(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Cname => 5,
            Self::Mx => 15,
            Self::Ptr => 12,
            Self::Txt => 16,
            Self::Aaaa => 28,
        }
    }
}

/// One decoded resource record from an answer section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(String),
    Mx { preference: u16, exchange: String },
    Txt(String),
    Ptr(String),
}

impl Record {
    /// The record's type tag.
    pub const fn record_type(&self) -> RecordType {
        match self {
            Self::A(_) => RecordType::A,
            Self::Aaaa(_) => RecordType::Aaaa,
            Self::Cname(_) => RecordType::Cname,
            Self::Mx { .. } => RecordType::Mx,
            Self::Txt(_) => RecordType::Txt,
            Self::Ptr(_) => RecordType::Ptr,
        }
    }
}

/// One MX exchange, sorted by preference when returned by [`DnsResolver::mx`].
///
/// A null MX (RFC 7505) has `exchange == "."`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MxRecord {
    pub preference: u16,
    pub exchange: String,
}

/// Why a DNS query did not produce an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsError {
    /// NXDOMAIN: the queried name does not exist.
    NxDomain,
    /// NOERROR with no records of the requested type after CNAME following.
    NoData,
    /// SERVFAIL from the server.
    ServFail,
    /// REFUSED from the server.
    Refused,
    /// Any other non-zero RCODE.
    OtherRcode(u8),
    /// The packet could not be decoded, failed validation, or used an invalid
    /// compression pointer.
    Malformed,
    /// The exchange attempt exceeded its deadline.
    Timeout,
    /// A truncated UDP answer was not completed over TCP: fallback was
    /// disabled or the TCP answer was also truncated. TCP transport failures
    /// are reported as [`DnsError::Timeout`] or [`DnsError::Network`] instead.
    Truncated,
    /// A packet or TXT record exceeded its configured or internal bound.
    ResponseTooLarge,
    /// The name is empty, too long, has an empty/oversized label, contains
    /// non-ASCII or control bytes, or is otherwise not a textual domain name.
    InvalidName,
    /// The CNAME chain returned to a name it already visited.
    CnameLoop,
    /// The CNAME chain exceeded [`ResolverConfig::max_cname_depth`].
    CnameDepthExceeded,
    /// The answer had more records or MX exchanges than permitted.
    TooManyRecords,
    /// A socket operation failed (for example, the server is unreachable).
    Network,
}

impl DnsError {
    /// Whether the error means "this name/type has no records" rather than a
    /// transient failure. Useful when mapping to SPF's error vocabulary.
    pub const fn is_missing(self) -> bool {
        matches!(self, Self::NxDomain | Self::NoData)
    }
}

impl fmt::Display for DnsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NxDomain => formatter.write_str("DNS name does not exist (NXDOMAIN)"),
            Self::NoData => formatter.write_str("DNS answer has no records of the requested type"),
            Self::ServFail => formatter.write_str("DNS server reported SERVFAIL"),
            Self::Refused => formatter.write_str("DNS server refused the query"),
            Self::OtherRcode(code) => write!(formatter, "DNS server returned RCODE {code}"),
            Self::Malformed => formatter.write_str("malformed DNS packet"),
            Self::Timeout => formatter.write_str("DNS query timed out"),
            Self::Truncated => formatter.write_str("truncated DNS response without TCP fallback"),
            Self::ResponseTooLarge => formatter.write_str("DNS response exceeds its size bound"),
            Self::InvalidName => formatter.write_str("invalid ASCII DNS name"),
            Self::CnameLoop => formatter.write_str("DNS CNAME chain loops"),
            Self::CnameDepthExceeded => formatter.write_str("DNS CNAME chain exceeds its depth"),
            Self::TooManyRecords => formatter.write_str("DNS answer contains too many records"),
            Self::Network => formatter.write_str("DNS transport failed"),
        }
    }
}

impl std::error::Error for DnsError {}

/// The decoded answer section of one DNS response.
///
/// A NOERROR response with no answer records is valid and yields an empty
/// `records` vector from [`DnsResolver::query`]. [`DnsResolver::lookup`]
/// turns that into [`DnsError::NoData`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub records: Vec<Record>,
    pub authoritative: bool,
    pub truncated: bool,
}

/// A boxed resolver future. The trait uses boxed futures so it remains
/// object-safe (`&dyn DnsResolver` works).
pub type DnsFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, DnsError>> + Send + 'a>>;

/// DNS operations required by mail policy evaluation.
///
/// `query` performs one wire query and returns the answer section without
/// interpreting CNAMEs. `lookup` follows CNAMEs (bounded) and returns only
/// records of the requested type; the typed helpers build on it.
pub trait DnsResolver: Send + Sync {
    /// Sends one query and decodes the answer section.
    ///
    /// NXDOMAIN, SERVFAIL and transport failures are errors; a NOERROR answer
    /// with zero records is `Ok` with an empty [`Answer::records`].
    fn query<'a>(&'a self, name: &'a str, record_type: RecordType) -> DnsFuture<'a, Answer>;

    /// Maximum CNAME links [`DnsResolver::lookup`] may follow. Test resolvers
    /// can lower or raise this within their own bounds.
    fn max_cname_depth(&self) -> usize {
        DEFAULT_MAX_CNAME_DEPTH
    }

    /// Maximum MX records [`DnsResolver::mx`] accepts before returning
    /// [`DnsError::TooManyRecords`].
    fn max_mx_exchanges(&self) -> usize {
        DEFAULT_MAX_MX_EXCHANGES
    }

    /// Resolves `record_type` for `name`, following CNAMEs up to
    /// [`DnsResolver::max_cname_depth`]. Returns [`DnsError::NoData`] when no
    /// record of the requested type exists.
    fn lookup<'a>(&'a self, name: &'a str, record_type: RecordType) -> DnsFuture<'a, Vec<Record>> {
        Box::pin(async move {
            let mut current = normalized_name(name)?;
            let max_depth = self.max_cname_depth();
            let mut followed = 0usize;
            let mut visited = vec![current.clone()];
            loop {
                let answer = self.query(&current, record_type).await?;
                let mut matching = Vec::new();
                let mut cname = None;
                for record in &answer.records {
                    if record.record_type() == record_type {
                        matching.push(record.clone());
                    } else if let Record::Cname(target) = record {
                        cname.get_or_insert_with(|| target.clone());
                    }
                }
                if !matching.is_empty() {
                    return Ok(matching);
                }
                let Some(target) = cname else {
                    return Err(DnsError::NoData);
                };
                if visited
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case(target.as_str()))
                {
                    return Err(DnsError::CnameLoop);
                }
                if followed >= max_depth {
                    return Err(DnsError::CnameDepthExceeded);
                }
                followed += 1;
                visited.push(target.clone());
                current = target;
            }
        })
    }

    /// IPv4 addresses for `name`, following CNAMEs.
    fn a<'a>(&'a self, name: &'a str) -> DnsFuture<'a, Vec<Ipv4Addr>> {
        Box::pin(async move {
            let records = self.lookup(name, RecordType::A).await?;
            Ok(records
                .into_iter()
                .filter_map(|record| match record {
                    Record::A(address) => Some(address),
                    _ => None,
                })
                .collect())
        })
    }

    /// IPv6 addresses for `name`, following CNAMEs.
    fn aaaa<'a>(&'a self, name: &'a str) -> DnsFuture<'a, Vec<Ipv6Addr>> {
        Box::pin(async move {
            let records = self.lookup(name, RecordType::Aaaa).await?;
            Ok(records
                .into_iter()
                .filter_map(|record| match record {
                    Record::Aaaa(address) => Some(address),
                    _ => None,
                })
                .collect())
        })
    }

    /// TXT records for `name`, one string per record with its character-strings
    /// concatenated in order (the shape SPF and DMARC expect). Follows CNAMEs.
    fn txt<'a>(&'a self, name: &'a str) -> DnsFuture<'a, Vec<String>> {
        Box::pin(async move {
            let records = self.lookup(name, RecordType::Txt).await?;
            Ok(records
                .into_iter()
                .filter_map(|record| match record {
                    Record::Txt(text) => Some(text),
                    _ => None,
                })
                .collect())
        })
    }

    /// MX records for `name`, sorted ascending by preference and following
    /// CNAMEs. At most [`DnsResolver::max_mx_exchanges`] records are accepted.
    fn mx<'a>(&'a self, name: &'a str) -> DnsFuture<'a, Vec<MxRecord>> {
        Box::pin(async move {
            let records = self.lookup(name, RecordType::Mx).await?;
            let mut exchanges: Vec<MxRecord> = records
                .into_iter()
                .filter_map(|record| match record {
                    Record::Mx {
                        preference,
                        exchange,
                    } => Some(MxRecord {
                        preference,
                        exchange,
                    }),
                    _ => None,
                })
                .collect();
            if exchanges.len() > self.max_mx_exchanges() {
                return Err(DnsError::TooManyRecords);
            }
            exchanges.sort_by_key(|record| record.preference);
            Ok(exchanges)
        })
    }
}

/// Validated, bounded resolver configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolverConfig {
    /// UDP and TCP destination. Port zero and unspecified addresses are
    /// rejected. There is no `/etc/resolv.conf` fallback.
    pub server: SocketAddr,
    /// Deadline for each UDP or TCP exchange attempt.
    pub timeout: Duration,
    /// Number of retries after a timed-out UDP attempt. `0` means one attempt.
    pub retries: u8,
    /// Receive buffer for one UDP datagram.
    pub max_udp_response_bytes: usize,
    /// Maximum length-prefixed TCP response accepted.
    pub max_tcp_response_bytes: usize,
    /// Maximum number of records in one answer section.
    pub max_records: usize,
    /// Maximum number of MX records accepted by [`DnsResolver::mx`].
    pub max_mx_exchanges: usize,
    /// Maximum number of CNAME links followed by [`DnsResolver::lookup`].
    pub max_cname_depth: usize,
    /// Whether a truncated UDP answer may be retried over TCP.
    pub tcp_fallback: bool,
}

impl Default for ResolverConfig {
    fn default() -> Self {
        Self {
            server: SocketAddr::from(([127, 0, 0, 1], 53)),
            timeout: DEFAULT_TIMEOUT,
            retries: DEFAULT_RETRIES,
            max_udp_response_bytes: DEFAULT_MAX_UDP_RESPONSE_BYTES,
            max_tcp_response_bytes: DEFAULT_MAX_TCP_RESPONSE_BYTES,
            max_records: DEFAULT_MAX_RECORDS,
            max_mx_exchanges: DEFAULT_MAX_MX_EXCHANGES,
            max_cname_depth: DEFAULT_MAX_CNAME_DEPTH,
            tcp_fallback: true,
        }
    }
}

impl ResolverConfig {
    /// Rejects unusable destinations, zero or oversized deadlines and
    /// inconsistent limit combinations.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.server.port() == 0 || self.server.ip().is_unspecified() {
            return Err(ConfigError::InvalidServer);
        }
        if self.timeout.is_zero() {
            return Err(ConfigError::ZeroTimeout);
        }
        if self.timeout > MAX_TIMEOUT {
            return Err(ConfigError::TimeoutTooLarge);
        }
        if self.retries > MAX_RETRIES {
            return Err(ConfigError::TooManyRetries);
        }
        if !(MIN_UDP_RESPONSE_BYTES..=MAX_UDP_RESPONSE_BYTES).contains(&self.max_udp_response_bytes)
        {
            return Err(ConfigError::InvalidUdpLimit);
        }
        if !(MIN_TCP_RESPONSE_BYTES..=MAX_TCP_RESPONSE_BYTES).contains(&self.max_tcp_response_bytes)
        {
            return Err(ConfigError::InvalidTcpLimit);
        }
        if self.max_records == 0 || self.max_records > MAX_RECORDS {
            return Err(ConfigError::InvalidRecordLimit);
        }
        if self.max_mx_exchanges == 0 || self.max_mx_exchanges > self.max_records {
            return Err(ConfigError::InvalidMxLimit);
        }
        if self.max_cname_depth > MAX_CNAME_DEPTH {
            return Err(ConfigError::InvalidCnameDepth);
        }
        Ok(())
    }
}

/// Why a [`ResolverConfig`] was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    InvalidServer,
    ZeroTimeout,
    TimeoutTooLarge,
    TooManyRetries,
    InvalidUdpLimit,
    InvalidTcpLimit,
    InvalidRecordLimit,
    InvalidMxLimit,
    InvalidCnameDepth,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidServer => {
                formatter.write_str("DNS server address is unspecified or port 0")
            }
            Self::ZeroTimeout => formatter.write_str("DNS timeout must not be zero"),
            Self::TimeoutTooLarge => formatter.write_str("DNS timeout exceeds 30 seconds"),
            Self::TooManyRetries => formatter.write_str("DNS retry count exceeds 5"),
            Self::InvalidUdpLimit => {
                formatter.write_str("DNS UDP size limit is outside 512..=4096")
            }
            Self::InvalidTcpLimit => {
                formatter.write_str("DNS TCP size limit is outside 512..=65535")
            }
            Self::InvalidRecordLimit => {
                formatter.write_str("DNS record limit must be between 1 and 256")
            }
            Self::InvalidMxLimit => {
                formatter.write_str("DNS MX limit must be between 1 and the record limit")
            }
            Self::InvalidCnameDepth => formatter.write_str("DNS CNAME depth exceeds 16"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Real UDP-first, TCP-fallback resolver for one configured server.
///
/// Every query opens a fresh connected UDP socket for an ephemeral source port;
/// truncated answers reuse the same query ID over a fresh TCP connection. No
/// state is cached and no query is shared between calls.
#[derive(Clone, Debug)]
pub struct UdpTcpResolver {
    config: ResolverConfig,
}

impl UdpTcpResolver {
    pub fn new(config: ResolverConfig) -> Result<Self, ConfigError> {
        config.validate()?;
        Ok(Self { config })
    }

    pub fn config(&self) -> &ResolverConfig {
        &self.config
    }

    /// Sends one query over UDP and, on truncation, retries over TCP.
    pub async fn resolve(&self, name: &str, record_type: RecordType) -> Result<Answer, DnsError> {
        self.query(name, record_type).await
    }

    async fn exchange_udp(
        &self,
        request_id: u16,
        name: &str,
        record_type: RecordType,
        request: &[u8],
    ) -> Result<Answer, DnsError> {
        let limits = ParseLimits {
            max_records: self.config.max_records,
            max_mx_exchanges: self.config.max_mx_exchanges,
        };
        let exchange = async {
            let bind_address = if self.config.server.is_ipv4() {
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
            } else {
                SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
            };
            let socket = UdpSocket::bind(bind_address)
                .await
                .map_err(|_| DnsError::Network)?;
            socket
                .connect(self.config.server)
                .await
                .map_err(|_| DnsError::Network)?;
            socket.send(request).await.map_err(|_| DnsError::Network)?;
            let mut buffer = vec![0u8; self.config.max_udp_response_bytes];
            loop {
                let length = socket
                    .recv(&mut buffer)
                    .await
                    .map_err(|_| DnsError::Network)?;
                if length < 2 {
                    continue;
                }
                let response_id = u16::from_be_bytes([buffer[0], buffer[1]]);
                // The question section cannot be compressed, so a complete
                // echo is the query's own bytes (case-insensitively). Ignore
                // complete-header stray packets whose echoed question is short
                // or differs; packets shorter than the header with matching ID
                // from the configured resolver still return Malformed.
                let qdcount = if length >= 6 {
                    u16::from_be_bytes([buffer[4], buffer[5]])
                } else {
                    0
                };
                let other_question = length >= DNS_HEADER_LEN
                    && qdcount > 0
                    && (length < request.len()
                        || !buffer[DNS_HEADER_LEN..request.len()]
                            .eq_ignore_ascii_case(&request[DNS_HEADER_LEN..]));
                if response_id != request_id || other_question {
                    // A late, stray or spoofed datagram; keep waiting for the
                    // exchange deadline instead of treating it as an answer.
                    continue;
                }
                return parse_response(&buffer[..length], request_id, name, record_type, limits);
            }
        };
        timeout(self.config.timeout, exchange)
            .await
            .map_err(|_| DnsError::Timeout)?
    }

    async fn exchange_tcp(
        &self,
        request_id: u16,
        name: &str,
        record_type: RecordType,
        request: &[u8],
    ) -> Result<Answer, DnsError> {
        let limits = ParseLimits {
            max_records: self.config.max_records,
            max_mx_exchanges: self.config.max_mx_exchanges,
        };
        let exchange = async {
            let mut stream = TcpStream::connect(self.config.server)
                .await
                .map_err(|_| DnsError::Network)?;
            stream.set_nodelay(true).map_err(|_| DnsError::Network)?;
            let request_length =
                u16::try_from(request.len()).map_err(|_| DnsError::ResponseTooLarge)?;
            stream
                .write_all(&request_length.to_be_bytes())
                .await
                .map_err(|_| DnsError::Network)?;
            stream
                .write_all(request)
                .await
                .map_err(|_| DnsError::Network)?;
            stream.flush().await.map_err(|_| DnsError::Network)?;

            let mut length_bytes = [0u8; 2];
            stream
                .read_exact(&mut length_bytes)
                .await
                .map_err(|_| DnsError::Network)?;
            let response_length = usize::from(u16::from_be_bytes(length_bytes));
            if response_length < DNS_HEADER_LEN {
                return Err(DnsError::Malformed);
            }
            if response_length > self.config.max_tcp_response_bytes {
                return Err(DnsError::ResponseTooLarge);
            }
            let mut response = vec![0u8; response_length];
            stream
                .read_exact(&mut response)
                .await
                .map_err(|_| DnsError::Network)?;
            parse_response(&response, request_id, name, record_type, limits)
        };
        timeout(self.config.timeout, exchange)
            .await
            .map_err(|_| DnsError::Timeout)?
    }
}

impl DnsResolver for UdpTcpResolver {
    fn query<'a>(&'a self, name: &'a str, record_type: RecordType) -> DnsFuture<'a, Answer> {
        Box::pin(async move {
            let name = normalized_name(name)?;
            let attempts = usize::from(self.config.retries) + 1;
            for attempt in 0..attempts {
                // Fresh ID per attempt so a retry does not extend a spoofing window.
                let request_id = random_query_id()?;
                let request = encode_query(request_id, &name, record_type)?;
                match self
                    .exchange_udp(request_id, &name, record_type, &request)
                    .await
                {
                    Ok(answer) if answer.truncated => {
                        if !self.config.tcp_fallback {
                            return Err(DnsError::Truncated);
                        }
                        let answer = self
                            .exchange_tcp(request_id, &name, record_type, &request)
                            .await?;
                        return if answer.truncated {
                            Err(DnsError::Truncated)
                        } else {
                            Ok(answer)
                        };
                    }
                    Ok(answer) => return Ok(answer),
                    Err(DnsError::Timeout) if attempt + 1 < attempts => continue,
                    Err(error) => return Err(error),
                }
            }
            Err(DnsError::Timeout)
        })
    }

    fn max_cname_depth(&self) -> usize {
        self.config.max_cname_depth
    }

    fn max_mx_exchanges(&self) -> usize {
        self.config.max_mx_exchanges
    }
}

/// Built-in last-resort resolver appended to `OUTBOUND_DNS_SERVER` (Cloudflare).
pub const FALLBACK_SERVER: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
/// How long a server that failed is tried only after the others.
pub const FAILURE_MEMORY: Duration = Duration::from_secs(30);

/// Tries its servers in order: a timeout, SERVFAIL, REFUSED or transport
/// error moves on to the next one, and the failing server is tried last for
/// [`FAILURE_MEMORY`] so a dead primary does not cost every query a timeout.
/// NXDOMAIN and empty answers are answers, never a reason to ask elsewhere.
type FailingUntil = Mutex<Option<Instant>>;

pub struct FailoverResolver {
    /// Each server with the time until which it counts as failing.
    servers: Vec<(Arc<dyn DnsResolver>, FailingUntil)>,
}

impl FailoverResolver {
    pub fn new(servers: Vec<Arc<dyn DnsResolver>>) -> Self {
        Self {
            servers: servers.into_iter().map(|s| (s, Mutex::new(None))).collect(),
        }
    }
}

impl DnsResolver for FailoverResolver {
    fn query<'a>(&'a self, name: &'a str, record_type: RecordType) -> DnsFuture<'a, Answer> {
        Box::pin(async move {
            let now = Instant::now();
            let marked = |slot: &Mutex<Option<Instant>>| {
                slot.lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .is_some_and(|until| until > now)
            };
            let (up, down): (Vec<_>, Vec<_>) =
                self.servers.iter().partition(|(_, slot)| !marked(slot));
            let mut last = DnsError::Network;
            for (server, slot) in up.into_iter().chain(down) {
                let result = server.query(name, record_type).await;
                let failed = matches!(
                    result,
                    Err(DnsError::Timeout
                        | DnsError::ServFail
                        | DnsError::Refused
                        | DnsError::Network)
                );
                // Do not demote a healthy resolver because one remote domain returned SERVFAIL.
                let server_down = matches!(
                    result,
                    Err(DnsError::Timeout | DnsError::Refused | DnsError::Network)
                );
                *slot.lock().unwrap_or_else(|p| p.into_inner()) =
                    server_down.then(|| Instant::now() + FAILURE_MEMORY);
                match result {
                    Err(error) if failed => last = error,
                    other => return other,
                }
            }
            Err(last)
        })
    }

    fn max_cname_depth(&self) -> usize {
        self.servers
            .first()
            .map_or(DEFAULT_MAX_CNAME_DEPTH, |(s, _)| s.max_cname_depth())
    }

    fn max_mx_exchanges(&self) -> usize {
        self.servers
            .first()
            .map_or(DEFAULT_MAX_MX_EXCHANGES, |(s, _)| s.max_mx_exchanges())
    }
}

/// One `OUTBOUND_DNS_SERVER` entry: `ip` (port 53) or `ip:port`.
pub fn parse_server(value: &str) -> Option<SocketAddr> {
    if let Ok(address) = value.parse::<SocketAddr>() {
        return (address.port() != 0).then_some(address);
    }
    value
        .parse::<std::net::IpAddr>()
        .ok()
        .map(|address| SocketAddr::new(address, 53))
}

/// The comma-separated `OUTBOUND_DNS_SERVER` list, plus [`FALLBACK_SERVER`]
/// when `fallback` is on and it is not listed. `None` when an entry is invalid
/// or the list is empty.
pub fn outbound_servers(value: &str, fallback: bool) -> Option<Vec<SocketAddr>> {
    let mut servers = value
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(parse_server)
        .collect::<Option<Vec<_>>>()?;
    if servers.is_empty() {
        return None;
    }
    if fallback && !servers.iter().any(|s| s.ip() == FALLBACK_SERVER.ip()) {
        servers.push(FALLBACK_SERVER);
    }
    Some(servers)
}

/// The general resolver from `OUTBOUND_DNS_SERVER` with failover to the
/// built-in fallback unless `OUTBOUND_DNS_FALLBACK=off`. `Ok(None)` when the
/// variable is not set.
pub fn outbound_resolver(
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<Option<Arc<dyn DnsResolver>>, &'static str> {
    let Some(value) = lookup("OUTBOUND_DNS_SERVER") else {
        return Ok(None);
    };
    let fallback =
        !lookup("OUTBOUND_DNS_FALLBACK").is_some_and(|v| v.trim().eq_ignore_ascii_case("off"));
    let servers = outbound_servers(&value, fallback).ok_or("invalid OUTBOUND_DNS_SERVER")?;
    resolver_for(&servers).map(Some)
}

/// The resolver for DNSBL lookups: the first listed server only. Blocklist
/// operators refuse or poison answers to public resolvers (127.255.255.x), so
/// a failing primary makes these lookups fail open instead of failing over.
pub fn dnsbl_resolver(
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<Option<Arc<dyn DnsResolver>>, &'static str> {
    let Some(value) = lookup("OUTBOUND_DNS_SERVER") else {
        return Ok(None);
    };
    let server = dnsbl_server(&value).ok_or("invalid OUTBOUND_DNS_SERVER")?;
    resolver_for(&[server]).map(Some)
}

/// The first listed server: never the built-in fallback, never a second one.
pub fn dnsbl_server(value: &str) -> Option<SocketAddr> {
    outbound_servers(value, false).map(|servers| servers[0])
}

fn resolver_for(servers: &[SocketAddr]) -> Result<Arc<dyn DnsResolver>, &'static str> {
    // With a next server, a timeout moves on instead of retrying the same one.
    let retries = if servers.len() > 1 {
        0
    } else {
        DEFAULT_RETRIES
    };
    let mut resolvers = servers
        .iter()
        .map(|&server| {
            UdpTcpResolver::new(ResolverConfig {
                server,
                retries,
                ..ResolverConfig::default()
            })
            .map(|resolver| Arc::new(resolver) as Arc<dyn DnsResolver>)
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "invalid OUTBOUND_DNS_SERVER")?;
    Ok(if resolvers.len() == 1 {
        resolvers.remove(0)
    } else {
        Arc::new(FailoverResolver::new(resolvers))
    })
}

/// In-memory resolver used by tests and by callers that already have answers.
///
/// This is not a cache: there is no TTL handling and missing names default to
/// NXDOMAIN. CNAME following, record bounds and MX ordering follow the same
/// rules as [`UdpTcpResolver`].
#[derive(Clone, Debug)]
pub struct MemoryResolver {
    answers: BTreeMap<(String, RecordType), Result<Vec<Record>, DnsError>>,
    max_cname_depth: usize,
    max_records: usize,
}

impl Default for MemoryResolver {
    fn default() -> Self {
        Self {
            answers: BTreeMap::new(),
            max_cname_depth: DEFAULT_MAX_CNAME_DEPTH,
            max_records: DEFAULT_MAX_RECORDS,
        }
    }
}

impl MemoryResolver {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts the answer section for one `(name, type)` query. Inserting more
    /// than the current record bound fails without changing the map.
    pub fn insert(
        &mut self,
        name: &str,
        record_type: RecordType,
        records: Vec<Record>,
    ) -> Result<(), DnsError> {
        let name = normalized_name(name)?;
        if records.len() > self.max_records {
            return Err(DnsError::TooManyRecords);
        }
        self.answers.insert((name, record_type), Ok(records));
        Ok(())
    }

    /// Inserts an error for one `(name, type)` query.
    pub fn insert_error(
        &mut self,
        name: &str,
        record_type: RecordType,
        error: DnsError,
    ) -> Result<(), DnsError> {
        let name = normalized_name(name)?;
        self.answers.insert((name, record_type), Err(error));
        Ok(())
    }
}

impl DnsResolver for MemoryResolver {
    fn query<'a>(&'a self, name: &'a str, record_type: RecordType) -> DnsFuture<'a, Answer> {
        Box::pin(async move {
            let name = normalized_name(name)?;
            match self.answers.get(&(name.clone(), record_type)) {
                Some(Ok(records)) => Ok(Answer {
                    records: records.clone(),
                    authoritative: true,
                    truncated: false,
                }),
                Some(Err(error)) => Err(*error),
                None => {
                    if self
                        .answers
                        .keys()
                        .any(|(existing, _)| existing.eq_ignore_ascii_case(&name))
                    {
                        Err(DnsError::NoData)
                    } else {
                        Err(DnsError::NxDomain)
                    }
                }
            }
        })
    }

    fn max_cname_depth(&self) -> usize {
        self.max_cname_depth
    }
}

struct ParseLimits {
    max_records: usize,
    max_mx_exchanges: usize,
}

fn encode_query(request_id: u16, name: &str, record_type: RecordType) -> Result<Vec<u8>, DnsError> {
    let name = normalized_name(name)?;
    let mut query = Vec::with_capacity(DNS_HEADER_LEN + name.len() + 6);
    query.extend_from_slice(&request_id.to_be_bytes());
    // Recursion desired. No EDNS0 OPT record is appended.
    query.extend_from_slice(&0x0100u16.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes());
    query.extend_from_slice(&0u16.to_be_bytes());
    query.extend_from_slice(&0u16.to_be_bytes());
    query.extend_from_slice(&0u16.to_be_bytes());
    for label in name.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&record_type.code().to_be_bytes());
    query.extend_from_slice(&CLASS_IN.to_be_bytes());
    Ok(query)
}

/// Validates `name`, strips one trailing dot and lowercases ASCII.
fn normalized_name(name: &str) -> Result<String, DnsError> {
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    if trimmed.is_empty() || trimmed.len() > MAX_NAME_LEN || !trimmed.is_ascii() {
        return Err(DnsError::InvalidName);
    }
    let labels: Vec<&str> = trimmed.split('.').collect();
    let wire_length = 1 + labels.iter().map(|label| label.len() + 1).sum::<usize>();
    if wire_length > 255 {
        return Err(DnsError::InvalidName);
    }
    let mut normalized = String::with_capacity(trimmed.len());
    for (index, label) in labels.iter().enumerate() {
        if label.is_empty() || label.len() > MAX_LABEL_LEN {
            return Err(DnsError::InvalidName);
        }
        if index > 0 {
            normalized.push('.');
        }
        for byte in label.bytes() {
            if !(0x21..=0x7E).contains(&byte) {
                return Err(DnsError::InvalidName);
            }
            normalized.push(char::from(byte.to_ascii_lowercase()));
        }
    }
    Ok(normalized)
}

fn u16_at(bytes: &[u8], offset: usize) -> Result<u16, DnsError> {
    let pair = bytes.get(offset..offset + 2).ok_or(DnsError::Malformed)?;
    Ok(u16::from_be_bytes([pair[0], pair[1]]))
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, DnsError> {
    let quad = bytes.get(offset..offset + 4).ok_or(DnsError::Malformed)?;
    Ok(u32::from_be_bytes([quad[0], quad[1], quad[2], quad[3]]))
}

/// Decodes one possibly-compressed name starting at `cursor`, advancing
/// `cursor` to the first byte after the name in the original position.
fn read_name(bytes: &[u8], cursor: &mut usize) -> Result<String, DnsError> {
    let mut position = *cursor;
    let mut labels: Vec<&[u8]> = Vec::new();
    let mut jumped = false;
    let mut jumps = 0u8;
    let mut wire_length = 1usize;
    loop {
        let byte = *bytes.get(position).ok_or(DnsError::Malformed)?;
        match byte & 0xC0 {
            0x00 => {
                let length = usize::from(byte);
                position += 1;
                if length == 0 {
                    break;
                }
                let end = position + length;
                let label = bytes.get(position..end).ok_or(DnsError::Malformed)?;
                if label
                    .iter()
                    .any(|byte| !(0x21..=0x7E).contains(byte) || *byte == b'.')
                {
                    return Err(DnsError::Malformed);
                }
                wire_length += length + 1;
                if wire_length > 255 {
                    return Err(DnsError::Malformed);
                }
                labels.push(label);
                position = end;
            }
            0xC0 => {
                let second = *bytes.get(position + 1).ok_or(DnsError::Malformed)?;
                let target = (usize::from(byte & 0x3F) << 8) | usize::from(second);
                if !jumped {
                    *cursor = position + 2;
                    jumped = true;
                }
                // A pointer must reference an earlier position in the packet.
                // This makes every chain strictly decreasing and loop-free.
                if target < DNS_HEADER_LEN || target >= position {
                    return Err(DnsError::Malformed);
                }
                jumps += 1;
                if jumps > MAX_COMPRESSION_JUMPS {
                    return Err(DnsError::Malformed);
                }
                position = target;
            }
            _ => return Err(DnsError::Malformed),
        }
    }
    if !jumped {
        *cursor = position;
    }
    if labels.is_empty() {
        return Ok(".".to_owned());
    }
    let mut name = String::with_capacity(wire_length);
    for (index, label) in labels.iter().enumerate() {
        if index > 0 {
            name.push('.');
        }
        let text = std::str::from_utf8(label).map_err(|_| DnsError::Malformed)?;
        name.push_str(text);
    }
    Ok(name)
}

fn decode_txt(bytes: &[u8], start: usize, end: usize) -> Result<String, DnsError> {
    if start == end {
        return Err(DnsError::Malformed);
    }
    let mut position = start;
    let mut text = Vec::with_capacity(end - start);
    while position < end {
        let length = usize::from(*bytes.get(position).ok_or(DnsError::Malformed)?);
        position += 1;
        let string_end = position + length;
        if string_end > end {
            return Err(DnsError::Malformed);
        }
        text.extend_from_slice(&bytes[position..string_end]);
        if text.len() > MAX_TXT_BYTES {
            return Err(DnsError::ResponseTooLarge);
        }
        position = string_end;
    }
    // TXT data is opaque octets; one non-UTF-8 record (e.g. Latin-1 site
    // verification text) must not turn the whole RRset lookup into an error.
    Ok(String::from_utf8_lossy(&text).into_owned())
}

fn rcode_error(rcode: u8) -> DnsError {
    match rcode {
        RCODE_SERVFAIL => DnsError::ServFail,
        RCODE_NXDOMAIN => DnsError::NxDomain,
        RCODE_REFUSED => DnsError::Refused,
        other => DnsError::OtherRcode(other),
    }
}

fn parse_response(
    bytes: &[u8],
    request_id: u16,
    expected_name: &str,
    expected_type: RecordType,
    limits: ParseLimits,
) -> Result<Answer, DnsError> {
    if bytes.len() < DNS_HEADER_LEN {
        return Err(DnsError::Malformed);
    }
    if u16_at(bytes, 0)? != request_id {
        return Err(DnsError::Malformed);
    }
    let flags = u16_at(bytes, 2)?;
    if flags & 0x8000 == 0 || (flags >> 11) & 0x0F != 0 {
        return Err(DnsError::Malformed);
    }
    let authoritative = flags & 0x0400 != 0;
    let truncated = flags & 0x0200 != 0;
    if u16_at(bytes, 4)? != 1 {
        return Err(DnsError::Malformed);
    }
    let answer_count = usize::from(u16_at(bytes, 6)?);
    if answer_count > limits.max_records {
        return Err(DnsError::TooManyRecords);
    }

    let mut cursor = DNS_HEADER_LEN;
    let question_name = read_name(bytes, &mut cursor)?;
    let question_type = u16_at(bytes, cursor)?;
    cursor += 2;
    let question_class = u16_at(bytes, cursor)?;
    cursor += 2;
    if question_class != CLASS_IN
        || question_type != expected_type.code()
        || !question_name.eq_ignore_ascii_case(expected_name)
    {
        return Err(DnsError::Malformed);
    }

    if truncated {
        return Ok(Answer {
            records: Vec::new(),
            authoritative,
            truncated: true,
        });
    }

    let rcode = (flags & 0x000F) as u8;
    if rcode != 0 {
        return Err(rcode_error(rcode));
    }

    let mut records = Vec::with_capacity(answer_count);
    let mut mx_count = 0usize;
    for _ in 0..answer_count {
        let _owner = read_name(bytes, &mut cursor)?;
        let record_type = u16_at(bytes, cursor)?;
        cursor += 2;
        let class = u16_at(bytes, cursor)?;
        cursor += 2;
        let _ttl = u32_at(bytes, cursor)?;
        cursor += 4;
        let data_length = usize::from(u16_at(bytes, cursor)?);
        cursor += 2;
        let data_end = cursor.checked_add(data_length).ok_or(DnsError::Malformed)?;
        if data_end > bytes.len() {
            return Err(DnsError::Malformed);
        }
        if class == CLASS_IN {
            match record_type {
                1 => {
                    let data = bytes.get(cursor..data_end).ok_or(DnsError::Malformed)?;
                    if data.len() != 4 {
                        return Err(DnsError::Malformed);
                    }
                    records.push(Record::A(Ipv4Addr::new(data[0], data[1], data[2], data[3])));
                }
                5 | 12 => {
                    let mut name_cursor = cursor;
                    let target = read_name(bytes, &mut name_cursor)?;
                    if name_cursor != data_end {
                        return Err(DnsError::Malformed);
                    }
                    records.push(if record_type == 5 {
                        Record::Cname(target)
                    } else {
                        Record::Ptr(target)
                    });
                }
                15 => {
                    if data_length < 3 {
                        return Err(DnsError::Malformed);
                    }
                    let preference = u16_at(bytes, cursor)?;
                    let mut name_cursor = cursor + 2;
                    let exchange = read_name(bytes, &mut name_cursor)?;
                    if name_cursor != data_end {
                        return Err(DnsError::Malformed);
                    }
                    mx_count += 1;
                    if mx_count > limits.max_mx_exchanges {
                        return Err(DnsError::TooManyRecords);
                    }
                    records.push(Record::Mx {
                        preference,
                        exchange,
                    });
                }
                16 => records.push(Record::Txt(decode_txt(bytes, cursor, data_end)?)),
                28 => {
                    let data = bytes.get(cursor..data_end).ok_or(DnsError::Malformed)?;
                    let octets: [u8; 16] = data.try_into().map_err(|_| DnsError::Malformed)?;
                    records.push(Record::Aaaa(Ipv6Addr::from(octets)));
                }
                _ => {}
            }
        }
        cursor = data_end;
    }
    Ok(Answer {
        records,
        authoritative,
        truncated: false,
    })
}

/// A cryptographically random query ID (RFC 5452 section 9.2).
fn random_query_id() -> Result<u16, DnsError> {
    let mut bytes = [0u8; 2];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes)
        .map_err(|_| DnsError::Network)?;
    Ok(u16::from_be_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Counts queries and answers each with a fixed result.
    struct Fixed {
        result: Result<Vec<Record>, DnsError>,
        calls: AtomicUsize,
    }

    impl Fixed {
        fn new(result: Result<Vec<Record>, DnsError>) -> Arc<Self> {
            Arc::new(Self {
                result,
                calls: AtomicUsize::new(0),
            })
        }
        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl DnsResolver for Fixed {
        fn query<'a>(&'a self, _: &'a str, _: RecordType) -> DnsFuture<'a, Answer> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let result = self.result.clone().map(|records| Answer {
                records,
                authoritative: false,
                truncated: false,
            });
            Box::pin(async move { result })
        }
    }

    const IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

    #[tokio::test]
    async fn fails_over_on_transport_errors_and_remembers_the_failure() {
        for error in [DnsError::Timeout, DnsError::Network, DnsError::Refused] {
            let primary = Fixed::new(Err(error));
            let fallback = Fixed::new(Ok(vec![Record::A(IP)]));
            let resolver = FailoverResolver::new(vec![primary.clone(), fallback.clone()]);
            assert_eq!(resolver.a("x.example").await, Ok(vec![IP]));
            assert_eq!((primary.calls(), fallback.calls()), (1, 1));
            // Within FAILURE_MEMORY the primary is asked only after the fallback.
            assert_eq!(resolver.a("y.example").await, Ok(vec![IP]));
            assert_eq!((primary.calls(), fallback.calls()), (1, 2));
        }
    }

    #[tokio::test]
    async fn answers_are_not_retried_elsewhere_and_all_failing_reports_the_last_error() {
        let primary = Fixed::new(Err(DnsError::NxDomain));
        let fallback = Fixed::new(Ok(vec![Record::A(IP)]));
        let resolver = FailoverResolver::new(vec![primary.clone(), fallback.clone()]);
        assert_eq!(resolver.a("x.example").await, Err(DnsError::NxDomain));
        assert_eq!(fallback.calls(), 0);

        let (first, second) = (
            Fixed::new(Err(DnsError::Timeout)),
            Fixed::new(Err(DnsError::Refused)),
        );
        let resolver = FailoverResolver::new(vec![first.clone(), second.clone()]);
        assert_eq!(resolver.a("x.example").await, Err(DnsError::Refused));
        // Both remembered as failing: both are still tried, in order.
        assert_eq!(resolver.a("x.example").await, Err(DnsError::Refused));
        assert_eq!((first.calls(), second.calls()), (2, 2));
    }

    #[test]
    fn server_lists_get_the_builtin_fallback_unless_listed_or_off() {
        let s = |v: &str| v.parse::<SocketAddr>().unwrap();
        assert_eq!(
            outbound_servers("10.0.0.2", true),
            Some(vec![s("10.0.0.2:53"), FALLBACK_SERVER])
        );
        assert_eq!(
            outbound_servers(" 10.0.0.2:5353 , [2001:db8::1]:53 ", false),
            Some(vec![s("10.0.0.2:5353"), s("[2001:db8::1]:53")])
        );
        assert_eq!(
            outbound_servers("1.1.1.1:5353,10.0.0.2", true),
            Some(vec![s("1.1.1.1:5353"), s("10.0.0.2:53")])
        );
        assert_eq!(
            outbound_servers("2001:db8::53", false),
            Some(vec![s("[2001:db8::53]:53")])
        );
        assert_eq!(
            outbound_servers("[2001:db8::53]:5353, 2001:db8::54", true),
            Some(vec![
                s("[2001:db8::53]:5353"),
                s("[2001:db8::54]:53"),
                FALLBACK_SERVER
            ])
        );
        assert_eq!(outbound_servers("10.0.0.2,nope", true), None);
        assert_eq!(outbound_servers(" , ", true), None);
        assert_eq!(outbound_servers("10.0.0.2:0", true), None);
        assert!(outbound_resolver(|k| (k == "OUTBOUND_DNS_SERVER").then(|| "bad".into())).is_err());
        assert!(outbound_resolver(|_| None).unwrap().is_none());
    }

    #[test]
    fn dnsbl_lookups_use_only_the_primary_never_the_fallback() {
        let s = |v: &str| v.parse::<SocketAddr>().unwrap();
        assert_eq!(dnsbl_server("10.0.0.2, 1.1.1.1"), Some(s("10.0.0.2:53")));
        assert_eq!(dnsbl_server("10.0.0.2"), Some(s("10.0.0.2:53")));
        assert_eq!(dnsbl_server("nope"), None);
        assert!(dnsbl_resolver(|_| None).unwrap().is_none());
    }

    #[tokio::test]
    async fn failover_does_not_demote_resolver_on_servfail() {
        struct Fixed(DnsError, std::sync::atomic::AtomicUsize);
        impl DnsResolver for Fixed {
            fn query<'a>(&'a self, _: &'a str, _: RecordType) -> DnsFuture<'a, Answer> {
                self.1.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let err = self.0;
                Box::pin(async move { Err(err) })
            }
            fn max_cname_depth(&self) -> usize {
                DEFAULT_MAX_CNAME_DEPTH
            }
            fn max_mx_exchanges(&self) -> usize {
                DEFAULT_MAX_MX_EXCHANGES
            }
        }
        let primary = Arc::new(Fixed(DnsError::ServFail, Default::default()));
        let backup = Arc::new(Fixed(DnsError::NxDomain, Default::default()));
        let resolver = FailoverResolver::new(vec![primary.clone(), backup.clone()]);
        assert_eq!(
            resolver.query("bad.example", RecordType::Mx).await,
            Err(DnsError::NxDomain)
        );
        assert_eq!(
            resolver.query("good.example", RecordType::Mx).await,
            Err(DnsError::NxDomain)
        );
        assert_eq!(primary.1.load(std::sync::atomic::Ordering::Relaxed), 2);
        assert_eq!(backup.1.load(std::sync::atomic::Ordering::Relaxed), 2);
    }
}
