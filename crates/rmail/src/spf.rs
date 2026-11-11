//! RFC 7208 Sender Policy Framework evaluation.
//!
//! This module is deliberately free of I/O and of any DNS client: every query
//! goes through the [`DnsResolver`] trait, which the embedding application can
//! back with its own resolver (and with a synthetic one in tests). The caller
//! supplies the identity domain (the `MAIL FROM` domain, or the `HELO` domain
//! when the reverse-path is null) and the connecting client IP address.
//!
//! # Supported surface
//!
//! The parser understands `all`, `include`, `a`, `mx`, `ip4`, `ip6`, `exists`,
//! `ptr`, the `redirect` and `exp` modifiers, all four qualifiers, dual CIDR
//! lengths for `a`/`mx`, and the RFC 7208 recursion limits. Unknown modifiers
//! are ignored as required by the RFC.
//!
//! # Explicitly unsupported surface
//!
//! - **Macro expansion** (section 7) is not implemented. A domain-spec that
//!   contains a macro is parsed, but if it has to be used the evaluation stops
//!   with [`SpfResult::PermError`] and [`SpfError::UnsupportedMacro`]. It never
//!   degrades to a match. The only exception is the `exp` modifier, whose
//!   explanation text cannot affect the SPF result: a macro-bearing `exp`
//!   target simply yields no explanation.
//! - **PTR validation** (section 5.5) is not implemented. A record that reaches
//!   a `ptr` mechanism stops with [`SpfResult::PermError`] and
//!   [`SpfError::UnsupportedMechanism`]; it is never treated as a match.
//!
//! # Limits
//!
//! [`Limits::max_term_lookups`] mirrors the RFC 7208 section 4.6.4 limit of 10
//! DNS-triggering terms across the whole recursive evaluation. It counts
//! terms, not individual queries: one `mx` term counts once even though it
//! resolves several exchanges, matching the RFC's wording. The per-`mx`
//! limit of 10 exchanges is enforced separately. [`Limits::max_void_lookups`]
//! implements the section 4.6.4 void-lookup limit (default 2): the primary
//! query of an `a`, `mx` or `exists` term that returns NXDOMAIN or no answers
//! counts as void, and exceeding the limit is a `permerror`. Per-exchange
//! address lookups inside `mx` are not counted, so an IPv4-only MX set does not
//! exhaust the budget for an IPv6 client. [`Limits::max_nesting`]
//! independently bounds `include`/`redirect` recursion so a pathological
//! record cannot consume stack even when the term budget is raised.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Default number of DNS-triggering terms allowed per evaluation (RFC 7208).
pub const DEFAULT_MAX_TERM_LOOKUPS: u16 = 10;
/// Default maximum `include`/`redirect` nesting depth.
pub const DEFAULT_MAX_NESTING: u8 = 10;
/// Default number of void lookups allowed per evaluation (RFC 7208 4.6.4).
pub const DEFAULT_MAX_VOID_LOOKUPS: u8 = 2;
/// Maximum number of MX exchanges resolved by a single `mx` mechanism.
pub const MAX_MX_EXCHANGES: usize = 10;

/// Resource limits for one evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Number of DNS-triggering terms (`include`, `a`, `mx`, `ptr`, `exists`,
    /// `redirect`) allowed across the whole recursive evaluation.
    pub max_term_lookups: u16,
    /// Maximum nesting of `include`/`redirect` below the initial record.
    pub max_nesting: u8,
    /// Number of void (NXDOMAIN or empty) term lookups allowed before the
    /// evaluation fails with `permerror`.
    pub max_void_lookups: u8,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_term_lookups: DEFAULT_MAX_TERM_LOOKUPS,
            max_nesting: DEFAULT_MAX_NESTING,
            max_void_lookups: DEFAULT_MAX_VOID_LOOKUPS,
        }
    }
}

/// Why a DNS lookup did not return an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsError {
    /// NXDOMAIN: the queried name does not exist.
    NxDomain,
    /// NOERROR with no records of the requested type (NODATA).
    NoData,
    /// SERVFAIL, timeout, or any other transient failure.
    TempFail,
}

impl DnsError {
    /// Whether the error means "no records" rather than a transient failure.
    pub fn is_missing(self) -> bool {
        matches!(self, Self::NxDomain | Self::NoData)
    }
}

impl fmt::Display for DnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NxDomain => "NXDOMAIN",
            Self::NoData => "NODATA",
            Self::TempFail => "temporary DNS failure",
        })
    }
}

/// One MX resource record. Preference is preserved for evidence; SPF does not
/// use it for ordering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MxRecord {
    pub preference: u16,
    pub exchange: String,
}

/// DNS access required by SPF evaluation.
///
/// `txt` returns one entry per TXT record with its character-strings already
/// concatenated in order (RFC 7208 section 3.3). The implementation performs no
/// network access itself; callers decide how to cache and time out queries.
pub trait DnsResolver {
    fn txt(&mut self, name: &str) -> Result<Vec<String>, DnsError>;
    fn a(&mut self, name: &str) -> Result<Vec<Ipv4Addr>, DnsError>;
    fn aaaa(&mut self, name: &str) -> Result<Vec<Ipv6Addr>, DnsError>;
    fn mx(&mut self, name: &str) -> Result<Vec<MxRecord>, DnsError>;
}

/// The seven RFC 7208 results. `None` and `Neutral` are not authorizations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpfResult {
    None,
    Neutral,
    Pass,
    Fail,
    SoftFail,
    TempError,
    PermError,
}

impl SpfResult {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Neutral => "neutral",
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::SoftFail => "softfail",
            Self::TempError => "temperror",
            Self::PermError => "permerror",
        }
    }

    /// Whether this result authorizes the client for the checked identity.
    pub fn is_pass(self) -> bool {
        self == Self::Pass
    }
}

impl fmt::Display for SpfResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A mechanism qualifier. The default (`+`) is [`Qualifier::Pass`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Qualifier {
    Pass,
    Fail,
    SoftFail,
    Neutral,
}

impl Qualifier {
    pub fn as_char(self) -> char {
        match self {
            Self::Pass => '+',
            Self::Fail => '-',
            Self::SoftFail => '~',
            Self::Neutral => '?',
        }
    }

    /// The result this qualifier produces when its mechanism matches.
    pub fn result(self) -> SpfResult {
        match self {
            Self::Pass => SpfResult::Pass,
            Self::Fail => SpfResult::Fail,
            Self::SoftFail => SpfResult::SoftFail,
            Self::Neutral => SpfResult::Neutral,
        }
    }
}

impl fmt::Display for Qualifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Pass => "+",
            Self::Fail => "-",
            Self::SoftFail => "~",
            Self::Neutral => "?",
        })
    }
}

/// A domain-spec as written in a record.
///
/// Macro-bearing specs are retained verbatim (`has_macro` is true) so that
/// evaluation can report an explicit unsupported-feature error instead of
/// silently treating the literal text as a host name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainSpec {
    value: String,
    has_macro: bool,
}

impl DomainSpec {
    pub fn parse(raw: &str) -> Result<Self, SpfParseError> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err(SpfParseError::new("domain-spec is empty"));
        }
        if raw.contains('%') {
            if raw.len() > 253 {
                return Err(SpfParseError::new("macro domain-spec exceeds 253 bytes"));
            }
            return Ok(Self {
                value: raw.to_string(),
                has_macro: true,
            });
        }
        let value = normalize_domain(raw).map_err(SpfParseError::new)?;
        Ok(Self {
            value,
            has_macro: false,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.value
    }

    pub fn has_macro(&self) -> bool {
        self.has_macro
    }
}

impl fmt::Display for DomainSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.value)
    }
}

/// Normalize a DNS domain for SPF/DMARC comparisons.
///
/// Lowercases ASCII, removes one trailing root dot, and validates label shape.
/// Underscores are accepted because SPF records routinely include names such as
/// `_spf.example.com`. Internationalized names must already be A-labels; this
/// crate does not apply IDNA here.
pub(crate) fn normalize_domain(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let trimmed = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if trimmed.is_empty() {
        return Err("domain is empty".to_string());
    }
    if !trimmed.is_ascii() {
        return Err("domain must be ASCII (A-labels only)".to_string());
    }
    if trimmed.len() > 253 {
        return Err("domain exceeds 253 bytes".to_string());
    }
    for label in trimmed.split('.') {
        if label.is_empty() {
            return Err("domain contains an empty label".to_string());
        }
        if label.len() > 63 {
            return Err("domain label exceeds 63 bytes".to_string());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("domain label starts or ends with a hyphen".to_string());
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("domain label contains an invalid character".to_string());
        }
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// One parsed mechanism, including its optional domain and CIDR lengths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mechanism {
    All,
    Include(DomainSpec),
    A {
        domain: Option<DomainSpec>,
        ipv4_cidr: Option<u8>,
        ipv6_cidr: Option<u8>,
    },
    Mx {
        domain: Option<DomainSpec>,
        ipv4_cidr: Option<u8>,
        ipv6_cidr: Option<u8>,
    },
    Ip4 {
        network: Ipv4Addr,
        cidr: u8,
    },
    Ip6 {
        network: Ipv6Addr,
        cidr: u8,
    },
    Exists(DomainSpec),
    /// Retained by the parser so evaluation can report a precise
    /// `permerror`; this implementation does not perform PTR validation.
    Ptr(Option<DomainSpec>),
}

/// Coarse mechanism identity used in [`SpfEvidence`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MechanismKind {
    All,
    Include,
    A,
    Mx,
    Ip4,
    Ip6,
    Exists,
    Ptr,
    Redirect,
}

impl MechanismKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Include => "include",
            Self::A => "a",
            Self::Mx => "mx",
            Self::Ip4 => "ip4",
            Self::Ip6 => "ip6",
            Self::Exists => "exists",
            Self::Ptr => "ptr",
            Self::Redirect => "redirect",
        }
    }
}

impl Mechanism {
    pub fn kind(&self) -> MechanismKind {
        match self {
            Self::All => MechanismKind::All,
            Self::Include(_) => MechanismKind::Include,
            Self::A { .. } => MechanismKind::A,
            Self::Mx { .. } => MechanismKind::Mx,
            Self::Ip4 { .. } => MechanismKind::Ip4,
            Self::Ip6 { .. } => MechanismKind::Ip6,
            Self::Exists(_) => MechanismKind::Exists,
            Self::Ptr(_) => MechanismKind::Ptr,
        }
    }

    /// Whether evaluating this mechanism consumes one RFC 7208 DNS-term unit.
    fn requires_dns(&self) -> bool {
        !matches!(self, Self::All | Self::Ip4 { .. } | Self::Ip6 { .. })
    }

    /// Domain shown in evidence for this mechanism.
    fn evidence_domain(&self, identity: &str) -> String {
        match self {
            Self::All => identity.to_string(),
            Self::Include(spec) | Self::Exists(spec) => spec.as_str().to_string(),
            Self::A { domain, .. } | Self::Mx { domain, .. } => domain
                .as_ref()
                .map_or_else(|| identity.to_string(), |d| d.as_str().to_string()),
            Self::Ip4 { network, cidr } => format!("{network}/{cidr}"),
            Self::Ip6 { network, cidr } => format!("{network}/{cidr}"),
            Self::Ptr(Some(spec)) => spec.as_str().to_string(),
            Self::Ptr(None) => identity.to_string(),
        }
    }
}

impl fmt::Display for Mechanism {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::All => f.write_str("all"),
            Self::Include(spec) => write!(f, "include:{spec}"),
            Self::Exists(spec) => write!(f, "exists:{spec}"),
            Self::A {
                domain,
                ipv4_cidr,
                ipv6_cidr,
            } => write_dual_cidr(f, "a", domain, *ipv4_cidr, *ipv6_cidr),
            Self::Mx {
                domain,
                ipv4_cidr,
                ipv6_cidr,
            } => write_dual_cidr(f, "mx", domain, *ipv4_cidr, *ipv6_cidr),
            Self::Ip4 { network, cidr } => write!(f, "ip4:{network}/{cidr}"),
            Self::Ip6 { network, cidr } => write!(f, "ip6:{network}/{cidr}"),
            Self::Ptr(Some(spec)) => write!(f, "ptr:{spec}"),
            Self::Ptr(None) => f.write_str("ptr"),
        }
    }
}

fn write_dual_cidr(
    f: &mut fmt::Formatter<'_>,
    name: &str,
    domain: &Option<DomainSpec>,
    ipv4_cidr: Option<u8>,
    ipv6_cidr: Option<u8>,
) -> fmt::Result {
    f.write_str(name)?;
    if let Some(domain) = domain {
        write!(f, ":{domain}")?;
    }
    if let Some(cidr) = ipv4_cidr {
        write!(f, "/{cidr}")?;
    }
    if let Some(cidr) = ipv6_cidr {
        write!(f, "//{cidr}")?;
    }
    Ok(())
}

/// A directive: a qualifier and a mechanism.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpfTerm {
    pub qualifier: Qualifier,
    pub mechanism: Mechanism,
}

impl fmt::Display for SpfTerm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.qualifier, self.mechanism)
    }
}

/// A syntactically valid SPF record.
///
/// `redirect` and `exp` are modifiers rather than terms, so they are stored
/// separately and cannot appear in [`SpfRecord::terms`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpfRecord {
    terms: Vec<SpfTerm>,
    redirect: Option<DomainSpec>,
    exp: Option<DomainSpec>,
}

impl SpfRecord {
    /// Parse one record. The input must begin with `v=spf1` (case-insensitive).
    ///
    /// A syntax error anywhere in the record makes the record invalid; callers
    /// should surface it as `permerror`, never as a match.
    pub fn parse(text: &str) -> Result<Self, SpfParseError> {
        let text = text.trim_matches(|c: char| c.is_ascii_whitespace());
        let mut parts = text.split_ascii_whitespace();
        let version = parts
            .next()
            .ok_or_else(|| SpfParseError::new("record is empty"))?;
        if !version.eq_ignore_ascii_case("v=spf1") {
            return Err(SpfParseError::new(
                "record must begin with the version tag v=spf1",
            ));
        }

        let mut record = Self {
            terms: Vec::new(),
            redirect: None,
            exp: None,
        };
        for (index, raw) in parts.enumerate() {
            if raw.is_empty() {
                continue;
            }
            if let Some(equals) = raw.find('=') {
                let name = &raw[..equals];
                let value = &raw[equals + 1..];
                // RFC 7208 section 12: name = ALPHA *( ALPHA / DIGIT / "-" / "_" / "." )
                if !name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                {
                    return Err(SpfParseError::at(
                        index,
                        format!("invalid modifier `{raw}`"),
                    ));
                }
                match name.to_ascii_lowercase().as_str() {
                    "v" => {
                        return Err(SpfParseError::at(
                            index,
                            "version tag may only appear as the first term",
                        ));
                    }
                    "redirect" => {
                        let spec =
                            DomainSpec::parse(value).map_err(|error| error.with_term(index))?;
                        if record.redirect.replace(spec).is_some() {
                            return Err(SpfParseError::at(
                                index,
                                "redirect modifier appears more than once",
                            ));
                        }
                    }
                    "exp" => {
                        let spec =
                            DomainSpec::parse(value).map_err(|error| error.with_term(index))?;
                        if record.exp.replace(spec).is_some() {
                            return Err(SpfParseError::at(
                                index,
                                "exp modifier appears more than once",
                            ));
                        }
                    }
                    // RFC 7208 section 6: unrecognized modifiers are ignored.
                    _ => {}
                }
                continue;
            }

            let (qualifier, rest) = match raw.as_bytes().first() {
                Some(b'+') => (Qualifier::Pass, &raw[1..]),
                Some(b'-') => (Qualifier::Fail, &raw[1..]),
                Some(b'~') => (Qualifier::SoftFail, &raw[1..]),
                Some(b'?') => (Qualifier::Neutral, &raw[1..]),
                _ => (Qualifier::Pass, raw),
            };
            if rest.is_empty() {
                return Err(SpfParseError::at(index, "qualifier without a mechanism"));
            }
            let mechanism = parse_mechanism(rest, index).map_err(|error| error.with_term(index))?;
            record.terms.push(SpfTerm {
                qualifier,
                mechanism,
            });
        }
        Ok(record)
    }

    pub fn terms(&self) -> &[SpfTerm] {
        &self.terms
    }

    pub fn redirect(&self) -> Option<&DomainSpec> {
        self.redirect.as_ref()
    }

    pub fn exp(&self) -> Option<&DomainSpec> {
        self.exp.as_ref()
    }
}

fn parse_mechanism(raw: &str, index: usize) -> Result<Mechanism, SpfParseError> {
    let name_end = raw.find([':', '/']).unwrap_or(raw.len());
    let name = &raw[..name_end];
    let rest = &raw[name_end..];
    match name.to_ascii_lowercase().as_str() {
        "all" => {
            if rest.is_empty() {
                return Ok(Mechanism::All);
            }
            Err(SpfParseError::at(
                index,
                format!("all mechanism takes no argument, found `{rest}`"),
            ))
        }
        "include" => {
            let value = rest.strip_prefix(':').ok_or_else(|| {
                SpfParseError::at(index, "include mechanism requires a domain-spec")
            })?;
            Ok(Mechanism::Include(DomainSpec::parse(value)?))
        }
        "exists" => {
            let value = rest.strip_prefix(':').ok_or_else(|| {
                SpfParseError::at(index, "exists mechanism requires a domain-spec")
            })?;
            Ok(Mechanism::Exists(DomainSpec::parse(value)?))
        }
        "ptr" => {
            let domain = if rest.is_empty() {
                None
            } else {
                let value = rest.strip_prefix(':').ok_or_else(|| {
                    SpfParseError::at(index, "ptr mechanism takes an optional domain-spec")
                })?;
                Some(DomainSpec::parse(value)?)
            };
            Ok(Mechanism::Ptr(domain))
        }
        "a" | "mx" => {
            let (domain_raw, cidr_raw) = match rest.strip_prefix(':') {
                Some(after_colon) => match after_colon.find('/') {
                    Some(position) => (Some(&after_colon[..position]), &after_colon[position..]),
                    None => (Some(after_colon), ""),
                },
                None => (None, rest),
            };
            let domain = domain_raw.map(DomainSpec::parse).transpose()?;
            let (ipv4_cidr, ipv6_cidr) = parse_dual_cidr(cidr_raw, index)?;
            let is_a = name.eq_ignore_ascii_case("a");
            Ok(if is_a {
                Mechanism::A {
                    domain,
                    ipv4_cidr,
                    ipv6_cidr,
                }
            } else {
                Mechanism::Mx {
                    domain,
                    ipv4_cidr,
                    ipv6_cidr,
                }
            })
        }
        "ip4" => {
            let value = rest.strip_prefix(':').ok_or_else(|| {
                SpfParseError::at(index, "ip4 mechanism requires an IPv4 network")
            })?;
            let (address, prefix) = split_once(value);
            let network: Ipv4Addr = address.parse().map_err(|_| {
                SpfParseError::at(index, format!("invalid IPv4 network `{address}`"))
            })?;
            let cidr = match prefix {
                Some(value) => parse_cidr(value, 32, index)?,
                None => 32,
            };
            Ok(Mechanism::Ip4 { network, cidr })
        }
        "ip6" => {
            let value = rest.strip_prefix(':').ok_or_else(|| {
                SpfParseError::at(index, "ip6 mechanism requires an IPv6 network")
            })?;
            let (address, prefix) = split_once(value);
            let network: Ipv6Addr = address.parse().map_err(|_| {
                SpfParseError::at(index, format!("invalid IPv6 network `{address}`"))
            })?;
            let cidr = match prefix {
                Some(value) => parse_cidr(value, 128, index)?,
                None => 128,
            };
            Ok(Mechanism::Ip6 { network, cidr })
        }
        _ => Err(SpfParseError::at(
            index,
            format!("unknown mechanism `{name}`"),
        )),
    }
}

fn split_once(value: &str) -> (&str, Option<&str>) {
    match value.split_once('/') {
        Some((head, tail)) => (head, Some(tail)),
        None => (value, None),
    }
}

fn parse_dual_cidr(raw: &str, index: usize) -> Result<(Option<u8>, Option<u8>), SpfParseError> {
    if raw.is_empty() {
        return Ok((None, None));
    }
    // RFC 7208 section 5.6: dual-cidr-length = [ "/" ip4 ] [ "//" ip6 ], so
    // `a/24`, `a//64` and `a/24//64` are valid while `a/24/64` is not.
    let (ipv4_raw, ipv6_raw) = match raw.find("//") {
        Some(position) => (&raw[..position], Some(&raw[position + 2..])),
        None => (raw, None),
    };
    let ipv4 = if ipv4_raw.is_empty() {
        None
    } else {
        let digits = ipv4_raw
            .strip_prefix('/')
            .ok_or_else(|| SpfParseError::at(index, format!("invalid CIDR suffix `{raw}`")))?;
        Some(parse_cidr(digits, 32, index)?)
    };
    let ipv6 = match ipv6_raw {
        Some(digits) => Some(parse_cidr(digits, 128, index)?),
        None => None,
    };
    Ok((ipv4, ipv6))
}

fn parse_cidr(value: &str, maximum: u8, index: usize) -> Result<u8, SpfParseError> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SpfParseError::at(
            index,
            format!("invalid CIDR length `{value}`"),
        ));
    }
    let parsed: u16 = value
        .parse()
        .map_err(|_| SpfParseError::at(index, format!("invalid CIDR length `{value}`")))?;
    if parsed > u16::from(maximum) {
        return Err(SpfParseError::at(
            index,
            format!("CIDR length {parsed} exceeds /{maximum}"),
        ));
    }
    Ok(parsed as u8)
}

/// A record parse error. The optional index is the zero-based term position
/// after the `v=spf1` version section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpfParseError {
    term: Option<usize>,
    detail: String,
}

impl SpfParseError {
    fn new(detail: impl Into<String>) -> Self {
        Self {
            term: None,
            detail: detail.into(),
        }
    }

    fn at(term: usize, detail: impl Into<String>) -> Self {
        Self {
            term: Some(term),
            detail: detail.into(),
        }
    }

    fn with_term(mut self, term: usize) -> Self {
        if self.term.is_none() {
            self.term = Some(term);
        }
        self
    }

    /// Zero-based index of the offending term, when known.
    pub fn term(&self) -> Option<usize> {
        self.term
    }

    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl fmt::Display for SpfParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.term {
            Some(term) => write!(f, "term {term}: {}", self.detail),
            None => f.write_str(&self.detail),
        }
    }
}

impl std::error::Error for SpfParseError {}

/// Why evaluation ended with `none`, `temperror`, or `permerror`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpfError {
    NoRecord { domain: String },
    MultipleRecords { domain: String },
    InvalidRecord { detail: String },
    InvalidDomain { domain: String, detail: String },
    UnsupportedMechanism { mechanism: String },
    UnsupportedMacro { domain: String },
    TermLookupLimitExceeded { limit: u16 },
    NestingLimitExceeded { limit: u8 },
    VoidLookupLimitExceeded { limit: u8 },
    IncludeTargetNoRecord { domain: String },
    RedirectTargetNoRecord { domain: String },
    DnsTempFail { name: String },
    MxRecordLimitExceeded { limit: usize },
}

impl fmt::Display for SpfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoRecord { domain } => write!(f, "no SPF record at `{domain}`"),
            Self::MultipleRecords { domain } => {
                write!(f, "more than one SPF record at `{domain}`")
            }
            Self::InvalidRecord { detail } => write!(f, "invalid SPF record: {detail}"),
            Self::InvalidDomain { domain, detail } => {
                write!(f, "invalid domain `{domain}`: {detail}")
            }
            Self::UnsupportedMechanism { mechanism } => {
                write!(f, "unsupported SPF mechanism `{mechanism}`")
            }
            Self::UnsupportedMacro { domain } => {
                write!(f, "unsupported macro in domain-spec `{domain}`")
            }
            Self::TermLookupLimitExceeded { limit } => {
                write!(f, "SPF DNS-triggering term limit of {limit} exceeded")
            }
            Self::NestingLimitExceeded { limit } => {
                write!(f, "SPF include/redirect nesting limit of {limit} exceeded")
            }
            Self::VoidLookupLimitExceeded { limit } => {
                write!(f, "SPF void lookup limit of {limit} exceeded")
            }
            Self::IncludeTargetNoRecord { domain } => {
                write!(f, "include target `{domain}` has no SPF record")
            }
            Self::RedirectTargetNoRecord { domain } => {
                write!(f, "redirect target `{domain}` has no SPF record")
            }
            Self::DnsTempFail { name } => {
                write!(f, "temporary DNS failure while resolving `{name}`")
            }
            Self::MxRecordLimitExceeded { limit } => {
                write!(f, "mx mechanism returned more than {limit} exchanges")
            }
        }
    }
}

impl std::error::Error for SpfError {}

/// One evaluated mechanism, in evaluation order.
///
/// Recursive `include` and `redirect` evaluations append their own entries with
/// a larger `depth`, so the vector is a trace of the whole decision, not just
/// the outer record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpfEvidence {
    /// Nesting depth: 0 for the initially checked record.
    pub depth: u8,
    pub mechanism: MechanismKind,
    /// `None` for the `redirect` modifier, which has no qualifier.
    pub qualifier: Option<Qualifier>,
    /// Domain or network the term was evaluated against.
    pub domain: String,
    pub matched: bool,
    /// Short human-readable detail (matched address, lookup count, error).
    pub note: String,
}

/// Full evaluation result: typed outcome plus the evidence trail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpfAnswer {
    pub result: SpfResult,
    /// Diagnostic reason for `none`/`temperror`/`permerror`; `None` for a
    /// clean `pass`, `fail`, `softfail`, or `neutral` match.
    pub error: Option<SpfError>,
    /// `exp=` explanation text, only when the result is `fail` and a usable
    /// explanation was found.
    pub explanation: Option<String>,
    pub evidence: Vec<SpfEvidence>,
    /// DNS-triggering terms consumed by the evaluation.
    pub term_lookups: u16,
    /// Deepest record nesting reached.
    pub max_depth: u8,
}

impl SpfAnswer {
    pub fn is_pass(&self) -> bool {
        self.result == SpfResult::Pass
    }
}

/// Evaluate the SPF policy for `identity_domain` using the default limits.
pub fn evaluate(identity_domain: &str, ip: IpAddr, resolver: &mut dyn DnsResolver) -> SpfAnswer {
    evaluate_with_limits(identity_domain, ip, resolver, Limits::default())
}

/// Evaluate the SPF policy for `identity_domain` with explicit limits.
pub fn evaluate_with_limits(
    identity_domain: &str,
    ip: IpAddr,
    resolver: &mut dyn DnsResolver,
    limits: Limits,
) -> SpfAnswer {
    let mut evaluator = Evaluator::new(resolver, limits);
    let checked = match normalize_domain(identity_domain) {
        Ok(domain) => evaluator.check_domain(&domain, ip, 0),
        Err(detail) => Checked::err(
            SpfResult::None,
            SpfError::InvalidDomain {
                domain: identity_domain.to_string(),
                detail,
            },
        ),
    };
    evaluator.finish(checked)
}

/// Evaluate an already parsed record without fetching the record's own TXT RR.
///
/// Includes and redirects still query DNS through `resolver`. This entry point
/// is useful when the caller cached the record or is testing a policy document
/// directly.
pub fn evaluate_record(
    record: &SpfRecord,
    identity_domain: &str,
    ip: IpAddr,
    resolver: &mut dyn DnsResolver,
    limits: Limits,
) -> SpfAnswer {
    let mut evaluator = Evaluator::new(resolver, limits);
    let checked = match normalize_domain(identity_domain) {
        Ok(domain) => evaluator.run_record(record, &domain, ip, 0),
        Err(detail) => Checked::err(
            SpfResult::None,
            SpfError::InvalidDomain {
                domain: identity_domain.to_string(),
                detail,
            },
        ),
    };
    evaluator.finish(checked)
}

/// Whether a TXT record looks like an SPF record (RFC 7208 section 4.5).
pub fn is_spf_record(text: &str) -> bool {
    let text = text.trim_start_matches(|c: char| c.is_ascii_whitespace());
    match text.get(..6) {
        Some(head) if head.eq_ignore_ascii_case("v=spf1") => {
            text.len() == 6 || text.as_bytes()[6].is_ascii_whitespace()
        }
        _ => false,
    }
}

struct Checked {
    result: SpfResult,
    error: Option<SpfError>,
    explanation: Option<String>,
}

impl Checked {
    fn ok(result: SpfResult) -> Self {
        Self {
            result,
            error: None,
            explanation: None,
        }
    }

    fn err(result: SpfResult, error: SpfError) -> Self {
        Self {
            result,
            error: Some(error),
            explanation: None,
        }
    }
}

struct MatchNote {
    matched: bool,
    note: String,
}

impl MatchNote {
    fn matched(note: impl Into<String>) -> Self {
        Self {
            matched: true,
            note: note.into(),
        }
    }

    fn unmatched(note: impl Into<String>) -> Self {
        Self {
            matched: false,
            note: note.into(),
        }
    }
}

struct Evaluator<'a> {
    resolver: &'a mut dyn DnsResolver,
    limits: Limits,
    term_lookups: u16,
    void_lookups: u8,
    max_depth: u8,
    evidence: Vec<SpfEvidence>,
}

impl<'a> Evaluator<'a> {
    fn new(resolver: &'a mut dyn DnsResolver, limits: Limits) -> Self {
        Self {
            resolver,
            limits,
            term_lookups: 0,
            void_lookups: 0,
            max_depth: 0,
            evidence: Vec::new(),
        }
    }

    fn finish(self, checked: Checked) -> SpfAnswer {
        SpfAnswer {
            result: checked.result,
            error: checked.error,
            explanation: checked.explanation,
            evidence: self.evidence,
            term_lookups: self.term_lookups,
            max_depth: self.max_depth,
        }
    }

    fn consume_term(&mut self) -> bool {
        if self.term_lookups >= self.limits.max_term_lookups {
            return false;
        }
        self.term_lookups += 1;
        true
    }

    /// Count a term's primary lookup as void when it produced no answers.
    fn note_void(&mut self, empty: bool) -> Result<(), SpfError> {
        if !empty {
            return Ok(());
        }
        self.void_lookups = self.void_lookups.saturating_add(1);
        if self.void_lookups > self.limits.max_void_lookups {
            return Err(SpfError::VoidLookupLimitExceeded {
                limit: self.limits.max_void_lookups,
            });
        }
        Ok(())
    }

    /// Fetch and select the record at `domain`, then evaluate it. This is the
    /// recursive `check_host()` step used by the top level, includes, and
    /// redirects. The initial TXT query is not an RFC 7208 term lookup.
    fn check_domain(&mut self, domain: &str, ip: IpAddr, depth: u8) -> Checked {
        self.max_depth = self.max_depth.max(depth);
        let records = match self.resolver.txt(domain) {
            Ok(records) => records,
            Err(DnsError::NxDomain | DnsError::NoData) => {
                return Checked::err(
                    SpfResult::None,
                    SpfError::NoRecord {
                        domain: domain.to_string(),
                    },
                );
            }
            Err(DnsError::TempFail) => {
                return Checked::err(
                    SpfResult::TempError,
                    SpfError::DnsTempFail {
                        name: domain.to_string(),
                    },
                );
            }
        };
        let candidates: Vec<&str> = records
            .iter()
            .map(|record| record.trim())
            .filter(|record| is_spf_record(record))
            .collect();
        match candidates.as_slice() {
            [] => Checked::err(
                SpfResult::None,
                SpfError::NoRecord {
                    domain: domain.to_string(),
                },
            ),
            [record] => match SpfRecord::parse(record) {
                Ok(record) => self.run_record(&record, domain, ip, depth),
                Err(error) => Checked::err(
                    SpfResult::PermError,
                    SpfError::InvalidRecord {
                        detail: format!("{domain}: {error}"),
                    },
                ),
            },
            _ => Checked::err(
                SpfResult::PermError,
                SpfError::MultipleRecords {
                    domain: domain.to_string(),
                },
            ),
        }
    }

    fn run_record(&mut self, record: &SpfRecord, identity: &str, ip: IpAddr, depth: u8) -> Checked {
        self.max_depth = self.max_depth.max(depth);
        for term in record.terms() {
            if term.mechanism.requires_dns() && !self.consume_term() {
                return Checked::err(
                    SpfResult::PermError,
                    SpfError::TermLookupLimitExceeded {
                        limit: self.limits.max_term_lookups,
                    },
                );
            }
            let domain = term.mechanism.evidence_domain(identity);
            // Reserve the entry before recursing so the trace stays in
            // pre-order: the outer term precedes its included record's terms.
            let evidence_index = self.evidence.len();
            self.evidence.push(SpfEvidence {
                depth,
                mechanism: term.mechanism.kind(),
                qualifier: Some(term.qualifier),
                domain,
                matched: false,
                note: String::new(),
            });
            match self.evaluate_mechanism(&term.mechanism, identity, ip, depth) {
                Ok(note) => {
                    let entry = &mut self.evidence[evidence_index];
                    entry.matched = note.matched;
                    entry.note = note.note;
                    if note.matched {
                        let result = term.qualifier.result();
                        let explanation = if result == SpfResult::Fail {
                            self.explanation(record.exp())
                        } else {
                            None
                        };
                        return Checked {
                            result,
                            error: None,
                            explanation,
                        };
                    }
                }
                Err(error) => {
                    let entry = &mut self.evidence[evidence_index];
                    entry.note = error.to_string();
                    return Checked::err(error_result(&error), error);
                }
            }
        }

        let Some(redirect) = record.redirect() else {
            // RFC 7208 section 4.7: an implicit ?all terminates the record.
            return Checked::ok(SpfResult::Neutral);
        };
        if !self.consume_term() {
            return Checked::err(
                SpfResult::PermError,
                SpfError::TermLookupLimitExceeded {
                    limit: self.limits.max_term_lookups,
                },
            );
        }
        let domain = redirect.as_str().to_string();
        let evidence_index = self.evidence.len();
        self.evidence.push(SpfEvidence {
            depth,
            mechanism: MechanismKind::Redirect,
            qualifier: None,
            domain: domain.clone(),
            matched: false,
            note: String::new(),
        });
        if redirect.has_macro() {
            let error = SpfError::UnsupportedMacro {
                domain: domain.clone(),
            };
            self.evidence[evidence_index].note = error.to_string();
            return Checked::err(SpfResult::PermError, error);
        }
        if depth >= self.limits.max_nesting {
            let error = SpfError::NestingLimitExceeded {
                limit: self.limits.max_nesting,
            };
            self.evidence[evidence_index].note = error.to_string();
            return Checked::err(SpfResult::PermError, error);
        }
        let child = self.check_domain(&domain, ip, depth + 1);
        {
            let entry = &mut self.evidence[evidence_index];
            entry.matched = child.result != SpfResult::None;
            entry.note = format!("redirect result {}", child.result);
        }
        match child.result {
            SpfResult::None => Checked::err(
                SpfResult::PermError,
                SpfError::RedirectTargetNoRecord { domain },
            ),
            _ => child,
        }
    }

    fn evaluate_mechanism(
        &mut self,
        mechanism: &Mechanism,
        identity: &str,
        ip: IpAddr,
        depth: u8,
    ) -> Result<MatchNote, SpfError> {
        match mechanism {
            Mechanism::All => Ok(MatchNote::matched("all matches")),
            Mechanism::Ip4 { network, cidr } => Ok(match ip {
                IpAddr::V4(client) => {
                    let matched = ipv4_in_network(client, *network, *cidr);
                    if matched {
                        MatchNote::matched(format!("{client} is in {network}/{cidr}"))
                    } else {
                        MatchNote::unmatched(format!("{client} is not in {network}/{cidr}"))
                    }
                }
                IpAddr::V6(client) => {
                    MatchNote::unmatched(format!("{client} is not an IPv4 address"))
                }
            }),
            Mechanism::Ip6 { network, cidr } => Ok(match ip {
                IpAddr::V6(client) => {
                    let matched = ipv6_in_network(client, *network, *cidr);
                    if matched {
                        MatchNote::matched(format!("{client} is in {network}/{cidr}"))
                    } else {
                        MatchNote::unmatched(format!("{client} is not in {network}/{cidr}"))
                    }
                }
                IpAddr::V4(client) => {
                    MatchNote::unmatched(format!("{client} is not an IPv6 address"))
                }
            }),
            Mechanism::A {
                domain,
                ipv4_cidr,
                ipv6_cidr,
            } => {
                let domain = self.target_domain(domain.as_ref(), identity)?;
                match ip {
                    IpAddr::V4(client) => {
                        let addresses = self.lookup_a4(&domain)?;
                        self.note_void(addresses.is_empty())?;
                        let cidr = ipv4_cidr.unwrap_or(32);
                        if let Some(address) = addresses
                            .iter()
                            .find(|address| ipv4_in_network(**address, client, cidr))
                        {
                            Ok(MatchNote::matched(format!(
                                "{client} matched A {address} for `{domain}`"
                            )))
                        } else {
                            Ok(MatchNote::unmatched(format!(
                                "{} A record(s) for `{domain}` did not match {client}",
                                addresses.len()
                            )))
                        }
                    }
                    IpAddr::V6(client) => {
                        let addresses = self.lookup_a6(&domain)?;
                        self.note_void(addresses.is_empty())?;
                        let cidr = ipv6_cidr.unwrap_or(128);
                        if let Some(address) = addresses
                            .iter()
                            .find(|address| ipv6_in_network(**address, client, cidr))
                        {
                            Ok(MatchNote::matched(format!(
                                "{client} matched AAAA {address} for `{domain}`"
                            )))
                        } else {
                            Ok(MatchNote::unmatched(format!(
                                "{} AAAA record(s) for `{domain}` did not match {client}",
                                addresses.len()
                            )))
                        }
                    }
                }
            }
            Mechanism::Mx {
                domain,
                ipv4_cidr,
                ipv6_cidr,
            } => {
                let domain = self.target_domain(domain.as_ref(), identity)?;
                let exchanges = self.lookup_mx(&domain)?;
                self.note_void(exchanges.is_empty())?;
                if exchanges.is_empty() {
                    return Ok(MatchNote::unmatched(format!(
                        "no MX records for `{domain}`"
                    )));
                }
                if exchanges.len() > MAX_MX_EXCHANGES {
                    return Err(SpfError::MxRecordLimitExceeded {
                        limit: MAX_MX_EXCHANGES,
                    });
                }
                let mut resolved: Vec<&str> = exchanges
                    .iter()
                    .map(|record| record.exchange.as_str())
                    .collect();
                resolved.sort_unstable();
                resolved.dedup();
                for exchange in resolved {
                    let Ok(exchange) = normalize_domain(exchange) else {
                        // RFC 7208 leaves malformed MX targets undefined; skip.
                        continue;
                    };
                    match ip {
                        IpAddr::V4(client) => {
                            let addresses = self.lookup_a4(&exchange)?;
                            let cidr = ipv4_cidr.unwrap_or(32);
                            if let Some(address) = addresses
                                .iter()
                                .find(|address| ipv4_in_network(**address, client, cidr))
                            {
                                return Ok(MatchNote::matched(format!(
                                    "{client} matched MX host `{exchange}` A {address}"
                                )));
                            }
                        }
                        IpAddr::V6(client) => {
                            let addresses = self.lookup_a6(&exchange)?;
                            let cidr = ipv6_cidr.unwrap_or(128);
                            if let Some(address) = addresses
                                .iter()
                                .find(|address| ipv6_in_network(**address, client, cidr))
                            {
                                return Ok(MatchNote::matched(format!(
                                    "{client} matched MX host `{exchange}` AAAA {address}"
                                )));
                            }
                        }
                    }
                }
                Ok(MatchNote::unmatched(format!(
                    "{} MX exchange(s) for `{domain}` did not match",
                    exchanges.len()
                )))
            }
            Mechanism::Exists(spec) => {
                let domain = self.literal_domain(spec)?;
                let addresses = self.lookup_a4(&domain)?;
                self.note_void(addresses.is_empty())?;
                if addresses.is_empty() {
                    Ok(MatchNote::unmatched(format!("no A records for `{domain}`")))
                } else {
                    Ok(MatchNote::matched(format!(
                        "`{domain}` exists ({} A record(s))",
                        addresses.len()
                    )))
                }
            }
            Mechanism::Include(spec) => {
                let domain = self.literal_domain(spec)?;
                if depth >= self.limits.max_nesting {
                    return Err(SpfError::NestingLimitExceeded {
                        limit: self.limits.max_nesting,
                    });
                }
                let child = self.check_domain(&domain, ip, depth + 1);
                match child.result {
                    SpfResult::Pass => Ok(MatchNote::matched(format!(
                        "include `{domain}` returned pass"
                    ))),
                    SpfResult::Fail | SpfResult::SoftFail | SpfResult::Neutral => {
                        Ok(MatchNote::unmatched(format!(
                            "include `{domain}` returned {}",
                            child.result
                        )))
                    }
                    SpfResult::TempError => Err(child
                        .error
                        .unwrap_or(SpfError::DnsTempFail { name: domain })),
                    SpfResult::PermError => {
                        Err(child.error.unwrap_or_else(|| SpfError::InvalidRecord {
                            detail: format!("include `{domain}` returned permerror"),
                        }))
                    }
                    SpfResult::None => Err(SpfError::IncludeTargetNoRecord { domain }),
                }
            }
            Mechanism::Ptr(_) => Err(SpfError::UnsupportedMechanism {
                mechanism: mechanism.to_string(),
            }),
        }
    }

    fn target_domain(&self, spec: Option<&DomainSpec>, identity: &str) -> Result<String, SpfError> {
        match spec {
            None => Ok(identity.to_string()),
            Some(spec) => self.literal_domain(spec),
        }
    }

    fn literal_domain(&self, spec: &DomainSpec) -> Result<String, SpfError> {
        if spec.has_macro() {
            return Err(SpfError::UnsupportedMacro {
                domain: spec.as_str().to_string(),
            });
        }
        Ok(spec.as_str().to_string())
    }

    fn lookup_a4(&mut self, name: &str) -> Result<Vec<Ipv4Addr>, SpfError> {
        match self.resolver.a(name) {
            Ok(addresses) => Ok(addresses),
            Err(DnsError::NxDomain | DnsError::NoData) => Ok(Vec::new()),
            Err(DnsError::TempFail) => Err(SpfError::DnsTempFail {
                name: name.to_string(),
            }),
        }
    }

    fn lookup_a6(&mut self, name: &str) -> Result<Vec<Ipv6Addr>, SpfError> {
        match self.resolver.aaaa(name) {
            Ok(addresses) => Ok(addresses),
            Err(DnsError::NxDomain | DnsError::NoData) => Ok(Vec::new()),
            Err(DnsError::TempFail) => Err(SpfError::DnsTempFail {
                name: name.to_string(),
            }),
        }
    }

    fn lookup_mx(&mut self, name: &str) -> Result<Vec<MxRecord>, SpfError> {
        match self.resolver.mx(name) {
            Ok(records) => Ok(records),
            Err(DnsError::NxDomain | DnsError::NoData) => Ok(Vec::new()),
            Err(DnsError::TempFail) => Err(SpfError::DnsTempFail {
                name: name.to_string(),
            }),
        }
    }

    /// Fetch `exp=` explanation text. Any failure is silently ignored, as the
    /// RFC requires; a macro-bearing explanation cannot be expanded here.
    fn explanation(&mut self, exp: Option<&DomainSpec>) -> Option<String> {
        let exp = exp?;
        if exp.has_macro() {
            return None;
        }
        let records = self.resolver.txt(exp.as_str()).ok()?;
        if records.len() != 1 {
            return None;
        }
        let text = records[0].trim();
        if text.is_empty() || text.contains('%') {
            return None;
        }
        Some(text.to_string())
    }
}

fn error_result(error: &SpfError) -> SpfResult {
    match error {
        SpfError::DnsTempFail { .. } => SpfResult::TempError,
        _ => SpfResult::PermError,
    }
}

fn ipv4_in_network(address: Ipv4Addr, network: Ipv4Addr, prefix: u8) -> bool {
    let mask = match prefix {
        0 => 0,
        32.. => u32::MAX,
        _ => u32::MAX << (32 - u32::from(prefix)),
    };
    (u32::from(address) & mask) == (u32::from(network) & mask)
}

fn ipv6_in_network(address: Ipv6Addr, network: Ipv6Addr, prefix: u8) -> bool {
    let mask = match prefix {
        0 => 0,
        128.. => u128::MAX,
        _ => u128::MAX << (128 - u32::from(prefix)),
    };
    (u128::from(address) & mask) == (u128::from(network) & mask)
}
