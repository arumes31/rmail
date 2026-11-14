//! Pure SMTP connection checks: early talker, HELO validation and FCrDNS.
//!
//! These are policy decisions with no I/O of their own. DNS is supplied through
//! [`DnsResolver`], so tests and future listeners can use a deterministic
//! resolver without touching the network. No check mutates a message or picks
//! an SMTP reply.

use std::net::IpAddr;
use std::time::Duration;

/// Longest accepted HELO argument, matching the SMTP command budget.
pub const MAX_HELO_BYTES: usize = 255;
/// Longest accepted DNS name in PTR/forward steps.
pub const MAX_DNS_NAME_BYTES: usize = 253;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeloVerdict {
    /// A syntactically valid hostname, or an address literal equal to the peer.
    Ok,
    /// Empty or whitespace-only HELO argument.
    Missing,
    /// Not a hostname and not a valid address literal.
    NotHostname,
    /// A valid address literal that does not match the connected peer.
    AddressLiteralMismatch,
}

/// Validate a HELO/EHLO argument. A single-label hostname is accepted (common
/// for internal relays); strict dotted FQDN policy is the caller's choice.
pub fn assess_helo(raw: &str, peer: IpAddr) -> HeloVerdict {
    let value = raw.trim();
    if value.is_empty() {
        return HeloVerdict::Missing;
    }
    if value.len() > MAX_HELO_BYTES || value.bytes().any(|byte| byte.is_ascii_control()) {
        return HeloVerdict::NotHostname;
    }
    if let Some(literal) = value.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
        let parsed = if let Some(v6) = literal.strip_prefix("IPv6:") {
            v6.parse::<IpAddr>().ok()
        } else {
            literal.parse::<IpAddr>().ok()
        };
        return match parsed {
            Some(address) if address == peer => HeloVerdict::Ok,
            Some(_) => HeloVerdict::AddressLiteralMismatch,
            None => HeloVerdict::NotHostname,
        };
    }
    if valid_hostname(value) {
        HeloVerdict::Ok
    } else {
        HeloVerdict::NotHostname
    }
}

/// RFC 1035-style hostname: dot-separated labels of 1..=63 alphanumeric or
/// hyphen characters, no leading/trailing hyphen, optional single trailing dot.
pub fn valid_hostname(value: &str) -> bool {
    let value = value.strip_suffix('.').unwrap_or(value);
    if value.is_empty() || value.len() > MAX_DNS_NAME_BYTES || value.starts_with('.') {
        return false;
    }
    value.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EarlyTalkerPolicy {
    /// Bytes a client may send before the server banner; 0 rejects any.
    pub grace_bytes: usize,
    /// Time a client may talk before the banner; zero disables the timing rule.
    pub grace: Duration,
}

impl Default for EarlyTalkerPolicy {
    fn default() -> Self {
        Self {
            grace_bytes: 0,
            grace: Duration::ZERO,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EarlyTalkerVerdict {
    Clean,
    BytesBeforeBanner,
    BeforeGrace,
}

/// Evaluate bytes (and optionally elapsed time) observed before the banner.
pub fn assess_early_talker(
    policy: EarlyTalkerPolicy,
    bytes_before_banner: usize,
    elapsed_before_banner: Duration,
) -> EarlyTalkerVerdict {
    if bytes_before_banner > policy.grace_bytes {
        return EarlyTalkerVerdict::BytesBeforeBanner;
    }
    if !policy.grace.is_zero() && elapsed_before_banner < policy.grace {
        return EarlyTalkerVerdict::BeforeGrace;
    }
    EarlyTalkerVerdict::Clean
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolveFailure {
    /// The name does not exist (NXDOMAIN/NODATA).
    NotFound,
    /// Temporary failure, timeout or malformed answer.
    Failed,
}

/// Minimal resolver seam used by FCrDNS. Implementations may be synchronous;
/// callers should run them on a blocking worker.
pub trait DnsResolver {
    fn reverse(&mut self, address: IpAddr) -> Result<Vec<String>, ResolveFailure>;
    fn forward(&mut self, name: &str) -> Result<Vec<IpAddr>, ResolveFailure>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FcrdnsLimits {
    pub max_ptr_names: usize,
    pub max_forward_addresses: usize,
}

impl Default for FcrdnsLimits {
    fn default() -> Self {
        Self {
            max_ptr_names: 8,
            max_forward_addresses: 16,
        }
    }
}

impl FcrdnsLimits {
    pub fn validate(self) -> Result<(), FcrdnsError> {
        if !(1..=32).contains(&self.max_ptr_names)
            || !(1..=64).contains(&self.max_forward_addresses)
        {
            return Err(FcrdnsError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FcrdnsVerdict {
    /// A PTR name forwards back to the peer address.
    Confirmed(String),
    /// No usable PTR name was returned.
    NoPtr,
    /// PTR names existed but none forwarded to the peer.
    ForwardMismatch,
    /// Every usable lookup failed.
    Error,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FcrdnsError {
    InvalidLimits,
}

impl std::fmt::Display for FcrdnsError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("invalid FCrDNS limits")
    }
}

impl std::error::Error for FcrdnsError {}

/// Forward-confirmed reverse DNS. Invalid PTR names are skipped; a confirmed
/// name is returned lowercased. Bounded by `limits`.
pub fn check_fcrdns<R: DnsResolver>(
    address: IpAddr,
    resolver: &mut R,
    limits: FcrdnsLimits,
) -> Result<FcrdnsVerdict, FcrdnsError> {
    limits.validate()?;
    let names = match resolver.reverse(address) {
        Ok(names) => names,
        Err(ResolveFailure::NotFound) => return Ok(FcrdnsVerdict::NoPtr),
        Err(ResolveFailure::Failed) => return Ok(FcrdnsVerdict::Error),
    };
    let mut usable = 0usize;
    let mut looked_up = 0usize;
    let mut failed = 0usize;
    for name in names.into_iter().take(limits.max_ptr_names) {
        if !valid_hostname(&name) {
            continue;
        }
        usable = usable.saturating_add(1);
        match resolver.forward(&name) {
            Ok(addresses) => {
                looked_up = looked_up.saturating_add(1);
                if addresses
                    .into_iter()
                    .take(limits.max_forward_addresses)
                    .any(|candidate| candidate == address)
                {
                    return Ok(FcrdnsVerdict::Confirmed(name.to_ascii_lowercase()));
                }
            }
            Err(_) => failed = failed.saturating_add(1),
        }
    }
    if usable == 0 {
        return Ok(FcrdnsVerdict::NoPtr);
    }
    if looked_up == 0 && failed > 0 {
        return Ok(FcrdnsVerdict::Error);
    }
    Ok(FcrdnsVerdict::ForwardMismatch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn helo_accepts_hostnames_and_matching_literals() {
        let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        for value in [
            "mail.example.test",
            "mail.example.test.",
            "localhost",
            "mx-1",
            "[192.0.2.1]",
        ] {
            assert_eq!(assess_helo(value, peer), HeloVerdict::Ok, "{value}");
        }
        let peer6 = IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(assess_helo("[IPv6:2001:db8::1]", peer6), HeloVerdict::Ok);
        assert_eq!(
            assess_helo("[192.0.2.1]", peer6),
            HeloVerdict::AddressLiteralMismatch
        );
    }

    #[test]
    fn helo_rejects_missing_and_malformed_values() {
        let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        for value in [
            "",
            "   ",
            "bad_name",
            "-bad.example",
            "bad-.example",
            "a..b",
        ] {
            let verdict = assess_helo(value, peer);
            assert!(
                matches!(verdict, HeloVerdict::Missing | HeloVerdict::NotHostname),
                "{value}: {verdict:?}"
            );
        }
        assert_eq!(assess_helo("[999.0.0.1]", peer), HeloVerdict::NotHostname);
        assert_eq!(assess_helo(&"a".repeat(64), peer), HeloVerdict::NotHostname);
    }

    #[test]
    fn early_talker_thresholds_are_explicit() {
        let strict = EarlyTalkerPolicy::default();
        assert_eq!(
            assess_early_talker(strict, 0, Duration::ZERO),
            EarlyTalkerVerdict::Clean
        );
        assert_eq!(
            assess_early_talker(strict, 1, Duration::from_millis(1)),
            EarlyTalkerVerdict::BytesBeforeBanner
        );
        let timed = EarlyTalkerPolicy {
            grace_bytes: 4,
            grace: Duration::from_millis(200),
        };
        assert_eq!(
            assess_early_talker(timed, 4, Duration::from_millis(100)),
            EarlyTalkerVerdict::BeforeGrace
        );
        assert_eq!(
            assess_early_talker(timed, 4, Duration::from_millis(200)),
            EarlyTalkerVerdict::Clean
        );
        assert_eq!(
            assess_early_talker(timed, 5, Duration::from_millis(200)),
            EarlyTalkerVerdict::BytesBeforeBanner
        );
    }

    struct FakeResolver {
        reverse: Vec<String>,
        forward: Vec<(String, Result<Vec<IpAddr>, ResolveFailure>)>,
    }

    impl DnsResolver for FakeResolver {
        fn reverse(&mut self, _address: IpAddr) -> Result<Vec<String>, ResolveFailure> {
            Ok(self.reverse.clone())
        }

        fn forward(&mut self, name: &str) -> Result<Vec<IpAddr>, ResolveFailure> {
            self.forward
                .iter()
                .find(|(candidate, _)| candidate == name)
                .map(|(_, result)| result.clone())
                .unwrap_or(Err(ResolveFailure::NotFound))
        }
    }

    #[test]
    fn fcrdns_confirms_a_matching_forward_record() {
        let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let mut resolver = FakeResolver {
            reverse: vec!["mail.example.test".into()],
            forward: vec![(
                "mail.example.test".into(),
                Ok(vec![peer, "192.0.2.11".parse().unwrap()]),
            )],
        };
        assert_eq!(
            check_fcrdns(peer, &mut resolver, FcrdnsLimits::default()).unwrap(),
            FcrdnsVerdict::Confirmed("mail.example.test".into())
        );
    }

    #[test]
    fn fcrdns_distinguishes_missing_mismatch_and_error() {
        let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let mut empty = FakeResolver {
            reverse: vec![],
            forward: vec![],
        };
        assert_eq!(
            check_fcrdns(peer, &mut empty, FcrdnsLimits::default()).unwrap(),
            FcrdnsVerdict::NoPtr
        );

        let mut mismatch = FakeResolver {
            reverse: vec!["other.example.test".into()],
            forward: vec![(
                "other.example.test".into(),
                Ok(vec!["192.0.2.99".parse().unwrap()]),
            )],
        };
        assert_eq!(
            check_fcrdns(peer, &mut mismatch, FcrdnsLimits::default()).unwrap(),
            FcrdnsVerdict::ForwardMismatch
        );

        let mut failed = FakeResolver {
            reverse: vec!["mail.example.test".into()],
            forward: vec![("mail.example.test".into(), Err(ResolveFailure::Failed))],
        };
        assert_eq!(
            check_fcrdns(peer, &mut failed, FcrdnsLimits::default()).unwrap(),
            FcrdnsVerdict::Error
        );
    }

    #[test]
    fn fcrdns_skips_invalid_names_and_bounds_work() {
        let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let mut resolver = FakeResolver {
            reverse: vec![
                "bad_name".into(),
                "mail.example.test".into(),
                "extra.example.test".into(),
            ],
            forward: vec![("mail.example.test".into(), Ok(vec![peer]))],
        };
        assert_eq!(
            check_fcrdns(
                peer,
                &mut resolver,
                FcrdnsLimits {
                    max_ptr_names: 2,
                    max_forward_addresses: 1,
                }
            )
            .unwrap(),
            FcrdnsVerdict::Confirmed("mail.example.test".into())
        );
        assert!(
            FcrdnsLimits {
                max_ptr_names: 0,
                ..FcrdnsLimits::default()
            }
            .validate()
            .is_err()
        );
    }
}
