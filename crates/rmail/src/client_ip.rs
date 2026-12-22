//! Bounded trusted-proxy client-IP resolution.
//!
//! HTTP handlers that sit behind an operator-controlled reverse proxy need the
//! original client address for rate limits, audit logs and diagnostics. Trusting
//! `X-Forwarded-For` unconditionally lets any client spoof its address, so this
//! module resolves the header only when the direct peer is inside the configured
//! proxy set and walks the chain right-to-left until the first untrusted hop.
//!
//! It parses a bounded header only; it does not read a request, open a socket or
//! apply rate limits. Invalid headers fail closed with an error instead of
//! returning an unvalidated address.
//!
//! Semantics:
//! - peer outside `trusted`: the header is ignored entirely and the peer is the
//!   client (a spoofed header can never change the result);
//! - peer inside `trusted`: parse `X-Forwarded-For`, append the peer, then walk
//!   from the right while the current hop is trusted; the first untrusted hop is
//!   the client. If every hop is trusted, the leftmost entry wins;
//! - `from_forwarded_header` reports whether the returned address came from the
//!   header rather than the socket.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use rmail_config::RelayAcl;

/// Maximum accepted `X-Forwarded-For` entries (comma-separated hops).
pub const MAX_FORWARDED_ENTRIES: usize = 64;
/// Maximum accepted length of one hop token.
pub const MAX_HOP_BYTES: usize = 64;

#[derive(Clone, Debug)]
pub struct ClientIpPolicy {
    pub trusted: RelayAcl,
    pub max_hops: usize,
}

impl ClientIpPolicy {
    pub fn new(trusted: RelayAcl, max_hops: usize) -> Result<Self, ClientIpError> {
        if !(1..=MAX_FORWARDED_ENTRIES).contains(&max_hops) {
            return Err(ClientIpError::InvalidPolicy);
        }
        Ok(Self { trusted, max_hops })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientIp {
    pub address: IpAddr,
    pub from_forwarded_header: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientIpError {
    InvalidPolicy,
    InvalidHeader,
}

impl fmt::Display for ClientIpError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidPolicy => "invalid trusted-proxy policy",
            Self::InvalidHeader => "invalid X-Forwarded-For header",
        })
    }
}

impl std::error::Error for ClientIpError {}

/// Resolve the client address for one request.
pub fn resolve(
    peer: IpAddr,
    forwarded_for: Option<&str>,
    policy: &ClientIpPolicy,
) -> Result<ClientIp, ClientIpError> {
    if !policy.trusted.contains(peer) {
        if forwarded_for.is_some_and(|value| !value.trim().is_empty()) && is_private(peer) {
            warn_untrusted_proxy(peer);
        }
        return Ok(ClientIp {
            address: peer,
            from_forwarded_header: false,
        });
    }
    let Some(header) = forwarded_for
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return Ok(ClientIp {
            address: peer,
            from_forwarded_header: false,
        });
    };
    let mut count = 0usize;
    let mut untrusted: Option<(IpAddr, bool)> = None;
    for token in header.rsplit(',') {
        count += 1;
        if count > policy.max_hops {
            return Err(ClientIpError::InvalidHeader);
        }
        let token = token.trim();
        if token.is_empty() || token.len() > MAX_HOP_BYTES {
            return Err(ClientIpError::InvalidHeader);
        }
        if token.eq_ignore_ascii_case("unknown") {
            if untrusted.is_some() {
                continue;
            }
            return Err(ClientIpError::InvalidHeader);
        }
        let ip = parse_hop(token)?;
        if untrusted.is_none() && !policy.trusted.contains(ip) {
            untrusted = Some((ip, true));
        }
    }
    if let Some((address, from_forwarded_header)) = untrusted {
        return Ok(ClientIp {
            address,
            from_forwarded_header,
        });
    }
    // Every forwarded hop was trusted: use the leftmost valid hop if any.
    let leftmost = header
        .split(',')
        .map(str::trim)
        .find(|t| !t.eq_ignore_ascii_case("unknown"))
        .ok_or(ClientIpError::InvalidHeader)?;
    Ok(ClientIp {
        address: parse_hop(leftmost)?,
        from_forwarded_header: true,
    })
}

/// A private peer sending `X-Forwarded-For` is most likely a reverse proxy
/// missing from `HTTP_TRUSTED_PROXIES`: every client then shares its IP (and
/// its login throttle). Said once per process.
fn warn_untrusted_proxy(peer: IpAddr) {
    static WARNED: std::sync::Once = std::sync::Once::new();
    WARNED.call_once(|| {
        eprintln!(
            "rmail: WARNING: {peer} sent X-Forwarded-For but is not in HTTP_TRUSTED_PROXIES; \
             all clients behind it share one IP for rate limits, login throttling and logs"
        );
    });
}

fn is_private(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.is_private() || v4.is_link_local(),
            // fc00::/7 unique local, fe80::/10 link local.
            None => (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80,
        },
    }
}

fn parse_hop(token: &str) -> Result<IpAddr, ClientIpError> {
    if token.eq_ignore_ascii_case("unknown") || token.starts_with('_') {
        return Err(ClientIpError::InvalidHeader);
    }
    // `1.2.3.4:5678`
    if let Ok(socket) = token.parse::<SocketAddr>() {
        return Ok(socket.ip());
    }
    if let Ok(address) = token.parse::<IpAddr>() {
        return Ok(address);
    }
    // `[2001:db8::1]:5678`
    if let Some(rest) = token.strip_prefix('[')
        && let Some((address, suffix)) = rest.split_once(']')
        && let Ok(address) = address.parse::<IpAddr>()
        && (suffix.is_empty()
            || (suffix.starts_with(':')
                && suffix.len() > 1
                && suffix[1..].bytes().all(|byte| byte.is_ascii_digit())))
    {
        return Ok(address);
    }
    Err(ClientIpError::InvalidHeader)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    fn policy() -> ClientIpPolicy {
        ClientIpPolicy::new(RelayAcl::parse("10.0.0.0/8, 192.0.2.0/24").unwrap(), 16).unwrap()
    }

    #[test]
    fn private_peers_are_the_ones_that_look_like_proxies() {
        for private in [
            "172.18.0.2",
            "10.1.2.3",
            "192.168.1.1",
            "fd00::1",
            "fe80::1",
            "::ffff:172.17.0.1",
        ] {
            assert!(is_private(ip(private)), "{private}");
        }
        for public in ["203.0.113.9", "2001:db8::1", "127.0.0.1"] {
            assert!(!is_private(ip(public)), "{public}");
        }
    }

    #[test]
    fn untrusted_peers_ignore_the_header_entirely() {
        let resolved =
            resolve(ip("203.0.113.7"), Some("10.0.0.1, 198.51.100.4"), &policy()).unwrap();
        assert_eq!(
            resolved,
            ClientIp {
                address: ip("203.0.113.7"),
                from_forwarded_header: false,
            }
        );
        assert_eq!(
            resolve(ip("203.0.113.7"), Some("not-an-ip"), &policy()).unwrap(),
            ClientIp {
                address: ip("203.0.113.7"),
                from_forwarded_header: false,
            }
        );
    }

    #[test]
    fn trusted_peers_resolve_the_rightmost_untrusted_hop() {
        let resolved = resolve(ip("10.0.0.2"), Some("203.0.113.9, 10.0.0.5"), &policy()).unwrap();
        assert_eq!(
            resolved,
            ClientIp {
                address: ip("203.0.113.9"),
                from_forwarded_header: true,
            }
        );
        let single = resolve(ip("192.0.2.10"), Some("198.51.100.20"), &policy()).unwrap();
        assert_eq!(single.address, ip("198.51.100.20"));
        assert!(single.from_forwarded_header);
    }

    #[test]
    fn all_trusted_hops_fall_back_to_the_leftmost_entry() {
        let resolved = resolve(
            ip("10.0.0.2"),
            Some("10.0.0.9, 192.0.2.4, 10.0.0.7"),
            &policy(),
        )
        .unwrap();
        assert_eq!(resolved.address, ip("10.0.0.9"));
        assert!(resolved.from_forwarded_header);
        // No header at all: the socket peer is the client.
        assert_eq!(
            resolve(ip("10.0.0.2"), None, &policy()).unwrap(),
            ClientIp {
                address: ip("10.0.0.2"),
                from_forwarded_header: false,
            }
        );
        assert_eq!(
            resolve(ip("10.0.0.2"), Some("   "), &policy()).unwrap(),
            ClientIp {
                address: ip("10.0.0.2"),
                from_forwarded_header: false,
            }
        );
    }

    #[test]
    fn ports_brackets_and_ipv6_are_accepted() {
        let policy = policy();
        for (header, expected) in [
            ("198.51.100.4:1234", "198.51.100.4"),
            ("[2001:db8::1]:443", "2001:db8::1"),
            ("[2001:db8::2]", "2001:db8::2"),
            ("2001:db8::3", "2001:db8::3"),
        ] {
            assert_eq!(
                resolve(ip("10.0.0.2"), Some(header), &policy)
                    .unwrap()
                    .address,
                ip(expected),
                "{header}"
            );
        }
    }

    #[test]
    fn malformed_or_unbounded_headers_fail_closed() {
        let policy = policy();
        for header in [
            "unknown",
            "_hidden",
            "not-an-ip",
            "198.51.100.4,",
            ",198.51.100.4",
            "2001:db8::1:notaport",
            "[2001:db8::1]junk",
            "[2001:db8::1]:",
        ] {
            assert_eq!(
                resolve(ip("10.0.0.2"), Some(header), &policy),
                Err(ClientIpError::InvalidHeader),
                "{header:?}"
            );
        }
        let long = "1".repeat(MAX_HOP_BYTES + 1);
        assert_eq!(
            resolve(ip("10.0.0.2"), Some(&long), &policy),
            Err(ClientIpError::InvalidHeader)
        );
        let many = vec!["198.51.100.4"; 17].join(",");
        assert_eq!(
            resolve(ip("10.0.0.2"), Some(&many), &policy),
            Err(ClientIpError::InvalidHeader)
        );
    }

    #[test]
    fn policy_bounds_are_validated() {
        let trusted = RelayAcl::parse("10.0.0.0/8").unwrap();
        for hops in [0, MAX_FORWARDED_ENTRIES + 1] {
            assert_eq!(
                ClientIpPolicy::new(trusted.clone(), hops).err(),
                Some(ClientIpError::InvalidPolicy)
            );
        }
        assert!(ClientIpPolicy::new(trusted, 1).is_ok());
    }
}
