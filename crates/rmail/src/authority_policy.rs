//! Submission/MX authority split.
//!
//! One pure decision answers a single question: may this connection accept the
//! recipient? It deliberately does not authenticate, resolve addresses, inspect
//! message content or publish anything.
//!
//! - **Submission** (587/465) is authenticated relay: AUTH is mandatory and TLS
//!   is required while the central policy says so. Recipients may be local or
//!   remote.
//! - **MX** (25) is inbound mail: local recipients are accepted without AUTH;
//!   remote recipients require either a relay ACL match or a completed AUTH,
//!   otherwise the session would be an open relay and is refused.
//!
//! Domain matching is ASCII case-insensitive and one trailing dot is ignored.
//! The set of local domains is supplied by the caller (the recipient/database
//! authority); this module never invents one.

use std::net::IpAddr;

use rmail_config::RelayAcl;

/// Upper bound for the caller-supplied local-domain list.
pub const MAX_LOCAL_DOMAINS: usize = 4096;
/// Longest accepted recipient domain, matching the DNS name budget.
pub const MAX_DOMAIN_BYTES: usize = 253;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionAuthority {
    /// Inbound MX listener (port 25).
    Mx,
    /// Authenticated submission listener (587/465).
    Submission,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthorityRequest<'a> {
    pub authority: SessionAuthority,
    pub peer: IpAddr,
    pub authenticated: bool,
    pub tls: bool,
    pub recipient_domain: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorityDecision {
    Accept,
    /// Submission without a completed AUTH.
    AuthenticationRequired,
    /// Submission outside TLS while the central policy requires TLS.
    TlsRequired,
    /// MX recipient is remote and the client is neither ACL-trusted nor authenticated.
    RelayDenied,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorityError {
    InvalidRecipientDomain,
    TooManyLocalDomains,
}

impl std::fmt::Display for AuthorityError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidRecipientDomain => "invalid recipient domain",
            Self::TooManyLocalDomains => "local domain list exceeds its bound",
        })
    }
}

impl std::error::Error for AuthorityError {}

/// Decide whether this connection may accept the recipient.
pub fn evaluate(
    request: AuthorityRequest<'_>,
    local_domains: &[String],
    relay_acl: &RelayAcl,
    auth_require_tls: bool,
) -> Result<AuthorityDecision, AuthorityError> {
    if local_domains.len() > MAX_LOCAL_DOMAINS {
        return Err(AuthorityError::TooManyLocalDomains);
    }
    if !valid_domain(request.recipient_domain) {
        return Err(AuthorityError::InvalidRecipientDomain);
    }
    Ok(match request.authority {
        SessionAuthority::Submission => {
            if !request.authenticated {
                AuthorityDecision::AuthenticationRequired
            } else if auth_require_tls && !request.tls {
                AuthorityDecision::TlsRequired
            } else {
                AuthorityDecision::Accept
            }
        }
        SessionAuthority::Mx => {
            if is_local(request.recipient_domain, local_domains)
                || may_relay(relay_acl, request.peer, request.authenticated)
            {
                AuthorityDecision::Accept
            } else {
                AuthorityDecision::RelayDenied
            }
        }
    })
}

/// Relay is allowed for authenticated clients and for peers inside the ACL.
pub fn may_relay(relay_acl: &RelayAcl, peer: IpAddr, authenticated: bool) -> bool {
    authenticated || relay_acl.contains(peer)
}

/// ASCII case-insensitive comparison against a local-domain set. One trailing
/// dot and surrounding ASCII whitespace are ignored.
pub fn is_local(domain: &str, local_domains: &[String]) -> bool {
    let Some(domain) = normalize(domain) else {
        return false;
    };
    local_domains
        .iter()
        .take(MAX_LOCAL_DOMAINS)
        .any(|candidate| {
            normalize(candidate).is_some_and(|candidate| candidate.eq_ignore_ascii_case(&domain))
        })
}

fn normalize(value: &str) -> Option<String> {
    let value = value.trim().trim_end_matches('.');
    if value.is_empty() || value.len() > MAX_DOMAIN_BYTES {
        return None;
    }
    Some(value.to_ascii_lowercase())
}

/// A domain is dot-separated labels of ASCII letters, digits, hyphen and
/// underscore (`_` is harmless for internal names such as `_dmarc`). Empty
/// labels, leading/trailing hyphens and control/space characters are rejected.
pub fn valid_domain(value: &str) -> bool {
    let Some(value) = normalize(value) else {
        return false;
    };
    value.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn request(
        authority: SessionAuthority,
        domain: &str,
        authenticated: bool,
        tls: bool,
    ) -> AuthorityRequest<'_> {
        AuthorityRequest {
            authority,
            peer: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20)),
            authenticated,
            tls,
            recipient_domain: domain,
        }
    }

    fn acl() -> RelayAcl {
        RelayAcl::parse("192.0.2.0/24, 2001:db8::/32").unwrap()
    }

    fn local() -> Vec<String> {
        vec!["example.test".into(), "Example.ORG.".into()]
    }

    #[test]
    fn submission_requires_authentication_and_tls() {
        let acl = acl();
        let domains = local();
        for domain in ["example.test", "remote.test"] {
            assert_eq!(
                evaluate(
                    request(SessionAuthority::Submission, domain, false, true),
                    &domains,
                    &acl,
                    true
                )
                .unwrap(),
                AuthorityDecision::AuthenticationRequired
            );
            assert_eq!(
                evaluate(
                    request(SessionAuthority::Submission, domain, true, false),
                    &domains,
                    &acl,
                    true
                )
                .unwrap(),
                AuthorityDecision::TlsRequired
            );
            assert_eq!(
                evaluate(
                    request(SessionAuthority::Submission, domain, true, true),
                    &domains,
                    &acl,
                    true
                )
                .unwrap(),
                AuthorityDecision::Accept
            );
        }
    }

    #[test]
    fn submission_lab_opt_out_allows_cleartext_authenticated_relay() {
        assert_eq!(
            evaluate(
                request(SessionAuthority::Submission, "remote.test", true, false),
                &local(),
                &acl(),
                false
            )
            .unwrap(),
            AuthorityDecision::Accept
        );
    }

    #[test]
    fn mx_accepts_local_without_authentication_or_acl() {
        assert_eq!(
            evaluate(
                request(SessionAuthority::Mx, "EXAMPLE.test.", false, false),
                &local(),
                &acl(),
                true
            )
            .unwrap(),
            AuthorityDecision::Accept
        );
        assert_eq!(
            evaluate(
                request(SessionAuthority::Mx, "example.org", false, false),
                &local(),
                &acl(),
                true
            )
            .unwrap(),
            AuthorityDecision::Accept
        );
        assert_eq!(
            evaluate(
                request(SessionAuthority::Mx, "spoof.example.test", false, false),
                &local(),
                &acl(),
                true
            )
            .unwrap(),
            AuthorityDecision::RelayDenied
        );
    }

    #[test]
    fn mx_denies_open_relay_but_honours_acl_and_auth() {
        assert_eq!(
            evaluate(
                request(SessionAuthority::Mx, "remote.test", false, false),
                &local(),
                &acl(),
                true
            )
            .unwrap(),
            AuthorityDecision::RelayDenied
        );

        let mut acl_peer = request(SessionAuthority::Mx, "remote.test", false, false);
        acl_peer.peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 40));
        assert_eq!(
            evaluate(acl_peer, &local(), &acl(), true).unwrap(),
            AuthorityDecision::Accept
        );

        let mut v6_peer = request(SessionAuthority::Mx, "remote.test", false, false);
        v6_peer.peer = IpAddr::V6("2001:db8::5".parse::<Ipv6Addr>().unwrap());
        assert_eq!(
            evaluate(v6_peer, &local(), &acl(), true).unwrap(),
            AuthorityDecision::Accept
        );

        let mut authenticated = request(SessionAuthority::Mx, "remote.test", true, false);
        authenticated.peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        assert_eq!(
            evaluate(authenticated, &local(), &acl(), true).unwrap(),
            AuthorityDecision::Accept
        );
    }

    #[test]
    fn invalid_domains_are_rejected_before_any_decision() {
        let acl = acl();
        let domains = local();
        for domain in [
            "",
            "  ",
            ".",
            "bad domain",
            "a..b",
            "-bad.test",
            "bad-.test",
            "bad\ntest",
        ] {
            assert_eq!(
                evaluate(
                    request(SessionAuthority::Mx, domain, false, false),
                    &domains,
                    &acl,
                    true
                ),
                Err(AuthorityError::InvalidRecipientDomain),
                "{domain:?}"
            );
        }
        assert!(valid_domain("_dmarc.example.test"));
        assert!(valid_domain(&format!("{}.test", "a".repeat(63))));
        assert!(!valid_domain(&format!("{}.test", "a".repeat(64))));
        assert!(!valid_domain(&format!("{}.test", "a".repeat(250))));
    }

    #[test]
    fn local_domain_list_is_bounded() {
        let domains: Vec<String> = (0..=MAX_LOCAL_DOMAINS)
            .map(|index| format!("d{index}.test"))
            .collect();
        assert_eq!(
            evaluate(
                request(SessionAuthority::Mx, "example.test", false, false),
                &domains,
                &acl(),
                true
            ),
            Err(AuthorityError::TooManyLocalDomains)
        );
    }

    #[test]
    fn may_relay_is_the_union_of_authentication_and_acl() {
        let acl = acl();
        assert!(may_relay(
            &acl,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            false
        ));
        assert!(!may_relay(
            &acl,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            false
        ));
        assert!(may_relay(
            &acl,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            true
        ));
        assert!(may_relay(
            &acl,
            IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()),
            false
        ));
        assert!(!may_relay(
            &acl,
            IpAddr::V6("2001:db9::1".parse::<Ipv6Addr>().unwrap()),
            false
        ));
    }
}
