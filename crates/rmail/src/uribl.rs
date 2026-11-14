//! Bounded URIBL (domain DNSBL) checks.
//!
//! Pure policy over the injected [`DnsResolver`](crate::smtp_checks::DnsResolver):
//! each domain is looked up as `<domain>.<zone>` and loopback A answers are
//! interpreted strictly. No network I/O happens here; callers supply a resolver
//! on a blocking worker. No vendor zone is configured.

use std::net::IpAddr;

use crate::smtp_checks::{DnsResolver, ResolveFailure, valid_hostname};

pub const MAX_DOMAINS: usize = 64;
pub const MAX_ZONES: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UriblLimits {
    pub max_domains: usize,
    pub max_zones: usize,
}

impl Default for UriblLimits {
    fn default() -> Self {
        Self {
            max_domains: 32,
            max_zones: 16,
        }
    }
}

impl UriblLimits {
    pub fn validate(self) -> Result<(), UriblError> {
        if !(1..=MAX_DOMAINS).contains(&self.max_domains)
            || !(1..=MAX_ZONES).contains(&self.max_zones)
        {
            return Err(UriblError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UriblVerdict {
    Clean,
    /// At least one zone listed the domain.
    Listed {
        zones: Vec<String>,
    },
    /// A zone lookup failed (temporary failure or an error-range answer).
    Error,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UriblDomain {
    pub domain: String,
    pub verdict: UriblVerdict,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UriblReport {
    pub domains: Vec<UriblDomain>,
    /// The input or zone list exceeded the configured bound.
    pub truncated: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UriblError {
    InvalidLimits,
    NoZones,
    InvalidZone,
}

impl std::fmt::Display for UriblError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid URIBL limits",
            Self::NoZones => "no URIBL zones configured",
            Self::InvalidZone => "invalid URIBL zone",
        })
    }
}

impl std::error::Error for UriblError {}

/// Check domains against operator-supplied URIBL zones. Invalid input domains
/// are skipped; invalid zones are a hard configuration error.
pub fn check_uribl<R: DnsResolver>(
    domains: &[String],
    zones: &[String],
    resolver: &mut R,
    limits: UriblLimits,
) -> Result<UriblReport, UriblError> {
    limits.validate()?;
    if zones.is_empty() {
        return Err(UriblError::NoZones);
    }
    let mut normalized_zones: Vec<String> = Vec::new();
    for zone in zones.iter().take(limits.max_zones) {
        let zone = zone.trim().trim_end_matches('.').to_ascii_lowercase();
        if !valid_hostname(&zone) {
            return Err(UriblError::InvalidZone);
        }
        if !normalized_zones.iter().any(|known| known == &zone) {
            normalized_zones.push(zone);
        }
    }
    if normalized_zones.is_empty() {
        return Err(UriblError::NoZones);
    }
    let mut report = UriblReport {
        domains: Vec::new(),
        truncated: domains.len() > limits.max_domains || zones.len() > limits.max_zones,
    };
    let mut seen: Vec<String> = Vec::new();
    for domain in domains {
        if report.domains.len() >= limits.max_domains {
            report.truncated = true;
            break;
        }
        let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if !valid_hostname(&domain) || seen.iter().any(|known| known == &domain) {
            continue;
        }
        seen.push(domain.clone());
        let verdict = check_domain(&domain, &normalized_zones, resolver);
        report.domains.push(UriblDomain { domain, verdict });
    }
    Ok(report)
}

fn check_domain<R: DnsResolver>(domain: &str, zones: &[String], resolver: &mut R) -> UriblVerdict {
    let mut listed = Vec::new();
    let mut error = false;
    for zone in zones {
        let query = format!("{domain}.{zone}");
        if query.len() > 253 {
            error = true;
            continue;
        }
        match resolver.forward(&query) {
            Ok(addresses) => match evaluate_answers(&addresses) {
                Answer::Listed => listed.push(zone.clone()),
                Answer::Error => error = true,
                Answer::NotListed => {}
            },
            Err(ResolveFailure::NotFound) => {}
            Err(ResolveFailure::Failed) => error = true,
        }
    }
    if !listed.is_empty() {
        UriblVerdict::Listed { zones: listed }
    } else if error {
        UriblVerdict::Error
    } else {
        UriblVerdict::Clean
    }
}

enum Answer {
    Listed,
    NotListed,
    Error,
}

/// Empty answers mean not listed. Any 127.0.0.0/8 answer lists the domain,
/// except the conventional 127.255.255.0/24 error range and 127.0.0.1, which
/// URIBL/SURBL return for refused (e.g. public-resolver) queries. Non-loopback
/// answers are rejected as untrusted rather than treated as clean.
fn evaluate_answers(addresses: &[IpAddr]) -> Answer {
    if addresses.is_empty() {
        return Answer::NotListed;
    }
    let mut listed = false;
    for address in addresses {
        let IpAddr::V4(v4) = address else {
            return Answer::Error;
        };
        let octets = v4.octets();
        if octets[0] != 127 {
            return Answer::Error;
        }
        if (octets[1] == 255 && octets[2] == 255) || octets == [127, 0, 0, 1] {
            return Answer::Error;
        }
        listed = true;
    }
    if listed {
        Answer::Listed
    } else {
        Answer::NotListed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smtp_checks::ResolveFailure;

    struct FakeResolver {
        listed: Vec<(String, Vec<IpAddr>)>,
        failed: Vec<String>,
    }

    impl DnsResolver for FakeResolver {
        fn reverse(&mut self, _address: IpAddr) -> Result<Vec<String>, ResolveFailure> {
            Err(ResolveFailure::NotFound)
        }

        fn forward(&mut self, name: &str) -> Result<Vec<IpAddr>, ResolveFailure> {
            if self.failed.iter().any(|failed| failed == name) {
                return Err(ResolveFailure::Failed);
            }
            if let Some((_, addresses)) = self.listed.iter().find(|(listed, _)| listed == name) {
                return Ok(addresses.clone());
            }
            Err(ResolveFailure::NotFound)
        }
    }

    fn listed(names: &[(&str, &str)]) -> FakeResolver {
        FakeResolver {
            listed: names
                .iter()
                .map(|(name, address)| (name.to_string(), vec![address.parse().unwrap()]))
                .collect(),
            failed: Vec::new(),
        }
    }

    #[test]
    fn listed_error_and_clean_domains_are_distinguished() {
        let mut resolver = listed(&[
            ("spam.example.test.uribl.test", "127.0.0.2"),
            ("error.example.test.uribl.test", "127.255.255.254"),
        ]);
        let report = check_uribl(
            &[
                "spam.example.test".into(),
                "clean.example.test".into(),
                "error.example.test".into(),
            ],
            &["uribl.test".into()],
            &mut resolver,
            UriblLimits::default(),
        )
        .unwrap();
        assert_eq!(report.domains.len(), 3);
        assert_eq!(
            report.domains[0].verdict,
            UriblVerdict::Listed {
                zones: vec!["uribl.test".into()]
            }
        );
        assert_eq!(report.domains[1].verdict, UriblVerdict::Clean);
        assert_eq!(report.domains[2].verdict, UriblVerdict::Error);
    }

    #[test]
    fn resolver_failure_and_non_loopback_answers_are_errors() {
        let mut failed = FakeResolver {
            listed: Vec::new(),
            failed: vec!["clean.example.test.uribl.test".into()],
        };
        let report = check_uribl(
            &["clean.example.test".into()],
            &["uribl.test".into()],
            &mut failed,
            UriblLimits::default(),
        )
        .unwrap();
        assert_eq!(report.domains[0].verdict, UriblVerdict::Error);

        let mut refused = listed(&[("clean.example.test.uribl.test", "127.0.0.1")]);
        let report = check_uribl(
            &["clean.example.test".into()],
            &["uribl.test".into()],
            &mut refused,
            UriblLimits::default(),
        )
        .unwrap();
        assert_eq!(report.domains[0].verdict, UriblVerdict::Error);

        let mut spoofed = listed(&[("clean.example.test.uribl.test", "192.0.2.1")]);
        let report = check_uribl(
            &["clean.example.test".into()],
            &["uribl.test".into()],
            &mut spoofed,
            UriblLimits::default(),
        )
        .unwrap();
        assert_eq!(report.domains[0].verdict, UriblVerdict::Error);
    }

    #[test]
    fn domains_are_normalized_deduplicated_and_bounded() {
        let mut resolver = listed(&[("spam.example.test.uribl.test", "127.0.0.2")]);
        let report = check_uribl(
            &[
                " Spam.Example.Test ".into(),
                "spam.example.test".into(),
                "bad_name".into(),
                "clean.example.test".into(),
            ],
            &["URIBL.TEST.".into(), "uribl.test".into()],
            &mut resolver,
            UriblLimits {
                max_domains: 2,
                max_zones: 4,
            },
        )
        .unwrap();
        assert_eq!(report.domains.len(), 2);
        assert!(report.truncated);
        assert_eq!(report.domains[0].domain, "spam.example.test");
        assert_eq!(
            report.domains[0].verdict,
            UriblVerdict::Listed {
                zones: vec!["uribl.test".into()]
            }
        );
        assert_eq!(report.domains[1].domain, "clean.example.test");
    }

    #[test]
    fn zones_and_limits_are_validated() {
        let mut resolver = listed(&[]);
        assert_eq!(
            check_uribl(&[], &[], &mut resolver, UriblLimits::default()),
            Err(UriblError::NoZones)
        );
        assert_eq!(
            check_uribl(
                &[],
                &["bad zone".into()],
                &mut resolver,
                UriblLimits::default()
            ),
            Err(UriblError::InvalidZone)
        );
        assert_eq!(
            check_uribl(
                &[],
                &["uribl.test".into()],
                &mut resolver,
                UriblLimits {
                    max_domains: 0,
                    ..UriblLimits::default()
                }
            ),
            Err(UriblError::InvalidLimits)
        );
    }
}
