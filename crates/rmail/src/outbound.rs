//! Bounded outbound MX target planning.
//!
//! Resolves recipient domains through an injected [`DnsResolver`], orders MX
//! targets by preference, gathers IPv4/IPv6 addresses, falls back to the
//! implicit MX (the domain itself) when no MX exists, and records per-domain
//! failures instead of failing the whole job. [`apply_attempts`] turns caller
//! delivery attempts plus plan failures into per-recipient queue outcomes.
//!
//! No TCP connection, SMTP dialogue or TLS handshake happens here; a real
//! outbound client consumes the plan and reports attempts.

use std::net::IpAddr;

use crate::dns::{DnsError, DnsResolver, MxRecord};
use crate::queue_spool::{QueueJob, RecipientOutcome};

pub const MAX_DOMAINS: usize = 4_096;
pub const MAX_TARGETS_PER_DOMAIN: usize = 64;
pub const MAX_ADDRESSES_PER_TARGET: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutboundLimits {
    pub max_domains: usize,
    pub max_targets_per_domain: usize,
    pub max_addresses_per_target: usize,
    /// Keep loopback/unspecified/link-local target addresses. Off in
    /// production (RFC 5321 §5.1 loop detection); test harnesses with fake
    /// servers on 127.0.0.1 turn it on.
    pub allow_local_targets: bool,
    /// Keep private-network target addresses (`OUTBOUND_ALLOW_PRIVATE_MX`).
    /// Off by default: a recipient domain's DNS must not steer this server
    /// into the internal network. Relay routes are exempt either way.
    pub allow_private_targets: bool,
}

impl Default for OutboundLimits {
    fn default() -> Self {
        Self {
            max_domains: 256,
            max_targets_per_domain: 16,
            max_addresses_per_target: 4,
            allow_local_targets: false,
            allow_private_targets: false,
        }
    }
}

impl OutboundLimits {
    pub fn validate(self) -> Result<(), OutboundError> {
        if !(1..=MAX_DOMAINS).contains(&self.max_domains)
            || !(1..=MAX_TARGETS_PER_DOMAIN).contains(&self.max_targets_per_domain)
            || !(1..=MAX_ADDRESSES_PER_TARGET).contains(&self.max_addresses_per_target)
        {
            return Err(OutboundError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsPolicy {
    /// Plaintext only; never start TLS.
    None,
    /// Use STARTTLS when advertised, but do not require it.
    Opportunistic,
    /// Refuse delivery unless TLS is established.
    Required,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainFailure {
    /// DNS lookup failed (temporary).
    Resolver,
    /// The domain publishes a null MX (RFC 7505).
    NullMx,
    /// MX/implicit hosts exist but none has an address.
    NoTargets,
    /// The recipient domain does not exist (NXDOMAIN; permanent).
    NxDomain,
    /// Every target address points back to this host (loopback, unspecified
    /// or link-local); permanent per RFC 5321 §5.1.
    LoopsBack,
    /// Every target address is in a private network range and
    /// `OUTBOUND_ALLOW_PRIVATE_MX` is off; permanent.
    PrivateNetwork,
}

impl DomainFailure {
    /// The recipient status for this failure and whether it is permanent.
    pub fn status(self) -> (RecipientOutcome, &'static str) {
        match self {
            Self::NullMx => (RecipientOutcome::Failed, "5.1.10 null MX"),
            Self::NxDomain => (
                RecipientOutcome::Failed,
                "5.1.2 recipient domain does not exist",
            ),
            Self::LoopsBack => (RecipientOutcome::Failed, "5.4.6 MX loops back to this host"),
            Self::PrivateNetwork => (
                RecipientOutcome::Failed,
                "5.4.4 MX resolves only to private network addresses",
            ),
            Self::NoTargets => (RecipientOutcome::Deferred, "4.4.1 no reachable MX"),
            Self::Resolver => (RecipientOutcome::Deferred, "4.4.1 DNS lookup failed"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboundTarget {
    pub host: String,
    pub preference: u16,
    /// True when the target came from the implicit MX fallback.
    pub implicit: bool,
    /// IPv4 addresses first, then IPv6, each unique and bounded.
    pub addresses: Vec<IpAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainPlan {
    pub domain: String,
    pub targets: Vec<OutboundTarget>,
    pub failure: Option<DomainFailure>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryPlan {
    pub tls: TlsPolicy,
    pub domains: Vec<DomainPlan>,
}

impl DeliveryPlan {
    pub fn domain(&self, domain: &str) -> Option<&DomainPlan> {
        self.domains
            .iter()
            .find(|plan| plan.domain.eq_ignore_ascii_case(domain))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutboundError {
    InvalidLimits,
    TooManyDomains,
}

impl std::fmt::Display for OutboundError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid outbound limits",
            Self::TooManyDomains => "too many outbound recipient domains",
        })
    }
}

impl std::error::Error for OutboundError {}

/// Build the ordered target plan for every unique recipient domain.
pub async fn plan_deliveries(
    job: &QueueJob,
    resolver: &dyn DnsResolver,
    limits: OutboundLimits,
    tls: TlsPolicy,
) -> Result<DeliveryPlan, OutboundError> {
    limits.validate()?;
    let mut domains: Vec<String> = Vec::new();
    for recipient in &job.recipients {
        // A recipient without a domain gets no plan; the caller fails it
        // alone instead of holding back the whole job.
        let Some(domain) = recipient
            .address
            .rsplit_once('@')
            .map(|(_, domain)| domain.trim_end_matches('.').to_ascii_lowercase())
            .filter(|domain| !domain.is_empty())
        else {
            continue;
        };
        if !domains.iter().any(|known| known == &domain) {
            if domains.len() >= limits.max_domains {
                return Err(OutboundError::TooManyDomains);
            }
            domains.push(domain);
        }
    }
    let mut planned = Vec::with_capacity(domains.len());
    for domain in domains {
        planned.push(plan_domain(&domain, resolver, limits).await);
    }
    Ok(DeliveryPlan {
        tls,
        domains: planned,
    })
}

async fn plan_domain(
    domain: &str,
    resolver: &dyn DnsResolver,
    limits: OutboundLimits,
) -> DomainPlan {
    match resolver.mx(domain).await {
        Ok(records) if !records.is_empty() => {
            if records.iter().any(|record| record.exchange.trim() == ".") {
                return DomainPlan {
                    domain: domain.to_owned(),
                    targets: Vec::new(),
                    failure: Some(DomainFailure::NullMx),
                };
            }
            let (targets, dropped) = mx_targets(records, resolver, limits).await;
            DomainPlan {
                domain: domain.to_owned(),
                failure: empty_failure(targets.is_empty(), dropped),
                targets,
            }
        }
        Ok(_) | Err(DnsError::NoData) => implicit_target(domain, resolver, limits).await,
        // A name that can never resolve bounces now instead of after 5 days.
        Err(DnsError::NxDomain | DnsError::InvalidName) => DomainPlan {
            domain: domain.to_owned(),
            targets: Vec::new(),
            failure: Some(DomainFailure::NxDomain),
        },
        Err(_) => DomainPlan {
            domain: domain.to_owned(),
            targets: Vec::new(),
            failure: Some(DomainFailure::Resolver),
        },
    }
}

async fn mx_targets(
    mut records: Vec<MxRecord>,
    resolver: &dyn DnsResolver,
    limits: OutboundLimits,
) -> (Vec<OutboundTarget>, Option<DomainFailure>) {
    records.sort_by_key(|record| record.preference);
    let mut targets: Vec<OutboundTarget> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    // Permanent only if every MX host had addresses and all were refused;
    // one host that failed to resolve or had none makes it a deferral.
    let mut dropped = None;
    let mut unknown = false;
    for record in records {
        if targets.len() >= limits.max_targets_per_domain {
            break;
        }
        let host = record
            .exchange
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if host.is_empty() || host == "." || seen.iter().any(|known| known == &host) {
            continue;
        }
        seen.push(host.clone());
        let (addresses, refused) = resolve_addresses(resolver, &host, limits).await;
        match refused {
            Some(DomainFailure::LoopsBack) => dropped = refused,
            Some(_) => dropped = dropped.or(refused),
            None if addresses.is_empty() => unknown = true,
            None => {}
        }
        if addresses.is_empty() {
            continue;
        }
        targets.push(OutboundTarget {
            host,
            preference: record.preference,
            implicit: false,
            addresses,
        });
    }
    (targets, if unknown { None } else { dropped })
}

/// Why a domain has no target: the reason addresses were refused, if any.
fn empty_failure(empty: bool, dropped: Option<DomainFailure>) -> Option<DomainFailure> {
    empty.then(|| dropped.unwrap_or(DomainFailure::NoTargets))
}

async fn implicit_target(
    domain: &str,
    resolver: &dyn DnsResolver,
    limits: OutboundLimits,
) -> DomainPlan {
    let (addresses, dropped) = resolve_addresses(resolver, domain, limits).await;
    DomainPlan {
        domain: domain.to_owned(),
        failure: empty_failure(addresses.is_empty(), dropped),
        targets: if addresses.is_empty() {
            Vec::new()
        } else {
            vec![OutboundTarget {
                host: domain.to_owned(),
                preference: 0,
                implicit: true,
                addresses,
            }]
        },
    }
}

/// Plan for a relay route ("smarthost"): the relay host replaces the
/// domain's MX targets. An IP literal is used as given; an unresolvable relay
/// leaves no targets, so delivery defers instead of failing. The admin chose
/// the relay, so it may sit in a private network.
pub async fn relay_plan(
    domain: &str,
    relay_host: &str,
    resolver: &dyn DnsResolver,
    limits: OutboundLimits,
) -> DomainPlan {
    let host = relay_host.trim().trim_end_matches('.').to_ascii_lowercase();
    let limits = OutboundLimits {
        allow_private_targets: true,
        ..limits
    };
    let addresses = match host.trim_matches(['[', ']']).parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) => resolve_addresses(resolver, &host, limits).await.0,
    };
    DomainPlan {
        domain: domain.to_owned(),
        targets: if addresses.is_empty() {
            Vec::new()
        } else {
            vec![OutboundTarget {
                host,
                preference: 0,
                implicit: false,
                addresses,
            }]
        },
        failure: None,
    }
}

/// Resolve A then AAAA. Returns the bounded usable addresses and why any
/// address was refused (it points back to this host, or into a private
/// network).
async fn resolve_addresses(
    resolver: &dyn DnsResolver,
    host: &str,
    limits: OutboundLimits,
) -> (Vec<IpAddr>, Option<DomainFailure>) {
    let mut found = Vec::new();
    // A failed lookup may have hidden a usable address: then nothing here
    // may turn into a permanent refusal.
    let mut lookup_failed = false;
    match resolver.a(host).await {
        Ok(records) => found.extend(records.into_iter().map(IpAddr::V4)),
        Err(DnsError::NoData) => {}
        Err(_) => lookup_failed = true,
    }
    match resolver.aaaa(host).await {
        Ok(records) => found.extend(records.into_iter().map(IpAddr::V6)),
        Err(DnsError::NoData) => {}
        Err(_) => lookup_failed = true,
    }
    let mut addresses = Vec::new();
    let mut dropped = None;
    for address in found {
        // Test harnesses with `allow_local_targets` keep every address.
        let refused = if limits.allow_local_targets {
            None
        } else if is_local_address(address) {
            Some(DomainFailure::LoopsBack)
        } else if !limits.allow_private_targets && is_private_address(address) {
            Some(DomainFailure::PrivateNetwork)
        } else {
            None
        };
        match refused {
            // A loop is the more specific reason when both occur.
            Some(DomainFailure::LoopsBack) => dropped = refused,
            Some(_) => dropped = dropped.or(refused),
            None if !addresses.contains(&address) => addresses.push(address),
            None => {}
        }
    }
    addresses.truncate(limits.max_addresses_per_target);
    // A reason only when every address this host has was refused.
    let refused = if addresses.is_empty() && !lookup_failed {
        dropped
    } else {
        None
    };
    (addresses, refused)
}

/// Addresses no public MX has: private (RFC 1918), shared (RFC 6598), IETF
/// protocol assignments, benchmarking, reserved (240/4, broadcast included),
/// unique-local and multicast. A domain's DNS naming one would make this
/// server open SMTP sessions into its own internal network.
fn is_private_address(address: IpAddr) -> bool {
    match canonical(address) {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            v4.is_private()
                || v4.is_multicast()
                || (a == 100 && b & 0xc0 == 64)
                || (a, b, c) == (192, 0, 0)
                || (a == 198 && b & 0xfe == 18)
                || a >= 240
        }
        IpAddr::V6(v6) => v6.is_unique_local() || v6.is_multicast(),
    }
}

/// The IPv4 address behind an IPv4-mapped, IPv4-compatible (`::a.b.c.d`) or
/// NAT64 (`64:ff9b::/96`) IPv6 address, so the IPv4 rules apply to it.
fn canonical(address: IpAddr) -> IpAddr {
    let IpAddr::V6(v6) = address.to_canonical() else {
        return address.to_canonical();
    };
    let segments = v6.segments();
    let low = |s: [u16; 8]| std::net::Ipv4Addr::from((u32::from(s[6]) << 16) | u32::from(s[7]));
    match segments {
        // `::` and `::1` stay IPv6.
        [0, 0, 0, 0, 0, 0, 0, 0 | 1] => IpAddr::V6(v6),
        [0, 0, 0, 0, 0, 0, _, _] | [0x64, 0xff9b, 0, 0, 0, 0, _, _] => IpAddr::V4(low(segments)),
        _ => IpAddr::V6(v6),
    }
}

/// Addresses that can only reach this host (or its link): delivering there
/// would loop. shortcut: this host's own public IPs are not known here; the
/// SMTP client additionally refuses an MX naming its own EHLO host.
fn is_local_address(address: IpAddr) -> bool {
    match canonical(address) {
        // 0.0.0.0/8 is "this network".
        IpAddr::V4(v4) => v4.is_loopback() || v4.octets()[0] == 0 || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || v6.is_unicast_link_local(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttemptOutcome {
    Delivered,
    Temporary(String),
    Permanent(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainAttempt {
    pub domain: String,
    pub outcome: AttemptOutcome,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipientStatus {
    pub address: String,
    /// The MX or relay host that answered (`None` before any session).
    pub target: Option<String>,
    pub outcome: RecipientOutcome,
    pub status: Option<String>,
}

/// Combine delivery attempts with plan failures into one result per recipient.
/// Attempts are matched case-insensitively by domain; missing attempts fall
/// back to the domain failure (or a temporary status when none is known).
pub fn apply_attempts(
    job: &QueueJob,
    plan: &DeliveryPlan,
    attempts: &[DomainAttempt],
) -> Vec<RecipientStatus> {
    job.recipients
        .iter()
        .map(|recipient| {
            let domain = recipient
                .address
                .rsplit_once('@')
                .map(|(_, domain)| domain.trim_end_matches('.').to_ascii_lowercase())
                .unwrap_or_default();
            let attempt = attempts
                .iter()
                .find(|attempt| attempt.domain.eq_ignore_ascii_case(&domain));
            let (outcome, status) = match attempt {
                Some(attempt) => match &attempt.outcome {
                    AttemptOutcome::Delivered => {
                        (RecipientOutcome::Delivered, Some("2.0.0 ok".to_owned()))
                    }
                    AttemptOutcome::Temporary(status) => (
                        RecipientOutcome::Deferred,
                        Some(sanitize_status(status, "4.4.1 delivery deferred")),
                    ),
                    AttemptOutcome::Permanent(status) => (
                        RecipientOutcome::Failed,
                        Some(sanitize_status(status, "5.0.0 delivery failed")),
                    ),
                },
                None => match plan.domain(&domain).and_then(|plan| plan.failure) {
                    Some(failure) => {
                        let (outcome, status) = failure.status();
                        (outcome, Some(status.to_owned()))
                    }
                    None => (
                        RecipientOutcome::Deferred,
                        Some("4.4.1 delivery not attempted".to_owned()),
                    ),
                },
            };
            RecipientStatus {
                address: recipient.address.clone(),
                target: None,
                outcome,
                status,
            }
        })
        .collect()
}

fn sanitize_status(value: &str, fallback: &str) -> String {
    let mut out = String::new();
    for character in value.chars() {
        if out.len() >= 128 {
            break;
        }
        let character = if character.is_ascii_graphic() || character == ' ' {
            character
        } else {
            ' '
        };
        out.push(character);
    }
    let out = out.trim();
    if out.is_empty() {
        fallback.to_owned()
    } else {
        out.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{Answer, DnsError, DnsFuture, Record, RecordType};
    use crate::queue_spool::{QueuePolicy, RecipientState};
    use std::collections::BTreeMap;
    use std::future::Future;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[derive(Default)]
    struct FakeResolver {
        answers: BTreeMap<(String, RecordType), Answer>,
        failures: BTreeMap<(String, RecordType), DnsError>,
    }

    impl FakeResolver {
        fn mx(mut self, domain: &str, records: &[(u16, &str)]) -> Self {
            self.answers.insert(
                (domain.to_owned(), RecordType::Mx),
                Answer {
                    records: records
                        .iter()
                        .map(|(preference, exchange)| Record::Mx {
                            preference: *preference,
                            exchange: (*exchange).to_owned(),
                        })
                        .collect(),
                    authoritative: true,
                    truncated: false,
                },
            );
            self
        }

        fn a(mut self, host: &str, addresses: &[&str]) -> Self {
            self.answers.insert(
                (host.to_owned(), RecordType::A),
                Answer {
                    records: addresses
                        .iter()
                        .map(|address| Record::A(address.parse().unwrap()))
                        .collect(),
                    authoritative: true,
                    truncated: false,
                },
            );
            self
        }

        fn aaaa(mut self, host: &str, addresses: &[&str]) -> Self {
            self.answers.insert(
                (host.to_owned(), RecordType::Aaaa),
                Answer {
                    records: addresses
                        .iter()
                        .map(|address| Record::Aaaa(address.parse().unwrap()))
                        .collect(),
                    authoritative: true,
                    truncated: false,
                },
            );
            self
        }

        fn fail(mut self, host: &str, record_type: RecordType, error: DnsError) -> Self {
            self.failures.insert((host.to_owned(), record_type), error);
            self
        }
    }

    impl DnsResolver for FakeResolver {
        fn query<'a>(&'a self, name: &'a str, record_type: RecordType) -> DnsFuture<'a, Answer> {
            Box::pin(async move {
                let key = (name.trim_end_matches('.').to_ascii_lowercase(), record_type);
                if let Some(error) = self.failures.get(&key) {
                    return Err(*error);
                }
                match self.answers.get(&key) {
                    Some(answer) => Ok(answer.clone()),
                    None => Err(DnsError::NoData),
                }
            })
        }
    }

    fn policy() -> QueuePolicy {
        QueuePolicy::default()
    }

    fn make_job(recipients: &[&str]) -> QueueJob {
        QueueJob::new(
            "job",
            "sender@example.org",
            recipients
                .iter()
                .map(|address| RecipientState::new(*address).unwrap())
                .collect(),
            b"Subject: x\r\n\r\nbody\r\n".to_vec(),
            0,
            policy(),
        )
        .unwrap()
    }

    fn limits() -> OutboundLimits {
        OutboundLimits {
            max_domains: 8,
            max_targets_per_domain: 4,
            max_addresses_per_target: 4,
            ..OutboundLimits::default()
        }
    }

    fn block_on<F: Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn mx_preference_and_ip_family_order_are_respected() {
        let resolver = FakeResolver::default()
            .mx(
                "example.test",
                &[(20, "mx2.example.test"), (10, "mx1.example.test")],
            )
            .a("mx1.example.test", &["192.0.2.1"])
            .aaaa("mx1.example.test", &["2001:db8::1"])
            .a("mx2.example.test", &["192.0.2.2"]);
        let plan = block_on(plan_deliveries(
            &make_job(&["alice@example.test", "bob@Example.TEST."]),
            &resolver,
            limits(),
            TlsPolicy::Required,
        ))
        .unwrap();
        assert_eq!(plan.tls, TlsPolicy::Required);
        assert_eq!(plan.domains.len(), 1);
        let domain = &plan.domains[0];
        assert_eq!(domain.domain, "example.test");
        assert!(domain.failure.is_none());
        assert_eq!(domain.targets.len(), 2);
        assert_eq!(domain.targets[0].host, "mx1.example.test");
        assert_eq!(domain.targets[0].preference, 10);
        assert_eq!(
            domain.targets[0].addresses,
            vec![
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()),
            ]
        );
        assert_eq!(domain.targets[1].host, "mx2.example.test");
        assert_eq!(domain.targets[1].preference, 20);
        assert!(!domain.targets[1].implicit);
    }

    #[test]
    fn implicit_mx_and_null_mx_and_failures_are_distinct() {
        let implicit = FakeResolver::default().a("implicit.test", &["192.0.2.10"]);
        let plan = block_on(plan_deliveries(
            &make_job(&["a@implicit.test"]),
            &implicit,
            limits(),
            TlsPolicy::Opportunistic,
        ))
        .unwrap();
        let domain = &plan.domains[0];
        assert!(domain.failure.is_none());
        assert!(domain.targets[0].implicit);
        assert_eq!(domain.targets[0].host, "implicit.test");

        let null = FakeResolver::default().mx("null.test", &[(0, ".")]);
        let plan = block_on(plan_deliveries(
            &make_job(&["a@null.test"]),
            &null,
            limits(),
            TlsPolicy::None,
        ))
        .unwrap();
        assert_eq!(plan.domains[0].failure, Some(DomainFailure::NullMx));
        assert!(plan.domains[0].targets.is_empty());

        let dead = FakeResolver::default().fail("dead.test", RecordType::Mx, DnsError::ServFail);
        let plan = block_on(plan_deliveries(
            &make_job(&["a@dead.test"]),
            &dead,
            limits(),
            TlsPolicy::None,
        ))
        .unwrap();
        assert_eq!(plan.domains[0].failure, Some(DomainFailure::Resolver));

        let no_addresses = FakeResolver::default().mx("empty.test", &[(10, "mx.empty.test")]);
        let plan = block_on(plan_deliveries(
            &make_job(&["a@empty.test"]),
            &no_addresses,
            limits(),
            TlsPolicy::None,
        ))
        .unwrap();
        assert_eq!(plan.domains[0].failure, Some(DomainFailure::NoTargets));
    }

    #[test]
    fn nxdomain_is_permanent_but_servfail_stays_temporary() {
        let resolver = FakeResolver::default()
            .fail("gone.test", RecordType::Mx, DnsError::NxDomain)
            .fail("flaky.test", RecordType::Mx, DnsError::ServFail);
        let job = make_job(&["a@gone.test", "b@flaky.test"]);
        let plan = block_on(plan_deliveries(&job, &resolver, limits(), TlsPolicy::None)).unwrap();
        assert_eq!(plan.domains[0].failure, Some(DomainFailure::NxDomain));
        assert_eq!(plan.domains[1].failure, Some(DomainFailure::Resolver));
        let results = apply_attempts(&job, &plan, &[]);
        assert_eq!(results[0].outcome, RecipientOutcome::Failed);
        assert_eq!(
            results[0].status.as_deref(),
            Some("5.1.2 recipient domain does not exist")
        );
        assert_eq!(results[1].outcome, RecipientOutcome::Deferred);
    }

    #[test]
    fn mx_pointing_back_to_this_host_is_a_permanent_loop() {
        let resolver = FakeResolver::default()
            .mx("loop.test", &[(10, "mx.loop.test")])
            .a("mx.loop.test", &["127.0.0.1", "0.0.0.0", "169.254.1.1"])
            .aaaa("mx.loop.test", &["::1", "::ffff:127.0.0.2", "fe80::1"])
            .a("implicit-loop.test", &["127.0.0.1"])
            .mx("mixed.test", &[(10, "mx.mixed.test")])
            .a("mx.mixed.test", &["127.0.0.1", "192.0.2.1"]);
        let job = make_job(&["a@loop.test", "b@implicit-loop.test", "c@mixed.test"]);
        let plan = block_on(plan_deliveries(&job, &resolver, limits(), TlsPolicy::None)).unwrap();
        assert_eq!(plan.domains[0].failure, Some(DomainFailure::LoopsBack));
        assert_eq!(plan.domains[1].failure, Some(DomainFailure::LoopsBack));
        assert!(plan.domains[2].failure.is_none());
        assert_eq!(
            plan.domains[2].targets[0].addresses,
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]
        );
        let results = apply_attempts(&job, &plan, &[]);
        assert_eq!(results[0].outcome, RecipientOutcome::Failed);
        assert_eq!(
            results[0].status.as_deref(),
            Some("5.4.6 MX loops back to this host")
        );

        // Test harnesses with fake servers on loopback opt out explicitly.
        let allowed = OutboundLimits {
            allow_local_targets: true,
            ..limits()
        };
        let plan = block_on(plan_deliveries(&job, &resolver, allowed, TlsPolicy::None)).unwrap();
        assert!(plan.domains[0].failure.is_none());
        assert!(plan.domains[1].failure.is_none());
    }

    #[test]
    fn mx_in_a_private_network_is_refused_unless_allowed_and_relays_are_exempt() {
        let resolver = FakeResolver::default()
            .mx("inner.test", &[(10, "mx.inner.test")])
            .a(
                "mx.inner.test",
                &[
                    "10.0.0.5",
                    "172.16.0.1",
                    "192.168.1.1",
                    "100.64.0.1",
                    "224.0.0.1",
                    "255.255.255.255",
                ],
            )
            .aaaa("mx.inner.test", &["fd00::1", "::ffff:10.0.0.6", "ff02::1"])
            .a("implicit-inner.test", &["192.168.7.7"])
            .mx("mixed.test", &[(10, "mx.mixed.test")])
            .a("mx.mixed.test", &["10.0.0.5", "192.0.2.1"]);
        let job = make_job(&["a@inner.test", "b@implicit-inner.test", "c@mixed.test"]);
        let plan = block_on(plan_deliveries(&job, &resolver, limits(), TlsPolicy::None)).unwrap();
        assert_eq!(plan.domains[0].failure, Some(DomainFailure::PrivateNetwork));
        assert_eq!(plan.domains[1].failure, Some(DomainFailure::PrivateNetwork));
        assert_eq!(
            plan.domains[2].targets[0].addresses,
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]
        );
        let results = apply_attempts(&job, &plan, &[]);
        assert_eq!(results[0].outcome, RecipientOutcome::Failed);
        assert_eq!(
            results[0].status.as_deref(),
            Some("5.4.4 MX resolves only to private network addresses")
        );

        // OUTBOUND_ALLOW_PRIVATE_MX keeps them; loopback stays refused.
        let allowed = OutboundLimits {
            allow_private_targets: true,
            ..limits()
        };
        let plan = block_on(plan_deliveries(&job, &resolver, allowed, TlsPolicy::None)).unwrap();
        assert!(plan.domains[0].failure.is_none());
        assert!(plan.domains[1].failure.is_none());

        // A relay route is the admin's choice and may be internal.
        let relay = block_on(relay_plan("x.test", "mx.inner.test", &resolver, limits()));
        assert!(!relay.targets[0].addresses.is_empty());

        for (address, private) in [
            ("192.0.0.8", true),
            ("198.19.1.1", true),
            ("240.0.0.1", true),
            ("::10.1.2.3", true),
            ("64:ff9b::192.168.0.1", true),
            ("64:ff9b::192.0.2.1", false),
            ("198.20.0.1", false),
            ("2001:db8::1", false),
        ] {
            let address: IpAddr = address.parse().unwrap();
            assert_eq!(is_private_address(address), private, "{address}");
        }
        assert!(is_local_address("0.1.2.3".parse().unwrap()));
        assert!(is_local_address("::127.0.0.1".parse().unwrap()));
        assert!(is_local_address("64:ff9b::7f00:1".parse().unwrap()));
    }

    #[test]
    fn a_lookup_failure_never_turns_private_addresses_into_a_bounce() {
        let resolver = FakeResolver::default()
            .mx(
                "split.test",
                &[(10, "mx1.split.test"), (20, "mx2.split.test")],
            )
            .a("mx1.split.test", &["10.0.0.5"])
            .fail("mx2.split.test", RecordType::A, DnsError::ServFail)
            .mx("half.test", &[(10, "mx.half.test")])
            .a("mx.half.test", &["10.0.0.5"])
            .fail("mx.half.test", RecordType::Aaaa, DnsError::ServFail)
            .mx(
                "noaddr.test",
                &[(10, "mx1.noaddr.test"), (20, "mx2.noaddr.test")],
            )
            .a("mx1.noaddr.test", &["127.0.0.1"]);
        let job = make_job(&["a@split.test", "b@half.test", "c@noaddr.test"]);
        let plan = block_on(plan_deliveries(&job, &resolver, limits(), TlsPolicy::None)).unwrap();
        for domain in &plan.domains {
            assert_eq!(
                domain.failure,
                Some(DomainFailure::NoTargets),
                "{}",
                domain.domain
            );
        }
        let results = apply_attempts(&job, &plan, &[]);
        assert!(
            results
                .iter()
                .all(|result| result.outcome == RecipientOutcome::Deferred)
        );
    }

    #[test]
    fn targets_and_addresses_are_bounded_and_deduplicated() {
        let resolver = FakeResolver::default()
            .mx(
                "example.test",
                &[
                    (10, "mx1.example.test"),
                    (10, "MX1.example.test."),
                    (20, "mx2.example.test"),
                    (30, "mx3.example.test"),
                ],
            )
            .a(
                "mx1.example.test",
                &[
                    "192.0.2.1",
                    "192.0.2.1",
                    "192.0.2.2",
                    "192.0.2.3",
                    "192.0.2.4",
                ],
            );
        let plan = block_on(plan_deliveries(
            &make_job(&["a@example.test"]),
            &resolver,
            OutboundLimits {
                max_domains: 2,
                max_targets_per_domain: 2,
                max_addresses_per_target: 2,
                ..OutboundLimits::default()
            },
            TlsPolicy::None,
        ))
        .unwrap();
        assert_eq!(plan.domains[0].targets.len(), 1);
        assert_eq!(plan.domains[0].targets[0].addresses.len(), 2);
    }

    #[test]
    fn domain_limits_and_invalid_addresses_fail_closed() {
        for bad in [
            OutboundLimits {
                max_domains: 0,
                ..limits()
            },
            OutboundLimits {
                max_targets_per_domain: 0,
                ..limits()
            },
            OutboundLimits {
                max_addresses_per_target: 0,
                ..limits()
            },
            OutboundLimits {
                max_domains: MAX_DOMAINS + 1,
                ..limits()
            },
        ] {
            assert_eq!(bad.validate(), Err(OutboundError::InvalidLimits));
        }
        let resolver = FakeResolver::default();
        let many: Vec<String> = (0..=8)
            .map(|index| format!("u{index}@d{index}.test"))
            .collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(
            block_on(plan_deliveries(
                &make_job(&many),
                &resolver,
                limits(),
                TlsPolicy::None
            )),
            Err(OutboundError::TooManyDomains)
        );
        // A recipient without a domain is left out, not an error for the job.
        let mut invalid = make_job(&["a@example.test", "b@example.test"]);
        invalid.recipients[0].address = "bob@.".into();
        let plan = block_on(plan_deliveries(
            &invalid,
            &resolver,
            limits(),
            TlsPolicy::None,
        ))
        .unwrap();
        assert_eq!(plan.domains.len(), 1);
        assert_eq!(plan.domains[0].domain, "example.test");
    }

    #[test]
    fn attempts_and_plan_failures_map_to_recipient_outcomes() {
        let resolver = FakeResolver::default().a("mixed.test", &["192.0.2.20"]);
        let job = make_job(&[
            "delivered@mixed.test",
            "temp@mixed.test",
            "perm@mixed.test",
            "untried@mixed.test",
        ]);
        let plan = block_on(plan_deliveries(&job, &resolver, limits(), TlsPolicy::None)).unwrap();
        let results = apply_attempts(
            &job,
            &plan,
            &[DomainAttempt {
                domain: "MIXED.TEST".into(),
                outcome: AttemptOutcome::Delivered,
            }],
        );
        assert_eq!(results[0].outcome, RecipientOutcome::Delivered);
        assert_eq!(results[1].outcome, RecipientOutcome::Delivered);
        assert_eq!(results[2].outcome, RecipientOutcome::Delivered);
        assert_eq!(results[3].outcome, RecipientOutcome::Delivered);

        let results = apply_attempts(
            &job,
            &plan,
            &[DomainAttempt {
                domain: "mixed.test".into(),
                outcome: AttemptOutcome::Temporary("4.4.1 try later".into()),
            }],
        );
        assert!(
            results
                .iter()
                .all(|result| result.outcome == RecipientOutcome::Deferred)
        );
        assert_eq!(results[0].status.as_deref(), Some("4.4.1 try later"));

        let results = apply_attempts(
            &job,
            &plan,
            &[DomainAttempt {
                domain: "mixed.test".into(),
                outcome: AttemptOutcome::Permanent("550 5.1.1 unknown".into()),
            }],
        );
        assert!(
            results
                .iter()
                .all(|result| result.outcome == RecipientOutcome::Failed)
        );
        assert_eq!(results[0].status.as_deref(), Some("550 5.1.1 unknown"));

        let null = FakeResolver::default().mx("null.test", &[(0, ".")]);
        let null_job = make_job(&["a@null.test"]);
        let null_plan =
            block_on(plan_deliveries(&null_job, &null, limits(), TlsPolicy::None)).unwrap();
        let results = apply_attempts(&null_job, &null_plan, &[]);
        assert_eq!(results[0].outcome, RecipientOutcome::Failed);
        assert_eq!(results[0].status.as_deref(), Some("5.1.10 null MX"));

        let dead = FakeResolver::default().fail("dead.test", RecordType::Mx, DnsError::ServFail);
        let dead_job = make_job(&["a@dead.test"]);
        let dead_plan =
            block_on(plan_deliveries(&dead_job, &dead, limits(), TlsPolicy::None)).unwrap();
        let results = apply_attempts(&dead_job, &dead_plan, &[]);
        assert_eq!(results[0].outcome, RecipientOutcome::Deferred);
        assert_eq!(
            results[0].status.as_deref(),
            Some("4.4.1 DNS lookup failed")
        );
    }
}
