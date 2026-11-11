//! Integration tests for RFC 7208 evaluation against a synthetic resolver.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rmail::spf::{
    self, DnsError, DnsResolver, Limits, MechanismKind, MxRecord, Qualifier, SpfAnswer, SpfError,
    SpfRecord, SpfResult,
};

#[derive(Default)]
struct MemoryDns {
    txt: BTreeMap<String, Result<Vec<String>, DnsError>>,
    a: BTreeMap<String, Result<Vec<Ipv4Addr>, DnsError>>,
    aaaa: BTreeMap<String, Result<Vec<Ipv6Addr>, DnsError>>,
    mx: BTreeMap<String, Result<Vec<MxRecord>, DnsError>>,
    queries: Vec<String>,
}

impl MemoryDns {
    fn new() -> Self {
        Self::default()
    }

    fn with_txt(mut self, name: &str, records: &[&str]) -> Self {
        self.txt.insert(
            name.to_ascii_lowercase(),
            Ok(records.iter().map(|record| (*record).to_string()).collect()),
        );
        self
    }

    fn with_txt_error(mut self, name: &str, error: DnsError) -> Self {
        self.txt.insert(name.to_ascii_lowercase(), Err(error));
        self
    }

    fn with_a(mut self, name: &str, addresses: &[&str]) -> Self {
        self.a.insert(
            name.to_ascii_lowercase(),
            Ok(addresses
                .iter()
                .map(|address| address.parse().expect("test IPv4"))
                .collect()),
        );
        self
    }

    fn with_a_error(mut self, name: &str, error: DnsError) -> Self {
        self.a.insert(name.to_ascii_lowercase(), Err(error));
        self
    }

    fn with_aaaa(mut self, name: &str, addresses: &[&str]) -> Self {
        self.aaaa.insert(
            name.to_ascii_lowercase(),
            Ok(addresses
                .iter()
                .map(|address| address.parse().expect("test IPv6"))
                .collect()),
        );
        self
    }

    fn with_mx(mut self, name: &str, exchanges: &[&str]) -> Self {
        self.mx.insert(
            name.to_ascii_lowercase(),
            Ok(exchanges
                .iter()
                .enumerate()
                .map(|(index, exchange)| MxRecord {
                    preference: (index as u16 + 1) * 10,
                    exchange: (*exchange).to_string(),
                })
                .collect()),
        );
        self
    }
}

impl DnsResolver for MemoryDns {
    fn txt(&mut self, name: &str) -> Result<Vec<String>, DnsError> {
        self.queries.push(format!("TXT {name}"));
        self.txt
            .get(name)
            .cloned()
            .unwrap_or(Err(DnsError::NxDomain))
    }

    fn a(&mut self, name: &str) -> Result<Vec<Ipv4Addr>, DnsError> {
        self.queries.push(format!("A {name}"));
        self.a.get(name).cloned().unwrap_or(Err(DnsError::NxDomain))
    }

    fn aaaa(&mut self, name: &str) -> Result<Vec<Ipv6Addr>, DnsError> {
        self.queries.push(format!("AAAA {name}"));
        self.aaaa
            .get(name)
            .cloned()
            .unwrap_or(Err(DnsError::NxDomain))
    }

    fn mx(&mut self, name: &str) -> Result<Vec<MxRecord>, DnsError> {
        self.queries.push(format!("MX {name}"));
        self.mx
            .get(name)
            .cloned()
            .unwrap_or(Err(DnsError::NxDomain))
    }
}

fn ip(value: &str) -> IpAddr {
    value.parse().expect("test IP address")
}

/// Publish `record` at `example.com` and evaluate it as the identity domain.
fn evaluate(record: &str, ip_value: &str, dns: &mut MemoryDns) -> SpfAnswer {
    dns.txt
        .insert("example.com".to_string(), Ok(vec![record.to_string()]));
    spf::evaluate("example.com", ip(ip_value), dns)
}

#[test]
fn all_qualifiers_produce_typed_results_and_evidence() {
    let cases = [
        ("v=spf1 +all", SpfResult::Pass, Qualifier::Pass),
        ("v=spf1 all", SpfResult::Pass, Qualifier::Pass),
        ("v=spf1 -all", SpfResult::Fail, Qualifier::Fail),
        ("v=spf1 ~all", SpfResult::SoftFail, Qualifier::SoftFail),
        ("v=spf1 ?all", SpfResult::Neutral, Qualifier::Neutral),
    ];
    for (record, expected, qualifier) in cases {
        let mut dns = MemoryDns::new();
        let answer = evaluate(record, "192.0.2.10", &mut dns);
        assert_eq!(answer.result, expected, "record: {record}");
        assert!(answer.error.is_none(), "record: {record}");
        assert_eq!(answer.evidence.len(), 1, "record: {record}");
        let evidence = &answer.evidence[0];
        assert_eq!(evidence.depth, 0);
        assert_eq!(evidence.mechanism, MechanismKind::All);
        assert_eq!(evidence.qualifier, Some(qualifier));
        assert!(evidence.matched);
        assert_eq!(answer.max_depth, 0);
    }
}

#[test]
fn missing_records_are_none_not_pass() {
    let mut dns = MemoryDns::new().with_txt(
        "example.com",
        &["google-site-verification=token", "spf2.0/pra ip4:192.0.2.1"],
    );
    let answer = spf::evaluate("example.com", ip("192.0.2.1"), &mut dns);
    assert_eq!(answer.result, SpfResult::None);
    assert!(matches!(answer.error, Some(SpfError::NoRecord { .. })));

    let mut nodata = MemoryDns::new().with_txt_error("example.com", DnsError::NoData);
    let answer = spf::evaluate("example.com", ip("192.0.2.1"), &mut nodata);
    assert_eq!(answer.result, SpfResult::None);
    assert!(matches!(answer.error, Some(SpfError::NoRecord { .. })));

    let mut nxdomain = MemoryDns::new();
    let answer = spf::evaluate("example.com", ip("192.0.2.1"), &mut nxdomain);
    assert_eq!(answer.result, SpfResult::None);
}

#[test]
fn multiple_records_are_permerror() {
    let mut dns = MemoryDns::new().with_txt("example.com", &["v=spf1 -all", "v=spf1 +all"]);
    let answer = spf::evaluate("example.com", ip("192.0.2.1"), &mut dns);
    assert_eq!(answer.result, SpfResult::PermError);
    assert!(matches!(
        answer.error,
        Some(SpfError::MultipleRecords { .. })
    ));
}

#[test]
fn malformed_records_are_permerror() {
    let malformed = [
        "v=spf1 ip4:999.1.1.1 -all",
        "v=spf1 include: -all",
        "v=spf1 a/33 -all",
        "v=spf1 mx:example.com/24/129 -all",
        "v=spf1 all:foo -all",
        "v=spf1 bogus:example.com -all",
        "v=spf1 redirect=a redirect=b",
        "v=spf1 ip6:not-an-address -all",
    ];
    for record in malformed {
        let mut dns = MemoryDns::new();
        let answer = evaluate(record, "192.0.2.1", &mut dns);
        assert_eq!(answer.result, SpfResult::PermError, "record: {record}");
        assert!(
            matches!(answer.error, Some(SpfError::InvalidRecord { .. })),
            "record: {record}, error: {:?}",
            answer.error
        );
    }
}

#[test]
fn version_tag_selection_is_exact() {
    let mut dns = MemoryDns::new().with_txt("example.com", &["v=spf10 ip4:192.0.2.1"]);
    let answer = spf::evaluate("example.com", ip("192.0.2.1"), &mut dns);
    assert_eq!(answer.result, SpfResult::None);

    let mut dns = MemoryDns::new();
    let answer = evaluate("V=SPF1 IP4:192.0.2.7 -ALL", "192.0.2.7", &mut dns);
    assert_eq!(answer.result, SpfResult::Pass);
}

#[test]
fn ip4_and_ip6_networks() {
    let mut dns = MemoryDns::new();
    let answer = evaluate("v=spf1 ip4:192.0.2.0/24 -all", "192.0.2.200", &mut dns);
    assert_eq!(answer.result, SpfResult::Pass);
    assert_eq!(answer.evidence[0].mechanism, MechanismKind::Ip4);

    let mut dns = MemoryDns::new();
    let answer = evaluate("v=spf1 ip4:192.0.2.0/24 -all", "192.0.3.1", &mut dns);
    assert_eq!(answer.result, SpfResult::Fail);
    assert!(!answer.evidence[0].matched);

    let mut dns = MemoryDns::new();
    let answer = evaluate("v=spf1 ip4:0.0.0.0/0 -all", "203.0.113.9", &mut dns);
    assert_eq!(answer.result, SpfResult::Pass);

    let mut dns = MemoryDns::new();
    let answer = evaluate("v=spf1 ip6:2001:db8::/32 -all", "2001:db8:1::5", &mut dns);
    assert_eq!(answer.result, SpfResult::Pass);
    assert_eq!(answer.evidence[0].mechanism, MechanismKind::Ip6);

    let mut dns = MemoryDns::new();
    let answer = evaluate("v=spf1 ip6:2001:db8::/32 -all", "2001:db9::1", &mut dns);
    assert_eq!(answer.result, SpfResult::Fail);

    // Family mismatch: an IPv6 client cannot match an ip4 mechanism.
    let mut dns = MemoryDns::new();
    let answer = evaluate("v=spf1 ip4:192.0.2.1 -all", "2001:db8::1", &mut dns);
    assert_eq!(answer.result, SpfResult::Fail);
}

#[test]
fn a_mechanism_uses_a_for_ipv4_and_aaaa_for_ipv6() {
    let mut dns = MemoryDns::new().with_a("mail.example.com", &["192.0.2.10", "192.0.2.11"]);
    let answer = evaluate("v=spf1 a:mail.example.com -all", "192.0.2.11", &mut dns);
    assert_eq!(answer.result, SpfResult::Pass);
    assert_eq!(answer.evidence[0].mechanism, MechanismKind::A);
    assert!(dns.queries.contains(&"A mail.example.com".to_string()));
    assert!(!dns.queries.contains(&"AAAA mail.example.com".to_string()));

    let mut dns = MemoryDns::new().with_a("mail.example.com", &["192.0.2.10"]);
    let answer = evaluate("v=spf1 a:mail.example.com/24 -all", "192.0.2.200", &mut dns);
    assert_eq!(answer.result, SpfResult::Pass);

    let mut dns = MemoryDns::new().with_aaaa("v6.example.com", &["2001:db8::1"]);
    let answer = evaluate("v=spf1 a:v6.example.com -all", "2001:db8::1", &mut dns);
    assert_eq!(answer.result, SpfResult::Pass);
    assert!(dns.queries.contains(&"AAAA v6.example.com".to_string()));

    let mut dns = MemoryDns::new().with_a("mail.example.com", &["192.0.2.10"]);
    let answer = evaluate("v=spf1 a:mail.example.com -all", "192.0.2.99", &mut dns);
    assert_eq!(answer.result, SpfResult::Fail);

    let mut dns = MemoryDns::new().with_a_error("mail.example.com", DnsError::TempFail);
    let answer = evaluate("v=spf1 a:mail.example.com -all", "192.0.2.10", &mut dns);
    assert_eq!(answer.result, SpfResult::TempError);
    assert!(matches!(answer.error, Some(SpfError::DnsTempFail { .. })));

    let mut dns = MemoryDns::new().with_a_error("mail.example.com", DnsError::NoData);
    let answer = evaluate("v=spf1 a:mail.example.com -all", "192.0.2.10", &mut dns);
    assert_eq!(answer.result, SpfResult::Fail);
}

#[test]
fn mx_mechanism_resolves_exchanges() {
    let mut dns = MemoryDns::new()
        .with_mx("example.com", &["mx1.example.com", "mx2.example.com"])
        .with_a("mx2.example.com", &["192.0.2.50"]);
    let answer = evaluate("v=spf1 mx -all", "192.0.2.50", &mut dns);
    assert_eq!(answer.result, SpfResult::Pass);
    assert_eq!(answer.evidence[0].mechanism, MechanismKind::Mx);

    let mut dns = MemoryDns::new().with_mx("example.com", &["mx1.example.com"]);
    let answer = evaluate("v=spf1 mx -all", "192.0.2.50", &mut dns);
    assert_eq!(answer.result, SpfResult::Fail);

    let mut dns = MemoryDns::new();
    let answer = evaluate("v=spf1 mx -all", "192.0.2.50", &mut dns);
    assert_eq!(answer.result, SpfResult::Fail);

    let mut dns = MemoryDns::new()
        .with_mx("example.com", &["mx1.example.com"])
        .with_a_error("mx1.example.com", DnsError::TempFail);
    let answer = evaluate("v=spf1 mx -all", "192.0.2.50", &mut dns);
    assert_eq!(answer.result, SpfResult::TempError);

    let mut dns = MemoryDns::new().with_txt_error("example.com", DnsError::TempFail);
    let answer = spf::evaluate("example.com", ip("192.0.2.50"), &mut dns);
    assert_eq!(answer.result, SpfResult::TempError);
}

#[test]
fn mx_mechanism_enforces_the_ten_exchange_limit() {
    let exchanges: Vec<String> = (0..11).map(|index| format!("mx{index}.test")).collect();
    let exchanges: Vec<&str> = exchanges.iter().map(String::as_str).collect();
    let mut dns = MemoryDns::new().with_mx("example.com", &exchanges);
    let answer = evaluate("v=spf1 mx -all", "192.0.2.50", &mut dns);
    assert_eq!(answer.result, SpfResult::PermError);
    assert!(matches!(
        answer.error,
        Some(SpfError::MxRecordLimitExceeded { limit: 10 })
    ));
}

#[test]
fn a_and_mx_default_to_the_checked_domain() {
    let mut dns = MemoryDns::new().with_a("example.com", &["192.0.2.10"]);
    let answer = evaluate("v=spf1 a -all", "192.0.2.10", &mut dns);
    assert_eq!(answer.result, SpfResult::Pass);

    let mut dns = MemoryDns::new()
        .with_mx("example.com", &["mx.example.com"])
        .with_aaaa("mx.example.com", &["2001:db8::5"]);
    let answer = evaluate("v=spf1 mx -all", "2001:db8::5", &mut dns);
    assert_eq!(answer.result, SpfResult::Pass);
}

#[test]
fn exists_always_uses_a_records() {
    let mut dns = MemoryDns::new().with_a("exists.example.com", &["192.0.2.1"]);
    let answer = evaluate(
        "v=spf1 exists:exists.example.com -all",
        "2001:db8::1",
        &mut dns,
    );
    assert_eq!(answer.result, SpfResult::Pass);
    assert_eq!(answer.evidence[0].mechanism, MechanismKind::Exists);
    assert!(dns.queries.contains(&"A exists.example.com".to_string()));

    let mut dns = MemoryDns::new();
    let answer = evaluate(
        "v=spf1 exists:missing.example.com -all",
        "192.0.2.1",
        &mut dns,
    );
    assert_eq!(answer.result, SpfResult::Fail);

    let mut dns = MemoryDns::new().with_a_error("broken.example.com", DnsError::TempFail);
    let answer = evaluate(
        "v=spf1 exists:broken.example.com -all",
        "192.0.2.1",
        &mut dns,
    );
    assert_eq!(answer.result, SpfResult::TempError);
}

#[test]
fn include_passes_only_on_pass_and_propagates_errors() {
    let mut dns = MemoryDns::new().with_txt("_spf.helper.test", &["v=spf1 ip4:192.0.2.0/24 -all"]);
    let answer = evaluate(
        "v=spf1 include:_spf.helper.test -all",
        "192.0.2.5",
        &mut dns,
    );
    assert_eq!(answer.result, SpfResult::Pass);
    assert_eq!(answer.evidence[0].mechanism, MechanismKind::Include);
    assert!(answer.evidence[0].matched);
    assert_eq!(answer.evidence[1].depth, 1);
    assert_eq!(answer.max_depth, 1);

    let mut dns = MemoryDns::new().with_txt("_spf.helper.test", &["v=spf1 ip4:192.0.2.0/24 -all"]);
    let answer = evaluate(
        "v=spf1 include:_spf.helper.test -all",
        "198.51.100.5",
        &mut dns,
    );
    assert_eq!(answer.result, SpfResult::Fail);

    for child in ["v=spf1 ~all", "v=spf1 ?all"] {
        let mut dns = MemoryDns::new().with_txt("_spf.helper.test", &[child]);
        let answer = evaluate(
            "v=spf1 include:_spf.helper.test -all",
            "192.0.2.5",
            &mut dns,
        );
        assert_eq!(answer.result, SpfResult::Fail, "child: {child}");
    }

    let mut dns = MemoryDns::new().with_txt("_spf.helper.test", &["v=spf1 -all", "v=spf1 +all"]);
    let answer = evaluate(
        "v=spf1 include:_spf.helper.test -all",
        "192.0.2.5",
        &mut dns,
    );
    assert_eq!(answer.result, SpfResult::PermError);
    assert!(matches!(
        answer.error,
        Some(SpfError::MultipleRecords { .. })
    ));

    let mut dns = MemoryDns::new();
    let answer = evaluate(
        "v=spf1 include:missing.helper.test -all",
        "192.0.2.5",
        &mut dns,
    );
    assert_eq!(answer.result, SpfResult::PermError);
    assert!(matches!(
        answer.error,
        Some(SpfError::IncludeTargetNoRecord { .. })
    ));

    let mut dns = MemoryDns::new()
        .with_txt("_spf.helper.test", &["v=spf1 a:broken.helper.test -all"])
        .with_a_error("broken.helper.test", DnsError::TempFail);
    let answer = evaluate(
        "v=spf1 include:_spf.helper.test -all",
        "192.0.2.5",
        &mut dns,
    );
    assert_eq!(answer.result, SpfResult::TempError);

    // A ptr inside an included record must never turn into a pass either.
    let mut dns = MemoryDns::new().with_txt("_spf.helper.test", &["v=spf1 ptr -all"]);
    let answer = evaluate(
        "v=spf1 include:_spf.helper.test -all",
        "192.0.2.5",
        &mut dns,
    );
    assert_eq!(answer.result, SpfResult::PermError);
    assert!(matches!(
        answer.error,
        Some(SpfError::UnsupportedMechanism { .. })
    ));

    let mut dns = MemoryDns::new().with_txt("_spf.helper.test", &["v=spf1 ip4:192.0.2.5 -all"]);
    let answer = evaluate(
        "v=spf1 -include:_spf.helper.test -all",
        "192.0.2.5",
        &mut dns,
    );
    assert_eq!(answer.result, SpfResult::Fail);
}

#[test]
fn redirect_result_is_used_directly() {
    let mut dns = MemoryDns::new().with_txt("_spf.helper.test", &["v=spf1 ip4:192.0.2.5 -all"]);
    let answer = evaluate("v=spf1 redirect=_spf.helper.test", "192.0.2.5", &mut dns);
    assert_eq!(answer.result, SpfResult::Pass);
    assert_eq!(answer.evidence[0].mechanism, MechanismKind::Redirect);

    let mut dns = MemoryDns::new().with_txt("_spf.helper.test", &["v=spf1 -all"]);
    let answer = evaluate("v=spf1 redirect=_spf.helper.test", "192.0.2.5", &mut dns);
    assert_eq!(answer.result, SpfResult::Fail);

    let mut dns = MemoryDns::new();
    let answer = evaluate("v=spf1 redirect=_spf.helper.test", "192.0.2.5", &mut dns);
    assert_eq!(answer.result, SpfResult::PermError);
    assert!(matches!(
        answer.error,
        Some(SpfError::RedirectTargetNoRecord { .. })
    ));
}

#[test]
fn all_suppresses_redirect_even_when_it_lists_one() {
    let mut dns = MemoryDns::new();
    let answer = evaluate(
        "v=spf1 -all redirect=_spf.helper.test",
        "192.0.2.5",
        &mut dns,
    );
    assert_eq!(answer.result, SpfResult::Fail);
    assert!(!dns.queries.iter().any(|query| query.contains("helper")));
}

#[test]
fn redirect_and_include_nesting_is_bounded() {
    let limits = Limits {
        max_term_lookups: 50,
        max_nesting: 2,
        max_void_lookups: 2,
    };
    let mut dns = MemoryDns::new()
        .with_txt("r1.test", &["v=spf1 redirect=r2.test"])
        .with_txt("r2.test", &["v=spf1 redirect=r3.test"])
        .with_txt("r3.test", &["v=spf1 +all"]);
    dns.txt.insert(
        "example.com".to_string(),
        Ok(vec!["v=spf1 redirect=r1.test".to_string()]),
    );
    let answer = spf::evaluate_with_limits("example.com", ip("192.0.2.5"), &mut dns, limits);
    assert_eq!(answer.result, SpfResult::PermError);
    assert!(matches!(
        answer.error,
        Some(SpfError::NestingLimitExceeded { limit: 2 })
    ));

    let limits = Limits {
        max_term_lookups: 50,
        max_nesting: 3,
        max_void_lookups: 2,
    };
    let mut dns = MemoryDns::new()
        .with_txt("i1.test", &["v=spf1 include:i2.test -all"])
        .with_txt("i2.test", &["v=spf1 include:i3.test -all"])
        .with_txt("i3.test", &["v=spf1 include:i4.test -all"])
        .with_txt("i4.test", &["v=spf1 +all"]);
    dns.txt.insert(
        "example.com".to_string(),
        Ok(vec!["v=spf1 include:i1.test -all".to_string()]),
    );
    let answer = spf::evaluate_with_limits("example.com", ip("192.0.2.5"), &mut dns, limits);
    assert_eq!(answer.result, SpfResult::PermError);
    assert!(matches!(
        answer.error,
        Some(SpfError::NestingLimitExceeded { limit: 3 })
    ));
}

#[test]
fn default_ten_include_levels_are_allowed() {
    let mut dns = MemoryDns::new();
    for index in 1..=10 {
        let name = format!("i{index}.test");
        let next = if index == 10 {
            "v=spf1 +all".to_string()
        } else {
            format!("v=spf1 include:i{}.test -all", index + 1)
        };
        dns.txt.insert(name, Ok(vec![next]));
    }
    dns.txt.insert(
        "example.com".to_string(),
        Ok(vec!["v=spf1 include:i1.test -all".to_string()]),
    );
    let answer = spf::evaluate("example.com", ip("192.0.2.5"), &mut dns);
    assert_eq!(answer.result, SpfResult::Pass);
    assert_eq!(answer.max_depth, 10);
    assert_eq!(answer.term_lookups, 10);
}

#[test]
fn term_lookup_limit_is_per_rfc_7208() {
    let mut terms = Vec::new();
    for index in 0..11 {
        terms.push(format!("a:host{index}.test"));
    }
    let record = format!("v=spf1 {} -all", terms.join(" "));
    // Non-matching but non-void answers, so the void-lookup limit stays out of the way.
    let mut dns = MemoryDns::new();
    for index in 0..11 {
        dns = dns.with_a(&format!("host{index}.test"), &["198.51.100.1"]);
    }
    let answer = evaluate(&record, "192.0.2.5", &mut dns);
    assert_eq!(answer.result, SpfResult::PermError);
    assert!(matches!(
        answer.error,
        Some(SpfError::TermLookupLimitExceeded { limit: 10 })
    ));
    assert_eq!(answer.term_lookups, 10);
    let address_queries = dns
        .queries
        .iter()
        .filter(|query| query.starts_with("A "))
        .count();
    assert_eq!(address_queries, 10);
}

#[test]
fn void_lookup_limit_is_per_rfc_7208() {
    // Two void lookups (NXDOMAIN `a`, NODATA `mx`) are tolerated.
    let mut dns = MemoryDns::new().with_a("live.test", &["192.0.2.5"]);
    dns.mx.insert("empty.test".to_string(), Ok(Vec::new()));
    let answer = evaluate(
        "v=spf1 a:gone.test mx:empty.test a:live.test -all",
        "192.0.2.5",
        &mut dns,
    );
    assert_eq!(answer.result, SpfResult::Pass);
    assert!(answer.error.is_none());

    // A third void lookup (`exists` NXDOMAIN) is a permerror.
    let mut dns = MemoryDns::new().with_a("live.test", &["192.0.2.5"]);
    dns.mx.insert("empty.test".to_string(), Ok(Vec::new()));
    let answer = evaluate(
        "v=spf1 a:gone.test mx:empty.test exists:gone2.test a:live.test -all",
        "192.0.2.5",
        &mut dns,
    );
    assert_eq!(answer.result, SpfResult::PermError);
    assert!(matches!(
        answer.error,
        Some(SpfError::VoidLookupLimitExceeded { limit: 2 })
    ));

    // The limit is configurable.
    let mut dns = MemoryDns::new().with_a("live.test", &["192.0.2.5"]);
    dns.txt.insert(
        "example.com".to_string(),
        Ok(vec![
            "v=spf1 a:gone.test a:gone2.test a:gone3.test a:live.test -all".to_string(),
        ]),
    );
    let limits = Limits {
        max_void_lookups: 3,
        ..Limits::default()
    };
    let answer = spf::evaluate_with_limits("example.com", ip("192.0.2.5"), &mut dns, limits);
    assert_eq!(answer.result, SpfResult::Pass);
}

#[test]
fn ptr_is_an_explicit_unsupported_permerror() {
    for record in ["v=spf1 ptr -all", "v=spf1 ptr:example.com ~all"] {
        let mut dns = MemoryDns::new();
        let answer = evaluate(record, "192.0.2.5", &mut dns);
        assert_eq!(answer.result, SpfResult::PermError, "record: {record}");
        assert!(
            matches!(answer.error, Some(SpfError::UnsupportedMechanism { .. })),
            "record: {record}, error: {:?}",
            answer.error
        );
    }
}

#[test]
fn macros_are_an_explicit_unsupported_permerror() {
    for record in [
        "v=spf1 exists:%{ir}.bl.example.com -all",
        "v=spf1 a:%{d} -all",
        "v=spf1 include:%{d}.inc.example.com -all",
        "v=spf1 redirect=%{d}._spf.example.com",
    ] {
        let mut dns = MemoryDns::new();
        let answer = evaluate(record, "192.0.2.5", &mut dns);
        assert_eq!(answer.result, SpfResult::PermError, "record: {record}");
        assert!(
            matches!(answer.error, Some(SpfError::UnsupportedMacro { .. })),
            "record: {record}, error: {:?}",
            answer.error
        );
    }
}

#[test]
fn exp_is_only_fetched_for_fail() {
    let mut dns = MemoryDns::new().with_txt("explain.example.com", &["denied"]);
    let answer = evaluate("v=spf1 -all exp=explain.example.com", "192.0.2.5", &mut dns);
    assert_eq!(answer.result, SpfResult::Fail);
    assert_eq!(answer.explanation.as_deref(), Some("denied"));
    assert!(dns.queries.contains(&"TXT explain.example.com".to_string()));

    let mut dns = MemoryDns::new().with_txt("explain.example.com", &["denied"]);
    let answer = evaluate("v=spf1 +all exp=explain.example.com", "192.0.2.5", &mut dns);
    assert_eq!(answer.result, SpfResult::Pass);
    assert!(answer.explanation.is_none());
    assert!(!dns.queries.contains(&"TXT explain.example.com".to_string()));

    let mut dns = MemoryDns::new();
    let answer = evaluate("v=spf1 -all exp=missing.example.com", "192.0.2.5", &mut dns);
    assert_eq!(answer.result, SpfResult::Fail);
    assert!(answer.explanation.is_none());

    let mut dns = MemoryDns::new().with_txt("explain.example.com", &["first", "second"]);
    let answer = evaluate("v=spf1 -all exp=explain.example.com", "192.0.2.5", &mut dns);
    assert_eq!(answer.result, SpfResult::Fail);
    assert!(answer.explanation.is_none());
}

#[test]
fn exp_with_macros_never_changes_the_result() {
    let mut dns = MemoryDns::new();
    let answer = evaluate(
        "v=spf1 -all exp=%{d}.explain.example.com",
        "192.0.2.5",
        &mut dns,
    );
    assert_eq!(answer.result, SpfResult::Fail);
    assert!(answer.explanation.is_none());
    assert!(!dns.queries.iter().any(|query| query.starts_with("TXT %")));
}

#[test]
fn unknown_modifiers_are_ignored_but_duplicate_known_ones_are_invalid() {
    let mut dns = MemoryDns::new();
    let answer = evaluate(
        "v=spf1 unknown=value ip4:192.0.2.7 -all",
        "192.0.2.7",
        &mut dns,
    );
    assert_eq!(answer.result, SpfResult::Pass);

    for record in [
        "v=spf1 -all exp=a.example.com exp=b.example.com",
        "v=spf1 redirect=a.example.com redirect=b.example.com",
    ] {
        let mut dns = MemoryDns::new();
        let answer = evaluate(record, "192.0.2.7", &mut dns);
        assert_eq!(answer.result, SpfResult::PermError, "record: {record}");
    }
}

#[test]
fn evaluate_record_skips_the_identity_txt_lookup() {
    let record = SpfRecord::parse("v=spf1 ip4:192.0.2.5 -all").expect("valid record");
    let mut dns = MemoryDns::new();
    let answer = spf::evaluate_record(
        &record,
        "Example.COM.",
        ip("192.0.2.5"),
        &mut dns,
        Limits::default(),
    );
    assert_eq!(answer.result, SpfResult::Pass);
    assert!(dns.queries.is_empty());
}

#[test]
fn invalid_identity_is_none() {
    let mut dns = MemoryDns::new();
    let answer = spf::evaluate("-bad..domain", ip("192.0.2.5"), &mut dns);
    assert_eq!(answer.result, SpfResult::None);
    assert!(matches!(answer.error, Some(SpfError::InvalidDomain { .. })));
}
