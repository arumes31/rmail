//! Pure SMTP observation-to-decision planner.
//!
//! Combines already-evaluated DNSBL, URIBL, HELO, early-talker, FCrDNS, ASN,
//! GeoIP and p0f observations into one conservative disposition plus an
//! ordered finding list. This module performs no I/O and does not choose SMTP
//! reply text; the hook chain maps [`Action`] to its configured reply.
//!
//! Every condition has an explicit operator action. [`Policy::audit`] ignores
//! everything (findings are still reported); there is no hidden default that
//! silently rejects mail. Precedence is `Reject > Defer > Flag > Ignore`.

use crate::ops_checks::DnsblResult;
use crate::reputation_checks::Decision;
use crate::smtp_checks::{EarlyTalkerVerdict, FcrdnsVerdict, HeloVerdict};
use crate::uribl::{UriblReport, UriblVerdict};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Action {
    #[default]
    Ignore,
    Flag,
    Defer,
    Reject,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Condition {
    DnsblListed,
    DnsblError,
    UriblListed,
    UriblError,
    HeloMissing,
    HeloInvalid,
    HeloMismatch,
    EarlyTalker,
    FcrdnsNoPtr,
    FcrdnsMismatch,
    FcrdnsError,
    AsnReject,
    AsnFlag,
    GeoReject,
    GeoFlag,
    P0fReject,
    P0fFlag,
}

impl Condition {
    pub const ALL: [Self; 17] = [
        Self::DnsblListed,
        Self::DnsblError,
        Self::UriblListed,
        Self::UriblError,
        Self::HeloMissing,
        Self::HeloInvalid,
        Self::HeloMismatch,
        Self::EarlyTalker,
        Self::FcrdnsNoPtr,
        Self::FcrdnsMismatch,
        Self::FcrdnsError,
        Self::AsnReject,
        Self::AsnFlag,
        Self::GeoReject,
        Self::GeoFlag,
        Self::P0fReject,
        Self::P0fFlag,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::DnsblListed => "dnsbl_listed",
            Self::DnsblError => "dnsbl_error",
            Self::UriblListed => "uribl_listed",
            Self::UriblError => "uribl_error",
            Self::HeloMissing => "helo_missing",
            Self::HeloInvalid => "helo_invalid",
            Self::HeloMismatch => "helo_mismatch",
            Self::EarlyTalker => "early_talker",
            Self::FcrdnsNoPtr => "fcrdns_no_ptr",
            Self::FcrdnsMismatch => "fcrdns_mismatch",
            Self::FcrdnsError => "fcrdns_error",
            Self::AsnReject => "asn_reject",
            Self::AsnFlag => "asn_flag",
            Self::GeoReject => "geo_reject",
            Self::GeoFlag => "geo_flag",
            Self::P0fReject => "p0f_reject",
            Self::P0fFlag => "p0f_flag",
        }
    }

    fn index(self) -> usize {
        match self {
            Self::DnsblListed => 0,
            Self::DnsblError => 1,
            Self::UriblListed => 2,
            Self::UriblError => 3,
            Self::HeloMissing => 4,
            Self::HeloInvalid => 5,
            Self::HeloMismatch => 6,
            Self::EarlyTalker => 7,
            Self::FcrdnsNoPtr => 8,
            Self::FcrdnsMismatch => 9,
            Self::FcrdnsError => 10,
            Self::AsnReject => 11,
            Self::AsnFlag => 12,
            Self::GeoReject => 13,
            Self::GeoFlag => 14,
            Self::P0fReject => 15,
            Self::P0fFlag => 16,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    actions: [Action; Condition::ALL.len()],
}

impl Default for Policy {
    fn default() -> Self {
        Self::audit()
    }
}

impl Policy {
    /// Report every finding but take no action.
    pub fn audit() -> Self {
        Self {
            actions: [Action::Ignore; Condition::ALL.len()],
        }
    }

    pub fn get(&self, condition: Condition) -> Action {
        self.actions[condition.index()]
    }

    pub fn set(&mut self, condition: Condition, action: Action) {
        self.actions[condition.index()] = action;
    }

    pub fn with(mut self, condition: Condition, action: Action) -> Self {
        self.set(condition, action);
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub condition: Condition,
    pub action: Action,
    /// Short, bounded evidence (zone/domain names or a static reason).
    pub detail: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub action: Action,
    pub findings: Vec<Finding>,
}

#[derive(Clone, Debug)]
pub struct Observations<'a> {
    /// Operator zone name plus its evaluated result.
    pub dnsbl: &'a [(String, DnsblResult)],
    pub uribl: Option<&'a UriblReport>,
    pub helo: Option<HeloVerdict>,
    pub early_talker: Option<EarlyTalkerVerdict>,
    pub fcrdns: Option<FcrdnsVerdict>,
    pub asn: Decision,
    pub geo: Decision,
    pub p0f: Decision,
}

impl<'a> Default for Observations<'a> {
    fn default() -> Self {
        Self {
            dnsbl: &[],
            uribl: None,
            helo: None,
            early_talker: None,
            fcrdns: None,
            asn: Decision::Unknown,
            geo: Decision::Unknown,
            p0f: Decision::Unknown,
        }
    }
}

/// Aggregate observations in fixed condition order. The outcome is the most
/// severe configured action among triggered conditions.
pub fn decide(observations: &Observations<'_>, policy: &Policy) -> Outcome {
    let mut findings = Vec::new();
    for condition in Condition::ALL {
        let Some(detail) = detail_for(condition, observations) else {
            continue;
        };
        let action = policy.get(condition);
        findings.push(Finding {
            condition,
            action,
            detail,
        });
    }
    let action = findings
        .iter()
        .map(|finding| finding.action)
        .max()
        .unwrap_or(Action::Ignore);
    Outcome { action, findings }
}

fn detail_for(condition: Condition, observations: &Observations<'_>) -> Option<String> {
    match condition {
        Condition::DnsblListed => {
            let zones: Vec<&str> = observations
                .dnsbl
                .iter()
                .filter(|(_, result)| *result == DnsblResult::Listed)
                .map(|(zone, _)| zone.as_str())
                .collect();
            (!zones.is_empty()).then(|| bounded("listed: ", &zones))
        }
        Condition::DnsblError => {
            let zones: Vec<&str> = observations
                .dnsbl
                .iter()
                .filter(|(_, result)| *result == DnsblResult::LookupError)
                .map(|(zone, _)| zone.as_str())
                .collect();
            (!zones.is_empty()).then(|| bounded("lookup error: ", &zones))
        }
        Condition::UriblListed => {
            let report = observations.uribl?;
            let mut listed: Vec<String> = Vec::new();
            for domain in &report.domains {
                if let UriblVerdict::Listed { zones } = &domain.verdict {
                    for zone in zones {
                        listed.push(format!("{}@{}", domain.domain, zone));
                    }
                }
            }
            (!listed.is_empty()).then(|| bounded("listed: ", &listed))
        }
        Condition::UriblError => {
            let report = observations.uribl?;
            let mut details: Vec<String> = Vec::new();
            if report.truncated {
                details.push("report truncated".to_owned());
            }
            for domain in &report.domains {
                if domain.verdict == UriblVerdict::Error {
                    details.push(format!("{} lookup error", domain.domain));
                }
            }
            (!details.is_empty()).then(|| bounded("error: ", &details))
        }
        Condition::HeloMissing => {
            (observations.helo == Some(HeloVerdict::Missing)).then(|| "missing HELO".to_owned())
        }
        Condition::HeloInvalid => (observations.helo == Some(HeloVerdict::NotHostname))
            .then(|| "invalid HELO hostname".to_owned()),
        Condition::HeloMismatch => (observations.helo == Some(HeloVerdict::AddressLiteralMismatch))
            .then(|| "HELO address literal does not match the peer".to_owned()),
        Condition::EarlyTalker => observations
            .early_talker
            .filter(|verdict| *verdict != EarlyTalkerVerdict::Clean)
            .map(|verdict| format!("early talker: {verdict:?}")),
        Condition::FcrdnsNoPtr => {
            (observations.fcrdns == Some(FcrdnsVerdict::NoPtr)).then(|| "no PTR".to_owned())
        }
        Condition::FcrdnsMismatch => (observations.fcrdns == Some(FcrdnsVerdict::ForwardMismatch))
            .then(|| "forward DNS mismatch".to_owned()),
        Condition::FcrdnsError => {
            (observations.fcrdns == Some(FcrdnsVerdict::Error)).then(|| "lookup error".to_owned())
        }
        Condition::AsnReject => {
            (observations.asn == Decision::Reject).then(|| "ASN rejected".to_owned())
        }
        Condition::AsnFlag => {
            (observations.asn == Decision::Flag).then(|| "ASN flagged".to_owned())
        }
        Condition::GeoReject => {
            (observations.geo == Decision::Reject).then(|| "GeoIP rejected".to_owned())
        }
        Condition::GeoFlag => {
            (observations.geo == Decision::Flag).then(|| "GeoIP flagged".to_owned())
        }
        Condition::P0fReject => {
            (observations.p0f == Decision::Reject).then(|| "p0f rejected".to_owned())
        }
        Condition::P0fFlag => {
            (observations.p0f == Decision::Flag).then(|| "p0f flagged".to_owned())
        }
    }
}

fn bounded<T: AsRef<str>>(prefix: &str, parts: &[T]) -> String {
    let mut out = String::from(prefix);
    for (index, part) in parts.iter().take(3).enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.extend(part.as_ref().chars().take(64));
    }
    out.chars().take(240).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uribl::UriblDomain;

    fn dnsbl(zone: &str, result: DnsblResult) -> (String, DnsblResult) {
        (zone.to_owned(), result)
    }

    fn uribl(entries: &[(&str, UriblVerdict)], truncated: bool) -> UriblReport {
        UriblReport {
            domains: entries
                .iter()
                .map(|(domain, verdict)| UriblDomain {
                    domain: (*domain).to_owned(),
                    verdict: verdict.clone(),
                })
                .collect(),
            truncated,
        }
    }

    #[test]
    fn audit_policy_reports_findings_without_acting() {
        let dnsbl = vec![dnsbl("zen.example", DnsblResult::Listed)];
        let report = uribl(&[("example.test", UriblVerdict::Clean)], false);
        let observations = Observations {
            dnsbl: &dnsbl,
            uribl: Some(&report),
            helo: Some(HeloVerdict::NotHostname),
            early_talker: Some(EarlyTalkerVerdict::BeforeGrace),
            fcrdns: Some(FcrdnsVerdict::NoPtr),
            asn: Decision::Reject,
            geo: Decision::Flag,
            p0f: Decision::Unknown,
        };
        let outcome = decide(&observations, &Policy::audit());
        assert_eq!(outcome.action, Action::Ignore);
        let conditions: Vec<Condition> = outcome.findings.iter().map(|f| f.condition).collect();
        assert_eq!(
            conditions,
            vec![
                Condition::DnsblListed,
                Condition::HeloInvalid,
                Condition::EarlyTalker,
                Condition::FcrdnsNoPtr,
                Condition::AsnReject,
                Condition::GeoFlag,
            ]
        );
        assert!(
            outcome
                .findings
                .iter()
                .all(|finding| finding.action == Action::Ignore)
        );
    }

    #[test]
    fn configured_actions_use_conservative_precedence() {
        let policy = Policy::audit()
            .with(Condition::DnsblListed, Action::Reject)
            .with(Condition::UriblListed, Action::Defer)
            .with(Condition::HeloMismatch, Action::Flag);
        let dnsbl = vec![
            dnsbl("zen1.example", DnsblResult::NotListed),
            dnsbl("zen2.example", DnsblResult::Listed),
        ];
        let report = uribl(
            &[(
                "example.test",
                UriblVerdict::Listed {
                    zones: vec!["multi.example".into()],
                },
            )],
            false,
        );
        let observations = Observations {
            dnsbl: &dnsbl,
            uribl: Some(&report),
            helo: Some(HeloVerdict::AddressLiteralMismatch),
            ..Observations::default()
        };
        let outcome = decide(&observations, &policy);
        assert_eq!(outcome.action, Action::Reject);
        assert_eq!(outcome.findings.len(), 3);
        assert_eq!(outcome.findings[0].condition, Condition::DnsblListed);
        assert_eq!(outcome.findings[0].action, Action::Reject);
        assert!(outcome.findings[0].detail.contains("zen2.example"));
        assert_eq!(outcome.findings[1].condition, Condition::UriblListed);
        assert_eq!(outcome.findings[1].action, Action::Defer);
        assert!(
            outcome.findings[1]
                .detail
                .contains("example.test@multi.example")
        );
        assert_eq!(outcome.findings[2].condition, Condition::HeloMismatch);
        assert_eq!(outcome.findings[2].action, Action::Flag);
    }

    #[test]
    fn errors_truncation_and_delivery_checks_are_distinct() {
        let dnsbl = vec![dnsbl("zen.example", DnsblResult::LookupError)];
        let report = uribl(&[("example.test", UriblVerdict::Error)], true);
        let policy = Policy::audit()
            .with(Condition::DnsblError, Action::Defer)
            .with(Condition::UriblError, Action::Reject);
        let observations = Observations {
            dnsbl: &dnsbl,
            uribl: Some(&report),
            early_talker: Some(EarlyTalkerVerdict::BytesBeforeBanner),
            fcrdns: Some(FcrdnsVerdict::ForwardMismatch),
            ..Observations::default()
        };
        let outcome = decide(&observations, &policy);
        assert_eq!(outcome.action, Action::Reject);
        let conditions: Vec<Condition> = outcome.findings.iter().map(|f| f.condition).collect();
        assert_eq!(
            conditions,
            vec![
                Condition::DnsblError,
                Condition::UriblError,
                Condition::EarlyTalker,
                Condition::FcrdnsMismatch
            ]
        );
        assert!(
            outcome
                .findings
                .iter()
                .find(|f| f.condition == Condition::UriblError)
                .unwrap()
                .detail
                .contains("truncated")
        );
    }

    #[test]
    fn clean_observations_produce_no_findings() {
        let dnsbl = vec![dnsbl("zen.example", DnsblResult::NotListed)];
        let report = uribl(&[("example.test", UriblVerdict::Clean)], false);
        let observations = Observations {
            dnsbl: &dnsbl,
            uribl: Some(&report),
            helo: Some(HeloVerdict::Ok),
            early_talker: Some(EarlyTalkerVerdict::Clean),
            fcrdns: Some(FcrdnsVerdict::Confirmed("mx.example.test".into())),
            asn: Decision::Pass,
            geo: Decision::Unknown,
            p0f: Decision::Pass,
        };
        let outcome = decide(&observations, &Policy::default());
        assert_eq!(outcome.action, Action::Ignore);
        assert!(outcome.findings.is_empty());
    }

    #[test]
    fn policy_get_set_and_with_are_indexed() {
        let mut policy = Policy::audit();
        for condition in Condition::ALL {
            assert_eq!(policy.get(condition), Action::Ignore);
        }
        policy.set(Condition::P0fFlag, Action::Flag);
        assert_eq!(policy.get(Condition::P0fFlag), Action::Flag);
        let policy = policy.with(Condition::GeoReject, Action::Defer);
        assert_eq!(policy.get(Condition::GeoReject), Action::Defer);
        assert_eq!(Condition::ALL.len(), 17);
        let mut seen = Vec::new();
        for condition in Condition::ALL {
            assert!(!seen.contains(&condition.as_str()));
            seen.push(condition.as_str());
        }
    }

    #[test]
    fn details_are_bounded_even_with_many_or_long_names() {
        let zones: Vec<(String, DnsblResult)> = (0..10)
            .map(|index| {
                dnsbl(
                    &format!("{}-{}", "z".repeat(120), index),
                    DnsblResult::Listed,
                )
            })
            .collect();
        let observations = Observations {
            dnsbl: &zones,
            ..Observations::default()
        };
        let outcome = decide(&observations, &Policy::audit());
        let detail = &outcome.findings[0].detail;
        assert!(detail.len() <= 240, "{}", detail.len());
        assert!(!detail.contains("z".repeat(121).as_str()));
    }
}
