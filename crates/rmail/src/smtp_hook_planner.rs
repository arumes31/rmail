//! Pure SMTP observation-to-decision planner.
//!
//! Combines already-evaluated DNSBL, HELO and FCrDNS observations into one
//! conservative disposition plus an ordered finding list. This module performs
//! no I/O and does not choose SMTP reply text; the hook chain maps [`Action`]
//! to its configured reply.
//!
//! Every condition has an explicit operator action. [`Policy::audit`] ignores
//! everything (findings are still reported); there is no hidden default that
//! silently rejects mail. Precedence is `Reject > Defer > Flag > Ignore`.

use crate::ops_checks::DnsblResult;
use crate::smtp_checks::{FcrdnsVerdict, HeloVerdict};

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
    HeloMissing,
    HeloInvalid,
    HeloMismatch,
    FcrdnsNoPtr,
    FcrdnsMismatch,
    FcrdnsError,
}

impl Condition {
    pub const ALL: [Self; 8] = [
        Self::DnsblListed,
        Self::DnsblError,
        Self::HeloMissing,
        Self::HeloInvalid,
        Self::HeloMismatch,
        Self::FcrdnsNoPtr,
        Self::FcrdnsMismatch,
        Self::FcrdnsError,
    ];

    fn index(self) -> usize {
        self as usize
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

#[derive(Clone, Debug, Default)]
pub struct Observations<'a> {
    /// Operator zone name plus its evaluated result.
    pub dnsbl: &'a [(String, DnsblResult)],
    pub helo: Option<HeloVerdict>,
    pub fcrdns: Option<FcrdnsVerdict>,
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
        Condition::HeloMissing => {
            (observations.helo == Some(HeloVerdict::Missing)).then(|| "missing HELO".to_owned())
        }
        Condition::HeloInvalid => (observations.helo == Some(HeloVerdict::NotHostname))
            .then(|| "invalid HELO hostname".to_owned()),
        Condition::HeloMismatch => (observations.helo == Some(HeloVerdict::AddressLiteralMismatch))
            .then(|| "HELO address literal does not match the peer".to_owned()),
        Condition::FcrdnsNoPtr => {
            (observations.fcrdns == Some(FcrdnsVerdict::NoPtr)).then(|| "no PTR".to_owned())
        }
        Condition::FcrdnsMismatch => (observations.fcrdns == Some(FcrdnsVerdict::ForwardMismatch))
            .then(|| "forward DNS mismatch".to_owned()),
        Condition::FcrdnsError => {
            (observations.fcrdns == Some(FcrdnsVerdict::Error)).then(|| "lookup error".to_owned())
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

    fn dnsbl(zone: &str, result: DnsblResult) -> (String, DnsblResult) {
        (zone.to_owned(), result)
    }

    #[test]
    fn audit_policy_reports_findings_without_acting() {
        let dnsbl = vec![dnsbl("zen.example", DnsblResult::Listed)];
        let observations = Observations {
            dnsbl: &dnsbl,
            helo: Some(HeloVerdict::NotHostname),
            fcrdns: Some(FcrdnsVerdict::NoPtr),
        };
        let outcome = decide(&observations, &Policy::audit());
        assert_eq!(outcome.action, Action::Ignore);
        let conditions: Vec<Condition> = outcome.findings.iter().map(|f| f.condition).collect();
        assert_eq!(
            conditions,
            vec![
                Condition::DnsblListed,
                Condition::HeloInvalid,
                Condition::FcrdnsNoPtr,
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
            .with(Condition::FcrdnsMismatch, Action::Defer)
            .with(Condition::HeloMismatch, Action::Flag);
        let dnsbl = vec![
            dnsbl("zen1.example", DnsblResult::NotListed),
            dnsbl("zen2.example", DnsblResult::Listed),
        ];
        let observations = Observations {
            dnsbl: &dnsbl,
            helo: Some(HeloVerdict::AddressLiteralMismatch),
            fcrdns: Some(FcrdnsVerdict::ForwardMismatch),
        };
        let outcome = decide(&observations, &policy);
        assert_eq!(outcome.action, Action::Reject);
        assert_eq!(outcome.findings.len(), 3);
        assert_eq!(outcome.findings[0].condition, Condition::DnsblListed);
        assert_eq!(outcome.findings[0].action, Action::Reject);
        assert!(outcome.findings[0].detail.contains("zen2.example"));
        assert_eq!(outcome.findings[1].condition, Condition::HeloMismatch);
        assert_eq!(outcome.findings[1].action, Action::Flag);
        assert_eq!(outcome.findings[2].condition, Condition::FcrdnsMismatch);
        assert_eq!(outcome.findings[2].action, Action::Defer);
    }

    #[test]
    fn lookup_errors_are_distinct_findings() {
        let dnsbl = vec![dnsbl("zen.example", DnsblResult::LookupError)];
        let policy = Policy::audit().with(Condition::DnsblError, Action::Defer);
        let observations = Observations {
            dnsbl: &dnsbl,
            fcrdns: Some(FcrdnsVerdict::Error),
            ..Observations::default()
        };
        let outcome = decide(&observations, &policy);
        assert_eq!(outcome.action, Action::Defer);
        let conditions: Vec<Condition> = outcome.findings.iter().map(|f| f.condition).collect();
        assert_eq!(
            conditions,
            vec![Condition::DnsblError, Condition::FcrdnsError]
        );
    }

    #[test]
    fn clean_observations_produce_no_findings() {
        let dnsbl = vec![dnsbl("zen.example", DnsblResult::NotListed)];
        let observations = Observations {
            dnsbl: &dnsbl,
            helo: Some(HeloVerdict::Ok),
            fcrdns: Some(FcrdnsVerdict::Confirmed("mx.example.test".into())),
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
        policy.set(Condition::FcrdnsError, Action::Flag);
        assert_eq!(policy.get(Condition::FcrdnsError), Action::Flag);
        let policy = policy.with(Condition::DnsblListed, Action::Defer);
        assert_eq!(policy.get(Condition::DnsblListed), Action::Defer);
        assert_eq!(policy.get(Condition::DnsblError), Action::Ignore);
        for (index, condition) in Condition::ALL.into_iter().enumerate() {
            assert_eq!(condition.index(), index);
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
