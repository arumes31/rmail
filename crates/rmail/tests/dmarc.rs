//! Integration tests for DMARC parsing, alignment, and disposition.

use std::net::{Ipv4Addr, Ipv6Addr};

use rmail::dmarc::{
    self, AlignmentMode, DkimAuthResult, DkimResult, DmarcDisposition, DmarcError, DmarcInput,
    DmarcReason, DmarcRecord, FailureOptions, PctOutcome, SpfAuthResult,
};
use rmail::spf::{self, DnsError, DnsResolver, MxRecord, SpfResult};

fn record(text: &str) -> DmarcRecord {
    DmarcRecord::parse(text).unwrap_or_else(|error| panic!("record {text:?}: {error}"))
}

fn spf(domain: &str, result: SpfResult) -> SpfAuthResult {
    SpfAuthResult {
        domain: domain.to_string(),
        result,
    }
}

fn dkim(domain: &str, result: DkimResult) -> DkimAuthResult {
    DkimAuthResult {
        domain: domain.to_string(),
        result,
    }
}

fn evaluate(record: &DmarcRecord, input: &DmarcInput) -> dmarc::DmarcEvaluation {
    dmarc::evaluate(record, input).expect("valid From domain")
}

#[test]
fn parses_every_supported_tag() {
    let parsed = record(
        "v=DMARC1; p=reject; sp=quarantine; adkim=s; aspf=r; pct=50; \
         rua=mailto:aggregate@example.com,mailto:backup@example.net!50m; \
         ruf=mailto:forensic@example.com; fo=1:d:s",
    );
    assert_eq!(parsed.policy, DmarcDisposition::Reject);
    assert_eq!(parsed.subdomain_policy, Some(DmarcDisposition::Quarantine));
    assert_eq!(parsed.adkim, AlignmentMode::Strict);
    assert_eq!(parsed.aspf, AlignmentMode::Relaxed);
    assert_eq!(parsed.pct, 50);
    assert_eq!(
        parsed.rua,
        vec![
            "mailto:aggregate@example.com".to_string(),
            "mailto:backup@example.net!50m".to_string()
        ]
    );
    assert_eq!(parsed.ruf, vec!["mailto:forensic@example.com".to_string()]);
    assert_eq!(
        parsed.fo,
        FailureOptions {
            all_failures: true,
            dkim_failure: true,
            spf_failure: true,
        }
    );
}

#[test]
fn applies_defaults() {
    let parsed = record("v=DMARC1; p=none");
    assert_eq!(parsed.policy, DmarcDisposition::None);
    assert_eq!(parsed.subdomain_policy, None);
    assert_eq!(parsed.adkim, AlignmentMode::Relaxed);
    assert_eq!(parsed.aspf, AlignmentMode::Relaxed);
    assert_eq!(parsed.pct, 100);
    assert!(parsed.rua.is_empty());
    assert!(parsed.ruf.is_empty());
    assert_eq!(parsed.fo, FailureOptions::default());
}

#[test]
fn version_tag_must_be_first_and_exact() {
    for text in [
        "",
        "p=reject",
        "p=reject; v=DMARC1",
        "v=dmarc1; p=reject",
        "v=DMARC1; p=reject; v=DMARC1",
        "v=DMARC1",
    ] {
        let result = DmarcRecord::parse(text);
        assert!(
            matches!(result, Err(DmarcError::InvalidRecord { .. })),
            "text: {text:?} => {result:?}"
        );
    }
}

#[test]
fn validates_known_tag_values() {
    for text in [
        "v=DMARC1; p=maybe",
        "v=DMARC1; p=none; sp=maybe",
        "v=DMARC1; p=none; adkim=x",
        "v=DMARC1; p=none; aspf=x",
        "v=DMARC1; p=none; pct=101",
        "v=DMARC1; p=none; pct=-1",
        "v=DMARC1; p=none; pct=abc",
        "v=DMARC1; p=none; pct=",
        "v=DMARC1; p=none; fo=z",
        "v=DMARC1; p=none; fo=0:1",
        "v=DMARC1; p=none; p=reject",
        "v=DMARC1; p=none; sp=reject; sp=quarantine",
    ] {
        let result = DmarcRecord::parse(text);
        assert!(
            matches!(result, Err(DmarcError::InvalidRecord { .. })),
            "text: {text:?} => {result:?}"
        );
    }
}

#[test]
fn tag_literals_are_case_insensitive_but_version_value_is_not() {
    let parsed = record("V = DMARC1 ; P = REJECT ; ADKIM = S ; ASPF = R");
    assert_eq!(parsed.policy, DmarcDisposition::Reject);
    assert_eq!(parsed.adkim, AlignmentMode::Strict);
    assert_eq!(parsed.aspf, AlignmentMode::Relaxed);

    let parsed = record("v=DMARC1; p=none; pct=0");
    assert_eq!(parsed.pct, 0);
    let parsed = record("v=DMARC1; p=none; pct=100");
    assert_eq!(parsed.pct, 100);
}

#[test]
fn unknown_tags_are_ignored() {
    let parsed = record("v=DMARC1; p=none; rf=afrf; ri=3600; np=none; x=1; x=2");
    assert_eq!(parsed.policy, DmarcDisposition::None);
}

#[test]
fn reporting_uris_are_validated_and_filtered() {
    let parsed = record(
        "v=DMARC1; p=none; \
         rua=mailto:a@example.com!10m, https://example.com/report, not-a-uri, \
         mailto:b@example.net, mailto:bad@bad..domain, mailto:@example.com; \
         ruf=mailto:f@example.com!123, MAILTO:F2@EXAMPLE.COM!2G",
    );
    assert_eq!(
        parsed.rua,
        vec![
            "mailto:a@example.com!10m".to_string(),
            "mailto:b@example.net".to_string()
        ]
    );
    assert_eq!(
        parsed.ruf,
        vec![
            "mailto:f@example.com!123".to_string(),
            "mailto:F2@EXAMPLE.COM!2g".to_string()
        ]
    );
}

#[test]
fn failure_options_parse() {
    assert_eq!(
        record("v=DMARC1; p=none; fo=0").fo,
        FailureOptions::default()
    );
    assert_eq!(
        record("v=DMARC1; p=none; fo=1").fo,
        FailureOptions {
            all_failures: true,
            ..FailureOptions::default()
        }
    );
    assert_eq!(
        record("v=DMARC1; p=none; fo=d:s").fo,
        FailureOptions {
            dkim_failure: true,
            spf_failure: true,
            all_failures: false,
        }
    );
}

#[test]
fn text_record_selection_is_explicit() {
    let none: Vec<String> = Vec::new();
    assert_eq!(
        DmarcRecord::from_txt_records(&none),
        Err(DmarcError::MissingRecord)
    );

    let unrelated = vec![
        "google-site-verification=token".to_string(),
        "v=spf1 -all".to_string(),
    ];
    assert_eq!(
        DmarcRecord::from_txt_records(&unrelated),
        Err(DmarcError::MissingRecord)
    );

    let one = vec![
        "google-site-verification=token".to_string(),
        "v=DMARC1; p=reject".to_string(),
    ];
    let parsed = DmarcRecord::from_txt_records(&one).expect("one DMARC record");
    assert_eq!(parsed.policy, DmarcDisposition::Reject);

    let two = vec![
        "v=DMARC1; p=none".to_string(),
        "v=DMARC1; p=reject".to_string(),
    ];
    assert_eq!(
        DmarcRecord::from_txt_records(&two),
        Err(DmarcError::MultipleRecords)
    );

    let malformed = vec!["v=DMARC1; p=bogus".to_string()];
    assert!(matches!(
        DmarcRecord::from_txt_records(&malformed),
        Err(DmarcError::InvalidRecord { .. })
    ));
}

#[test]
fn spf_relaxed_alignment_accepts_shared_organizational_suffix() {
    let parsed = record("v=DMARC1; p=reject");

    let mut input = DmarcInput::new("example.com");
    input.spf = Some(spf("mail.example.com", SpfResult::Pass));
    let evaluation = evaluate(&parsed, &input);
    assert!(evaluation.alignment.spf);
    assert_eq!(
        evaluation.alignment.spf_domain.as_deref(),
        Some("mail.example.com")
    );
    assert_eq!(evaluation.disposition, DmarcDisposition::None);
    assert_eq!(evaluation.reason, DmarcReason::Aligned);
    assert_eq!(evaluation.pct_outcome, PctOutcome::NotApplicable);

    // The authenticated domain may also be the parent of the From domain.
    let mut input = DmarcInput::new("news.example.com");
    input.spf = Some(spf("example.com", SpfResult::Pass));
    assert!(evaluate(&parsed, &input).alignment.spf);

    let mut input = DmarcInput::new("example.com");
    input.spf = Some(spf("mail.example.net", SpfResult::Pass));
    let evaluation = evaluate(&parsed, &input);
    assert!(!evaluation.alignment.spf);
    assert_eq!(evaluation.disposition, DmarcDisposition::Reject);
    assert_eq!(evaluation.reason, DmarcReason::PolicyApplied);
}

#[test]
fn spf_strict_alignment_requires_an_exact_domain() {
    let parsed = record("v=DMARC1; p=reject; aspf=s");

    let mut input = DmarcInput::new("example.com");
    input.spf = Some(spf("mail.example.com", SpfResult::Pass));
    let evaluation = evaluate(&parsed, &input);
    assert!(!evaluation.alignment.spf);
    assert_eq!(evaluation.disposition, DmarcDisposition::Reject);

    let mut input = DmarcInput::new("Example.COM.");
    input.spf = Some(spf("example.com.", SpfResult::Pass));
    assert!(evaluate(&parsed, &input).alignment.spf);
}

#[test]
fn non_pass_spf_results_never_align() {
    let parsed = record("v=DMARC1; p=reject");
    for result in [
        SpfResult::None,
        SpfResult::Neutral,
        SpfResult::Fail,
        SpfResult::SoftFail,
        SpfResult::TempError,
        SpfResult::PermError,
    ] {
        let mut input = DmarcInput::new("example.com");
        input.spf = Some(spf("example.com", result));
        let evaluation = evaluate(&parsed, &input);
        assert!(!evaluation.alignment.spf, "result: {result}");
        assert_eq!(evaluation.disposition, DmarcDisposition::Reject);
    }
}

#[test]
fn dkim_alignment_supports_relaxed_strict_and_multiple_signatures() {
    let relaxed = record("v=DMARC1; p=reject");
    let mut input = DmarcInput::new("example.com");
    input.dkim = vec![dkim("mail.example.com", DkimResult::Pass)];
    let evaluation = evaluate(&relaxed, &input);
    assert!(evaluation.alignment.dkim);
    assert_eq!(
        evaluation.alignment.dkim_domain.as_deref(),
        Some("mail.example.com")
    );

    let strict = record("v=DMARC1; p=reject; adkim=s");
    let mut input = DmarcInput::new("example.com");
    input.dkim = vec![dkim("mail.example.com", DkimResult::Pass)];
    assert!(!evaluate(&strict, &input).alignment.dkim);

    let mut input = DmarcInput::new("example.com");
    input.dkim = vec![
        dkim("mail.example.com", DkimResult::Fail),
        dkim("unrelated.example.net", DkimResult::Pass),
        dkim("example.com", DkimResult::Pass),
    ];
    assert!(evaluate(&strict, &input).alignment.dkim);

    let mut input = DmarcInput::new("example.com");
    input.dkim = vec![dkim("example.com", DkimResult::Fail)];
    let evaluation = evaluate(&relaxed, &input);
    assert!(!evaluation.alignment.dkim);
    assert_eq!(evaluation.disposition, DmarcDisposition::Reject);
}

#[test]
fn each_policy_value_maps_to_a_typed_disposition() {
    let mut input = DmarcInput::new("example.com");
    input.pct_selector = 0;

    let evaluation = evaluate(&record("v=DMARC1; p=reject"), &input);
    assert_eq!(evaluation.disposition, DmarcDisposition::Reject);
    assert_eq!(evaluation.reason, DmarcReason::PolicyApplied);
    assert_eq!(evaluation.pct_outcome, PctOutcome::Applied);

    let evaluation = evaluate(&record("v=DMARC1; p=quarantine"), &input);
    assert_eq!(evaluation.disposition, DmarcDisposition::Quarantine);

    let evaluation = evaluate(&record("v=DMARC1; p=none"), &input);
    assert_eq!(evaluation.disposition, DmarcDisposition::None);
    assert_eq!(evaluation.reason, DmarcReason::PolicyNone);
    assert_eq!(evaluation.pct_outcome, PctOutcome::NotApplicable);

    let mut aligned = DmarcInput::new("example.com");
    aligned.spf = Some(spf("example.com", SpfResult::Pass));
    let evaluation = evaluate(&record("v=DMARC1; p=reject"), &aligned);
    assert_eq!(evaluation.disposition, DmarcDisposition::None);
    assert_eq!(evaluation.reason, DmarcReason::Aligned);
    assert!(evaluation.is_aligned());
}

#[test]
fn subdomain_policy_applies_only_to_inherited_records() {
    let parsed = record("v=DMARC1; p=reject; sp=quarantine");
    assert_eq!(parsed.effective_policy(false), DmarcDisposition::Reject);
    assert_eq!(parsed.effective_policy(true), DmarcDisposition::Quarantine);

    let mut input = DmarcInput::new("sub.example.com");
    input.organizational_subdomain = true;
    let evaluation = evaluate(&parsed, &input);
    assert_eq!(evaluation.policy, DmarcDisposition::Quarantine);
    assert_eq!(evaluation.disposition, DmarcDisposition::Quarantine);

    let mut input = DmarcInput::new("sub.example.com");
    input.organizational_subdomain = false;
    assert_eq!(
        evaluate(&parsed, &input).disposition,
        DmarcDisposition::Reject
    );

    let no_sp = record("v=DMARC1; p=reject");
    let mut input = DmarcInput::new("sub.example.com");
    input.organizational_subdomain = true;
    assert_eq!(
        evaluate(&no_sp, &input).disposition,
        DmarcDisposition::Reject
    );
}

#[test]
fn pct_sampling_is_deterministic() {
    let parsed = record("v=DMARC1; p=reject; pct=50");
    for selector in [0, 1, 49] {
        let mut input = DmarcInput::new("example.com");
        input.pct_selector = selector;
        let first = evaluate(&parsed, &input);
        let second = evaluate(&parsed, &input);
        assert_eq!(first, second, "selector: {selector}");
        assert_eq!(first.disposition, DmarcDisposition::Reject);
        assert_eq!(first.pct_outcome, PctOutcome::Applied);
    }
    for selector in [50, 51, 99] {
        let mut input = DmarcInput::new("example.com");
        input.pct_selector = selector;
        let evaluation = evaluate(&parsed, &input);
        assert_eq!(evaluation.disposition, DmarcDisposition::None);
        assert_eq!(evaluation.reason, DmarcReason::SampledOut);
        assert_eq!(evaluation.pct_outcome, PctOutcome::SampledOut);
        assert_eq!(evaluation.policy, DmarcDisposition::Reject);
    }

    let zero = record("v=DMARC1; p=reject; pct=0");
    for selector in [0, 99] {
        let mut input = DmarcInput::new("example.com");
        input.pct_selector = selector;
        assert_eq!(evaluate(&zero, &input).disposition, DmarcDisposition::None);
    }

    let full = record("v=DMARC1; p=reject; pct=100");
    let mut input = DmarcInput::new("example.com");
    input.pct_selector = 99;
    assert_eq!(
        evaluate(&full, &input).disposition,
        DmarcDisposition::Reject
    );
}

#[test]
fn pct_does_not_weaken_an_aligned_pass() {
    let parsed = record("v=DMARC1; p=reject; pct=0");
    let mut input = DmarcInput::new("example.com");
    input.spf = Some(spf("example.com", SpfResult::Pass));
    let evaluation = evaluate(&parsed, &input);
    assert_eq!(evaluation.disposition, DmarcDisposition::None);
    assert_eq!(evaluation.reason, DmarcReason::Aligned);
    assert_eq!(evaluation.pct_outcome, PctOutcome::NotApplicable);
}

#[test]
fn malformed_from_domain_is_explicit() {
    let parsed = record("v=DMARC1; p=none");
    for from in [
        "",
        "-bad.example.com",
        "bad..example.com",
        "bad domain.test",
    ] {
        let input = DmarcInput::new(from);
        let result = dmarc::evaluate(&parsed, &input);
        assert!(
            matches!(result, Err(DmarcError::InvalidFromDomain { .. })),
            "from: {from:?} => {result:?}"
        );
    }
}

#[test]
fn evaluate_records_reports_missing_and_ambiguous_policies() {
    let input = DmarcInput::new("example.com");
    let none: Vec<String> = Vec::new();
    assert_eq!(
        dmarc::evaluate_records(&none, &input),
        Err(DmarcError::MissingRecord)
    );

    let two = vec![
        "v=DMARC1; p=none".to_string(),
        "v=DMARC1; p=reject".to_string(),
    ];
    assert_eq!(
        dmarc::evaluate_records(&two, &input),
        Err(DmarcError::MultipleRecords)
    );

    let one = vec!["v=DMARC1; p=reject".to_string()];
    let evaluation = dmarc::evaluate_records(&one, &input).expect("valid record");
    assert_eq!(evaluation.disposition, DmarcDisposition::Reject);
}

struct StaticSpfDns {
    records: Vec<String>,
}

impl DnsResolver for StaticSpfDns {
    fn txt(&mut self, name: &str) -> Result<Vec<String>, DnsError> {
        if name == "example.com" {
            Ok(self.records.clone())
        } else {
            Err(DnsError::NxDomain)
        }
    }

    fn a(&mut self, _name: &str) -> Result<Vec<Ipv4Addr>, DnsError> {
        Err(DnsError::NxDomain)
    }

    fn aaaa(&mut self, _name: &str) -> Result<Vec<Ipv6Addr>, DnsError> {
        Err(DnsError::NxDomain)
    }

    fn mx(&mut self, _name: &str) -> Result<Vec<MxRecord>, DnsError> {
        Err(DnsError::NxDomain)
    }
}

#[test]
fn spf_answer_feeds_dmarc_alignment() {
    let mut resolver = StaticSpfDns {
        records: vec!["v=spf1 ip4:192.0.2.1 -all".to_string()],
    };
    let answer = spf::evaluate(
        "example.com",
        "192.0.2.1".parse().expect("client IP"),
        &mut resolver,
    );
    assert_eq!(answer.result, SpfResult::Pass);

    let mut input = DmarcInput::new("example.com");
    input.spf = Some(SpfAuthResult::from_answer("example.com", &answer));
    let evaluation = evaluate(&record("v=DMARC1; p=reject"), &input);
    assert!(evaluation.alignment.spf);
    assert_eq!(evaluation.disposition, DmarcDisposition::None);
    assert_eq!(evaluation.reason, DmarcReason::Aligned);
}
