//! Integration coverage for the pure antispam policy surface.
//!
//! Every test drives the public `rmail::antispam` API only. The suite pins
//! the documented threshold boundaries, the tier-0 heuristic adjustment, the
//! 70/30 LLM combination, and the fail-open regression: a malformed classifier
//! answer is `Verdict::Unavailable`, never `Clean` and never an `Err`.

use std::collections::BTreeMap;

use rmail::antispam::{
    AntispamConfig, AntispamError, AttachmentDescriptor, ClassifierAnswer, Disposition,
    HeuristicReport, HeuristicSignals, Limits, LlmAnswer, MessageSnapshot, PolicyInput, ReasonCode,
    ScoreAnswer, SidecarEndpoint, SnapshotParts, Thresholds, Tier, UnavailableReason, Verdict,
    analyze_heuristics, decide, decide_policy, needs_llm,
};

fn endpoint(port: u16, path: &str) -> SidecarEndpoint {
    SidecarEndpoint::parse(&format!("http://127.0.0.1:{port}{path}"))
        .expect("local plain-HTTP endpoint should parse")
}

/// A well-formed classifier answer: all four required `noul` questions plus the
/// ordered `risk` score.
fn answer(spam: f32, phishing: f32) -> ClassifierAnswer {
    let mut nouls = BTreeMap::new();
    nouls.insert("is_spam".to_owned(), spam);
    nouls.insert("is_phishing".to_owned(), phishing);
    nouls.insert("is_bulk".to_owned(), 0.0);
    nouls.insert("is_auto_reply".to_owned(), 0.0);

    let mut probabilities = BTreeMap::new();
    probabilities.insert("0".to_owned(), 0.01);
    probabilities.insert("1".to_owned(), 0.04);
    probabilities.insert("2".to_owned(), 0.20);
    probabilities.insert("3".to_owned(), 0.75);

    let mut scores = BTreeMap::new();
    scores.insert(
        "risk".to_owned(),
        ScoreAnswer {
            score: 2.0,
            probabilities,
            confidence: 0.91,
        },
    );

    ClassifierAnswer {
        model: "classifier-test".to_owned(),
        nouls,
        scores,
        choices: BTreeMap::new(),
    }
}

fn llm(is_spam: bool, is_phishing: bool, risk: u8) -> LlmAnswer {
    LlmAnswer {
        is_spam,
        is_phishing,
        risk,
        reason: if is_phishing {
            ReasonCode::Phishing
        } else if is_spam {
            ReasonCode::Bulk
        } else {
            ReasonCode::None
        },
    }
}

/// A message whose authentication is fully aligned. The heuristic report must
/// score the documented -0.30.
fn clean_snapshot() -> MessageSnapshot {
    MessageSnapshot::build(
        SnapshotParts {
            helo: Some("mx.example.com".to_owned()),
            peer_ip: Some("192.0.2.10".parse().expect("peer ip")),
            mail_from: Some("bounce@example.com".to_owned()),
            rcpt_count: 1,
            from: vec!["Alice <alice@example.com>".to_owned()],
            return_path: vec!["bounce@example.com".to_owned()],
            reply_to: vec!["reply@example.com".to_owned()],
            subject: Some("Lunch on Friday".to_owned()),
            message_id: Some("<lunch@example.com>".to_owned()),
            date: Some("Sun, 08 Nov 2026 10:00:00 +0000".to_owned()),
            received: vec!["from mx.example.com by inbox.example.com".to_owned()],
            auth_results: vec![
                "mx.example.com; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; dmarc=pass"
                    .to_owned(),
            ],
            auth_results_trusted: true,
            body_text: Some("See you at noon.".to_owned()),
            ..SnapshotParts::default()
        },
        &Limits::default(),
    )
    .expect("clean snapshot should build")
}

/// A message with failing authentication, identity mismatches, an IP-literal
/// URL, a shortener and an executable attachment. The delta saturates at 1.0.
fn phishing_snapshot() -> MessageSnapshot {
    MessageSnapshot::build(
        SnapshotParts {
            helo: Some("mx.evil.test".to_owned()),
            mail_from: Some("bounce@other.test".to_owned()),
            rcpt_count: 1,
            from: vec!["\"billing@bank.example\" <alice@evil.test>".to_owned()],
            return_path: vec!["bounce@other.test".to_owned()],
            reply_to: vec!["reply@another.test".to_owned()],
            subject: Some("Verify your account now".to_owned()),
            auth_results: vec![
                "mx.test; spf=fail smtp.mailfrom=evil.test; dkim=fail header.d=evil.test; dmarc=fail"
                    .to_owned(),
            ],
            auth_results_trusted: true,
            body_text: Some("Confirm your password now.".to_owned()),
            urls: vec![
                "http://192.0.2.1/login".to_owned(),
                "https://bit.ly/x".to_owned(),
            ],
            attachments: vec![AttachmentDescriptor {
                name: "invoice.pdf.exe".to_owned(),
                media_type: "application/octet-stream".to_owned(),
                size: 1024,
                sha256: None,
            }],
            html_only: true,
            ..SnapshotParts::default()
        },
        &Limits::default(),
    )
    .expect("phishing snapshot should build")
}

fn clean_report() -> HeuristicReport {
    analyze_heuristics(&clean_snapshot())
}

fn phishing_report() -> HeuristicReport {
    analyze_heuristics(&phishing_snapshot())
}

/// A report with no heuristic signal, so policy boundaries can be asserted on
/// the classifier score alone.
fn neutral_report() -> HeuristicReport {
    HeuristicReport {
        signals: HeuristicSignals::default(),
        delta: 0.0,
        reasons: Vec::new(),
    }
}

fn policy_verdict(
    thresholds: &Thresholds,
    heuristics: &HeuristicReport,
    spam: f32,
    phishing: f32,
    llm_answer: Option<&LlmAnswer>,
) -> Verdict {
    decide_policy(PolicyInput {
        thresholds,
        heuristics,
        spam,
        phishing,
        llm: llm_answer,
    })
}

fn default_verdict(spam: f32, phishing: f32) -> Verdict {
    let heuristics = neutral_report();
    policy_verdict(&Thresholds::default(), &heuristics, spam, phishing, None)
}

fn invalid_answer() -> Verdict {
    Verdict::Unavailable {
        tier: Tier::Classifier,
        reason: UnavailableReason::InvalidAnswer,
    }
}

#[test]
fn heuristic_fixtures_have_the_documented_deltas() {
    let clean = clean_report();
    assert!(
        (clean.delta + 0.30).abs() < 1e-6,
        "clean delta was {}",
        clean.delta
    );
    assert!(clean.reasons.contains(&"auth_aligned"));

    let phishing = phishing_report();
    assert!(
        phishing.delta > 0.5,
        "phishing delta was {}",
        phishing.delta
    );
    assert!(phishing.reasons.contains(&"dmarc_fail"));
    assert!(phishing.reasons.contains(&"ip_literal_url"));
}

#[test]
fn default_thresholds_are_inclusive_at_every_boundary() {
    assert_eq!(default_verdict(0.34, 0.0), Verdict::Clean);
    assert_eq!(default_verdict(0.35, 0.0), Verdict::Suspect);
    assert_eq!(default_verdict(0.64, 0.0), Verdict::Suspect);
    assert_eq!(default_verdict(0.65, 0.0), Verdict::Spam);
    assert_eq!(default_verdict(0.89, 0.0), Verdict::Spam);
    assert_eq!(default_verdict(0.0, 0.90), Verdict::Phishing);
}

#[test]
fn heuristic_delta_shifts_the_spam_band() {
    let thresholds = Thresholds::default();
    let neutral = neutral_report();
    let clean = clean_report();
    let phishing = phishing_report();

    // 0.60 + 1.0 * 0.20 = 0.80 crosses the 0.65 spam boundary.
    assert_eq!(
        policy_verdict(&thresholds, &neutral, 0.60, 0.0, None),
        Verdict::Suspect
    );
    assert_eq!(
        policy_verdict(&thresholds, &phishing, 0.60, 0.0, None),
        Verdict::Spam
    );

    // 0.66 - 0.30 * 0.20 = 0.60 falls back into the suspect band.
    assert_eq!(
        policy_verdict(&thresholds, &neutral, 0.66, 0.0, None),
        Verdict::Spam
    );
    assert_eq!(
        policy_verdict(&thresholds, &clean, 0.66, 0.0, None),
        Verdict::Suspect
    );

    // Only the internal heuristic-adjusted sum may clamp.
    assert_eq!(
        policy_verdict(&thresholds, &phishing, 1.0, 0.0, None),
        Verdict::Spam
    );
}

#[test]
fn heuristics_cannot_fabricate_phishing() {
    let thresholds = Thresholds::default();
    let phishing = phishing_report();

    // A saturated positive delta still only reaches the spam band.
    assert_eq!(
        policy_verdict(&thresholds, &phishing, 0.50, 0.50, None),
        Verdict::Spam
    );
    assert_eq!(
        policy_verdict(&thresholds, &phishing, 0.40, 0.40, None),
        Verdict::Suspect
    );
    assert_eq!(
        policy_verdict(&thresholds, &phishing, 0.20, 0.20, None),
        Verdict::Suspect
    );
}

#[test]
fn needs_llm_band_is_inclusive_and_non_finite_is_uncertain() {
    let thresholds = Thresholds::default();

    assert!(needs_llm(&thresholds, 0.35, 0.0));
    assert!(needs_llm(&thresholds, 0.65, 0.0));
    assert!(needs_llm(&thresholds, 0.0, 0.35));
    assert!(needs_llm(&thresholds, 0.0, 0.65));

    assert!(!needs_llm(&thresholds, 0.34, 0.0));
    assert!(!needs_llm(&thresholds, 0.66, 0.0));
    assert!(!needs_llm(&thresholds, 0.0, 0.34));
    assert!(!needs_llm(&thresholds, 0.0, 0.66));

    assert!(needs_llm(&thresholds, f32::NAN, 0.0));
    assert!(needs_llm(&thresholds, f32::INFINITY, 0.0));
    assert!(needs_llm(&thresholds, 0.0, f32::NEG_INFINITY));
}

#[test]
fn confident_scores_are_not_reviewed_by_the_llm() {
    let thresholds = Thresholds::default();
    assert!(!needs_llm(&thresholds, 1.0, 0.50));
    assert!(!needs_llm(&thresholds, 0.50, 0.95));
    assert!(needs_llm(&thresholds, 0.50, 0.50));
}

#[test]
fn llm_upgrades_and_downgrades_the_gray_band() {
    let thresholds = Thresholds::default();
    let heuristics = neutral_report();

    let upgrade = llm(true, false, 3);
    assert_eq!(
        policy_verdict(&thresholds, &heuristics, 0.55, 0.0, None),
        Verdict::Suspect
    );
    assert_eq!(
        policy_verdict(&thresholds, &heuristics, 0.55, 0.0, Some(&upgrade)),
        Verdict::Spam
    );

    let downgrade = llm(false, false, 0);
    assert_eq!(
        policy_verdict(&thresholds, &heuristics, 0.70, 0.0, None),
        Verdict::Spam
    );
    assert_eq!(
        policy_verdict(&thresholds, &heuristics, 0.70, 0.0, Some(&downgrade)),
        Verdict::Suspect
    );
    // "Not spam" with severe risk clears no harder than with none.
    assert_eq!(
        policy_verdict(
            &thresholds,
            &heuristics,
            0.90,
            0.0,
            Some(&llm(false, false, 3))
        ),
        Verdict::Spam
    );
}

#[test]
fn llm_phishing_floor_and_ceiling_are_exact() {
    let thresholds = Thresholds::default();
    let heuristics = neutral_report();
    let flag = llm(false, true, 0);
    let clear = llm(false, false, 3);

    // Floor: a phishing flag lifts any score to 0.90.
    assert_eq!(
        policy_verdict(&thresholds, &heuristics, 0.10, 0.40, None),
        Verdict::Suspect
    );
    assert_eq!(
        policy_verdict(&thresholds, &heuristics, 0.10, 0.40, Some(&flag)),
        Verdict::Phishing
    );
    assert_eq!(
        policy_verdict(&thresholds, &heuristics, 0.10, 0.89, None),
        Verdict::Spam
    );
    assert_eq!(
        policy_verdict(&thresholds, &heuristics, 0.10, 0.89, Some(&flag)),
        Verdict::Phishing
    );

    // Ceiling: a clean LLM answer caps phishing at 0.70.
    assert_eq!(
        policy_verdict(&thresholds, &heuristics, 0.10, 0.95, None),
        Verdict::Phishing
    );
    assert_eq!(
        policy_verdict(&thresholds, &heuristics, 0.10, 0.95, Some(&clear)),
        Verdict::Spam
    );
}

#[test]
fn llm_combination_uses_the_seventy_thirty_split() {
    let heuristics = neutral_report();
    let spam_answer = llm(true, false, 3); // LLM spam score is exactly 1.0.
    let adjusted_spam = 0.50_f32;
    let expected = 0.70_f32 * adjusted_spam + 0.30_f32 * 1.0_f32;
    assert!(
        (expected - 0.65).abs() < 1e-6,
        "documented combination should be 0.65, got {expected}"
    );

    let at_boundary = Thresholds {
        suspect: expected - 0.10,
        spam: expected,
        phishing: 0.95,
        ..Thresholds::default()
    };
    assert_eq!(
        policy_verdict(
            &at_boundary,
            &heuristics,
            adjusted_spam,
            0.0,
            Some(&spam_answer)
        ),
        Verdict::Spam
    );

    let above_boundary = Thresholds {
        spam: expected + 0.001,
        ..at_boundary
    };
    assert_eq!(
        policy_verdict(
            &above_boundary,
            &heuristics,
            adjusted_spam,
            0.0,
            Some(&spam_answer)
        ),
        Verdict::Suspect
    );
}

#[test]
fn out_of_range_probabilities_are_unavailable() {
    let thresholds = Thresholds::default();
    let heuristics = neutral_report();
    let clean_llm = llm(false, false, 3);

    let cases = [
        (-0.01_f32, 0.0_f32),
        (1.01, 0.0),
        (0.0, -0.01),
        (0.0, 1.01),
        (f32::NAN, 0.0),
        (0.0, f32::NAN),
        (f32::INFINITY, 0.0),
        (f32::NEG_INFINITY, 0.0),
        (0.0, f32::INFINITY),
        (0.0, f32::NEG_INFINITY),
    ];
    for (spam, phishing) in cases {
        assert_eq!(
            policy_verdict(&thresholds, &heuristics, spam, phishing, None),
            invalid_answer(),
            "spam={spam}, phishing={phishing}"
        );
    }

    // A clean LLM answer must not launder an invalid classifier probability.
    assert_eq!(
        policy_verdict(&thresholds, &heuristics, -0.01, 0.0, Some(&clean_llm)),
        invalid_answer()
    );
    assert_eq!(
        policy_verdict(&thresholds, &heuristics, 0.0, 1.01, Some(&clean_llm)),
        invalid_answer()
    );
}

#[test]
fn top_level_decide_missing_is_spam_is_unavailable_not_an_error() {
    let snapshot = clean_snapshot();
    let mut incomplete = answer(0.10, 0.0);
    incomplete.nouls.remove("is_spam");

    let outcome = decide(&Thresholds::default(), &snapshot, &incomplete, None)
        .expect("a missing answer must be a verdict, not an error");
    assert_eq!(outcome.verdict, invalid_answer());

    // The same fail-open rule applies to a probability outside the unit
    // interval: the helper still returns `Unavailable`, never `Clean`.
    let out_of_range = answer(-0.01, 0.0);
    let outcome = decide(&Thresholds::default(), &snapshot, &out_of_range, None)
        .expect("an out-of-range answer must be a verdict, not an error");
    assert_eq!(outcome.verdict, invalid_answer());
}

#[test]
fn verdict_dispositions_map_to_the_documented_actions() {
    assert_eq!(Verdict::Clean.disposition(), Disposition::Deliver);
    assert_eq!(Verdict::Suspect.disposition(), Disposition::StampOnly);
    assert_eq!(Verdict::Spam.disposition(), Disposition::Quarantine);
    assert_eq!(
        Verdict::Phishing.disposition(),
        Disposition::QuarantineAndFlag
    );
    assert_eq!(
        Verdict::Unavailable {
            tier: Tier::Llm,
            reason: UnavailableReason::Timeout,
        }
        .disposition(),
        Disposition::Unavailable
    );
    assert_eq!(invalid_answer().disposition(), Disposition::Unavailable);
}

#[test]
fn config_rejects_invalid_thresholds_and_an_orphan_llm() {
    let classifier = endpoint(8080, "/v1/systemone");
    let llm_endpoint = endpoint(8081, "/completion");
    let limits = Limits::default();

    let invalid = [
        (
            "suspect >= spam",
            Thresholds {
                suspect: 0.70,
                ..Thresholds::default()
            },
        ),
        (
            "spam >= phishing",
            Thresholds {
                spam: 0.95,
                ..Thresholds::default()
            },
        ),
        (
            "gray_low >= gray_high",
            Thresholds {
                gray_low: 0.65,
                gray_high: 0.65,
                ..Thresholds::default()
            },
        ),
        (
            "negative heuristic weight",
            Thresholds {
                heuristic_weight: -0.01,
                ..Thresholds::default()
            },
        ),
    ];
    for (label, thresholds) in invalid {
        let result = AntispamConfig::new(Some(classifier.clone()), None, thresholds, limits);
        assert!(
            matches!(result, Err(AntispamError::InvalidConfig)),
            "{label} must be rejected"
        );
    }

    // Tier 2 without tier 1 is a configuration error.
    let result = AntispamConfig::new(
        None,
        Some(llm_endpoint.clone()),
        Thresholds::default(),
        limits,
    );
    assert!(
        matches!(result, Err(AntispamError::InvalidConfig)),
        "llm without classifier must be rejected"
    );

    // Sanity: the documented configurations are accepted.
    assert!(
        AntispamConfig::new(
            Some(classifier),
            Some(llm_endpoint),
            Thresholds::default(),
            limits
        )
        .is_ok()
    );
    assert!(AntispamConfig::new(None, None, Thresholds::default(), limits).is_ok());
}
