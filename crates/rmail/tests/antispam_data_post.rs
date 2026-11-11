//! The pure `data_post` seam: quarantine/unavailable intent is carried without
//! mutating a message or publishing a queue job.
//!
//! The adapter has no header, database, or queue parameter. These tests build
//! real outcomes from the public API, pass them through the adapter, and verify
//! the snapshot bytes, JSON, and digest are unchanged.

use std::collections::BTreeMap;

use rmail::antispam::data_post::{DataPostDecision, QuarantineIntent, decide as data_post_decide};
use rmail::antispam::{
    AntispamConfig, ClassifierAnswer, Disposition, Limits, MessageSnapshot, SnapshotParts,
    Thresholds, Tier, UnavailableReason, Verdict, decide, evaluate,
};

fn snapshot() -> MessageSnapshot {
    MessageSnapshot::build(
        SnapshotParts {
            subject: Some("Project status".to_owned()),
            from: vec!["Alice <alice@example.test>".to_owned()],
            body_text: Some("The report is attached. See you on Monday.".to_owned()),
            ..SnapshotParts::default()
        },
        &Limits::default(),
    )
    .expect("snapshot builds")
}

fn answer(spam: f32, phishing: f32) -> ClassifierAnswer {
    ClassifierAnswer {
        model: "test".to_owned(),
        nouls: BTreeMap::from([
            ("is_spam".to_owned(), spam),
            ("is_phishing".to_owned(), phishing),
        ]),
        scores: BTreeMap::new(),
        choices: BTreeMap::new(),
    }
}

#[test]
fn spam_carries_quarantine_and_leaves_snapshot_unchanged() {
    let snapshot = snapshot();
    let before_json = snapshot.state_json().clone();
    let before_bytes = snapshot.state_bytes().to_vec();
    let before_digest = snapshot.digest();

    let outcome =
        decide(&Thresholds::default(), &snapshot, &answer(0.99, 0.0), None).expect("outcome");
    assert_eq!(outcome.verdict, Verdict::Spam);

    let decision = data_post_decide(&outcome);
    assert_eq!(decision.disposition, Disposition::Quarantine);
    let intent = decision.quarantine.expect("quarantine intent");
    assert_eq!(intent.digest, before_digest);
    assert!(!intent.flagged);
    assert_eq!(decision.digest, before_digest);
    assert!(decision.unavailable.is_none());

    // The adapter only borrowed the outcome; the message snapshot is unchanged.
    assert_eq!(snapshot.state_json(), &before_json);
    assert_eq!(snapshot.state_bytes(), before_bytes.as_slice());
    assert_eq!(snapshot.digest(), before_digest);
}

#[test]
fn phishing_carries_a_flagged_quarantine() {
    let snapshot = snapshot();
    let outcome =
        decide(&Thresholds::default(), &snapshot, &answer(0.0, 0.99), None).expect("outcome");
    assert_eq!(outcome.verdict, Verdict::Phishing);

    let decision = data_post_decide(&outcome);
    assert_eq!(decision.disposition, Disposition::QuarantineAndFlag);
    assert!(decision.quarantine.expect("quarantine intent").flagged);
    assert!(decision.unavailable.is_none());
}

#[test]
fn suspect_stamps_only_and_never_quarantines() {
    let snapshot = snapshot();
    let outcome =
        decide(&Thresholds::default(), &snapshot, &answer(0.50, 0.0), None).expect("outcome");
    assert_eq!(outcome.verdict, Verdict::Suspect);

    let decision = data_post_decide(&outcome);
    assert_eq!(decision.disposition, Disposition::StampOnly);
    assert!(decision.quarantine.is_none());
    assert!(decision.unavailable.is_none());
}

#[tokio::test]
async fn unavailable_is_carried_and_never_becomes_quarantine() {
    let snapshot = snapshot();
    let config =
        AntispamConfig::new(None, None, Thresholds::default(), Limits::default()).expect("config");
    let outcome = evaluate(&config, &snapshot).await.expect("outcome");
    assert_eq!(
        outcome.verdict,
        Verdict::Unavailable {
            tier: Tier::Classifier,
            reason: UnavailableReason::Disabled,
        }
    );

    let decision = data_post_decide(&outcome);
    assert_eq!(decision.disposition, Disposition::Unavailable);
    assert_eq!(decision.unavailable, Some(UnavailableReason::Disabled));
    assert!(decision.quarantine.is_none());
    assert_eq!(decision.digest, snapshot.digest());
}

#[test]
fn missing_answer_is_unavailable_not_quarantine() {
    let snapshot = snapshot();
    let answer = ClassifierAnswer {
        model: "test".to_owned(),
        nouls: BTreeMap::from([("is_phishing".to_owned(), 0.0)]),
        scores: BTreeMap::new(),
        choices: BTreeMap::new(),
    };
    let outcome = decide(&Thresholds::default(), &snapshot, &answer, None).expect("outcome");
    assert_eq!(
        outcome.verdict,
        Verdict::Unavailable {
            tier: Tier::Classifier,
            reason: UnavailableReason::InvalidAnswer,
        }
    );

    let decision = data_post_decide(&outcome);
    assert_eq!(decision.disposition, Disposition::Unavailable);
    assert_eq!(decision.unavailable, Some(UnavailableReason::InvalidAnswer));
    assert!(decision.quarantine.is_none());
}

#[test]
fn decision_is_copy_and_bounded() {
    fn assert_copy<T: Copy>() {}
    assert_copy::<DataPostDecision>();
    assert_copy::<QuarantineIntent>();
    assert!(
        std::mem::size_of::<DataPostDecision>() <= 96,
        "the data_post decision must stay fixed-size"
    );
    // The type has no header, message, queue, or database handle. Copying it
    // cannot publish work; the future data_post stage owns that side effect.
}
