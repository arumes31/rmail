//! End-to-end fake SMTP/`data_post` stage around the real antispam decision.
//!
//! The test starts from a bounded `MessageSnapshot`, produces a real
//! `DataPostDecision`, applies headers through a fake header sink, publishes
//! through a fake durable-quarantine sink, and writes the selected SMTP reply
//! to a fake wire buffer. It proves the stage consumes the decision without
//! touching the message and that every failure path is deferred.

use std::collections::BTreeMap;

use rmail::antispam::data_post::{DataPostDecision, decide as data_post_decide};
use rmail::antispam::data_post_stage::{
    DataPostFailure, DataPostStatus, HeaderApplier, HeaderApplyError, QuarantinePublisher,
    SmtpReply, apply, apply_without_quarantine,
};
use rmail::antispam::{
    ClassifierAnswer, Disposition, Limits, MessageSnapshot, SnapshotParts, Thresholds, Verdict,
    decide, quarantine::QuarantineError, quarantine::QuarantineJob, quarantine::QuarantineReason,
    quarantine::QuarantineState,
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

fn thresholds() -> Thresholds {
    Thresholds {
        heuristic_weight: 0.0,
        ..Thresholds::default()
    }
}

fn decision(spam: f32, phishing: f32) -> DataPostDecision {
    let outcome =
        decide(&thresholds(), &snapshot(), &answer(spam, phishing), None).expect("outcome");
    data_post_decide(&outcome)
}

fn unavailable_decision() -> DataPostDecision {
    let outcome = decide(
        &thresholds(),
        &snapshot(),
        &ClassifierAnswer {
            model: "test".to_owned(),
            nouls: BTreeMap::from([("is_phishing".to_owned(), 0.0)]),
            scores: BTreeMap::new(),
            choices: BTreeMap::new(),
        },
        None,
    )
    .expect("outcome");
    data_post_decide(&outcome)
}

#[derive(Default)]
struct FakeHeaders {
    lines: Vec<(String, String)>,
    fail_at: Option<usize>,
}

impl HeaderApplier for FakeHeaders {
    async fn apply_header(&mut self, name: &str, value: &str) -> Result<(), HeaderApplyError> {
        if self.fail_at == Some(self.lines.len()) {
            return Err(HeaderApplyError::Refused);
        }
        self.lines.push((name.to_owned(), value.to_owned()));
        Ok(())
    }
}

#[derive(Default)]
struct FakePublisher {
    calls: Vec<DataPostDecision>,
    fail: bool,
}

impl QuarantinePublisher for FakePublisher {
    async fn publish(
        &mut self,
        decision: &DataPostDecision,
    ) -> Result<QuarantineJob, QuarantineError> {
        self.calls.push(*decision);
        if self.fail {
            return Err(QuarantineError::Database);
        }
        let phishing = matches!(decision.verdict, Verdict::Phishing);
        Ok(QuarantineJob {
            id: 1,
            preparation_id: 2,
            payload_sha256: [3u8; 32],
            snapshot_digest: decision.digest,
            reason: if phishing {
                QuarantineReason::Phishing
            } else {
                QuarantineReason::Spam
            },
            flagged: phishing,
            state: QuarantineState::Pending,
            created_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_086_400,
        })
    }
}

struct FakeSmtpStage {
    headers: FakeHeaders,
    publisher: FakePublisher,
    wire: Vec<u8>,
}

impl FakeSmtpStage {
    fn new() -> Self {
        Self {
            headers: FakeHeaders::default(),
            publisher: FakePublisher::default(),
            wire: Vec::new(),
        }
    }

    async fn handle(
        &mut self,
        decision: &DataPostDecision,
    ) -> rmail::antispam::data_post_stage::DataPostStageOutcome {
        let outcome = apply(decision, &mut self.headers, &mut self.publisher).await;
        self.wire = outcome.reply.line().into_bytes();
        outcome
    }
}

#[tokio::test]
async fn spam_is_accepted_into_a_durable_quarantine_job() {
    let decision = decision(0.99, 0.0);
    assert_eq!(decision.disposition, Disposition::Quarantine);
    let mut stage = FakeSmtpStage::new();
    let outcome = stage.handle(&decision).await;

    assert!(outcome.accepted());
    assert_eq!(outcome.status, DataPostStatus::Accepted);
    assert_eq!(outcome.reply, SmtpReply::QUARANTINED);
    assert_eq!(
        stage.wire.as_slice(),
        b"250 2.0.0 Message accepted for quarantine\r\n"
    );
    assert!(outcome.failure.is_none());
    let job = outcome.quarantine.expect("durable job");
    assert_eq!(job.reason, QuarantineReason::Spam);
    assert!(!job.flagged);
    assert_eq!(stage.publisher.calls.len(), 1);

    assert_eq!(stage.headers.lines.len(), 4);
    assert_eq!(stage.headers.lines[0].0, "X-Rmail-Spam");
    assert_eq!(stage.headers.lines[0].1, "yes");
    assert_eq!(stage.headers.lines[1].0, "X-Rmail-Spam-Reason");
    assert_eq!(stage.headers.lines[1].1, "spam");
    assert_eq!(stage.headers.lines[2].0, "X-Rmail-Quarantine");
    assert_eq!(stage.headers.lines[2].1, "pending");
    assert_eq!(stage.headers.lines[3].0, "X-Rmail-Snapshot");
    assert_eq!(stage.headers.lines[3].1.len(), 64);
}

#[tokio::test]
async fn phishing_is_accepted_and_flagged() {
    let decision = decision(0.0, 0.99);
    assert_eq!(decision.disposition, Disposition::QuarantineAndFlag);
    let mut stage = FakeSmtpStage::new();
    let outcome = stage.handle(&decision).await;

    assert!(outcome.accepted());
    assert_eq!(outcome.reply, SmtpReply::QUARANTINED);
    let job = outcome.quarantine.expect("durable job");
    assert_eq!(job.reason, QuarantineReason::Phishing);
    assert!(job.flagged);
    assert_eq!(stage.headers.lines[1].1, "phishing");
}

#[tokio::test]
async fn suspect_is_stamped_only_and_never_quarantined() {
    let decision = decision(0.50, 0.0);
    assert_eq!(decision.disposition, Disposition::StampOnly);
    let mut stage = FakeSmtpStage::new();
    let outcome = stage.handle(&decision).await;

    assert!(outcome.accepted());
    assert_eq!(outcome.reply, SmtpReply::ACCEPTED);
    assert_eq!(stage.wire.as_slice(), b"250 2.0.0 Message accepted\r\n");
    assert!(outcome.quarantine.is_none());
    assert!(stage.publisher.calls.is_empty());
    assert_eq!(stage.headers.lines.len(), 3);
    assert_eq!(stage.headers.lines[0].1, "suspect");
    assert_eq!(stage.headers.lines[1].1, "suspect");
    assert!(
        stage
            .headers
            .lines
            .iter()
            .all(|(name, _)| name != "X-Rmail-Quarantine")
    );
}

#[tokio::test]
async fn clean_mail_is_accepted_without_headers() {
    let decision = decision(0.0, 0.0);
    assert_eq!(decision.disposition, Disposition::Deliver);
    let mut stage = FakeSmtpStage::new();
    let outcome = stage.handle(&decision).await;

    assert!(outcome.accepted());
    assert_eq!(outcome.reply, SmtpReply::ACCEPTED);
    assert!(outcome.headers.is_empty());
    assert!(stage.headers.lines.is_empty());
    assert!(stage.publisher.calls.is_empty());
}

#[tokio::test]
async fn unavailable_is_deferred_and_never_accepted_or_quarantined() {
    let decision = unavailable_decision();
    assert_eq!(decision.disposition, Disposition::Unavailable);
    let mut stage = FakeSmtpStage::new();
    let outcome = stage.handle(&decision).await;

    assert!(!outcome.accepted());
    assert_eq!(outcome.status, DataPostStatus::Deferred);
    assert_eq!(outcome.reply, SmtpReply::UNAVAILABLE);
    assert_eq!(
        stage.wire.as_slice(),
        b"451 4.3.2 Antispam service unavailable\r\n"
    );
    assert_eq!(outcome.failure, Some(DataPostFailure::Unavailable));
    assert!(outcome.headers.is_empty());
    assert!(stage.headers.lines.is_empty());
    assert!(stage.publisher.calls.is_empty());
}

#[tokio::test]
async fn quarantine_publication_failure_is_deferred_not_accepted() {
    let decision = decision(0.99, 0.0);
    let mut stage = FakeSmtpStage::new();
    stage.publisher.fail = true;
    let outcome = stage.handle(&decision).await;

    assert!(!outcome.accepted());
    assert_eq!(outcome.reply, SmtpReply::QUARANTINE_UNAVAILABLE);
    assert_eq!(
        stage.wire.as_slice(),
        b"451 4.3.2 Quarantine service unavailable\r\n"
    );
    assert_eq!(outcome.failure, Some(DataPostFailure::Quarantine));
    assert!(outcome.quarantine.is_none());
    assert_eq!(stage.publisher.calls.len(), 1, "publication was attempted");
}

#[tokio::test]
async fn header_failure_blocks_publication() {
    let decision = decision(0.99, 0.0);
    let mut stage = FakeSmtpStage::new();
    stage.headers.fail_at = Some(1);
    let outcome = stage.handle(&decision).await;

    assert!(!outcome.accepted());
    assert_eq!(outcome.reply, SmtpReply::HEADER_FAILED);
    assert_eq!(
        stage.wire.as_slice(),
        b"451 4.3.2 Header application failed\r\n"
    );
    assert_eq!(outcome.failure, Some(DataPostFailure::Header));
    assert!(stage.publisher.calls.is_empty());
}

#[tokio::test]
async fn inconsistent_decision_is_deferred_before_any_side_effect() {
    let decision = DataPostDecision {
        disposition: Disposition::Deliver,
        ..decision(0.99, 0.0)
    };
    let mut stage = FakeSmtpStage::new();
    let outcome = stage.handle(&decision).await;

    assert!(!outcome.accepted());
    assert_eq!(outcome.reply, SmtpReply::INVALID_DECISION);
    assert_eq!(outcome.failure, Some(DataPostFailure::InvalidDecision));
    assert!(stage.headers.lines.is_empty());
    assert!(stage.publisher.calls.is_empty());
}

#[test]
fn the_real_header_session_implements_the_bounded_applier() {
    fn assert_applier<T: HeaderApplier>() {}
    assert_applier::<rmail::header_decode::HeaderDecodeSession>();
}

#[tokio::test]
async fn quarantine_without_a_durable_publisher_is_deferred_without_headers() {
    let decision = decision(0.99, 0.0);
    let mut headers = FakeHeaders::default();
    let outcome = apply_without_quarantine(&decision, &mut headers).await;

    assert!(!outcome.accepted());
    assert_eq!(outcome.reply, SmtpReply::QUARANTINE_UNAVAILABLE);
    assert_eq!(outcome.failure, Some(DataPostFailure::Quarantine));
    assert!(headers.lines.is_empty());
    assert!(outcome.headers.is_empty());
}

// The real `HeaderDecodeSession` adapter is compile-verified above. Its codec
// worker binary is not installed in this lab image, so a runtime session test
// belongs to the header-codec suite, not this stage test.
