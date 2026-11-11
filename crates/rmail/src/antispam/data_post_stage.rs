//! Bounded `data_post` stage over one [`DataPostDecision`].
//!
//! The stage is deliberately self-contained: it consumes the pure decision,
//! applies at most four fixed headers through a [`HeaderApplier`], selects one
//! fixed SMTP reply, and publishes the durable quarantine job through a
//! [`QuarantinePublisher`]. It does not own the message, write SMTP bytes,
//! assign a queue job or choose a recipient. The caller supplies the header
//! session and the payload capability.
//!
//! Failure policy is fail-closed:
//!
//! - `Unavailable` -> `451 4.3.2 Antispam service unavailable`, no headers.
//! - a header application failure -> `451 4.3.2 Header application failed` and
//!   no quarantine publication;
//! - a quarantine publication failure -> `451 4.3.2 Quarantine service
//!   unavailable`; the caller must discard the rejected message/header state;
//! - only a completed quarantine publication returns `250 ... accepted for
//!   quarantine`.
//!
//! Accepted mail is never rejected just because it is spam: the SMTP reply is
//! `250` and the durable job records the quarantine. `Deliver` gets no added
//! headers; `StampOnly` and quarantine get the fixed `X-Rmail-*` headers.

use std::fmt;

use sqlx::PgPool;

use super::data_post::DataPostDecision;
use super::quarantine::{QuarantineError, QuarantineJob, QuarantineLimits};
use super::{Disposition, Verdict};
use crate::queue_payload::PreparedPayload;

/// Fixed header carrying the coarse spam state.
pub const HEADER_SPAM_STATUS: &str = "X-Rmail-Spam";
/// Fixed header carrying the fixed reason code.
pub const HEADER_SPAM_REASON: &str = "X-Rmail-Spam-Reason";
/// Fixed header marking a durable quarantine job.
pub const HEADER_QUARANTINE: &str = "X-Rmail-Quarantine";
/// Fixed header carrying the snapshot digest for correlation.
pub const HEADER_SNAPSHOT: &str = "X-Rmail-Snapshot";

/// Hard cap for the fixed header plan.
const MAX_HEADER_LINES: usize = 4;
/// Hard cap for names, values and separators in one plan.
const MAX_HEADER_BYTES: usize = 512;

/// One fixed-name header with a bounded ASCII value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderLine {
    pub name: &'static str,
    pub value: String,
}

/// Bounded set of headers to prepend to an accepted message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeaderPlan {
    lines: Vec<HeaderLine>,
}

impl HeaderPlan {
    pub fn lines(&self) -> &[HeaderLine] {
        &self.lines
    }

    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    pub fn byte_len(&self) -> usize {
        self.lines
            .iter()
            .map(|line| {
                line.name
                    .len()
                    .saturating_add(line.value.len())
                    .saturating_add(2)
            })
            .sum()
    }

    fn stamp(digest: &[u8; 32]) -> Self {
        let mut plan = Self::default();
        plan.push(HEADER_SPAM_STATUS, "suspect".to_owned());
        plan.push(HEADER_SPAM_REASON, "suspect".to_owned());
        plan.push(HEADER_SNAPSHOT, digest_hex(digest));
        plan
    }

    fn quarantine(reason: &'static str, digest: &[u8; 32]) -> Self {
        let mut plan = Self::default();
        plan.push(HEADER_SPAM_STATUS, "yes".to_owned());
        plan.push(HEADER_SPAM_REASON, reason.to_owned());
        plan.push(HEADER_QUARANTINE, "pending".to_owned());
        plan.push(HEADER_SNAPSHOT, digest_hex(digest));
        plan
    }

    fn push(&mut self, name: &'static str, value: String) {
        if self.lines.len() >= MAX_HEADER_LINES {
            return;
        }
        let next = self
            .byte_len()
            .saturating_add(name.len())
            .saturating_add(value.len())
            .saturating_add(2);
        if next > MAX_HEADER_BYTES {
            return;
        }
        self.lines.push(HeaderLine { name, value });
    }
}

/// Which fixed SMTP reply the stage selected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SmtpReply {
    pub code: u16,
    pub enhanced: &'static str,
    pub text: &'static str,
}

impl SmtpReply {
    pub const ACCEPTED: Self = Self {
        code: 250,
        enhanced: "2.0.0",
        text: "Message accepted",
    };
    pub const QUARANTINED: Self = Self {
        code: 250,
        enhanced: "2.0.0",
        text: "Message accepted for quarantine",
    };
    pub const UNAVAILABLE: Self = Self {
        code: 451,
        enhanced: "4.3.2",
        text: "Antispam service unavailable",
    };
    pub const QUARANTINE_UNAVAILABLE: Self = Self {
        code: 451,
        enhanced: "4.3.2",
        text: "Quarantine service unavailable",
    };
    pub const HEADER_FAILED: Self = Self {
        code: 451,
        enhanced: "4.3.2",
        text: "Header application failed",
    };
    pub const INVALID_DECISION: Self = Self {
        code: 451,
        enhanced: "4.3.2",
        text: "Invalid antispam decision",
    };

    /// Fixed, bounded wire line including the final CRLF.
    pub fn line(self) -> String {
        format!("{} {} {}\r\n", self.code, self.enhanced, self.text)
    }
}

/// Whether the message may be accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataPostStatus {
    Accepted,
    Deferred,
}

/// Fixed failure class, safe for counters and logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataPostFailure {
    Unavailable,
    InvalidDecision,
    Header,
    Quarantine,
}

/// The complete result the SMTP `data_post` stage consumes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataPostStageOutcome {
    pub status: DataPostStatus,
    pub reply: SmtpReply,
    pub disposition: Disposition,
    pub digest: [u8; 32],
    pub headers: HeaderPlan,
    pub quarantine: Option<QuarantineJob>,
    pub failure: Option<DataPostFailure>,
}

impl DataPostStageOutcome {
    pub fn accepted(&self) -> bool {
        self.status == DataPostStatus::Accepted
    }
}

/// Apply one bounded header; the real implementation delegates to
/// [`crate::header_decode::HeaderDecodeSession::add_header`].
#[allow(async_fn_in_trait)]
pub trait HeaderApplier {
    async fn apply_header(&mut self, name: &str, value: &str) -> Result<(), HeaderApplyError>;
}

/// Why header application failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderApplyError {
    Refused,
    Codec,
}

impl fmt::Display for HeaderApplyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Refused => "header mutation refused",
            Self::Codec => "header codec failed",
        })
    }
}

impl std::error::Error for HeaderApplyError {}

impl HeaderApplier for crate::header_decode::HeaderDecodeSession {
    async fn apply_header(&mut self, name: &str, value: &str) -> Result<(), HeaderApplyError> {
        match crate::header_decode::HeaderDecodeSession::add_header(
            self,
            name,
            value,
            crate::header_decode::HeaderPlacement::Prepend,
        )
        .await
        {
            Ok(crate::header_decode::HeaderMutationOutcome::Applied) => Ok(()),
            Ok(_) => Err(HeaderApplyError::Refused),
            Err(_) => Err(HeaderApplyError::Codec),
        }
    }
}

/// Durable quarantine publication for one decision.
#[allow(async_fn_in_trait)]
pub trait QuarantinePublisher {
    async fn publish(
        &mut self,
        decision: &DataPostDecision,
    ) -> Result<QuarantineJob, QuarantineError>;
}

struct NoQuarantine;

impl QuarantinePublisher for NoQuarantine {
    async fn publish(
        &mut self,
        _decision: &DataPostDecision,
    ) -> Result<QuarantineJob, QuarantineError> {
        Err(QuarantineError::StateConflict)
    }
}

/// Publisher bound to one sealed payload and its capability.
pub struct PgQuarantinePublisher<'pool, 'payload, 'owner> {
    pool: &'pool PgPool,
    payload: &'payload PreparedPayload<'owner>,
    limits: QuarantineLimits,
}

impl<'pool, 'payload, 'owner> PgQuarantinePublisher<'pool, 'payload, 'owner> {
    pub fn new(
        pool: &'pool PgPool,
        payload: &'payload PreparedPayload<'owner>,
        limits: QuarantineLimits,
    ) -> Self {
        Self {
            pool,
            payload,
            limits,
        }
    }
}

impl QuarantinePublisher for PgQuarantinePublisher<'_, '_, '_> {
    async fn publish(
        &mut self,
        decision: &DataPostDecision,
    ) -> Result<QuarantineJob, QuarantineError> {
        super::quarantine::enqueue(self.pool, self.payload, decision, self.limits).await
    }
}

/// Run the stage when no durable quarantine sink is configured.
///
/// Clean/StampOnly/Unavailable are handled normally. A quarantine decision is
/// deferred before any header mutation, because accepting it without a durable
/// job would silently deliver quarantined mail.
pub async fn apply_without_quarantine<H: HeaderApplier>(
    decision: &DataPostDecision,
    headers: &mut H,
) -> DataPostStageOutcome {
    if decision.disposition != decision.verdict.disposition() {
        return deferred(
            decision,
            SmtpReply::INVALID_DECISION,
            DataPostFailure::InvalidDecision,
            HeaderPlan::default(),
            None,
        );
    }
    if matches!(
        decision.disposition,
        Disposition::Quarantine | Disposition::QuarantineAndFlag
    ) {
        return deferred(
            decision,
            SmtpReply::QUARANTINE_UNAVAILABLE,
            DataPostFailure::Quarantine,
            HeaderPlan::default(),
            None,
        );
    }
    apply(decision, headers, &mut NoQuarantine).await
}

/// Run the bounded stage.
///
/// `headers` is only touched for `StampOnly` or quarantine. `quarantine` is
/// only called for `Quarantine`/`QuarantineAndFlag`, after headers succeeded.
pub async fn apply<H: HeaderApplier, Q: QuarantinePublisher>(
    decision: &DataPostDecision,
    headers: &mut H,
    quarantine: &mut Q,
) -> DataPostStageOutcome {
    if decision.disposition != decision.verdict.disposition() {
        return deferred(
            decision,
            SmtpReply::INVALID_DECISION,
            DataPostFailure::InvalidDecision,
            HeaderPlan::default(),
            None,
        );
    }

    match decision.verdict {
        Verdict::Unavailable { .. } => deferred(
            decision,
            SmtpReply::UNAVAILABLE,
            DataPostFailure::Unavailable,
            HeaderPlan::default(),
            None,
        ),
        Verdict::Clean => accepted(decision, SmtpReply::ACCEPTED, HeaderPlan::default(), None),
        Verdict::Suspect => {
            let plan = HeaderPlan::stamp(&decision.digest);
            if apply_plan(&plan, headers).await.is_err() {
                return deferred(
                    decision,
                    SmtpReply::HEADER_FAILED,
                    DataPostFailure::Header,
                    HeaderPlan::default(),
                    None,
                );
            }
            accepted(decision, SmtpReply::ACCEPTED, plan, None)
        }
        Verdict::Spam | Verdict::Phishing => {
            let reason = match decision.verdict {
                Verdict::Phishing => "phishing",
                _ => "spam",
            };
            let plan = HeaderPlan::quarantine(reason, &decision.digest);
            if apply_plan(&plan, headers).await.is_err() {
                return deferred(
                    decision,
                    SmtpReply::HEADER_FAILED,
                    DataPostFailure::Header,
                    HeaderPlan::default(),
                    None,
                );
            }
            match quarantine.publish(decision).await {
                Ok(job) => accepted(decision, SmtpReply::QUARANTINED, plan, Some(job)),
                Err(_) => deferred(
                    decision,
                    SmtpReply::QUARANTINE_UNAVAILABLE,
                    DataPostFailure::Quarantine,
                    HeaderPlan::default(),
                    None,
                ),
            }
        }
    }
}

async fn apply_plan<H: HeaderApplier>(
    plan: &HeaderPlan,
    headers: &mut H,
) -> Result<(), HeaderApplyError> {
    for line in plan.lines() {
        headers.apply_header(line.name, &line.value).await?;
    }
    Ok(())
}

fn accepted(
    decision: &DataPostDecision,
    reply: SmtpReply,
    headers: HeaderPlan,
    quarantine: Option<QuarantineJob>,
) -> DataPostStageOutcome {
    DataPostStageOutcome {
        status: DataPostStatus::Accepted,
        reply,
        disposition: decision.disposition,
        digest: decision.digest,
        headers,
        quarantine,
        failure: None,
    }
}

fn deferred(
    decision: &DataPostDecision,
    reply: SmtpReply,
    failure: DataPostFailure,
    headers: HeaderPlan,
    quarantine: Option<QuarantineJob>,
) -> DataPostStageOutcome {
    DataPostStageOutcome {
        status: DataPostStatus::Deferred,
        reply,
        disposition: decision.disposition,
        digest: decision.digest,
        headers,
        quarantine,
        failure: Some(failure),
    }
}

fn digest_hex(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut value = String::with_capacity(64);
    for byte in digest {
        let high = HEX.get(usize::from(byte >> 4)).copied().unwrap_or(b'0');
        let low = HEX.get(usize::from(byte & 0x0f)).copied().unwrap_or(b'0');
        value.push(char::from(high));
        value.push(char::from(low));
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_replies_are_fixed_and_bounded() {
        assert_eq!(SmtpReply::ACCEPTED.line(), "250 2.0.0 Message accepted\r\n");
        assert_eq!(
            SmtpReply::QUARANTINED.line(),
            "250 2.0.0 Message accepted for quarantine\r\n"
        );
        assert_eq!(
            SmtpReply::UNAVAILABLE.line(),
            "451 4.3.2 Antispam service unavailable\r\n"
        );
        assert_eq!(
            SmtpReply::QUARANTINE_UNAVAILABLE.line(),
            "451 4.3.2 Quarantine service unavailable\r\n"
        );
        assert_eq!(
            SmtpReply::HEADER_FAILED.line(),
            "451 4.3.2 Header application failed\r\n"
        );
        for reply in [
            SmtpReply::ACCEPTED,
            SmtpReply::QUARANTINED,
            SmtpReply::UNAVAILABLE,
            SmtpReply::QUARANTINE_UNAVAILABLE,
            SmtpReply::HEADER_FAILED,
            SmtpReply::INVALID_DECISION,
        ] {
            assert!(reply.line().len() <= 80);
            assert!(reply.line().is_ascii());
        }
    }

    #[test]
    fn header_plan_is_bounded_and_has_no_control_characters() {
        let plan = HeaderPlan::quarantine("phishing", &[0xab; 32]);
        assert_eq!(plan.lines().len(), 4);
        assert!(plan.byte_len() <= MAX_HEADER_BYTES);
        assert_eq!(plan.lines()[0].name, HEADER_SPAM_STATUS);
        assert_eq!(plan.lines()[0].value, "yes");
        assert_eq!(plan.lines()[1].value, "phishing");
        assert_eq!(plan.lines()[2].value, "pending");
        assert!(plan.lines()[3].value.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(plan.lines()[3].value.len(), 64);
        for line in plan.lines() {
            assert!(
                line.value
                    .bytes()
                    .all(|byte| byte.is_ascii_graphic() || byte == b' ')
            );
            assert!(!line.value.contains('\r'));
            assert!(!line.value.contains('\n'));
        }
    }

    #[test]
    fn digest_hex_is_lowercase_and_fixed_length() {
        let value = digest_hex(&[0x00, 0x0f, 0xff, 0xa5].repeat(8).try_into().unwrap());
        assert_eq!(value.len(), 64);
        assert!(value.starts_with("000fff"));
        assert!(value.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
