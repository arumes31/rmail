//! Pure `data_post` seam for an antispam result.
//!
//! This module deliberately has no access to a message owner, header storage,
//! database pool, or queue API. It consumes an [`AntispamOutcome`] and returns
//! fixed-size `Copy` values: a [`QuarantineIntent`] and an
//! [`UnavailableReason`], or neither. The future `data_post` stage must still
//! apply headers, decide the SMTP reply, and publish a durable queue job; this
//! adapter performs none of those actions and cannot mutate a message.
//!
//! Keeping the seam header-free also makes the failure policy explicit:
//! `Unavailable` is carried as `Unavailable`, never converted into `Deliver`
//! or a quarantine request.

use super::{AntispamOutcome, Disposition, UnavailableReason, Verdict};

/// A request to consider a message for quarantine. It is not a queue job and
/// does not move or store the message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuarantineIntent {
    /// Digest of the bounded snapshot that produced the decision.
    pub digest: [u8; 32],
    /// True for `QuarantineAndFlag`, false for plain `Quarantine`.
    pub flagged: bool,
}

/// Fixed-size decision handed to the future `data_post` stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataPostDecision {
    pub disposition: Disposition,
    pub verdict: Verdict,
    pub digest: [u8; 32],
    pub quarantine: Option<QuarantineIntent>,
    pub unavailable: Option<UnavailableReason>,
    pub degraded: bool,
}

/// Convert one outcome into a pure, bounded `data_post` decision.
///
/// The function takes the outcome by shared reference and only copies fixed
/// values. It cannot mutate headers, retain message content, or publish a
/// queue job.
pub fn decide(outcome: &AntispamOutcome) -> DataPostDecision {
    let disposition = outcome.verdict.disposition();
    let quarantine = match disposition {
        Disposition::Quarantine => Some(QuarantineIntent {
            digest: outcome.evidence.digest,
            flagged: false,
        }),
        Disposition::QuarantineAndFlag => Some(QuarantineIntent {
            digest: outcome.evidence.digest,
            flagged: true,
        }),
        Disposition::Deliver | Disposition::StampOnly | Disposition::Unavailable => None,
    };
    let unavailable = match outcome.verdict {
        Verdict::Unavailable { reason, .. } => Some(reason),
        _ => None,
    };
    DataPostDecision {
        disposition,
        verdict: outcome.verdict,
        digest: outcome.evidence.digest,
        quarantine,
        unavailable,
        degraded: outcome.evidence.degraded,
    }
}
