//! Durable quarantine jobs over sealed, unpublished payload preparations.
//!
//! The module publishes no message and applies no header. [`enqueue`] binds a
//! [`crate::antispam::data_post::DataPostDecision`] to an already sealed
//! [`PreparedPayload`] under its capability; [`status`], [`release`] and
//! [`delete`] later operate on that job with the same capability. The app role
//! has no direct table access: every operation goes through a SQL service
//! function that checks the capability, the sealed state and the job state.
//!
//! Retention is bounded by [`QuarantineLimits::retention`] (default seven
//! days). Enqueue extends the payload preparation's expiry to the retention
//! deadline, and the payload reaper skips every referenced parent. Only a
//! migrator maintenance role may expire or purge jobs; that path is not part of
//! this app-facing API.

use std::time::Duration;

use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row};
use tokio::time::{Instant, timeout_at};

use super::data_post::DataPostDecision;
use super::{Disposition, Verdict};
use crate::queue_payload::PreparedPayload;

/// Shortest accepted retention window.
pub const MIN_RETENTION: Duration = Duration::from_secs(60);
/// Longest accepted retention window (30 days).
pub const MAX_RETENTION: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Why a message was quarantined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineReason {
    Spam,
    Phishing,
}

impl QuarantineReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Spam => "spam",
            Self::Phishing => "phishing",
        }
    }

    fn from_database(value: &str) -> Result<Self, QuarantineError> {
        match value {
            "spam" => Ok(Self::Spam),
            "phishing" => Ok(Self::Phishing),
            _ => Err(QuarantineError::Integrity),
        }
    }
}

/// Lifecycle state of one durable quarantine job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineState {
    Pending,
    Released,
    Deleted,
}

impl QuarantineState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Released => "released",
            Self::Deleted => "deleted",
        }
    }

    fn from_database(value: &str) -> Result<Self, QuarantineError> {
        match value {
            "pending" => Ok(Self::Pending),
            "released" => Ok(Self::Released),
            "deleted" => Ok(Self::Deleted),
            _ => Err(QuarantineError::Integrity),
        }
    }
}

/// Immutable publication intent derived from a pure `data_post` decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuarantinePublication {
    pub preparation_id: i64,
    pub payload_sha256: [u8; 32],
    pub snapshot_digest: [u8; 32],
    pub reason: QuarantineReason,
    pub flagged: bool,
}

impl QuarantinePublication {
    /// Bind a quarantine decision to one payload preparation.
    ///
    /// Rejects non-quarantine verdicts, missing or mismatched intent digests,
    /// a disposition that disagrees with its verdict, and all-zero digests.
    pub fn from_decision(
        preparation_id: i64,
        payload_sha256: [u8; 32],
        decision: &DataPostDecision,
    ) -> Result<Self, QuarantineError> {
        if preparation_id < 1
            || payload_sha256 == [0u8; 32]
            || decision.digest == [0u8; 32]
            || decision.disposition != decision.verdict.disposition()
        {
            return Err(QuarantineError::InconsistentPublication);
        }
        let intent = decision
            .quarantine
            .ok_or(QuarantineError::NotQuarantinable)?;
        if intent.digest != decision.digest {
            return Err(QuarantineError::InconsistentPublication);
        }
        let (reason, expected_disposition, expected_flag) = match decision.verdict {
            Verdict::Spam => (QuarantineReason::Spam, Disposition::Quarantine, false),
            Verdict::Phishing => (
                QuarantineReason::Phishing,
                Disposition::QuarantineAndFlag,
                true,
            ),
            _ => return Err(QuarantineError::NotQuarantinable),
        };
        if decision.disposition != expected_disposition || intent.flagged != expected_flag {
            return Err(QuarantineError::InconsistentPublication);
        }
        Ok(Self {
            preparation_id,
            payload_sha256,
            snapshot_digest: decision.digest,
            reason,
            flagged: expected_flag,
        })
    }
}

/// One durable quarantine job, without any message content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuarantineJob {
    pub id: i64,
    pub preparation_id: i64,
    pub payload_sha256: [u8; 32],
    pub snapshot_digest: [u8; 32],
    pub reason: QuarantineReason,
    pub flagged: bool,
    pub state: QuarantineState,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
}

/// Bounds for one quarantine operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuarantineLimits {
    pub retention: Duration,
    pub operation_timeout: Duration,
}

impl Default for QuarantineLimits {
    fn default() -> Self {
        Self {
            retention: Duration::from_secs(7 * 24 * 60 * 60),
            operation_timeout: Duration::from_secs(10),
        }
    }
}

impl QuarantineLimits {
    pub fn validate(self) -> Result<(), QuarantineError> {
        if self.retention < MIN_RETENTION
            || self.retention > MAX_RETENTION
            || self.operation_timeout.is_zero()
            || self.operation_timeout > Duration::from_secs(30)
        {
            return Err(QuarantineError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineError {
    InvalidLimits,
    NotQuarantinable,
    InconsistentPublication,
    Forbidden,
    InvalidRequest,
    BudgetExceeded,
    StateConflict,
    Database,
    Integrity,
    Timeout,
}

impl std::fmt::Display for QuarantineError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid quarantine limits",
            Self::NotQuarantinable => "decision is not quarantinable",
            Self::InconsistentPublication => "inconsistent quarantine publication",
            Self::Forbidden => "quarantine service role required",
            Self::InvalidRequest => "invalid quarantine job",
            Self::BudgetExceeded => "quarantine budget exhausted",
            Self::StateConflict => "quarantine payload unavailable",
            Self::Database => "quarantine database operation failed",
            Self::Integrity => "quarantine storage contract mismatch",
            Self::Timeout => "quarantine operation timed out",
        })
    }
}

impl std::error::Error for QuarantineError {}

/// Enqueue or idempotently re-read one durable quarantine job.
///
/// The payload must already be sealed. The same preparation with identical
/// digest, reason and flag returns the existing job even if it is already
/// released or deleted; any differing field is rejected by the database.
pub async fn enqueue(
    pool: &PgPool,
    payload: &PreparedPayload<'_>,
    decision: &DataPostDecision,
    limits: QuarantineLimits,
) -> Result<QuarantineJob, QuarantineError> {
    limits.validate()?;
    let publication = QuarantinePublication::from_decision(
        payload.preparation_id(),
        payload.summary().sha256,
        decision,
    )?;
    let retention =
        i32::try_from(limits.retention.as_secs()).map_err(|_| QuarantineError::InvalidLimits)?;
    let row = run(
        limits,
        sqlx::query("SELECT * FROM rmail.antispam_quarantine_enqueue($1,$2,$3,$4,$5,$6,$7)")
            .bind(publication.preparation_id)
            .bind(&payload.capability()[..])
            .bind(&publication.payload_sha256[..])
            .bind(&publication.snapshot_digest[..])
            .bind(publication.reason.as_str())
            .bind(publication.flagged)
            .bind(retention)
            .fetch_one(pool),
    )
    .await?;
    decode_job(&row)
}

/// Read one job under its capability. Read-only and valid after release or
/// deletion; an expired pending job still reports `pending` until maintenance
/// expires it.
pub async fn status(
    pool: &PgPool,
    job_id: i64,
    capability: &[u8; 32],
    limits: QuarantineLimits,
) -> Result<QuarantineJob, QuarantineError> {
    limits.validate()?;
    if job_id < 1 {
        return Err(QuarantineError::InvalidRequest);
    }
    let row = run(
        limits,
        sqlx::query("SELECT * FROM rmail.antispam_quarantine_status($1,$2)")
            .bind(job_id)
            .bind(&capability[..])
            .fetch_one(pool),
    )
    .await?;
    decode_job(&row)
}

/// Mark a pending job released. Idempotent for an already released job.
///
/// Release does not deliver anything; it records that the still-sealed payload
/// may be handed to the delivery stage. An erased, aborted or expired payload
/// is a [`QuarantineError::StateConflict`].
pub async fn release(
    pool: &PgPool,
    job_id: i64,
    capability: &[u8; 32],
    limits: QuarantineLimits,
) -> Result<QuarantineJob, QuarantineError> {
    limits.validate()?;
    if job_id < 1 {
        return Err(QuarantineError::InvalidRequest);
    }
    let row = run(
        limits,
        sqlx::query("SELECT * FROM rmail.antispam_quarantine_release($1,$2)")
            .bind(job_id)
            .bind(&capability[..])
            .fetch_one(pool),
    )
    .await?;
    decode_job(&row)
}

/// Erase the retained payload and mark the job deleted. Idempotent for an
/// already deleted job.
pub async fn delete(
    pool: &PgPool,
    job_id: i64,
    capability: &[u8; 32],
    limits: QuarantineLimits,
) -> Result<QuarantineJob, QuarantineError> {
    limits.validate()?;
    if job_id < 1 {
        return Err(QuarantineError::InvalidRequest);
    }
    let row = run(
        limits,
        sqlx::query("SELECT * FROM rmail.antispam_quarantine_delete($1,$2)")
            .bind(job_id)
            .bind(&capability[..])
            .fetch_one(pool),
    )
    .await?;
    decode_job(&row)
}

async fn run<T>(
    limits: QuarantineLimits,
    future: impl std::future::Future<Output = Result<T, sqlx::Error>>,
) -> Result<T, QuarantineError> {
    let deadline = Instant::now()
        .checked_add(limits.operation_timeout)
        .ok_or(QuarantineError::InvalidLimits)?;
    timeout_at(deadline, future)
        .await
        .map_err(|_| QuarantineError::Timeout)?
        .map_err(map_database_error)
}

fn map_database_error(error: sqlx::Error) -> QuarantineError {
    let Some(database) = error.as_database_error() else {
        return QuarantineError::Database;
    };
    match database.code().as_deref() {
        Some("42501") => QuarantineError::Forbidden,
        Some("22023") => QuarantineError::InvalidRequest,
        Some("54000") => QuarantineError::BudgetExceeded,
        Some("55000") => QuarantineError::StateConflict,
        Some("23505") => QuarantineError::Integrity,
        _ => QuarantineError::Database,
    }
}

pub(crate) fn decode_job(row: &PgRow) -> Result<QuarantineJob, QuarantineError> {
    let reason: String = row
        .try_get("reason")
        .map_err(|_| QuarantineError::Integrity)?;
    let state: String = row
        .try_get("job_state")
        .map_err(|_| QuarantineError::Integrity)?;
    Ok(QuarantineJob {
        id: row
            .try_get("job_id")
            .map_err(|_| QuarantineError::Integrity)?,
        preparation_id: row
            .try_get("prep_id")
            .map_err(|_| QuarantineError::Integrity)?,
        payload_sha256: decode_hash(row, "payload_sha256")?,
        snapshot_digest: decode_hash(row, "snapshot_digest")?,
        reason: QuarantineReason::from_database(&reason)?,
        flagged: row
            .try_get("flagged")
            .map_err(|_| QuarantineError::Integrity)?,
        state: QuarantineState::from_database(&state)?,
        created_at_unix: row
            .try_get("created_at_unix")
            .map_err(|_| QuarantineError::Integrity)?,
        expires_at_unix: row
            .try_get("expires_at_unix")
            .map_err(|_| QuarantineError::Integrity)?,
    })
}

fn decode_hash(row: &PgRow, column: &str) -> Result<[u8; 32], QuarantineError> {
    let bytes: Vec<u8> = row
        .try_get(column)
        .map_err(|_| QuarantineError::Integrity)?;
    bytes.try_into().map_err(|_| QuarantineError::Integrity)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::antispam::data_post::QuarantineIntent;
    use crate::antispam::{Tier, UnavailableReason};

    fn decision(
        verdict: Verdict,
        disposition: Disposition,
        flagged: bool,
        digest: [u8; 32],
    ) -> DataPostDecision {
        let quarantine = match disposition {
            Disposition::Quarantine | Disposition::QuarantineAndFlag => {
                Some(QuarantineIntent { digest, flagged })
            }
            _ => None,
        };
        DataPostDecision {
            disposition,
            verdict,
            digest,
            quarantine,
            unavailable: match verdict {
                Verdict::Unavailable { reason, .. } => Some(reason),
                _ => None,
            },
            degraded: false,
        }
    }

    #[test]
    fn publication_maps_spam_and_phishing() {
        let digest = [7u8; 32];
        let spam = decision(Verdict::Spam, Disposition::Quarantine, false, digest);
        let publication = QuarantinePublication::from_decision(5, [9u8; 32], &spam).unwrap();
        assert_eq!(publication.preparation_id, 5);
        assert_eq!(publication.reason, QuarantineReason::Spam);
        assert!(!publication.flagged);
        assert_eq!(publication.snapshot_digest, digest);

        let phishing = decision(
            Verdict::Phishing,
            Disposition::QuarantineAndFlag,
            true,
            digest,
        );
        let publication = QuarantinePublication::from_decision(6, [8u8; 32], &phishing).unwrap();
        assert_eq!(publication.reason, QuarantineReason::Phishing);
        assert!(publication.flagged);
    }

    #[test]
    fn publication_rejects_non_quarantine_and_malformed_decisions() {
        let digest = [7u8; 32];
        let clean = decision(Verdict::Clean, Disposition::Deliver, false, digest);
        assert_eq!(
            QuarantinePublication::from_decision(1, [9u8; 32], &clean),
            Err(QuarantineError::NotQuarantinable)
        );
        let unavailable = decision(
            Verdict::Unavailable {
                tier: Tier::Classifier,
                reason: UnavailableReason::Disabled,
            },
            Disposition::Unavailable,
            false,
            digest,
        );
        assert_eq!(
            QuarantinePublication::from_decision(1, [9u8; 32], &unavailable),
            Err(QuarantineError::NotQuarantinable)
        );

        let missing = DataPostDecision {
            quarantine: None,
            ..decision(Verdict::Spam, Disposition::Quarantine, false, digest)
        };
        assert_eq!(
            QuarantinePublication::from_decision(1, [9u8; 32], &missing),
            Err(QuarantineError::NotQuarantinable)
        );
        let disagreeing = decision(Verdict::Spam, Disposition::Deliver, false, digest);
        assert_eq!(
            QuarantinePublication::from_decision(1, [9u8; 32], &disagreeing),
            Err(QuarantineError::InconsistentPublication)
        );
        let mismatched_intent = DataPostDecision {
            quarantine: Some(QuarantineIntent {
                digest: [1u8; 32],
                flagged: false,
            }),
            ..decision(Verdict::Spam, Disposition::Quarantine, false, digest)
        };
        assert_eq!(
            QuarantinePublication::from_decision(1, [9u8; 32], &mismatched_intent),
            Err(QuarantineError::InconsistentPublication)
        );
        let wrong_flag = decision(Verdict::Spam, Disposition::Quarantine, true, digest);
        assert_eq!(
            QuarantinePublication::from_decision(1, [9u8; 32], &wrong_flag),
            Err(QuarantineError::InconsistentPublication)
        );
        assert_eq!(
            QuarantinePublication::from_decision(
                0,
                [9u8; 32],
                &decision(Verdict::Spam, Disposition::Quarantine, false, digest)
            ),
            Err(QuarantineError::InconsistentPublication)
        );
        assert_eq!(
            QuarantinePublication::from_decision(
                1,
                [0u8; 32],
                &decision(Verdict::Spam, Disposition::Quarantine, false, digest)
            ),
            Err(QuarantineError::InconsistentPublication)
        );
        assert_eq!(
            QuarantinePublication::from_decision(
                1,
                [9u8; 32],
                &decision(Verdict::Spam, Disposition::Quarantine, false, [0u8; 32])
            ),
            Err(QuarantineError::InconsistentPublication)
        );
    }

    #[test]
    fn limits_are_bounded() {
        assert!(QuarantineLimits::default().validate().is_ok());
        for limits in [
            QuarantineLimits {
                retention: Duration::from_secs(59),
                ..QuarantineLimits::default()
            },
            QuarantineLimits {
                retention: MAX_RETENTION + Duration::from_secs(1),
                ..QuarantineLimits::default()
            },
            QuarantineLimits {
                operation_timeout: Duration::ZERO,
                ..QuarantineLimits::default()
            },
            QuarantineLimits {
                operation_timeout: Duration::from_secs(31),
                ..QuarantineLimits::default()
            },
        ] {
            assert_eq!(limits.validate(), Err(QuarantineError::InvalidLimits));
        }
    }

    #[test]
    fn reason_and_state_round_trip() {
        for reason in [QuarantineReason::Spam, QuarantineReason::Phishing] {
            assert_eq!(QuarantineReason::from_database(reason.as_str()), Ok(reason));
        }
        for state in [
            QuarantineState::Pending,
            QuarantineState::Released,
            QuarantineState::Deleted,
        ] {
            assert_eq!(QuarantineState::from_database(state.as_str()), Ok(state));
        }
        assert_eq!(
            QuarantineReason::from_database("other"),
            Err(QuarantineError::Integrity)
        );
        assert_eq!(
            QuarantineState::from_database("other"),
            Err(QuarantineError::Integrity)
        );
    }

    #[test]
    fn job_is_copy_and_bounded() {
        fn assert_copy<T: Copy>() {}
        assert_copy::<QuarantineJob>();
        assert_copy::<QuarantinePublication>();
        assert!(
            std::mem::size_of::<QuarantineJob>() <= 160,
            "the durable job view must stay fixed-size"
        );
    }
}
