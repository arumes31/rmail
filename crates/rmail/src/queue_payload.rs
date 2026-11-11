//! Bounded, unpublished PostgreSQL payload preparations: recovery and reaping.
//! Queueformat1 preserves CRLF and stored dot stuffing, without an ending Dot.
//! No envelope, authorization, publication, delivery job or SMTP receipt exists here.
mod maintenance;
pub use maintenance::{
    MAX_REAP_INTERVAL, MIN_REAP_INTERVAL, ReapError, ReapLimits, ReapSummary, reap_expired,
    reap_loop, validate_reap_interval,
};
use sqlx::{PgPool, Row};
use std::time::Duration;
use tokio::time::{Instant, timeout_at};

pub const PAYLOAD_FORMAT: u32 = 1;
const MAX_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CHUNKS: u32 = 65_536;
const MAX_CHUNK_BYTES: usize = 65_536;

#[derive(Clone, Copy, Debug)]
pub struct PayloadLimits {
    pub max_bytes: u64,
    pub max_chunks: u32,
    pub chunk_bytes: usize,
    pub operation_timeout: Duration,
}
impl Default for PayloadLimits {
    fn default() -> Self {
        Self {
            max_bytes: MAX_BYTES,
            max_chunks: MAX_CHUNKS,
            chunk_bytes: MAX_CHUNK_BYTES,
            operation_timeout: Duration::from_secs(30),
        }
    }
}
impl PayloadLimits {
    fn deadline(self) -> Result<Instant, PayloadError> {
        if self.max_bytes == 0
            || self.max_bytes > MAX_BYTES
            || self.max_chunks == 0
            || self.max_chunks > MAX_CHUNKS
            || self.chunk_bytes == 0
            || self.chunk_bytes > MAX_CHUNK_BYTES
            || self.operation_timeout.is_zero()
        {
            return Err(PayloadError::InvalidLimits);
        }
        Instant::now()
            .checked_add(self.operation_timeout)
            .ok_or(PayloadError::InvalidLimits)
    }
}

/// Fixed categories never include SQL, DSNs, capabilities or message bytes.
/// Any failed/abandoned operation can leave expiring unpublished preparation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadError {
    InvalidLimits,
    Resource,
    Source,
    LimitExceeded,
    BudgetExceeded,
    Rejected,
    PreparationOutcomeUnknown,
    Database,
    Integrity,
    Io,
    Timeout,
}
impl std::fmt::Display for PayloadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "unpublished payload preparation: {self:?}")
    }
}
impl std::error::Error for PayloadError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PayloadSummary {
    pub bytes: u64,
    pub chunks: u32,
    /// SHA256 of the complete representation, measured by the Rust replay.
    pub sha256: [u8; 32],
    /// Versioned ordered chunk commitment; NOT SHA256 of the complete payload.
    pub chunk_chain: [u8; 32],
}

/// Durable state of one private payload preparation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreparationState {
    Uploading,
    Sealed,
    Aborted,
}

impl PreparationState {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "uploading" => Some(Self::Uploading),
            "sealed" => Some(Self::Sealed),
            "aborted" => Some(Self::Aborted),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Uploading => "uploading",
            Self::Sealed => "sealed",
            Self::Aborted => "aborted",
        }
    }
}

/// Result of inspecting one capability after an unknown commit outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recovery {
    pub id: i64,
    pub state: PreparationState,
    pub expired: bool,
    /// Present exactly when the preparation is sealed.
    pub summary: Option<PayloadSummary>,
}

impl Recovery {
    /// Sealed and not past its expiry: the payload is complete and readable.
    pub fn is_sealed(&self) -> bool {
        self.state == PreparationState::Sealed && !self.expired
    }

    /// Still uploading and not expired: a retry may continue it.
    pub fn can_continue(&self) -> bool {
        self.state == PreparationState::Uploading && !self.expired
    }
}

/// Inspect one capability after an unknown preparation outcome.
///
/// `Ok(None)` means no row exists for this capability (the begin was rolled
/// back or already cleaned up). A row that is still uploading can be continued
/// by its original writer using the same capability; a sealed
/// row exposes its summary; an expired row is reported but cannot be continued.
pub async fn recover(
    pool: &PgPool,
    capability: &[u8; 32],
    limits: PayloadLimits,
) -> Result<Option<Recovery>, PayloadError> {
    let deadline = limits.deadline()?;
    let row = timeout_at(
        deadline,
        sqlx::query(
            "SELECT id,state,bytes,chunks,raw_sha256,chain,expired
             FROM rmail.queue_payload_status($1)",
        )
        .bind(&capability[..])
        .fetch_optional(pool),
    )
    .await
    .map_err(|_| PayloadError::Timeout)?
    .map_err(|_| PayloadError::Database)?;
    let Some(row) = row else {
        return Ok(None);
    };
    if Instant::now() >= deadline {
        return Err(PayloadError::Timeout);
    }
    let id: i64 = row.try_get("id").map_err(|_| PayloadError::Integrity)?;
    let state: String = row.try_get("state").map_err(|_| PayloadError::Integrity)?;
    let state = PreparationState::parse(&state).ok_or(PayloadError::Integrity)?;
    let bytes: i64 = row.try_get("bytes").map_err(|_| PayloadError::Integrity)?;
    let chunks: i32 = row.try_get("chunks").map_err(|_| PayloadError::Integrity)?;
    let expired: bool = row
        .try_get("expired")
        .map_err(|_| PayloadError::Integrity)?;
    let raw: Option<Vec<u8>> = row
        .try_get("raw_sha256")
        .map_err(|_| PayloadError::Integrity)?;
    let chain: Vec<u8> = row.try_get("chain").map_err(|_| PayloadError::Integrity)?;
    if id <= 0 || bytes < 0 || chunks < 0 {
        return Err(PayloadError::Integrity);
    }
    let summary = if state == PreparationState::Sealed {
        let raw = raw.ok_or(PayloadError::Integrity)?;
        if raw.len() != 32 || chain.len() != 32 {
            return Err(PayloadError::Integrity);
        }
        Some(PayloadSummary {
            bytes: bytes as u64,
            chunks: chunks as u32,
            sha256: raw.try_into().map_err(|_| PayloadError::Integrity)?,
            chunk_chain: chain.try_into().map_err(|_| PayloadError::Integrity)?,
        })
    } else {
        None
    };
    Ok(Some(Recovery {
        id,
        state,
        expired,
        summary,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preparation_states_round_trip_and_reject_unknown_values() {
        for state in [
            PreparationState::Uploading,
            PreparationState::Sealed,
            PreparationState::Aborted,
        ] {
            assert_eq!(PreparationState::parse(state.as_str()), Some(state));
        }
        for value in ["", "SEALED", "aborted ", "unknown"] {
            assert_eq!(PreparationState::parse(value), None, "{value:?}");
        }
    }

    #[test]
    fn recovery_flags_follow_state_and_expiry() {
        let summary = PayloadSummary {
            bytes: 5,
            chunks: 1,
            sha256: [1u8; 32],
            chunk_chain: [2u8; 32],
        };
        let sealed = Recovery {
            id: 1,
            state: PreparationState::Sealed,
            expired: false,
            summary: Some(summary),
        };
        assert!(sealed.is_sealed());
        assert!(!sealed.can_continue());
        let expired = Recovery {
            expired: true,
            ..sealed.clone()
        };
        assert!(!expired.is_sealed());
        let uploading = Recovery {
            id: 2,
            state: PreparationState::Uploading,
            expired: false,
            summary: None,
        };
        assert!(uploading.can_continue());
        assert!(!uploading.is_sealed());
    }

    #[test]
    fn invalid_preparation_limits_are_rejected_before_database_or_owner_io() {
        let base = PayloadLimits::default();
        assert!(base.deadline().is_ok());
        for limits in [
            PayloadLimits {
                max_bytes: 0,
                ..base
            },
            PayloadLimits {
                max_bytes: MAX_BYTES + 1,
                ..base
            },
            PayloadLimits {
                max_chunks: 0,
                ..base
            },
            PayloadLimits {
                max_chunks: MAX_CHUNKS + 1,
                ..base
            },
            PayloadLimits {
                chunk_bytes: 0,
                ..base
            },
            PayloadLimits {
                chunk_bytes: MAX_CHUNK_BYTES + 1,
                ..base
            },
            PayloadLimits {
                operation_timeout: Duration::ZERO,
                ..base
            },
            PayloadLimits {
                operation_timeout: Duration::MAX,
                ..base
            },
        ] {
            assert_eq!(limits.deadline(), Err(PayloadError::InvalidLimits));
        }
    }
}
