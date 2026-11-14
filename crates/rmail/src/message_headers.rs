//! Bounded, durable message-header snapshots.
//!
//! Only a 32-byte message digest, an ordered header-name/value array and fixed
//! metadata are stored; no body, envelope or arbitrary JSON is accepted. The
//! app calls a service function and has no direct table access. Expiry is
//! migrator-only maintenance (SQL migration 16).
//!
//! Header values are sensitive, so [`HeaderPair`] and [`MessageHeaderSnapshot`]
//! redact them in `Debug`.

use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row};
use tokio::time::{Instant, timeout_at};

pub const MAX_HEADERS: usize = 256;
pub const MAX_HEADER_NAME_BYTES: usize = 128;
pub const MAX_HEADER_VALUE_BYTES: usize = 4096;
pub const MAX_TOTAL_HEADER_BYTES: usize = 65_536;
pub const MIN_RETENTION: Duration = Duration::from_secs(60);
pub const MAX_RETENTION: Duration = Duration::from_secs(30 * 24 * 60 * 60);

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderPair {
    pub name: String,
    pub value: String,
}

impl fmt::Debug for HeaderPair {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HeaderPair")
            .field("name", &self.name)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct MessageHeaderSnapshot {
    pub message_sha256: [u8; 32],
    pub headers: Vec<HeaderPair>,
    pub header_count: u32,
    pub header_bytes: u32,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
}

impl fmt::Debug for MessageHeaderSnapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MessageHeaderSnapshot")
            .field("message_sha256", &hex(&self.message_sha256))
            .field("header_count", &self.header_count)
            .field("header_bytes", &self.header_bytes)
            .field("created_at_unix", &self.created_at_unix)
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MessageHeaderLimits {
    pub retention: Duration,
    pub operation_timeout: Duration,
}

impl Default for MessageHeaderLimits {
    fn default() -> Self {
        Self {
            retention: Duration::from_secs(7 * 24 * 60 * 60),
            operation_timeout: Duration::from_secs(10),
        }
    }
}

impl MessageHeaderLimits {
    pub fn validate(self) -> Result<(), MessageHeaderError> {
        if self.retention < MIN_RETENTION
            || self.retention > MAX_RETENTION
            || self.operation_timeout.is_zero()
            || self.operation_timeout > Duration::from_secs(30)
        {
            return Err(MessageHeaderError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageHeaderError {
    InvalidLimits,
    InvalidHeaders,
    Forbidden,
    BudgetExceeded,
    Integrity,
    Database,
    Timeout,
}

impl fmt::Display for MessageHeaderError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid header snapshot limits",
            Self::InvalidHeaders => "invalid header snapshot",
            Self::Forbidden => "header service role required",
            Self::BudgetExceeded => "header snapshot budget exhausted",
            Self::Integrity => "header snapshot storage contract mismatch",
            Self::Database => "header snapshot database operation failed",
            Self::Timeout => "header snapshot operation timed out",
        })
    }
}

impl std::error::Error for MessageHeaderError {}

pub fn validate_headers(headers: &[HeaderPair]) -> Result<usize, MessageHeaderError> {
    if headers.len() > MAX_HEADERS {
        return Err(MessageHeaderError::InvalidHeaders);
    }
    let mut total = 0usize;
    for header in headers {
        let name = header.name.as_bytes();
        if name.is_empty()
            || name.len() > MAX_HEADER_NAME_BYTES
            || !name
                .iter()
                .all(|byte| (33..=126).contains(byte) && *byte != b':')
        {
            return Err(MessageHeaderError::InvalidHeaders);
        }
        let value = header.value.as_bytes();
        if value.len() > MAX_HEADER_VALUE_BYTES
            || value.iter().any(|byte| matches!(byte, b'\r' | b'\n' | 0))
        {
            return Err(MessageHeaderError::InvalidHeaders);
        }
        total = total
            .saturating_add(header.name.len())
            .saturating_add(header.value.len())
            .saturating_add(4);
        if total > MAX_TOTAL_HEADER_BYTES {
            return Err(MessageHeaderError::InvalidHeaders);
        }
    }
    Ok(total)
}

/// Store or idempotently return one digest's header snapshot.
pub async fn store(
    pool: &PgPool,
    message_sha256: [u8; 32],
    headers: &[HeaderPair],
    limits: MessageHeaderLimits,
) -> Result<MessageHeaderSnapshot, MessageHeaderError> {
    limits.validate()?;
    validate_headers(headers)?;
    let value = serde_json::to_value(headers).map_err(|_| MessageHeaderError::InvalidHeaders)?;
    let retention =
        i32::try_from(limits.retention.as_secs()).map_err(|_| MessageHeaderError::InvalidLimits)?;
    let deadline = Instant::now()
        .checked_add(limits.operation_timeout)
        .ok_or(MessageHeaderError::InvalidLimits)?;
    let row = timeout_at(
        deadline,
        sqlx::query("SELECT * FROM rmail.message_headers_store($1,$2,$3)")
            .bind(&message_sha256[..])
            .bind(value)
            .bind(retention)
            .fetch_one(pool),
    )
    .await
    .map_err(|_| MessageHeaderError::Timeout)?
    .map_err(map_database_error)?;
    decode_row(&row)
}

/// Read one unexpired snapshot by digest. `None` means absent or expired.
pub async fn get(
    pool: &PgPool,
    message_sha256: [u8; 32],
    limits: MessageHeaderLimits,
) -> Result<Option<MessageHeaderSnapshot>, MessageHeaderError> {
    limits.validate()?;
    let deadline = Instant::now()
        .checked_add(limits.operation_timeout)
        .ok_or(MessageHeaderError::InvalidLimits)?;
    let row = timeout_at(
        deadline,
        sqlx::query("SELECT * FROM rmail.message_headers_get($1)")
            .bind(&message_sha256[..])
            .fetch_optional(pool),
    )
    .await
    .map_err(|_| MessageHeaderError::Timeout)?
    .map_err(map_database_error)?;
    row.as_ref().map(decode_row).transpose()
}

fn map_database_error(error: sqlx::Error) -> MessageHeaderError {
    let Some(database) = error.as_database_error() else {
        return MessageHeaderError::Database;
    };
    match database.code().as_deref() {
        Some("42501") => MessageHeaderError::Forbidden,
        Some("22023") => MessageHeaderError::InvalidHeaders,
        Some("54000") => MessageHeaderError::BudgetExceeded,
        Some("23505" | "23514") => MessageHeaderError::Integrity,
        _ => MessageHeaderError::Database,
    }
}

fn decode_row(row: &PgRow) -> Result<MessageHeaderSnapshot, MessageHeaderError> {
    let sha: Vec<u8> = row
        .try_get("message_sha256")
        .map_err(|_| MessageHeaderError::Integrity)?;
    let sha: [u8; 32] = sha.try_into().map_err(|_| MessageHeaderError::Integrity)?;
    let value: serde_json::Value = row
        .try_get("headers")
        .map_err(|_| MessageHeaderError::Integrity)?;
    let headers: Vec<HeaderPair> =
        serde_json::from_value(value).map_err(|_| MessageHeaderError::Integrity)?;
    let header_count: i32 = row
        .try_get("header_count")
        .map_err(|_| MessageHeaderError::Integrity)?;
    let header_bytes: i32 = row
        .try_get("header_bytes")
        .map_err(|_| MessageHeaderError::Integrity)?;
    Ok(MessageHeaderSnapshot {
        message_sha256: sha,
        headers,
        header_count: u32::try_from(header_count).map_err(|_| MessageHeaderError::Integrity)?,
        header_bytes: u32::try_from(header_bytes).map_err(|_| MessageHeaderError::Integrity)?,
        created_at_unix: row
            .try_get("created_at_unix")
            .map_err(|_| MessageHeaderError::Integrity)?,
        expires_at_unix: row
            .try_get("expires_at_unix")
            .map_err(|_| MessageHeaderError::Integrity)?,
    })
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(name: &str, value: &str) -> HeaderPair {
        HeaderPair {
            name: name.into(),
            value: value.into(),
        }
    }

    #[test]
    fn header_validation_is_bounded() {
        assert_eq!(validate_headers(&[]), Ok(0));
        assert!(validate_headers(&[pair("Subject", "hello")]).is_ok());
        assert_eq!(
            validate_headers(&[pair("", "x")]),
            Err(MessageHeaderError::InvalidHeaders)
        );
        assert_eq!(
            validate_headers(&[pair("Bad:Name", "x")]),
            Err(MessageHeaderError::InvalidHeaders)
        );
        assert_eq!(
            validate_headers(&[pair("X", "a\r\nb")]),
            Err(MessageHeaderError::InvalidHeaders)
        );
        assert_eq!(
            validate_headers(&[pair("X", &"a".repeat(MAX_HEADER_VALUE_BYTES + 1))]),
            Err(MessageHeaderError::InvalidHeaders)
        );
        let many: Vec<_> = (0..=MAX_HEADERS)
            .map(|index| pair(&format!("X-{index}"), "v"))
            .collect();
        assert_eq!(
            validate_headers(&many),
            Err(MessageHeaderError::InvalidHeaders)
        );
    }

    #[test]
    fn debug_redacts_header_values() {
        let pair = pair("Subject", "secret subject");
        let rendered = format!("{pair:?}");
        assert!(rendered.contains("Subject"));
        assert!(!rendered.contains("secret subject"));
    }

    #[test]
    fn limits_are_bounded() {
        assert!(MessageHeaderLimits::default().validate().is_ok());
        for limits in [
            MessageHeaderLimits {
                retention: Duration::from_secs(59),
                ..MessageHeaderLimits::default()
            },
            MessageHeaderLimits {
                retention: MAX_RETENTION + Duration::from_secs(1),
                ..MessageHeaderLimits::default()
            },
            MessageHeaderLimits {
                operation_timeout: Duration::ZERO,
                ..MessageHeaderLimits::default()
            },
            MessageHeaderLimits {
                operation_timeout: Duration::from_secs(31),
                ..MessageHeaderLimits::default()
            },
        ] {
            assert_eq!(limits.validate(), Err(MessageHeaderError::InvalidLimits));
        }
    }
}
