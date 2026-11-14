//! Bounded message-header capture for the header-snapshot store.
//!
//! Given the canonical message bytes at any acceptance seam, this module parses
//! only the header section (bounded, unfolded, CRLF-only), computes the SHA-256
//! digest of the complete message and stores a snapshot through
//! [`crate::message_headers::store`] when capture is enabled.
//!
//! No body content is retained. Malformed or oversized input fails closed instead
//! of storing a partial header set. The live DATA/queue call site is still open;
//! this is the producer half with a real PostgreSQL contract.

use std::fmt;
use std::time::Duration;

use sha2::{Digest, Sha256};
use sqlx::PgPool;

use crate::message_headers::{
    HeaderPair, MAX_HEADER_NAME_BYTES, MAX_HEADER_VALUE_BYTES, MAX_HEADERS, MAX_TOTAL_HEADER_BYTES,
    MessageHeaderError, MessageHeaderLimits, MessageHeaderSnapshot, store,
};

pub const MAX_SCAN_BYTES: usize = 100 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapturePolicy {
    /// Store snapshots only when an operator enables header capture.
    pub enabled: bool,
    pub retention: Duration,
    pub operation_timeout: Duration,
    pub max_headers: usize,
    pub max_header_bytes: usize,
    pub max_message_bytes: usize,
}

impl Default for CapturePolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            retention: Duration::from_secs(7 * 24 * 60 * 60),
            operation_timeout: Duration::from_secs(10),
            max_headers: MAX_HEADERS,
            max_header_bytes: MAX_TOTAL_HEADER_BYTES,
            max_message_bytes: MAX_SCAN_BYTES,
        }
    }
}

impl CapturePolicy {
    pub fn validate(self) -> Result<(), CaptureError> {
        if self.max_headers == 0
            || self.max_headers > MAX_HEADERS
            || self.max_header_bytes == 0
            || self.max_header_bytes > MAX_TOTAL_HEADER_BYTES
            || self.max_message_bytes == 0
            || self.max_message_bytes > MAX_SCAN_BYTES
            || self.max_header_bytes > self.max_message_bytes
        {
            return Err(CaptureError::InvalidPolicy);
        }
        // Reuse the store's retention/timeout validation.
        MessageHeaderLimits {
            retention: self.retention,
            operation_timeout: self.operation_timeout,
        }
        .validate()
        .map_err(|_| CaptureError::InvalidPolicy)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaptureOutcome {
    Stored(MessageHeaderSnapshot),
    /// Capture is disabled; the digest/header count are still reported.
    Disabled {
        message_sha256: [u8; 32],
        header_count: u32,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureError {
    InvalidPolicy,
    MessageTooLarge,
    HeaderSectionTooLarge,
    MalformedHeaders,
    TooManyHeaders,
    Unavailable,
    LimitExceeded,
    Timeout,
}

impl fmt::Display for CaptureError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidPolicy => "invalid header capture policy",
            Self::MessageTooLarge => "message exceeds the header capture scan limit",
            Self::HeaderSectionTooLarge => "header section exceeds the capture limit",
            Self::MalformedHeaders => "malformed header section",
            Self::TooManyHeaders => "too many headers for a snapshot",
            Self::Unavailable => "header snapshot store unavailable",
            Self::LimitExceeded => "header snapshot cost exceeds the limit",
            Self::Timeout => "header capture timed out",
        })
    }
}

impl std::error::Error for CaptureError {}

/// Parse and validate the RFC 5322 header section. Folding is unfolded with a
/// single space; the terminating empty line ends the section.
pub fn parse_headers(
    message: &[u8],
    policy: CapturePolicy,
) -> Result<Vec<HeaderPair>, CaptureError> {
    policy.validate()?;
    if message.len() > policy.max_message_bytes {
        return Err(CaptureError::MessageTooLarge);
    }
    let mut headers: Vec<HeaderPair> = Vec::new();
    let mut total = 0usize;
    let mut index = 0usize;
    let mut header_bytes = 0usize;
    loop {
        let Some(end) = find_crlf(message, index) else {
            // No separator: a message with no header block is malformed for a
            // snapshot; a header-only message must still end with CRLF.
            if index == message.len() {
                break;
            }
            return Err(CaptureError::MalformedHeaders);
        };
        let line = &message[index..end];
        index = end + 2;
        header_bytes = header_bytes.saturating_add(line.len() + 2);
        if header_bytes > policy.max_header_bytes {
            return Err(CaptureError::HeaderSectionTooLarge);
        }
        if line.is_empty() {
            break;
        }
        if message.get(end + 2).is_none() && !message.ends_with(b"\r\n\r\n") {
            return Err(CaptureError::MalformedHeaders);
        }
        if matches!(line.first(), Some(b' ' | b'\t')) {
            let Some(last) = headers.last_mut() else {
                return Err(CaptureError::MalformedHeaders);
            };
            let addition = std::str::from_utf8(line).map_err(|_| CaptureError::MalformedHeaders)?;
            // Same value contract as a first line: a bare CR/LF or NUL inside a
            // fold would otherwise reach DSN rendering as an injected line.
            if last.value.len() + addition.len() > MAX_HEADER_VALUE_BYTES
                || addition
                    .bytes()
                    .any(|byte| matches!(byte, 0 | b'\r' | b'\n'))
            {
                return Err(CaptureError::MalformedHeaders);
            }
            last.value.push(' ');
            last.value
                .push_str(addition.trim_start_matches([' ', '\t']));
            total = total.saturating_add(addition.len() + 1);
            if total > policy.max_header_bytes {
                return Err(CaptureError::HeaderSectionTooLarge);
            }
            continue;
        }
        let Some(colon) = line.iter().position(|byte| *byte == b':') else {
            return Err(CaptureError::MalformedHeaders);
        };
        let name = &line[..colon];
        if name.is_empty()
            || name.len() > MAX_HEADER_NAME_BYTES
            || !name
                .iter()
                .all(|byte| (33..=126).contains(byte) && *byte != b':')
        {
            return Err(CaptureError::MalformedHeaders);
        }
        let value = &line[colon + 1..];
        let value = trim_leading_space(value);
        if value.len() > MAX_HEADER_VALUE_BYTES
            || value.iter().any(|byte| matches!(byte, 0 | b'\r' | b'\n'))
        {
            return Err(CaptureError::MalformedHeaders);
        }
        if headers.len() >= policy.max_headers {
            return Err(CaptureError::TooManyHeaders);
        }
        total = total
            .saturating_add(name.len())
            .saturating_add(value.len())
            .saturating_add(4);
        headers.push(HeaderPair {
            name: std::str::from_utf8(name)
                .map_err(|_| CaptureError::MalformedHeaders)?
                .to_owned(),
            value: std::str::from_utf8(value)
                .map_err(|_| CaptureError::MalformedHeaders)?
                .to_owned(),
        });
    }
    Ok(headers)
}

/// Capture one message. `None` is accepted when capture is disabled; enabling
/// it requires a pool with the `rmail_app` role.
pub async fn capture(
    pool: Option<&PgPool>,
    policy: CapturePolicy,
    message: &[u8],
) -> Result<CaptureOutcome, CaptureError> {
    let headers = parse_headers(message, policy)?;
    let hashed = Sha256::digest(message);
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&hashed);
    if !policy.enabled {
        return Ok(CaptureOutcome::Disabled {
            message_sha256: digest,
            header_count: u32::try_from(headers.len()).unwrap_or(u32::MAX),
        });
    }
    let Some(pool) = pool else {
        return Err(CaptureError::Unavailable);
    };
    let snapshot = store(
        pool,
        digest,
        &headers,
        MessageHeaderLimits {
            retention: policy.retention,
            operation_timeout: policy.operation_timeout,
        },
    )
    .await
    .map_err(map_store_error)?;
    Ok(CaptureOutcome::Stored(snapshot))
}

fn map_store_error(error: MessageHeaderError) -> CaptureError {
    match error {
        MessageHeaderError::InvalidLimits => CaptureError::InvalidPolicy,
        MessageHeaderError::InvalidHeaders => CaptureError::MalformedHeaders,
        MessageHeaderError::BudgetExceeded => CaptureError::LimitExceeded,
        MessageHeaderError::Timeout => CaptureError::Timeout,
        MessageHeaderError::Forbidden => CaptureError::Unavailable,
        MessageHeaderError::Integrity | MessageHeaderError::Database => CaptureError::Unavailable,
    }
}

fn find_crlf(message: &[u8], from: usize) -> Option<usize> {
    if from >= message.len() {
        return None;
    }
    message[from..]
        .windows(2)
        .position(|window| window == b"\r\n")
        .map(|offset| from + offset)
}

fn trim_leading_space(mut value: &[u8]) -> &[u8] {
    while matches!(value.first(), Some(b' ' | b'\t')) {
        value = &value[1..];
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enabled_policy() -> CapturePolicy {
        CapturePolicy {
            enabled: true,
            ..CapturePolicy::default()
        }
    }

    fn message(headers: &str) -> Vec<u8> {
        format!("{headers}\r\n\r\nbody\r\n").into_bytes()
    }

    #[test]
    fn parses_and_unfolds_headers_without_body_content() {
        let raw =
            message("Subject: hello\r\nX-Test: one\r\n\t two\r\nMessage-ID: <id@example.test>");
        let headers = parse_headers(&raw, enabled_policy()).unwrap();
        assert_eq!(headers.len(), 3);
        assert_eq!(headers[0].name, "Subject");
        assert_eq!(headers[0].value, "hello");
        assert_eq!(headers[1].value, "one two");
        assert_eq!(headers[2].value, "<id@example.test>");
        assert!(!headers.iter().any(|header| header.value.contains("body")));
    }

    #[test]
    fn digest_is_sha256_of_the_complete_message() {
        let raw = message("Subject: x");
        let hashed = Sha256::digest(&raw);
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&hashed);
        let disabled = CapturePolicy {
            enabled: false,
            ..CapturePolicy::default()
        };
        let outcome = futures_lite_block(capture(None, disabled, &raw));
        assert_eq!(
            outcome,
            Ok(CaptureOutcome::Disabled {
                message_sha256: digest,
                header_count: 1
            })
        );
        assert_eq!(
            futures_lite_block(capture(None, enabled_policy(), &raw)),
            Err(CaptureError::Unavailable)
        );
    }

    fn futures_lite_block<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn malformed_and_oversized_input_fails_closed() {
        for raw in [
            b"Subject: no terminator".as_slice(),
            b"Subject: bare\nLF\r\n\r\n".as_slice(),
            b": empty name\r\n\r\n".as_slice(),
            b"Bad Name: x\r\n\r\n".as_slice(),
            b" continuation first\r\n\r\n".as_slice(),
            b"Subject: x\r\nBadHeader\r\n\r\n".as_slice(),
            b"Subject: x\r\n\tfold\nInjected: y\r\n\r\n".as_slice(),
            b"Subject: x\r\n\tfold\0nul\r\n\r\n".as_slice(),
        ] {
            assert_eq!(
                parse_headers(raw, enabled_policy()),
                Err(CaptureError::MalformedHeaders),
                "{:?}",
                String::from_utf8_lossy(raw)
            );
        }
        let many: String = (0..MAX_HEADERS + 1)
            .map(|index| format!("X-{index}: v\r\n"))
            .collect();
        assert_eq!(
            parse_headers(&message(&many), enabled_policy()),
            Err(CaptureError::TooManyHeaders)
        );
        let long_value = format!("Subject: {}\r\n", "x".repeat(MAX_HEADER_VALUE_BYTES + 1));
        assert_eq!(
            parse_headers(&message(&long_value), enabled_policy()),
            Err(CaptureError::MalformedHeaders)
        );
    }

    #[test]
    fn size_bounds_and_policy_are_enforced() {
        let raw = message("Subject: x");
        let policy = CapturePolicy {
            max_message_bytes: 8,
            max_header_bytes: 8,
            ..enabled_policy()
        };
        assert_eq!(
            parse_headers(&raw, policy),
            Err(CaptureError::MessageTooLarge)
        );
        let policy = CapturePolicy {
            max_header_bytes: 8,
            ..enabled_policy()
        };
        assert_eq!(
            parse_headers(&message("Subject: a-long-value"), policy),
            Err(CaptureError::HeaderSectionTooLarge)
        );
        for bad in [
            CapturePolicy {
                max_headers: 0,
                ..enabled_policy()
            },
            CapturePolicy {
                max_header_bytes: 0,
                ..enabled_policy()
            },
            CapturePolicy {
                max_message_bytes: 0,
                ..enabled_policy()
            },
            CapturePolicy {
                retention: Duration::from_secs(1),
                ..enabled_policy()
            },
        ] {
            assert_eq!(bad.validate(), Err(CaptureError::InvalidPolicy));
        }
    }
}
