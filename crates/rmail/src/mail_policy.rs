//! Pure mail policy: strict From, header privacy, copy-to-sent and subject logs.
//!
//! These decisions are I/O-free and make no delivery claim. A future SMTP hook
//! supplies the parsed addresses/headers and applies the result; this module
//! only validates inputs, compares bounded sets and truncates log text safely.

use std::fmt;

pub const MAX_ALIASES: usize = 256;
pub const MAX_PRIVACY_HEADERS: usize = 64;
pub const MAX_ADDRESS_BYTES: usize = 320;
pub const MAX_HEADER_NAME_BYTES: usize = 128;
pub const MAX_LOG_SUBJECT_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyError {
    InvalidAddress,
    InvalidHeaderName,
    InvalidTarget,
    TooMany,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidAddress => "invalid policy address",
            Self::InvalidHeaderName => "invalid header name",
            Self::InvalidTarget => "invalid copy target",
            Self::TooMany => "policy list exceeds its bound",
        })
    }
}

impl std::error::Error for PolicyError {}

/// Strict From decision. `Allow` means every visible From address is the
/// authenticated sender or one of its aliases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SenderDecision {
    Allow,
    Reject,
    /// The connection is not authenticated or has no From header; the caller
    /// applies its normal unauthenticated rules.
    NotApplicable,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SenderPolicy {
    pub strict_from: bool,
    /// Additional addresses the authenticated user may use in From.
    pub aliases: Vec<String>,
}

impl SenderPolicy {
    pub fn new(strict_from: bool, aliases: Vec<String>) -> Result<Self, PolicyError> {
        if aliases.len() > MAX_ALIASES {
            return Err(PolicyError::TooMany);
        }
        for alias in &aliases {
            validate_address(alias)?;
        }
        Ok(Self {
            strict_from,
            aliases,
        })
    }
}

/// Compare the visible From addresses with the authenticated identity.
/// Addresses are compared case-insensitively and with surrounding whitespace
/// trimmed; display names must already be stripped by the caller.
pub fn check_from(
    policy: &SenderPolicy,
    authenticated: Option<&str>,
    header_from: &[String],
) -> SenderDecision {
    if !policy.strict_from {
        return SenderDecision::NotApplicable;
    }
    let Some(authenticated) = authenticated else {
        return SenderDecision::NotApplicable;
    };
    if header_from.is_empty() {
        return SenderDecision::Reject;
    }
    let Ok(authenticated) = normalize_address(authenticated) else {
        return SenderDecision::Reject;
    };
    let mut allowed = vec![authenticated];
    allowed.extend(
        policy
            .aliases
            .iter()
            .filter_map(|alias| normalize_address(alias).ok()),
    );
    for address in header_from {
        let Ok(address) = normalize_address(address) else {
            return SenderDecision::Reject;
        };
        if !allowed.iter().any(|allowed| allowed == &address) {
            return SenderDecision::Reject;
        }
    }
    SenderDecision::Allow
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrivacyPolicy {
    /// Exact header names (case-insensitive) removed from a message.
    pub remove: Vec<String>,
}

impl PrivacyPolicy {
    pub fn new(remove: Vec<String>) -> Result<Self, PolicyError> {
        if remove.len() > MAX_PRIVACY_HEADERS {
            return Err(PolicyError::TooMany);
        }
        for name in &remove {
            if !valid_header_name(name) {
                return Err(PolicyError::InvalidHeaderName);
            }
        }
        Ok(Self { remove })
    }

    /// Return the exact presence names to remove, in policy order. Matching is
    /// full-name and case-insensitive; `X-Mailer-Extra` never matches `X-Mailer`.
    pub fn matched<'a>(&self, present: &'a [String]) -> Vec<&'a str> {
        present
            .iter()
            .filter(|name| {
                self.remove
                    .iter()
                    .any(|remove| remove.eq_ignore_ascii_case(name))
            })
            .map(String::as_str)
            .collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Inbound,
    Outbound,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InspectionPolicy {
    /// Copy outbound mail to the sender's Sent folder.
    pub copy_to_sent: bool,
    /// Optional operator target for outbound copies; validated address.
    pub copy_target: Option<String>,
}

impl InspectionPolicy {
    pub fn new(copy_to_sent: bool, copy_target: Option<String>) -> Result<Self, PolicyError> {
        if let Some(target) = &copy_target {
            validate_address(target)?;
        }
        Ok(Self {
            copy_to_sent,
            copy_target,
        })
    }

    /// The target for this direction, if a copy should be produced. Inbound
    /// mail is never copied by this policy; `copy_to_sent` is outbound-only.
    pub fn copy_destination(&self, direction: Direction) -> Option<&str> {
        if direction != Direction::Outbound || !self.copy_to_sent {
            return None;
        }
        self.copy_target.as_deref()
    }
}

/// Normalize a subject for logging: control characters become spaces, runs are
/// truncated on a UTF-8 boundary, and an empty result is `None`. No header
/// folding or encoded-word decoding is attempted.
pub fn subject_for_log(subject: Option<&str>, max_bytes: usize) -> Option<String> {
    let subject = subject?.trim();
    if subject.is_empty() || max_bytes == 0 {
        return None;
    }
    let max_bytes = max_bytes.min(MAX_LOG_SUBJECT_BYTES);
    let mut out = String::new();
    for character in subject.chars() {
        let character = if character.is_control() {
            ' '
        } else {
            character
        };
        if out.len() + character.len_utf8() > max_bytes {
            break;
        }
        out.push(character);
    }
    let out = out.trim_end();
    if out.is_empty() {
        None
    } else {
        Some(out.to_owned())
    }
}

fn validate_address(value: &str) -> Result<(), PolicyError> {
    normalize_address(value).map(|_| ())
}

fn normalize_address(value: &str) -> Result<String, PolicyError> {
    let value = value.trim();
    if value.is_empty()
        || value.len() > MAX_ADDRESS_BYTES
        || !value.contains('@')
        || value
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
        || value.contains(['<', '>'])
    {
        return Err(PolicyError::InvalidAddress);
    }
    Ok(value.to_ascii_lowercase())
}

fn valid_header_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_HEADER_NAME_BYTES
        && value
            .bytes()
            .all(|byte| (33..=126).contains(&byte) && byte != b':')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn aliases(list: &[&str]) -> Vec<String> {
        list.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn strict_from_allows_authenticated_sender_and_aliases_only() {
        let policy = SenderPolicy::new(true, aliases(&["Sales@Example.Test"])).unwrap();
        assert_eq!(
            check_from(
                &policy,
                Some("alice@example.test"),
                &["alice@example.test".into()]
            ),
            SenderDecision::Allow
        );
        assert_eq!(
            check_from(
                &policy,
                Some("alice@example.test"),
                &["sales@example.test".into()]
            ),
            SenderDecision::Allow
        );
        assert_eq!(
            check_from(
                &policy,
                Some("alice@example.test"),
                &["bob@example.test".into()]
            ),
            SenderDecision::Reject
        );
        assert_eq!(
            check_from(
                &policy,
                Some("alice@example.test"),
                &["alice@example.test".into(), "bob@example.test".into()]
            ),
            SenderDecision::Reject
        );
        assert_eq!(
            check_from(&policy, Some("alice@example.test"), &[]),
            SenderDecision::Reject
        );
        assert_eq!(
            check_from(&policy, None, &["alice@example.test".into()]),
            SenderDecision::NotApplicable
        );
        let off = SenderPolicy::new(false, Vec::new()).unwrap();
        assert_eq!(
            check_from(
                &off,
                Some("alice@example.test"),
                &["bob@example.test".into()]
            ),
            SenderDecision::NotApplicable
        );
    }

    #[test]
    fn privacy_matches_exact_names_case_insensitively() {
        let policy = PrivacyPolicy::new(aliases(&["X-Mailer", "User-Agent"])).unwrap();
        let present = aliases(&["x-mailer", "X-Mailer-Extra", "User-Agent", "Subject"]);
        assert_eq!(policy.matched(&present), vec!["x-mailer", "User-Agent"]);
        assert_eq!(
            PrivacyPolicy::new(aliases(&["Bad:Name"])).err(),
            Some(PolicyError::InvalidHeaderName)
        );
        let many: Vec<String> = (0..MAX_PRIVACY_HEADERS + 1)
            .map(|index| format!("X-{index}"))
            .collect();
        assert_eq!(PrivacyPolicy::new(many).err(), Some(PolicyError::TooMany));
    }

    #[test]
    fn copy_to_sent_is_outbound_only_and_validated() {
        let policy = InspectionPolicy::new(true, Some("archive@example.test".into())).unwrap();
        assert_eq!(
            policy.copy_destination(Direction::Outbound),
            Some("archive@example.test")
        );
        assert_eq!(policy.copy_destination(Direction::Inbound), None);
        let disabled = InspectionPolicy::new(false, Some("archive@example.test".into())).unwrap();
        assert_eq!(disabled.copy_destination(Direction::Outbound), None);
        assert_eq!(
            InspectionPolicy::new(true, Some("bad target".into())).err(),
            Some(PolicyError::InvalidAddress)
        );
        assert_eq!(
            InspectionPolicy::new(true, Some("no-at".into())).err(),
            Some(PolicyError::InvalidAddress)
        );
    }

    #[test]
    fn subject_logs_strip_controls_and_truncate_on_char_boundary() {
        assert_eq!(
            subject_for_log(Some("  Hello\r\nWorld  "), 64),
            Some("Hello  World".to_owned())
        );
        assert_eq!(subject_for_log(Some("   "), 64), None);
        assert_eq!(subject_for_log(None, 64), None);
        assert_eq!(subject_for_log(Some("abc"), 0), None);
        let long = "ä".repeat(300);
        let logged = subject_for_log(Some(&long), 5).unwrap();
        assert!(logged.len() <= 5);
        assert!(logged.is_char_boundary(logged.len()));
        assert_eq!(
            subject_for_log(Some(&"x".repeat(MAX_LOG_SUBJECT_BYTES + 10)), 10_000)
                .unwrap()
                .len(),
            MAX_LOG_SUBJECT_BYTES
        );
    }

    #[test]
    fn policy_bounds_and_addresses_are_validated() {
        assert_eq!(
            SenderPolicy::new(true, aliases(&["bad address"])).err(),
            Some(PolicyError::InvalidAddress)
        );
        assert_eq!(
            SenderPolicy::new(
                true,
                (0..MAX_ALIASES + 1)
                    .map(|index| format!("a{index}@example.test"))
                    .collect()
            )
            .err(),
            Some(PolicyError::TooMany)
        );
        assert_eq!(
            check_from(
                &SenderPolicy::new(true, Vec::new()).unwrap(),
                Some("not-an-address"),
                &["alice@example.test".into()]
            ),
            SenderDecision::Reject
        );
        assert_eq!(
            check_from(
                &SenderPolicy::new(true, Vec::new()).unwrap(),
                Some("alice@example.test"),
                &["bad<address>".into()]
            ),
            SenderDecision::Reject
        );
    }
}
