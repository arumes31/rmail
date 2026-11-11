//! Relay-scoped daily Submission limit rules and effects.
//!
//! The trusted operator writes `smtp_submission_relay_limits`; the app reads
//! the security-barrier settings view, evaluates the numeric gate and records
//! precise effects through the existing migration-13 effect function with
//! `subject_kind='relay'`. No relay identity is inferred here: the caller must
//! supply the exact relay identifier from its transport/route context.

use std::time::Duration;

use sqlx::{PgPool, Row};
use tokio::time::{Instant, timeout_at};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayRule {
    pub identifier: String,
    pub day_limit: Option<i64>,
    pub block: bool,
    pub notify_admin: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayGate {
    Allow,
    /// The configured limit would be exceeded.
    Deny {
        multi_recipient: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayLimits {
    pub operation_timeout: Duration,
}

impl Default for RelayLimits {
    fn default() -> Self {
        Self {
            operation_timeout: Duration::from_secs(5),
        }
    }
}

impl RelayLimits {
    pub fn validate(self) -> Result<(), RelayLimitError> {
        if self.operation_timeout.is_zero() || self.operation_timeout > Duration::from_secs(30) {
            return Err(RelayLimitError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayLimitError {
    InvalidLimits,
    InvalidRequest,
    Forbidden,
    BudgetExceeded,
    Unavailable,
    Timeout,
}

impl std::fmt::Display for RelayLimitError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid relay limit settings",
            Self::InvalidRequest => "invalid relay limit request",
            Self::Forbidden => "relay limit role rejected",
            Self::BudgetExceeded => "relay limit storage budget exhausted",
            Self::Unavailable => "relay limit database unavailable",
            Self::Timeout => "relay limit operation timed out",
        })
    }
}

impl std::error::Error for RelayLimitError {}

/// Pure numeric gate, matching the box/domain contract: the current counter
/// plus the new recipients must not exceed the day limit. A NULL limit is
/// numeric zero, not the absence of a rule.
pub fn evaluate_relay(
    rule: &RelayRule,
    used_today: u64,
    recipients: u32,
) -> Result<RelayGate, RelayLimitError> {
    if !(1..=4096).contains(&recipients) {
        return Err(RelayLimitError::InvalidRequest);
    }
    let total = i128::from(used_today) + i128::from(recipients);
    let limit = i128::from(rule.day_limit.unwrap_or(0));
    if total > limit {
        Ok(RelayGate::Deny {
            multi_recipient: recipients > 1,
        })
    } else {
        Ok(RelayGate::Allow)
    }
}

/// Parse one stored day counter. Only unsigned decimal digits are accepted,
/// matching what [`crate::smtp_auth`] writes into `smtp_submission_counters`.
pub fn used_from_counter(raw: Option<&[u8]>) -> Result<u64, RelayLimitError> {
    let Some(raw) = raw else {
        return Ok(0);
    };
    if raw.is_empty() || raw.len() > 20 || !raw.iter().all(u8::is_ascii_digit) {
        return Err(RelayLimitError::InvalidRequest);
    }
    std::str::from_utf8(raw)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or(RelayLimitError::InvalidRequest)
}

/// A validated relay identifier (1..=1024 bytes, no control characters),
/// matching the `smtp_submission_relay_limits` `COLLATE "C"` contract.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayIdentifier(String);

impl RelayIdentifier {
    pub fn parse(value: &str) -> Result<Self, RelayLimitError> {
        validate_identifier(value)?;
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_wildcard(&self) -> bool {
        self.0 == "*"
    }
}

impl std::fmt::Display for RelayIdentifier {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayMatch {
    Exact,
    Wildcard,
}

/// A selected rule plus why it matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelectedRelayRule<'a> {
    pub rule: &'a RelayRule,
    pub matched: RelayMatch,
}

/// Select the exact rule for `identifier`, else the literal `*` fallback.
///
/// This mirrors [`load_rule`]'s SQL ordering (`ORDER BY CASE WHEN
/// identifier=$1 THEN 0 ELSE 1 END`) without a database: exact match first,
/// byte-wise case-sensitive (the column is `COLLATE "C"`), then `*`. Every
/// candidate identifier is validated, so a malformed list fails closed instead
/// of silently selecting a later rule.
pub fn select_rule<'a>(
    rules: &'a [RelayRule],
    identifier: &RelayIdentifier,
) -> Result<Option<SelectedRelayRule<'a>>, RelayLimitError> {
    let mut exact: Option<&'a RelayRule> = None;
    let mut wildcard: Option<&'a RelayRule> = None;
    for rule in rules {
        RelayIdentifier::parse(&rule.identifier)?;
        if rule.identifier == identifier.as_str() {
            if exact.is_none() {
                exact = Some(rule);
            }
        } else if rule.identifier == "*" && wildcard.is_none() {
            wildcard = Some(rule);
        }
    }
    Ok(exact
        .map(|rule| SelectedRelayRule {
            rule,
            matched: RelayMatch::Exact,
        })
        .or_else(|| {
            wildcard.map(|rule| SelectedRelayRule {
                rule,
                matched: RelayMatch::Wildcard,
            })
        }))
}

/// Read the exact relay rule or the wildcard `*` fallback.
pub async fn load_rule(
    pool: &PgPool,
    relay_id: &str,
    limits: RelayLimits,
) -> Result<Option<RelayRule>, RelayLimitError> {
    limits.validate()?;
    validate_identifier(relay_id)?;
    let deadline = Instant::now()
        .checked_add(limits.operation_timeout)
        .ok_or(RelayLimitError::InvalidLimits)?;
    let row = timeout_at(
        deadline,
        sqlx::query(
            "SELECT identifier,day_limit,block,notify_admin
             FROM rmail.smtp_submission_relay_limits_settings
             WHERE identifier=$1 OR identifier='*'
             ORDER BY CASE WHEN identifier=$1 THEN 0 ELSE 1 END LIMIT 1",
        )
        .bind(relay_id)
        .fetch_optional(pool),
    )
    .await
    .map_err(|_| RelayLimitError::Timeout)?
    .map_err(map_error)?;
    row.map(|row| {
        Ok(RelayRule {
            identifier: row
                .try_get("identifier")
                .map_err(|_| RelayLimitError::Unavailable)?,
            day_limit: row
                .try_get("day_limit")
                .map_err(|_| RelayLimitError::Unavailable)?,
            block: row
                .try_get("block")
                .map_err(|_| RelayLimitError::Unavailable)?,
            notify_admin: row
                .try_get("notify_admin")
                .map_err(|_| RelayLimitError::Unavailable)?,
        })
    })
    .transpose()
}

/// Record a precise relay limit hit/notice using the migration-13 event ledger.
/// `selector` is the policy selector (for example the authenticated address);
/// `relay_id` is the target. Notices are idempotent for 24 hours per target.
pub async fn record_effect(
    pool: &PgPool,
    selector: &str,
    relay_id: &str,
    block: bool,
    comment: &str,
    notify_admin: bool,
    limits: RelayLimits,
) -> Result<bool, RelayLimitError> {
    limits.validate()?;
    validate_identifier(selector)?;
    validate_identifier(relay_id)?;
    if comment.len() > 8192 || comment.chars().any(char::is_control) {
        return Err(RelayLimitError::InvalidRequest);
    }
    let deadline = Instant::now()
        .checked_add(limits.operation_timeout)
        .ok_or(RelayLimitError::InvalidLimits)?;
    // Fixed MTRONAUT advisory key (high32 0x4d54524f, low32 0x4e415554).
    // The effect function verifies this exact transaction-scoped lock.
    const AUTHORITY_KEY: i64 = 0x4d54_524f_4e41_5554;
    let result = timeout_at(deadline, async {
        let mut transaction = pool.begin().await.map_err(map_error)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *transaction)
            .await
            .map_err(map_error)?;
        sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
            .bind(AUTHORITY_KEY)
            .execute(&mut *transaction)
            .await
            .map_err(map_error)?;
        let version: i64 = sqlx::query_scalar(
            "SELECT policy_version FROM rmail.smtp_submission_limits_settings
             WHERE singleton AND enabled",
        )
        .fetch_one(&mut *transaction)
        .await
        .map_err(map_error)?;
        let applied: bool = sqlx::query_scalar(
            "SELECT rmail.smtp_submission_limit_effect($1,$2,$3,'relay',$4,NULL,$5,$6,false,false)",
        )
        .bind(version)
        .bind(selector)
        .bind(relay_id)
        .bind(block)
        .bind(comment)
        .bind(notify_admin)
        .fetch_one(&mut *transaction)
        .await
        .map_err(map_error)?;
        transaction.commit().await.map_err(map_error)?;
        Ok::<bool, RelayLimitError>(applied)
    })
    .await
    .map_err(|_| RelayLimitError::Timeout)??;
    Ok(result)
}

fn validate_identifier(value: &str) -> Result<(), RelayLimitError> {
    if value.is_empty() || value.len() > 1024 || value.chars().any(char::is_control) {
        return Err(RelayLimitError::InvalidRequest);
    }
    Ok(())
}

fn map_error(error: sqlx::Error) -> RelayLimitError {
    let Some(database) = error.as_database_error() else {
        return RelayLimitError::Unavailable;
    };
    match database.code().as_deref() {
        Some("42501") => RelayLimitError::Forbidden,
        Some("22023" | "22003") => RelayLimitError::InvalidRequest,
        Some("54000") => RelayLimitError::BudgetExceeded,
        _ => RelayLimitError::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(day_limit: Option<i64>) -> RelayRule {
        RelayRule {
            identifier: "relay.example.test".into(),
            day_limit,
            block: true,
            notify_admin: true,
        }
    }

    #[test]
    fn stored_counters_are_parsed_strictly() {
        assert_eq!(used_from_counter(None), Ok(0));
        assert_eq!(used_from_counter(Some(b"0")), Ok(0));
        assert_eq!(used_from_counter(Some(b"42")), Ok(42));
        assert_eq!(
            used_from_counter(Some(b"18446744073709551615")),
            Ok(u64::MAX)
        );
        for bad in [
            &b""[..],
            &b"-1"[..],
            &b"+1"[..],
            &b" 1"[..],
            &b"1 "[..],
            &b"0x10"[..],
            &b"1.5"[..],
            &b"18446744073709551616"[..],
        ] {
            assert_eq!(
                used_from_counter(Some(bad)),
                Err(RelayLimitError::InvalidRequest),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn numeric_gate_matches_the_box_domain_contract() {
        assert_eq!(
            evaluate_relay(&rule(Some(10)), 5, 5).unwrap(),
            RelayGate::Allow
        );
        assert_eq!(
            evaluate_relay(&rule(Some(10)), 5, 6).unwrap(),
            RelayGate::Deny {
                multi_recipient: true
            }
        );
        assert_eq!(
            evaluate_relay(&rule(Some(10)), 10, 1).unwrap(),
            RelayGate::Deny {
                multi_recipient: false
            }
        );
        assert_eq!(
            evaluate_relay(&rule(None), 0, 1).unwrap(),
            RelayGate::Deny {
                multi_recipient: false
            }
        );
        assert_eq!(
            evaluate_relay(&rule(Some(-1)), 0, 1).unwrap(),
            RelayGate::Deny {
                multi_recipient: false
            }
        );
    }

    #[test]
    fn recipients_and_settings_are_bounded() {
        assert_eq!(
            evaluate_relay(&rule(Some(10)), 0, 0),
            Err(RelayLimitError::InvalidRequest)
        );
        assert_eq!(
            evaluate_relay(&rule(Some(10)), 0, 4097),
            Err(RelayLimitError::InvalidRequest)
        );
        assert!(RelayLimits::default().validate().is_ok());
        assert_eq!(
            RelayLimits {
                operation_timeout: Duration::ZERO
            }
            .validate(),
            Err(RelayLimitError::InvalidLimits)
        );
        assert_eq!(
            RelayLimits {
                operation_timeout: Duration::from_secs(31)
            }
            .validate(),
            Err(RelayLimitError::InvalidLimits)
        );
    }

    #[test]
    fn exact_rule_wins_over_wildcard_in_any_order() {
        let mut exact = rule(Some(10));
        exact.identifier = "relay.example.test".into();
        let mut wildcard = rule(Some(1));
        wildcard.identifier = "*".into();
        let identifier = RelayIdentifier::parse("relay.example.test").unwrap();

        for rules in [
            vec![wildcard.clone(), exact.clone()],
            vec![exact.clone(), wildcard.clone()],
        ] {
            let selected = select_rule(&rules, &identifier).unwrap().unwrap();
            assert_eq!(selected.rule.identifier, "relay.example.test");
            assert_eq!(selected.matched, RelayMatch::Exact);
            assert_eq!(selected.rule.day_limit, Some(10));
        }

        let fallback = select_rule(std::slice::from_ref(&wildcard), &identifier)
            .unwrap()
            .unwrap();
        assert_eq!(fallback.rule.identifier, "*");
        assert_eq!(fallback.matched, RelayMatch::Wildcard);
        assert_eq!(fallback.rule.day_limit, Some(1));
    }

    #[test]
    fn selection_is_case_sensitive_bytewise_and_returns_none_without_a_match() {
        let mut exact = rule(Some(10));
        exact.identifier = "Relay.Example.Test".into();
        let identifier = RelayIdentifier::parse("relay.example.test").unwrap();
        assert!(
            select_rule(std::slice::from_ref(&exact), &identifier)
                .unwrap()
                .is_none()
        );
        let empty: Vec<RelayRule> = Vec::new();
        assert!(select_rule(&empty, &identifier).unwrap().is_none());
    }

    #[test]
    fn identifiers_and_candidate_lists_are_validated() {
        for value in ["", "bad\nidentifier"] {
            assert_eq!(
                RelayIdentifier::parse(value).err(),
                Some(RelayLimitError::InvalidRequest),
                "{value:?}"
            );
        }
        let long = "x".repeat(1025);
        assert_eq!(
            RelayIdentifier::parse(&long).err(),
            Some(RelayLimitError::InvalidRequest)
        );
        let wildcard = RelayIdentifier::parse("*").unwrap();
        assert!(wildcard.is_wildcard());
        assert_eq!(wildcard.as_str(), "*");
        assert_eq!(wildcard.to_string(), "*");
        assert!(
            !RelayIdentifier::parse("relay.example.test")
                .unwrap()
                .is_wildcard()
        );

        let mut broken = rule(Some(1));
        broken.identifier = "bad\u{7f}".into();
        assert_eq!(
            select_rule(&[broken], &wildcard),
            Err(RelayLimitError::InvalidRequest)
        );
    }

    #[test]
    fn duplicate_exact_rules_keep_the_first_entry() {
        let mut first = rule(Some(10));
        first.identifier = "relay.example.test".into();
        let mut second = rule(Some(20));
        second.identifier = "relay.example.test".into();
        let rules = [first, second];
        let selected = select_rule(
            &rules,
            &RelayIdentifier::parse("relay.example.test").unwrap(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(selected.rule.day_limit, Some(10));
    }
}
