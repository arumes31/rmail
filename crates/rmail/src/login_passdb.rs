//! Dovecot-style SQL passdb authentication for IMAP logins.
//!
//! The trusted projection exposes `rmail.identity_passdb_main` (active
//! generation only, `disabled IS FALSE` only, so `NULL` and `TRUE` both deny)
//! to the `rmail_dovecot` role. This module reads that view, applies the
//! operator default domain for bare logins, refuses cleartext when required and
//! verifies the stored SHA512-crypt hash with bounded work.
//!
//! It returns a fixed outcome only; a missing row, a disabled/NULL user, an
//! empty hash and an unsupported scheme are all indistinguishable to the
//! caller (`Rejected`). Hash values are never logged or included in errors.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use sqlx::{PgPool, Row};
use tokio::time::{Instant, timeout_at};
use zeroize::Zeroizing;

use crate::password_verify::{PasswordError, prepare_sha512};

pub const MAX_LOGIN_BYTES: usize = 320;
/// Same as `admin_users::MAX_PASSWORD_BYTES`: every password an admin may set
/// must also be accepted at login.
pub const MAX_PASSWORD_BYTES: usize = crate::admin_users::MAX_PASSWORD_BYTES;
pub const MAX_HASH_BYTES: usize = 1024;
/// Logins hashing at once (IMAP and ManageSieve share it). Further logins wait
/// up to `operation_timeout`, so a login flood cannot occupy every CPU.
pub const MAX_INFLIGHT_LOGINS: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PassdbPolicy {
    /// Domain appended to a login without `@`; validated at construction.
    pub default_domain: Option<String>,
    /// Reject any login outside TLS. Mirrors the listener's `AUTH_REQUIRE_TLS`
    /// policy and is applied before any SQL or hashing work.
    pub require_tls: bool,
    pub max_password_bytes: usize,
    pub max_rounds_total: u32,
    pub operation_timeout: Duration,
}

impl Default for PassdbPolicy {
    fn default() -> Self {
        Self {
            default_domain: None,
            require_tls: true,
            max_password_bytes: MAX_PASSWORD_BYTES,
            max_rounds_total: 100_000,
            operation_timeout: Duration::from_secs(5),
        }
    }
}

impl PassdbPolicy {
    pub fn validate(&self) -> Result<(), PassdbError> {
        if let Some(domain) = &self.default_domain
            && !valid_domain(domain)
        {
            return Err(PassdbError::InvalidConfiguration);
        }
        if !(1..=MAX_PASSWORD_BYTES).contains(&self.max_password_bytes)
            || !(1_000..=1_000_000).contains(&self.max_rounds_total)
            || self.operation_timeout.is_zero()
            || self.operation_timeout > Duration::from_secs(30)
        {
            return Err(PassdbError::InvalidConfiguration);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoginCheck {
    Verified {
        username: String,
        domain: Option<String>,
    },
    Rejected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PassdbError {
    InvalidInput,
    InvalidConfiguration,
    TlsRequired,
    Unavailable,
    Timeout,
    LimitExceeded,
}

impl fmt::Display for PassdbError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidInput => "invalid login input",
            Self::InvalidConfiguration => "invalid passdb policy",
            Self::TlsRequired => "login requires TLS",
            Self::Unavailable => "passdb unavailable",
            Self::Timeout => "passdb operation timed out",
            Self::LimitExceeded => "password hash cost exceeds the limit",
        })
    }
}

impl std::error::Error for PassdbError {}

/// A passdb row with field caps already applied by the SQL projection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PassdbRow {
    pub username: String,
    pub domain: Option<String>,
    pub password: Option<String>,
    /// The stored hash exceeded the SQL field cap and was withheld.
    pub oversized: bool,
}

/// Split an operator login into the `(username, domain)` pair the passdb view
/// stores. A bare login takes the configured default domain; without one it is
/// used as-is with a NULL domain, matching the view's `domain IS NOT DISTINCT
/// FROM` lookup.
pub fn normalized_login(
    login: &str,
    default_domain: Option<&str>,
) -> Result<(String, Option<String>), PassdbError> {
    let login = login.trim();
    if login.is_empty()
        || login.len() > MAX_LOGIN_BYTES
        || login.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(PassdbError::InvalidInput);
    }
    let address = match (login.contains('@'), default_domain) {
        (false, Some(domain)) => {
            let domain = domain.trim().trim_end_matches('.');
            if !valid_domain(domain) {
                return Err(PassdbError::InvalidConfiguration);
            }
            Some(format!("{login}@{}", domain.to_ascii_lowercase()))
        }
        _ => None,
    };
    let value = address.as_deref().unwrap_or(login);
    let Some((username, domain)) = value.split_once('@') else {
        // A domain-less login is legitimate only when the projection stored a
        // NULL domain; the query keeps that semantics.
        if !valid_username(value) {
            return Err(PassdbError::InvalidInput);
        }
        return Ok((value.to_ascii_lowercase(), None));
    };
    if !valid_username(username) || !valid_domain(domain) {
        return Err(PassdbError::InvalidInput);
    }
    // Like Dovecot's default auth_username_format=%Lu: the whole login is
    // case-insensitive, and stored usernames are lowercase.
    Ok((
        username.to_ascii_lowercase(),
        Some(domain.to_ascii_lowercase()),
    ))
}

fn valid_username(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
}

/// Verify one bounded passdb row. No I/O, no logging.
pub fn evaluate_row(
    row: PassdbRow,
    password: &[u8],
    max_password_bytes: usize,
    max_rounds_total: u32,
) -> Result<LoginCheck, PassdbError> {
    if password.len() > max_password_bytes {
        return Ok(LoginCheck::Rejected);
    }
    // Every miss below still pays one full verify (no timing oracle).
    let miss = || {
        crate::admin_session::verify_dummy(password);
        Ok(LoginCheck::Rejected)
    };
    if row.oversized || row.username.is_empty() {
        return miss();
    }
    let Some(hash) = row.password.as_deref().filter(|hash| !hash.is_empty()) else {
        return miss();
    };
    if hash.len() > MAX_HASH_BYTES {
        return miss();
    }
    let prepared = match prepare_sha512(hash, max_rounds_total) {
        Ok(prepared) => prepared,
        // Unsupported or malformed schemes are rejected, never guessed at.
        Err(PasswordError::Unsupported | PasswordError::Malformed) => {
            return miss();
        }
        Err(PasswordError::CostExceeded) => return Err(PassdbError::LimitExceeded),
    };
    let secret = Zeroizing::new(password.to_vec());
    match prepared.verify(&secret) {
        Ok(true) => Ok(LoginCheck::Verified {
            username: row.username,
            domain: row.domain,
        }),
        Ok(false) => Ok(LoginCheck::Rejected),
        Err(_) => Ok(LoginCheck::Rejected),
    }
}

/// Shared SQL passdb handle for the IMAP listeners.
#[derive(Clone, Debug)]
pub struct PassdbAuth {
    pool: PgPool,
    policy: PassdbPolicy,
    permits: Arc<tokio::sync::Semaphore>,
}

impl PassdbAuth {
    pub fn new(pool: PgPool, policy: PassdbPolicy) -> Result<Self, PassdbError> {
        policy.validate()?;
        Ok(Self {
            pool,
            policy,
            permits: Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT_LOGINS)),
        })
    }

    pub fn policy(&self) -> &PassdbPolicy {
        &self.policy
    }

    /// Authenticate one login against the active projection.
    pub async fn authenticate(
        &self,
        login: &str,
        password: &[u8],
        tls: bool,
    ) -> Result<LoginCheck, PassdbError> {
        // Busy is no verdict: callers do not count it as a failed attempt.
        let Ok(Ok(permit)) = tokio::time::timeout(
            self.policy.operation_timeout,
            self.permits.clone().acquire_owned(),
        )
        .await
        else {
            return Err(PassdbError::Timeout);
        };
        let started = std::time::Instant::now();
        let (pool, policy) = (self.pool.clone(), self.policy.clone());
        let (login, password) = (login.to_owned(), Zeroizing::new(password.to_vec()));
        // Own task holding the permit: a dropped login (deadline, disconnect)
        // cannot free the slot while its blocking hash still runs.
        let work = tokio::spawn(async move {
            let _permit = permit;
            let mut result = authenticate(&pool, &policy, &login, &password, tls).await;
            // IMAP and ManageSieve also accept the mailbox's app passwords.
            if matches!(result, Ok(LoginCheck::Rejected)) {
                match app_password(&pool, &policy, &login, &password).await {
                    Ok(Some(verified)) => result = Ok(verified),
                    Ok(None) => {}
                    // No verdict: the password may be an app password, so this is
                    // not a failed attempt (the callers do not count it).
                    Err(error) => result = Err(error),
                }
            }
            result
        });
        // The slot is free once the task ends; the padding below only sleeps.
        let result = work.await.unwrap_or(Err(PassdbError::Unavailable));
        // Same answer time for hits, misses and cheap imported hashes.
        crate::admin_session::pad_verification(started).await;
        result
    }
}

/// `Verified` when `password` is one of the login's app passwords (migration
/// 50, enabled mailboxes of the active generation only); `None` otherwise,
/// `Err` when the lookup fails or times out (no verdict).
async fn app_password(
    pool: &PgPool,
    policy: &PassdbPolicy,
    login: &str,
    password: &[u8],
) -> Result<Option<LoginCheck>, PassdbError> {
    let Ok((username, domain)) = normalized_login(login, policy.default_domain.as_deref()) else {
        return Ok(None);
    };
    if password.is_empty() || password.len() > policy.max_password_bytes {
        return Ok(None);
    }
    let rows: Vec<(i64, String)> = tokio::time::timeout(
        policy.operation_timeout,
        sqlx::query_as("SELECT id, password FROM rmail.mailbox_app_password_hashes($1, $2)")
            .bind(&username)
            .bind(&domain)
            .fetch_all(pool),
    )
    .await
    .map_err(|_| PassdbError::Timeout)?
    .map_err(|_| PassdbError::Unavailable)?;
    if rows.is_empty() {
        return Ok(None);
    }
    let secret = Zeroizing::new(password.to_vec());
    let max_rounds = policy.max_rounds_total;
    let matched = tokio::task::spawn_blocking(move || {
        let mut budget = max_rounds;
        rows.into_iter().find_map(|(id, hash)| {
            let prepared = prepare_sha512(&hash, budget).ok()?;
            budget = budget.saturating_sub(prepared.rounds());
            prepared.verify(&secret).ok()?.then_some(id)
        })
    })
    .await
    .map_err(|_| PassdbError::Unavailable)?;
    let Some(matched) = matched else {
        return Ok(None);
    };
    let pool = pool.clone();
    tokio::spawn(async move {
        let _ = sqlx::query("SELECT rmail.mailbox_app_password_used($1)")
            .bind(matched)
            .execute(&pool)
            .await;
    });
    Ok(Some(LoginCheck::Verified { username, domain }))
}

/// Authenticate one IMAP login against the active passdb projection.
pub async fn authenticate(
    pool: &PgPool,
    policy: &PassdbPolicy,
    login: &str,
    password: &[u8],
    tls: bool,
) -> Result<LoginCheck, PassdbError> {
    policy.validate()?;
    if policy.require_tls && !tls {
        return Err(PassdbError::TlsRequired);
    }
    let (username, domain) = normalized_login(login, policy.default_domain.as_deref())?;
    if password.len() > policy.max_password_bytes {
        return Ok(LoginCheck::Rejected);
    }
    let deadline = Instant::now()
        .checked_add(policy.operation_timeout)
        .ok_or(PassdbError::InvalidConfiguration)?;
    let row = timeout_at(
        deadline,
        sqlx::query(
            "SELECT username,
                domain,
                CASE WHEN octet_length(password)<=1024 THEN password ELSE NULL END AS password,
                coalesce(octet_length(password)>1024,false) AS oversized
             FROM rmail.identity_passdb_main
             WHERE username=$1 AND domain IS NOT DISTINCT FROM $2
             LIMIT 1",
        )
        .bind(&username)
        .bind(&domain)
        .fetch_optional(pool),
    )
    .await
    .map_err(|_| PassdbError::Timeout)?
    .map_err(|_| PassdbError::Unavailable)?;
    let Some(row) = row else {
        // Unknown and disabled users (absent from the view) cost a full
        // verify, like a wrong password.
        let password = Zeroizing::new(password.to_vec());
        tokio::task::spawn_blocking(move || crate::admin_session::verify_dummy(&password))
            .await
            .map_err(|_| PassdbError::Unavailable)?;
        return Ok(LoginCheck::Rejected);
    };
    let observed = PassdbRow {
        username: row
            .try_get("username")
            .map_err(|_| PassdbError::Unavailable)?,
        domain: row
            .try_get("domain")
            .map_err(|_| PassdbError::Unavailable)?,
        password: row
            .try_get("password")
            .map_err(|_| PassdbError::Unavailable)?,
        oversized: row
            .try_get("oversized")
            .map_err(|_| PassdbError::Unavailable)?,
    };
    // SHA512-crypt with up to `max_rounds_total` rounds is CPU-bound; keep it
    // off the async workers so concurrent logins cannot stall other I/O.
    let password = Zeroizing::new(password.to_vec());
    let (max_password_bytes, max_rounds_total) =
        (policy.max_password_bytes, policy.max_rounds_total);
    tokio::task::spawn_blocking(move || {
        evaluate_row(observed, &password, max_password_bytes, max_rounds_total)
    })
    .await
    .map_err(|_| PassdbError::Unavailable)?
}

/// Domain shape used for the configured default domain and parsed login input.
pub fn valid_domain(value: &str) -> bool {
    let value = value.trim().trim_end_matches('.');
    !value.is_empty()
        && value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_unreachable_app_password_lookup_is_no_verdict_not_a_failure() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(300))
            .connect_lazy("postgres://rmail_dovecot:unused@127.0.0.1:1/rmail")
            .unwrap();
        let policy = PassdbPolicy::default();
        let result = app_password(&pool, &policy, "ann@example.test", b"secret").await;
        assert!(
            matches!(result, Err(PassdbError::Unavailable | PassdbError::Timeout)),
            "{result:?}"
        );
        // Nothing to look up: a plain miss.
        assert_eq!(
            app_password(&pool, &policy, "ann@example.test", b"").await,
            Ok(None)
        );
    }

    #[tokio::test]
    async fn logins_beyond_the_hashing_limit_wait_then_get_no_verdict() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(300))
            .connect_lazy("postgres://rmail_dovecot:unused@127.0.0.1:1/rmail")
            .unwrap();
        let auth = PassdbAuth::new(
            pool,
            PassdbPolicy {
                operation_timeout: Duration::from_millis(50),
                ..PassdbPolicy::default()
            },
        )
        .unwrap();
        let _held = auth
            .permits
            .clone()
            .acquire_many_owned(MAX_INFLIGHT_LOGINS as u32)
            .await
            .unwrap();
        let started = std::time::Instant::now();
        let result = auth.authenticate("ann@example.test", PASSWORD, true).await;
        assert_eq!(result, Err(PassdbError::Timeout));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    // Public synthetic fixture, also exercised against Dovecot.
    const PASSWORD: &[u8] = b"Rmail-synthetic-login-42";
    const HASH: &str = "$6$RmailTest$A0HFsx5HTY7xieXJ0p3aMY31hsWNK5ERSne/qOtV49iqc6XNG/omJ1r85z8gh/S5wltC15YoffoBdMMv3Ne5N.";

    fn row(password: Option<&str>) -> PassdbRow {
        PassdbRow {
            username: "alice".into(),
            domain: Some("example.test".into()),
            password: password.map(str::to_owned),
            oversized: false,
        }
    }

    #[test]
    fn bare_login_takes_the_default_domain() {
        assert_eq!(
            normalized_login("alice", Some("example.test")).unwrap(),
            ("alice".into(), Some("example.test".into()))
        );
        assert_eq!(
            normalized_login("  Alice ", Some("Example.TEST.")).unwrap(),
            ("alice".into(), Some("example.test".into()))
        );
        assert_eq!(
            normalized_login("alice@Example.ORG", Some("example.test")).unwrap(),
            ("alice".into(), Some("example.org".into()))
        );
        assert_eq!(
            normalized_login("alice", None).unwrap(),
            ("alice".into(), None)
        );
    }

    #[test]
    fn invalid_logins_and_default_domains_are_rejected() {
        for login in [
            "",
            "   ",
            "a b",
            "alice@",
            "@example.test",
            "a@b@c",
            "bad\nlogin",
        ] {
            assert!(
                matches!(
                    normalized_login(login, Some("example.test")),
                    Err(PassdbError::InvalidInput)
                ),
                "{login:?}"
            );
        }
        assert_eq!(
            normalized_login("alice", Some("bad domain")),
            Err(PassdbError::InvalidConfiguration)
        );
        assert_eq!(
            normalized_login("alice", Some("")),
            Err(PassdbError::InvalidConfiguration)
        );
        assert_eq!(
            normalized_login("alice@bad..domain", None),
            Err(PassdbError::InvalidInput)
        );
    }

    #[test]
    fn known_hash_verifies_and_wrong_password_is_rejected() {
        assert_eq!(
            evaluate_row(row(Some(HASH)), PASSWORD, MAX_PASSWORD_BYTES, 100_000).unwrap(),
            LoginCheck::Verified {
                username: "alice".into(),
                domain: Some("example.test".into())
            }
        );
        assert_eq!(
            evaluate_row(row(Some(HASH)), b"wrong", MAX_PASSWORD_BYTES, 100_000).unwrap(),
            LoginCheck::Rejected
        );
    }

    #[test]
    fn missing_disabled_and_oversized_rows_are_rejected() {
        for observed in [
            row(None),
            row(Some("")),
            PassdbRow {
                oversized: true,
                ..row(Some(HASH))
            },
            PassdbRow {
                username: String::new(),
                ..row(Some(HASH))
            },
        ] {
            assert_eq!(
                evaluate_row(observed, PASSWORD, MAX_PASSWORD_BYTES, 100_000).unwrap(),
                LoginCheck::Rejected
            );
        }
        // The view only returns `disabled IS FALSE` rows, so a NULL/TRUE user
        // never reaches this function; a direct call with no row is Rejected.
        assert_eq!(
            evaluate_row(
                row(Some("not-a-hash")),
                PASSWORD,
                MAX_PASSWORD_BYTES,
                100_000
            )
            .unwrap(),
            LoginCheck::Rejected
        );
        assert_eq!(
            evaluate_row(
                row(Some(HASH)),
                &vec![b'x'; MAX_PASSWORD_BYTES + 1],
                MAX_PASSWORD_BYTES,
                100_000
            )
            .unwrap(),
            LoginCheck::Rejected
        );
    }

    #[test]
    fn expensive_hash_is_a_limit_error_not_a_silent_rejection() {
        let expensive = "$6$rounds=999999$salt$A0HFsx5HTY7xieXJ0p3aMY31hsWNK5ERSne/qOtV49iqc6XNG/omJ1r85z8gh/S5wltC15YoffoBdMMv3Ne5N.";
        assert_eq!(
            evaluate_row(row(Some(expensive)), PASSWORD, MAX_PASSWORD_BYTES, 5_000),
            Err(PassdbError::LimitExceeded)
        );
    }

    #[test]
    fn policy_bounds_and_cleartext_flag_are_explicit() {
        assert!(PassdbPolicy::default().validate().is_ok());
        for policy in [
            PassdbPolicy {
                default_domain: Some("bad domain".into()),
                ..PassdbPolicy::default()
            },
            PassdbPolicy {
                max_password_bytes: 0,
                ..PassdbPolicy::default()
            },
            PassdbPolicy {
                max_rounds_total: 999,
                ..PassdbPolicy::default()
            },
            PassdbPolicy {
                max_rounds_total: 1_000_001,
                ..PassdbPolicy::default()
            },
            PassdbPolicy {
                operation_timeout: Duration::ZERO,
                ..PassdbPolicy::default()
            },
            PassdbPolicy {
                operation_timeout: Duration::from_secs(31),
                ..PassdbPolicy::default()
            },
        ] {
            assert_eq!(policy.validate(), Err(PassdbError::InvalidConfiguration));
        }
    }
}
