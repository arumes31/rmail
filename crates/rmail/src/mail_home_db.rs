//! Bounded `identity_userdb.home` loading for delivery.
//!
//! The view is readable by the dedicated Dovecot/passdb role. This module
//! loads at most `max_rows` homes, validates them with
//! [`crate::mail_home::resolve_user_maildir`] against operator-approved roots,
//! and never invents a home. Invalid or out-of-root rows fail the load so a
//! startup cannot silently deliver to the Legacy default instead.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use sqlx::{PgPool, Row};
use tokio::time::{Instant, timeout_at};

use crate::imap::AuthenticatedUser;
use crate::mail_home::{HomeOverrides, resolve_user_maildir};

pub const MAX_ROWS: usize = 100_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HomeLoadLimits {
    pub max_rows: usize,
    pub timeout: Duration,
}

impl Default for HomeLoadLimits {
    fn default() -> Self {
        Self {
            max_rows: 10_000,
            timeout: Duration::from_secs(10),
        }
    }
}

impl HomeLoadLimits {
    pub fn validate(self) -> Result<(), HomeLoadError> {
        if !(1..=MAX_ROWS).contains(&self.max_rows)
            || self.timeout.is_zero()
            || self.timeout > Duration::from_secs(60)
        {
            return Err(HomeLoadError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HomeLoadError {
    InvalidLimits,
    InvalidRoots,
    TooMany,
    InvalidRow,
    Database,
    Timeout,
}

impl fmt::Display for HomeLoadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid home override load limits",
            Self::InvalidRoots => "invalid home override roots",
            Self::TooMany => "too many home overrides",
            Self::InvalidRow => "invalid identity_userdb home row",
            Self::Database => "home override database query failed",
            Self::Timeout => "home override database query timed out",
        })
    }
}

impl std::error::Error for HomeLoadError {}

/// Query the active projection and build the bounded override map.
pub async fn load(
    pool: &PgPool,
    roots: Vec<PathBuf>,
    limits: HomeLoadLimits,
) -> Result<HomeOverrides, HomeLoadError> {
    limits.validate()?;
    if roots.is_empty() || roots.iter().any(|root| !root.is_absolute()) {
        return Err(HomeLoadError::InvalidRoots);
    }
    let deadline = Instant::now() + limits.timeout;
    let rows = timeout_at(
        deadline,
        sqlx::query(
            "SELECT username,domain,home FROM rmail.identity_userdb
             WHERE domain IS NOT NULL AND home IS NOT NULL AND home <> ''
             ORDER BY username,domain LIMIT $1",
        )
        .bind(i64::try_from(limits.max_rows + 1).map_err(|_| HomeLoadError::TooMany)?)
        .fetch_all(pool),
    )
    .await
    .map_err(|_| HomeLoadError::Timeout)?
    .map_err(|_| HomeLoadError::Database)?;
    if rows.len() > limits.max_rows {
        return Err(HomeLoadError::TooMany);
    }
    let mut entries = Vec::with_capacity(rows.len());
    for row in rows {
        let username: String = row
            .try_get("username")
            .map_err(|_| HomeLoadError::Database)?;
        let domain: String = row.try_get("domain").map_err(|_| HomeLoadError::Database)?;
        let home: String = row.try_get("home").map_err(|_| HomeLoadError::Database)?;
        entries.push((username, domain, home));
    }
    build(entries, &roots)
}

/// Build and validate overrides without a database (test/seam helper).
pub fn build(
    rows: impl IntoIterator<Item = (String, String, String)>,
    roots: &[PathBuf],
) -> Result<HomeOverrides, HomeLoadError> {
    if roots.is_empty() || roots.iter().any(|root| !root.is_absolute()) {
        return Err(HomeLoadError::InvalidRoots);
    }
    let mut overrides = HomeOverrides::new();
    let mut count = 0usize;
    for (username, domain, home) in rows {
        count += 1;
        if count > MAX_ROWS {
            return Err(HomeLoadError::TooMany);
        }
        if username.is_empty()
            || domain.is_empty()
            || username.chars().any(char::is_control)
            || domain.chars().any(char::is_control)
        {
            return Err(HomeLoadError::InvalidRow);
        }
        let user = AuthenticatedUser {
            username,
            domain: Some(domain),
        };
        let address = format!(
            "{}@{}",
            user.username,
            user.domain.as_deref().unwrap_or_default()
        );
        overrides
            .insert(&address, Path::new(&home))
            .map_err(|_| HomeLoadError::InvalidRow)?;
        resolve_user_maildir(Path::new("/"), &user, Some(Path::new(&home)), roots)
            .map_err(|_| HomeLoadError::InvalidRow)?;
    }
    Ok(overrides)
}

/// Per-login lookup for the deferred IMAP/POP3 activation path.
pub struct HomeLookup {
    pool: PgPool,
    roots: Vec<PathBuf>,
    limits: HomeLoadLimits,
}

impl HomeLookup {
    pub fn new(
        pool: PgPool,
        roots: Vec<PathBuf>,
        limits: HomeLoadLimits,
    ) -> Result<Self, HomeLoadError> {
        limits.validate()?;
        if roots.is_empty() || roots.iter().any(|root| !root.is_absolute()) {
            return Err(HomeLoadError::InvalidRoots);
        }
        Ok(Self {
            pool,
            roots,
            limits,
        })
    }

    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    pub async fn lookup(&self, user: &AuthenticatedUser) -> Result<Option<PathBuf>, HomeLoadError> {
        let Some(domain) = user.domain.as_deref() else {
            return Ok(None);
        };
        let deadline = Instant::now() + self.limits.timeout;
        let home: Option<String> = timeout_at(
            deadline,
            sqlx::query_scalar(
                "SELECT home FROM rmail.identity_userdb
                 WHERE lower(username)=lower($1) AND lower(domain)=lower($2)
                   AND home IS NOT NULL AND home <> '' LIMIT 1",
            )
            .bind(&user.username)
            .bind(domain)
            .fetch_optional(&self.pool),
        )
        .await
        .map_err(|_| HomeLoadError::Timeout)?
        .map_err(|_| HomeLoadError::Database)?;
        let Some(home) = home else {
            return Ok(None);
        };
        let path = PathBuf::from(&home);
        resolve_user_maildir(Path::new("/"), user, Some(&path), &self.roots)
            .map_err(|_| HomeLoadError::InvalidRow)?;
        Ok(Some(path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roots() -> Vec<PathBuf> {
        vec![PathBuf::from("/data/mail"), PathBuf::from("/var/mail")]
    }

    #[test]
    fn builds_overrides_inside_approved_roots() {
        let overrides = build(
            vec![
                (
                    "alice".into(),
                    "example.test".into(),
                    "/var/mail/alice".into(),
                ),
                (
                    "bob".into(),
                    "example.test".into(),
                    "/data/mail/legacy/bob".into(),
                ),
            ],
            &roots(),
        )
        .unwrap();
        assert_eq!(overrides.len(), 2);
        assert_eq!(
            overrides.get("Alice@Example.TEST"),
            Some(Path::new("/var/mail/alice"))
        );
    }

    #[test]
    fn invalid_rows_and_roots_fail_closed() {
        assert_eq!(build(Vec::new(), &[]), Err(HomeLoadError::InvalidRoots));
        assert_eq!(
            build(
                vec![(
                    "alice".into(),
                    "example.test".into(),
                    "/var/mail/alice".into()
                )],
                &[PathBuf::from("relative")]
            ),
            Err(HomeLoadError::InvalidRoots)
        );
        for (username, domain, home) in [
            ("", "example.test", "/var/mail/alice"),
            ("alice", "", "/var/mail/alice"),
            ("alice", "example.test", "relative"),
            ("alice", "example.test", "/var/mail/../etc"),
            ("alice", "example.test", "/srv/elsewhere/alice"),
        ] {
            assert_eq!(
                build(
                    vec![(username.into(), domain.into(), home.into())],
                    &roots()
                ),
                Err(HomeLoadError::InvalidRow),
                "{username}@{domain} {home}"
            );
        }
    }

    #[test]
    fn limits_are_validated() {
        for limits in [
            HomeLoadLimits {
                max_rows: 0,
                ..HomeLoadLimits::default()
            },
            HomeLoadLimits {
                timeout: Duration::ZERO,
                ..HomeLoadLimits::default()
            },
            HomeLoadLimits {
                timeout: Duration::from_secs(61),
                ..HomeLoadLimits::default()
            },
        ] {
            assert_eq!(limits.validate(), Err(HomeLoadError::InvalidLimits));
        }
    }
}
