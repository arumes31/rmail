//! Bounded Maildir home overrides.
//!
//! `identity_userdb.home` may point at a legacy home outside the Legacy
//! `<mail-root>/<domain>/<user>` layout. This module validates such home paths
//! and resolves the user's Maildir as `<home>/Maildir`, while requiring the
//! result to stay inside an operator-approved root. The override map is bounded,
//! case-insensitive and explicitly populated by the caller; no database access
//! happens here.
//!
//! The default (override absent) remains
//! `<mail-root>/<domain>/<user>/Maildir` from [`crate::user_mailbox`].

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Component, Path, PathBuf};

use crate::imap::AuthenticatedUser;
use crate::user_mailbox::{user_maildir_path, valid_domain, valid_user};

/// Maximum accepted home path length.
pub const MAX_HOME_BYTES: usize = 4_096;
/// Maximum number of overrides.
pub const MAX_OVERRIDES: usize = 100_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HomePathError {
    InvalidAddress,
    InvalidHome,
    OutsideAllowedRoots,
    TooManyOverrides,
}

impl fmt::Display for HomePathError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidAddress => "invalid override address",
            Self::InvalidHome => "invalid home path",
            Self::OutsideAllowedRoots => "home path is outside the allowed roots",
            Self::TooManyOverrides => "too many home overrides",
        })
    }
}

impl std::error::Error for HomePathError {}

/// Caller-supplied `user@domain` → home mappings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HomeOverrides {
    entries: BTreeMap<String, PathBuf>,
    limit: usize,
}

impl Default for HomeOverrides {
    fn default() -> Self {
        Self::new()
    }
}

impl HomeOverrides {
    pub fn new() -> Self {
        Self::with_limit(MAX_OVERRIDES)
    }

    /// Test/small-deployment constructor with an explicit entry bound.
    pub fn with_limit(limit: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            limit: limit.clamp(1, MAX_OVERRIDES),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Add or replace one override. The home must be absolute, UTF-8, free of
    /// `..` components/control characters and within the length bound.
    pub fn insert(&mut self, address: &str, home: &Path) -> Result<(), HomePathError> {
        let key = normalize_address(address)?;
        validate_home(home)?;
        if !self.entries.contains_key(&key) && self.entries.len() >= self.limit {
            return Err(HomePathError::TooManyOverrides);
        }
        self.entries.insert(key, home.to_path_buf());
        Ok(())
    }

    pub fn get(&self, address: &str) -> Option<&Path> {
        let key = normalize_address(address).ok()?;
        self.entries.get(&key).map(PathBuf::as_path)
    }

    /// Look up the override for a verified identity (domain required).
    pub fn get_for(&self, user: &AuthenticatedUser) -> Option<&Path> {
        let domain = user.domain.as_deref()?;
        let key = format!(
            "{}@{}",
            user.username.to_ascii_lowercase(),
            domain.trim_end_matches('.').to_ascii_lowercase()
        );
        self.entries.get(&key).map(PathBuf::as_path)
    }
}

/// Resolve the Maildir root for one user, applying an optional home override.
pub fn resolve_user_maildir(
    mail_root: &Path,
    user: &AuthenticatedUser,
    home: Option<&Path>,
    allowed_roots: &[PathBuf],
) -> Result<PathBuf, HomePathError> {
    let default = user_maildir_path(mail_root, user).map_err(|_| HomePathError::InvalidAddress)?;
    let Some(home) = home else {
        return Ok(default);
    };
    validate_home(home)?;
    let maildir = home.join("Maildir");
    if allowed_roots.is_empty()
        || !allowed_roots
            .iter()
            .any(|root| root.is_absolute() && maildir.starts_with(root))
    {
        return Err(HomePathError::OutsideAllowedRoots);
    }
    Ok(maildir)
}

fn normalize_address(address: &str) -> Result<String, HomePathError> {
    let address = address.trim();
    if address.is_empty()
        || address.len() > 320
        || address
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err(HomePathError::InvalidAddress);
    }
    let (user, domain) = address
        .split_once('@')
        .ok_or(HomePathError::InvalidAddress)?;
    if !valid_user(user) || !valid_domain(domain) {
        return Err(HomePathError::InvalidAddress);
    }
    Ok(format!(
        "{}@{}",
        user.to_ascii_lowercase(),
        domain.trim_end_matches('.').to_ascii_lowercase()
    ))
}

fn validate_home(home: &Path) -> Result<(), HomePathError> {
    let Some(text) = home.to_str() else {
        return Err(HomePathError::InvalidHome);
    };
    if !home.is_absolute()
        || text.is_empty()
        || text.len() > MAX_HOME_BYTES
        || text.chars().any(char::is_control)
        || home
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(HomePathError::InvalidHome);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(domain: Option<&str>, name: &str) -> AuthenticatedUser {
        AuthenticatedUser {
            username: name.into(),
            domain: domain.map(str::to_owned),
        }
    }

    #[test]
    fn absent_override_keeps_the_legacy_layout() {
        let root = Path::new("/data/mail");
        assert_eq!(
            resolve_user_maildir(
                root,
                &user(Some("example.test"), "alice"),
                None,
                &[root.to_path_buf()]
            )
            .unwrap(),
            PathBuf::from("/data/mail/example.test/alice/Maildir")
        );
    }

    #[test]
    fn override_appends_maildir_and_requires_an_allowed_root() {
        let allowed = vec![PathBuf::from("/data/mail"), PathBuf::from("/var/mail")];
        let resolved = resolve_user_maildir(
            Path::new("/data/mail"),
            &user(Some("example.test"), "alice"),
            Some(Path::new("/var/mail/legacy/alice")),
            &allowed,
        )
        .unwrap();
        assert_eq!(resolved, PathBuf::from("/var/mail/legacy/alice/Maildir"));

        assert_eq!(
            resolve_user_maildir(
                Path::new("/data/mail"),
                &user(Some("example.test"), "alice"),
                Some(Path::new("/srv/elsewhere/alice")),
                &allowed,
            ),
            Err(HomePathError::OutsideAllowedRoots)
        );
        assert_eq!(
            resolve_user_maildir(
                Path::new("/data/mail"),
                &user(Some("example.test"), "alice"),
                Some(Path::new("/var/mail/legacy/alice")),
                &[],
            ),
            Err(HomePathError::OutsideAllowedRoots)
        );
        // A relative allowed root never grants access.
        assert_eq!(
            resolve_user_maildir(
                Path::new("/data/mail"),
                &user(Some("example.test"), "alice"),
                Some(Path::new("/var/mail/legacy/alice")),
                &[PathBuf::from("var/mail")],
            ),
            Err(HomePathError::OutsideAllowedRoots)
        );
    }

    #[test]
    fn unsafe_homes_are_rejected_before_lookup() {
        for home in [
            Path::new("relative/path"),
            Path::new("/data/../etc"),
            Path::new("/data/mail/alice/../../etc"),
        ] {
            assert_eq!(
                resolve_user_maildir(
                    Path::new("/data/mail"),
                    &user(Some("example.test"), "alice"),
                    Some(home),
                    &[PathBuf::from("/data")],
                ),
                Err(HomePathError::InvalidHome),
                "{home:?}"
            );
            let mut overrides = HomeOverrides::default();
            assert_eq!(
                overrides.insert("alice@example.test", home),
                Err(HomePathError::InvalidHome),
                "{home:?}"
            );
        }
    }

    #[test]
    fn overrides_are_case_insensitive_bounded_and_validated() {
        let mut overrides = HomeOverrides::with_limit(1);
        overrides
            .insert("Alice@Example.TEST", Path::new("/var/mail/alice"))
            .unwrap();
        assert_eq!(
            overrides.get_for(&user(Some("example.test"), "alice")),
            Some(Path::new("/var/mail/alice"))
        );
        assert_eq!(
            overrides.get("ALICE@example.test."),
            Some(Path::new("/var/mail/alice"))
        );
        assert_eq!(
            overrides.insert("bob@example.test", Path::new("/var/mail/bob")),
            Err(HomePathError::TooManyOverrides)
        );
        // Replacing an existing key is still allowed at the bound.
        overrides
            .insert("alice@example.test", Path::new("/var/mail/alice2"))
            .unwrap();
        assert_eq!(overrides.len(), 1);
        assert!(!overrides.is_empty());

        for address in [
            "",
            "no-at",
            "a b@example.test",
            "@example.test",
            "a@bad..test",
        ] {
            assert_eq!(
                overrides.insert(address, Path::new("/var/mail/x")),
                Err(HomePathError::InvalidAddress),
                "{address:?}"
            );
        }
        assert_eq!(HomeOverrides::default().get_for(&user(None, "alice")), None);
    }
}
