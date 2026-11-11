//! Bounded mailbox/domain quota usage reporting.
//!
//! Scans `mail/<domain>/<user>` with the symlink-safe, bounded
//! [`directory_usage`] walker, applies operator quotas and warning thresholds,
//! and returns per-user and per-domain usage. This module only reports; it does
//! not reject delivery or persist quotas.

use std::fmt;
use std::path::Path;

use crate::ops_checks::{UsageLimits, UsageSummary, directory_usage};

pub const MAX_QUOTAS: usize = 10_000;
pub const MAX_NAME_BYTES: usize = 253;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReportLimits {
    pub max_entries_per_user: u64,
    pub max_depth: u32,
}

impl Default for ReportLimits {
    fn default() -> Self {
        Self {
            max_entries_per_user: 100_000,
            max_depth: 16,
        }
    }
}

impl ReportLimits {
    pub fn validate(self) -> Result<(), QuotaError> {
        if !(1..=1_000_000).contains(&self.max_entries_per_user)
            || !(1..=64).contains(&self.max_depth)
        {
            return Err(QuotaError::InvalidLimits);
        }
        Ok(())
    }

    fn usage_limits(self) -> UsageLimits {
        UsageLimits {
            max_entries: self.max_entries_per_user,
            max_depth: self.max_depth,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuotaState {
    Within,
    /// At or above the warning threshold but below the quota.
    Warning,
    /// Exactly at the quota.
    Reached,
    /// Above the quota.
    Exceeded,
    /// No quota configured.
    Unlimited,
    /// The mailbox/domain directory does not exist.
    Missing,
    /// The bounded walk hit its entry limit; usage is a lower bound.
    Truncated,
}

impl QuotaState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Within => "within",
            Self::Warning => "warning",
            Self::Reached => "reached",
            Self::Exceeded => "exceeded",
            Self::Unlimited => "unlimited",
            Self::Missing => "missing",
            Self::Truncated => "truncated",
        }
    }

    pub fn is_warning(self) -> bool {
        matches!(
            self,
            Self::Warning | Self::Reached | Self::Exceeded | Self::Truncated
        )
    }

    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "within" => Self::Within,
            "warning" => Self::Warning,
            "reached" => Self::Reached,
            "exceeded" => Self::Exceeded,
            "unlimited" => Self::Unlimited,
            "missing" => Self::Missing,
            "truncated" => Self::Truncated,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuotaConfig {
    /// `user@domain` → bytes.
    pub users: Vec<(String, u64)>,
    /// `domain` → bytes.
    pub domains: Vec<(String, u64)>,
    /// Warning threshold percentage (1..=99); `Reached`/`Exceeded` are separate.
    pub warn_percent: u8,
}

impl Default for QuotaConfig {
    fn default() -> Self {
        Self {
            users: Vec::new(),
            domains: Vec::new(),
            warn_percent: 90,
        }
    }
}

impl QuotaConfig {
    pub fn validate(&self) -> Result<(), QuotaError> {
        if !(1..=99).contains(&self.warn_percent)
            || self.users.len() > MAX_QUOTAS
            || self.domains.len() > MAX_QUOTAS
        {
            return Err(QuotaError::InvalidLimits);
        }
        for (address, limit) in &self.users {
            let Some((user, domain)) = address.split_once('@') else {
                return Err(QuotaError::InvalidName);
            };
            if !valid_name(user) || !valid_name(domain) || *limit == 0 {
                return Err(QuotaError::InvalidName);
            }
        }
        for (domain, limit) in &self.domains {
            if !valid_name(domain) || *limit == 0 {
                return Err(QuotaError::InvalidName);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserUsage {
    pub address: String,
    pub used_bytes: u64,
    pub limit_bytes: Option<u64>,
    pub state: QuotaState,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainUsage {
    pub domain: String,
    pub used_bytes: u64,
    pub limit_bytes: Option<u64>,
    pub state: QuotaState,
    pub users: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QuotaReport {
    pub users: Vec<UserUsage>,
    pub domains: Vec<DomainUsage>,
    pub total_bytes: u64,
}

impl QuotaReport {
    /// Users and domains with a warning/reached/exceeded state.
    pub fn warnings(&self) -> Vec<(&str, QuotaState)> {
        let mut out = Vec::new();
        for user in &self.users {
            if user.state.is_warning() {
                out.push((user.address.as_str(), user.state));
            }
        }
        for domain in &self.domains {
            if domain.state.is_warning() {
                out.push((domain.domain.as_str(), domain.state));
            }
        }
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuotaError {
    InvalidLimits,
    InvalidName,
    InvalidRoot,
    Io,
}

impl fmt::Display for QuotaError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid quota report limits",
            Self::InvalidName => "invalid quota name",
            Self::InvalidRoot => "invalid mail root",
            Self::Io => "quota scan failed",
        })
    }
}

impl std::error::Error for QuotaError {}

/// Scan `mail/<domain>/<user>` and report usage against configured quotas.
/// Quotas for users that do not exist are reported as `Missing`.
pub fn report(
    mail_root: &Path,
    config: &QuotaConfig,
    limits: ReportLimits,
) -> Result<QuotaReport, QuotaError> {
    config.validate()?;
    limits.validate()?;
    if !mail_root.is_dir() {
        return Err(QuotaError::InvalidRoot);
    }
    let mut report = QuotaReport::default();
    let mut seen_users: Vec<String> = Vec::new();
    let mut seen_domains: Vec<String> = Vec::new();

    // Configured users first so missing mailboxes are visible.
    for (address, limit) in &config.users {
        let address = address.to_ascii_lowercase();
        seen_users.push(address.clone());
        let (user, domain) = address.split_once('@').ok_or(QuotaError::InvalidName)?;
        let path = mail_root.join(domain).join(user);
        let usage = scan(&path, limits)?;
        let used = usage.as_ref().map(|summary| summary.bytes).unwrap_or(0);
        let truncated = usage.as_ref().is_some_and(|summary| summary.truncated);
        let state = match &usage {
            None => QuotaState::Missing,
            Some(_) if truncated => QuotaState::Truncated,
            Some(_) => state_for(used, *limit, config.warn_percent),
        };
        report.users.push(UserUsage {
            address,
            used_bytes: used,
            limit_bytes: Some(*limit),
            state,
            truncated,
        });
        report.total_bytes = report.total_bytes.saturating_add(used);
    }

    // Unconfigured mailboxes are still reported as unlimited.
    let domains = std::fs::read_dir(mail_root).map_err(|_| QuotaError::Io)?;
    for domain in domains {
        let Ok(domain) = domain else {
            continue;
        };
        let domain_name = domain.file_name().to_string_lossy().into_owned();
        if !valid_name(&domain_name) {
            continue;
        }
        let Ok(users) = std::fs::read_dir(domain.path()) else {
            continue;
        };
        for user in users {
            let Ok(user) = user else {
                continue;
            };
            let user_name = user.file_name().to_string_lossy().into_owned();
            if !valid_name(&user_name) || !user.path().is_dir() {
                continue;
            }
            let address = format!("{user_name}@{}", domain_name.to_ascii_lowercase());
            if seen_users.iter().any(|known| known == &address) {
                continue;
            }
            let Some(summary) = scan(&user.path(), limits)? else {
                continue;
            };
            seen_users.push(address.clone());
            report.total_bytes = report.total_bytes.saturating_add(summary.bytes);
            report.users.push(UserUsage {
                address,
                used_bytes: summary.bytes,
                limit_bytes: None,
                state: if summary.truncated {
                    QuotaState::Truncated
                } else {
                    QuotaState::Unlimited
                },
                truncated: summary.truncated,
            });
        }
    }

    // Configured domains first, then aggregate the rest.
    for (domain, limit) in &config.domains {
        let domain = domain.to_ascii_lowercase();
        seen_domains.push(domain.clone());
        let (used, users, truncated) = aggregate_domain(mail_root, &domain, limits)?;
        report.domains.push(DomainUsage {
            domain,
            used_bytes: used,
            limit_bytes: Some(*limit),
            state: if truncated {
                QuotaState::Truncated
            } else {
                state_for(used, *limit, config.warn_percent)
            },
            users,
        });
    }
    for user in &report.users {
        let Some((_, domain)) = user.address.split_once('@') else {
            continue;
        };
        if seen_domains.iter().any(|known| known == domain)
            || config
                .domains
                .iter()
                .any(|(configured, _)| configured.eq_ignore_ascii_case(domain))
        {
            continue;
        }
        let entry = report
            .domains
            .iter_mut()
            .find(|entry| entry.domain == domain);
        match entry {
            Some(entry) => {
                entry.used_bytes = entry.used_bytes.saturating_add(user.used_bytes);
                entry.users = entry.users.saturating_add(1);
            }
            None => {
                seen_domains.push(domain.to_owned());
                report.domains.push(DomainUsage {
                    domain: domain.to_owned(),
                    used_bytes: user.used_bytes,
                    limit_bytes: None,
                    state: QuotaState::Unlimited,
                    users: 1,
                });
            }
        }
    }
    report.users.sort_by(|a, b| a.address.cmp(&b.address));
    report.domains.sort_by(|a, b| a.domain.cmp(&b.domain));
    Ok(report)
}

fn scan(path: &Path, limits: ReportLimits) -> Result<Option<UsageSummary>, QuotaError> {
    if !path.is_dir() {
        return Ok(None);
    }
    directory_usage(path, limits.usage_limits())
        .map(Some)
        .map_err(|_| QuotaError::Io)
}

fn aggregate_domain(
    mail_root: &Path,
    domain: &str,
    limits: ReportLimits,
) -> Result<(u64, usize, bool), QuotaError> {
    let directory = mail_root.join(domain);
    if !directory.is_dir() {
        return Ok((0, 0, false));
    }
    let users = std::fs::read_dir(&directory).map_err(|_| QuotaError::Io)?;
    let mut used = 0u64;
    let mut count = 0usize;
    let mut truncated = false;
    for user in users {
        let Ok(user) = user else {
            continue;
        };
        if !user.path().is_dir() {
            continue;
        }
        if let Some(summary) = scan(&user.path(), limits)? {
            used = used.saturating_add(summary.bytes);
            truncated |= summary.truncated;
            count = count.saturating_add(1);
        }
    }
    Ok((used, count, truncated))
}

fn state_for(used: u64, limit: u64, warn_percent: u8) -> QuotaState {
    if used > limit {
        QuotaState::Exceeded
    } else if used == limit {
        QuotaState::Reached
    } else if used.saturating_mul(100) >= limit.saturating_mul(u64::from(warn_percent)) {
        QuotaState::Warning
    } else {
        QuotaState::Within
    }
}

pub(crate) fn valid_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_NAME_BYTES
        && !value.contains(['/', '\\'])
        && !value.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn root() -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        std::fs::create_dir(directory.path().join("mail")).unwrap();
        directory
    }

    fn user_dir(root: &Path, domain: &str, user: &str, bytes: usize) -> PathBuf {
        let path = root.join(domain).join(user);
        std::fs::create_dir_all(&path).unwrap();
        std::fs::write(path.join("message"), vec![b'x'; bytes]).unwrap();
        path
    }

    #[test]
    fn reports_warning_reached_exceeded_and_missing() {
        let root = root();
        let mail_root = root.path().join("mail");
        user_dir(&mail_root, "example.test", "warn", 90);
        user_dir(&mail_root, "example.test", "reached", 100);
        user_dir(&mail_root, "example.test", "over", 101);
        let config = QuotaConfig {
            users: vec![
                ("warn@example.test".into(), 100),
                ("reached@example.test".into(), 100),
                ("over@example.test".into(), 100),
                ("missing@example.test".into(), 100),
            ],
            domains: Vec::new(),
            warn_percent: 90,
        };
        let report = report(&mail_root, &config, ReportLimits::default()).unwrap();
        let state = |address: &str| {
            report
                .users
                .iter()
                .find(|user| user.address == address)
                .map(|user| user.state)
                .unwrap()
        };
        assert_eq!(state("warn@example.test"), QuotaState::Warning);
        assert_eq!(state("reached@example.test"), QuotaState::Reached);
        assert_eq!(state("over@example.test"), QuotaState::Exceeded);
        assert_eq!(state("missing@example.test"), QuotaState::Missing);
        assert_eq!(
            report.warnings(),
            vec![
                ("over@example.test", QuotaState::Exceeded),
                ("reached@example.test", QuotaState::Reached),
                ("warn@example.test", QuotaState::Warning),
            ]
        );
    }

    #[test]
    fn unconfigured_users_and_domain_totals_are_reported() {
        let root = root();
        let mail_root = root.path().join("mail");
        user_dir(&mail_root, "example.test", "a", 10);
        user_dir(&mail_root, "example.test", "b", 20);
        let config = QuotaConfig {
            users: vec![("a@example.test".into(), 100)],
            domains: vec![("example.test".into(), 25)],
            warn_percent: 80,
        };
        let report = report(&mail_root, &config, ReportLimits::default()).unwrap();
        assert_eq!(report.total_bytes, 30);
        let b = report
            .users
            .iter()
            .find(|user| user.address == "b@example.test")
            .unwrap();
        assert_eq!(b.state, QuotaState::Unlimited);
        assert_eq!(b.limit_bytes, None);
        let domain = &report.domains[0];
        assert_eq!(domain.used_bytes, 30);
        assert_eq!(domain.users, 2);
        assert_eq!(domain.state, QuotaState::Exceeded);
    }

    #[test]
    fn thresholds_and_validity_are_explicit() {
        assert_eq!(state_for(89, 100, 90), QuotaState::Within);
        assert_eq!(state_for(90, 100, 90), QuotaState::Warning);
        assert_eq!(state_for(99, 100, 90), QuotaState::Warning);
        assert_eq!(state_for(100, 100, 90), QuotaState::Reached);
        assert_eq!(state_for(101, 100, 90), QuotaState::Exceeded);
        for bad in [
            QuotaConfig {
                warn_percent: 0,
                ..QuotaConfig::default()
            },
            QuotaConfig {
                warn_percent: 100,
                ..QuotaConfig::default()
            },
            QuotaConfig {
                users: vec![("no-at".into(), 1)],
                ..QuotaConfig::default()
            },
            QuotaConfig {
                users: vec![("a@example.test".into(), 0)],
                ..QuotaConfig::default()
            },
            QuotaConfig {
                domains: vec![("bad/domain".into(), 1)],
                ..QuotaConfig::default()
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
        assert_eq!(
            ReportLimits {
                max_entries_per_user: 0,
                ..ReportLimits::default()
            }
            .validate(),
            Err(QuotaError::InvalidLimits)
        );
        let root = root();
        assert_eq!(
            report(
                &root.path().join("missing"),
                &QuotaConfig::default(),
                ReportLimits::default()
            ),
            Err(QuotaError::InvalidRoot)
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_files_are_not_counted() {
        use std::os::unix::fs::symlink;

        let root = root();
        let mail_root = root.path().join("mail");
        let user = user_dir(&mail_root, "example.test", "alice", 5);
        let outside = root.path().join("outside");
        std::fs::write(&outside, vec![b'y'; 50]).unwrap();
        symlink(&outside, user.join("link")).unwrap();
        let config = QuotaConfig {
            users: vec![("alice@example.test".into(), 100)],
            domains: Vec::new(),
            warn_percent: 90,
        };
        let report = report(&mail_root, &config, ReportLimits::default()).unwrap();
        assert_eq!(report.users[0].used_bytes, 5);
        assert!(std::fs::read(&outside).unwrap().len() == 50);
    }
}
