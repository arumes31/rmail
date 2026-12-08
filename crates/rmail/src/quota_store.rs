//! Bounded, atomic persistence for mailbox/domain quota configuration and the
//! last usage report.
//!
//! Two versioned text files live in an operator-supplied directory:
//!
//! ```text
//! config
//! rmail-quota-config 1
//! warn 90
//! user alice@example.test 1073741824
//! domain example.test 10737418240
//!
//! state
//! rmail-quota-state 1
//! total 12345
//! user alice@example.test 1000 1073741824 within 0
//! domain example.test 1000 10737418240 within 1
//! ```
//!
//! Writes go to a private temp file, are fsynced and renamed over the target;
//! readers never see a partial file. Symlinked roots/targets, oversized files,
//! duplicate names and unknown fields fail closed. No scan or delivery
//! decision happens here.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::quota_report::{
    DomainUsage, MAX_QUOTAS, QuotaConfig, QuotaError, QuotaReport, QuotaState, UserUsage,
    valid_name,
};

pub const MAX_FILE_BYTES: usize = 4 * 1024 * 1024;
const CONFIG_HEADER: &str = "rmail-quota-config 1";
const STATE_HEADER: &str = "rmail-quota-state 1";
const CONFIG_FILE: &str = "config";
const STATE_FILE: &str = "state";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuotaStoreError {
    InvalidRoot,
    Missing,
    Io,
    Corrupt,
    InvalidConfig,
    Duplicate,
    TooLarge,
}

impl fmt::Display for QuotaStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidRoot => "invalid quota store root",
            Self::Missing => "quota store file is missing",
            Self::Io => "quota store I/O failed",
            Self::Corrupt => "quota store file is corrupt",
            Self::InvalidConfig => "quota configuration is invalid",
            Self::Duplicate => "duplicate quota entry",
            Self::TooLarge => "quota store file exceeds the size limit",
        })
    }
}

impl std::error::Error for QuotaStoreError {}

impl From<QuotaError> for QuotaStoreError {
    fn from(_: QuotaError) -> Self {
        Self::InvalidConfig
    }
}

/// One directory holding the configuration and last-report files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuotaStore {
    root: PathBuf,
}

impl QuotaStore {
    /// Create the directory if needed and open it.
    pub fn create(root: impl Into<PathBuf>) -> Result<Self, QuotaStoreError> {
        let root = root.into();
        match fs::symlink_metadata(&root) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(QuotaStoreError::InvalidRoot);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::create_dir_all(&root).map_err(|_| QuotaStoreError::Io)?;
                require_dir(&root)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
                        .map_err(|_| QuotaStoreError::Io)?;
                }
            }
            Err(_) => return Err(QuotaStoreError::Io),
        }
        Self::open(root)
    }

    pub fn open(root: impl Into<PathBuf>) -> Result<Self, QuotaStoreError> {
        let root = root.into();
        require_dir(&root)?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn config_path(&self) -> PathBuf {
        self.root.join(CONFIG_FILE)
    }

    pub fn state_path(&self) -> PathBuf {
        self.root.join(STATE_FILE)
    }

    /// Replace the persisted configuration atomically.
    pub fn save_config(&self, config: &QuotaConfig) -> Result<(), QuotaStoreError> {
        config.validate()?;
        let mut out = String::with_capacity(128 + config.users.len() * 48);
        out.push_str(CONFIG_HEADER);
        out.push('\n');
        out.push_str(&format!("warn {}\n", config.warn_percent));
        let mut seen_users: Vec<String> = Vec::new();
        for (address, limit) in &config.users {
            validate_address(address)?;
            let key = crate::maildir_sink::quota_address(address);
            if seen_users.contains(&key) {
                return Err(QuotaStoreError::Duplicate);
            }
            seen_users.push(key);
            if *limit == 0 {
                return Err(QuotaStoreError::InvalidConfig);
            }
            out.push_str(&format!("user {address} {limit}\n"));
        }
        let mut seen_domains: Vec<String> = Vec::new();
        for (domain, limit) in &config.domains {
            validate_domain(domain)?;
            let key = crate::maildir_sink::quota_domain(domain);
            if seen_domains.contains(&key) {
                return Err(QuotaStoreError::Duplicate);
            }
            seen_domains.push(key);
            if *limit == 0 {
                return Err(QuotaStoreError::InvalidConfig);
            }
            out.push_str(&format!("domain {domain} {limit}\n"));
        }
        self.write_atomic(CONFIG_FILE, out.as_bytes())
    }

    /// Load the configuration. A missing file is an error so a fresh store is
    /// never mistaken for "all quotas removed".
    pub fn load_config(&self) -> Result<QuotaConfig, QuotaStoreError> {
        let text = self.read_text(CONFIG_FILE)?;
        let mut lines = text.lines();
        if lines.next() != Some(CONFIG_HEADER) {
            return Err(QuotaStoreError::Corrupt);
        }
        let mut warn: Option<u8> = None;
        let mut config = QuotaConfig::default();
        let mut seen_users: Vec<String> = Vec::new();
        let mut seen_domains: Vec<String> = Vec::new();
        let mut records = 0usize;
        for line in lines {
            if line.is_empty() {
                return Err(QuotaStoreError::Corrupt);
            }
            let mut fields = line.split(' ');
            let kind = fields.next().ok_or(QuotaStoreError::Corrupt)?;
            match kind {
                "warn" => {
                    if warn.is_some() {
                        return Err(QuotaStoreError::Corrupt);
                    }
                    let value = fields.next().ok_or(QuotaStoreError::Corrupt)?;
                    if fields.next().is_some() {
                        return Err(QuotaStoreError::Corrupt);
                    }
                    warn = Some(parse_number::<u8>(value)?);
                }
                "user" => {
                    let address = fields.next().ok_or(QuotaStoreError::Corrupt)?;
                    let limit = fields.next().ok_or(QuotaStoreError::Corrupt)?;
                    if fields.next().is_some() {
                        return Err(QuotaStoreError::Corrupt);
                    }
                    validate_address(address)?;
                    let limit = parse_number::<u64>(limit)?;
                    if limit == 0 {
                        return Err(QuotaStoreError::InvalidConfig);
                    }
                    records += 1;
                    if records > MAX_QUOTAS * 2 {
                        return Err(QuotaStoreError::TooLarge);
                    }
                    merge_entry(
                        &mut config.users,
                        &mut seen_users,
                        crate::maildir_sink::quota_address(address),
                        address,
                        limit,
                    );
                }
                "domain" => {
                    let domain = fields.next().ok_or(QuotaStoreError::Corrupt)?;
                    let limit = fields.next().ok_or(QuotaStoreError::Corrupt)?;
                    if fields.next().is_some() {
                        return Err(QuotaStoreError::Corrupt);
                    }
                    validate_domain(domain)?;
                    let limit = parse_number::<u64>(limit)?;
                    if limit == 0 {
                        return Err(QuotaStoreError::InvalidConfig);
                    }
                    records += 1;
                    if records > MAX_QUOTAS * 2 {
                        return Err(QuotaStoreError::TooLarge);
                    }
                    merge_entry(
                        &mut config.domains,
                        &mut seen_domains,
                        crate::maildir_sink::quota_domain(domain),
                        domain,
                        limit,
                    );
                }
                _ => return Err(QuotaStoreError::Corrupt),
            }
        }
        config.warn_percent = warn.ok_or(QuotaStoreError::Corrupt)?;
        config.validate()?;
        Ok(config)
    }

    /// Replace the persisted last-report state atomically.
    pub fn save_state(&self, report: &QuotaReport) -> Result<(), QuotaStoreError> {
        validate_report(report)?;
        let mut out = String::with_capacity(128 + report.users.len() * 64);
        out.push_str(STATE_HEADER);
        out.push('\n');
        out.push_str(&format!("total {}\n", report.total_bytes));
        for user in &report.users {
            let limit = match user.limit_bytes {
                Some(limit) => limit.to_string(),
                None => "-".to_owned(),
            };
            out.push_str(&format!(
                "user {} {} {} {} {}\n",
                user.address,
                user.used_bytes,
                limit,
                user.state.as_str(),
                if user.truncated { 1 } else { 0 }
            ));
        }
        for domain in &report.domains {
            let limit = match domain.limit_bytes {
                Some(limit) => limit.to_string(),
                None => "-".to_owned(),
            };
            out.push_str(&format!(
                "domain {} {} {} {} {}\n",
                domain.domain,
                domain.used_bytes,
                limit,
                domain.state.as_str(),
                domain.users
            ));
        }
        self.write_atomic(STATE_FILE, out.as_bytes())
    }

    pub fn load_state(&self) -> Result<QuotaReport, QuotaStoreError> {
        let text = self.read_text(STATE_FILE)?;
        let mut lines = text.lines();
        if lines.next() != Some(STATE_HEADER) {
            return Err(QuotaStoreError::Corrupt);
        }
        let mut report = QuotaReport::default();
        let mut total: Option<u64> = None;
        let mut seen_users: Vec<String> = Vec::new();
        let mut seen_domains: Vec<String> = Vec::new();
        for line in lines {
            if line.is_empty() {
                return Err(QuotaStoreError::Corrupt);
            }
            let mut fields = line.split(' ');
            match fields.next().ok_or(QuotaStoreError::Corrupt)? {
                "total" => {
                    if total.is_some() {
                        return Err(QuotaStoreError::Corrupt);
                    }
                    let value = fields.next().ok_or(QuotaStoreError::Corrupt)?;
                    if fields.next().is_some() {
                        return Err(QuotaStoreError::Corrupt);
                    }
                    total = Some(parse_number::<u64>(value)?);
                }
                "user" => {
                    let address = fields.next().ok_or(QuotaStoreError::Corrupt)?;
                    let used = fields.next().ok_or(QuotaStoreError::Corrupt)?;
                    let limit = fields.next().ok_or(QuotaStoreError::Corrupt)?;
                    let state = fields.next().ok_or(QuotaStoreError::Corrupt)?;
                    let truncated = fields.next().ok_or(QuotaStoreError::Corrupt)?;
                    if fields.next().is_some() {
                        return Err(QuotaStoreError::Corrupt);
                    }
                    validate_address(address)?;
                    let used = parse_number::<u64>(used)?;
                    let limit = parse_limit(limit)?;
                    let state = QuotaState::parse(state).ok_or(QuotaStoreError::Corrupt)?;
                    let truncated = parse_bool(truncated)?;
                    let key = address.to_ascii_lowercase();
                    if seen_users.contains(&key) {
                        return Err(QuotaStoreError::Duplicate);
                    }
                    seen_users.push(key);
                    if report.users.len() >= MAX_QUOTAS {
                        return Err(QuotaStoreError::TooLarge);
                    }
                    report.users.push(UserUsage {
                        address: address.to_owned(),
                        used_bytes: used,
                        limit_bytes: limit,
                        state,
                        truncated,
                    });
                }
                "domain" => {
                    let domain = fields.next().ok_or(QuotaStoreError::Corrupt)?;
                    let used = fields.next().ok_or(QuotaStoreError::Corrupt)?;
                    let limit = fields.next().ok_or(QuotaStoreError::Corrupt)?;
                    let state = fields.next().ok_or(QuotaStoreError::Corrupt)?;
                    let users = fields.next().ok_or(QuotaStoreError::Corrupt)?;
                    if fields.next().is_some() {
                        return Err(QuotaStoreError::Corrupt);
                    }
                    validate_domain(domain)?;
                    let used = parse_number::<u64>(used)?;
                    let limit = parse_limit(limit)?;
                    let state = QuotaState::parse(state).ok_or(QuotaStoreError::Corrupt)?;
                    let users = parse_number::<usize>(users)?;
                    let key = domain.to_ascii_lowercase();
                    if seen_domains.contains(&key) {
                        return Err(QuotaStoreError::Duplicate);
                    }
                    seen_domains.push(key);
                    if report.domains.len() >= MAX_QUOTAS {
                        return Err(QuotaStoreError::TooLarge);
                    }
                    report.domains.push(DomainUsage {
                        domain: domain.to_owned(),
                        used_bytes: used,
                        limit_bytes: limit,
                        state,
                        users,
                    });
                }
                _ => return Err(QuotaStoreError::Corrupt),
            }
        }
        report.total_bytes = total.ok_or(QuotaStoreError::Corrupt)?;
        Ok(report)
    }

    fn read_text(&self, name: &str) -> Result<String, QuotaStoreError> {
        let path = self.root.join(name);
        let metadata = fs::symlink_metadata(&path).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                QuotaStoreError::Missing
            } else {
                QuotaStoreError::Io
            }
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(QuotaStoreError::InvalidRoot);
        }
        if metadata.len() > MAX_FILE_BYTES as u64 {
            return Err(QuotaStoreError::TooLarge);
        }
        let bytes = fs::read(&path).map_err(|_| QuotaStoreError::Io)?;
        String::from_utf8(bytes).map_err(|_| QuotaStoreError::Corrupt)
    }

    fn write_atomic(&self, name: &str, bytes: &[u8]) -> Result<(), QuotaStoreError> {
        if bytes.len() > MAX_FILE_BYTES {
            return Err(QuotaStoreError::TooLarge);
        }
        crate::util::write_atomic(&self.root.join(name), bytes, 0o600).map_err(|error| match error
            .kind()
        {
            io::ErrorKind::InvalidInput => QuotaStoreError::InvalidRoot,
            _ => QuotaStoreError::Io,
        })
    }
}

fn require_dir(path: &Path) -> Result<(), QuotaStoreError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| QuotaStoreError::InvalidRoot)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(QuotaStoreError::InvalidRoot);
    }
    Ok(())
}

fn validate_report(report: &QuotaReport) -> Result<(), QuotaStoreError> {
    if report.users.len() > MAX_QUOTAS || report.domains.len() > MAX_QUOTAS {
        return Err(QuotaStoreError::TooLarge);
    }
    let mut seen_users: Vec<String> = Vec::new();
    for user in &report.users {
        validate_address(&user.address)?;
        if user.limit_bytes == Some(0) {
            return Err(QuotaStoreError::InvalidConfig);
        }
        let key = user.address.to_ascii_lowercase();
        if seen_users.contains(&key) {
            return Err(QuotaStoreError::Duplicate);
        }
        seen_users.push(key);
    }
    let mut seen_domains: Vec<String> = Vec::new();
    for domain in &report.domains {
        validate_domain(&domain.domain)?;
        if domain.limit_bytes == Some(0) {
            return Err(QuotaStoreError::InvalidConfig);
        }
        let key = domain.domain.to_ascii_lowercase();
        if seen_domains.contains(&key) {
            return Err(QuotaStoreError::Duplicate);
        }
        seen_domains.push(key);
    }
    Ok(())
}

/// Add a loaded entry; one equal to an earlier one after normalisation
/// (`a@x` and `A@x.`) replaces it, as the later edit wins, so an older file
/// still loads and saves.
fn merge_entry(
    entries: &mut Vec<(String, u64)>,
    keys: &mut Vec<String>,
    key: String,
    raw: &str,
    limit: u64,
) {
    if let Some(index) = keys.iter().position(|known| *known == key) {
        keys.remove(index);
        let (earlier, _) = entries.remove(index);
        eprintln!("rmail: quota entry {raw:?} repeats {earlier:?}; the later one wins");
    }
    keys.push(key);
    entries.push((raw.to_owned(), limit));
}

fn validate_address(address: &str) -> Result<(), QuotaStoreError> {
    let (user, domain) = address
        .split_once('@')
        .ok_or(QuotaStoreError::InvalidConfig)?;
    if domain.contains('@') || !valid_token(user) || !valid_token(domain) {
        return Err(QuotaStoreError::InvalidConfig);
    }
    Ok(())
}

/// Whether delivery can resolve `address` to a mailbox: the check for new
/// entries. (Loading stays lenient, so an old entry cannot block the store.)
pub fn deliverable(address: &str) -> bool {
    address.split_once('@').is_some_and(|(user, domain)| {
        crate::user_mailbox::valid_user(&user.to_ascii_lowercase())
            && crate::user_mailbox::valid_domain(domain)
    })
}

fn validate_domain(domain: &str) -> Result<(), QuotaStoreError> {
    if !valid_token(domain) {
        return Err(QuotaStoreError::InvalidConfig);
    }
    Ok(())
}

fn valid_token(value: &str) -> bool {
    valid_name(value)
        && value
            .chars()
            .all(|character| !character.is_whitespace() && character != '@')
}

fn parse_number<T: std::str::FromStr + ToString>(value: &str) -> Result<T, QuotaStoreError> {
    let parsed: T = value.parse().map_err(|_| QuotaStoreError::Corrupt)?;
    if parsed.to_string() != value {
        return Err(QuotaStoreError::Corrupt);
    }
    Ok(parsed)
}

fn parse_limit(value: &str) -> Result<Option<u64>, QuotaStoreError> {
    if value == "-" {
        return Ok(None);
    }
    let limit = parse_number::<u64>(value)?;
    if limit == 0 {
        return Err(QuotaStoreError::InvalidConfig);
    }
    Ok(Some(limit))
}

fn parse_bool(value: &str) -> Result<bool, QuotaStoreError> {
    match value {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(QuotaStoreError::Corrupt),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, QuotaStore) {
        let root = tempfile::tempdir().unwrap();
        let store = QuotaStore::create(root.path().join("quota")).unwrap();
        (root, store)
    }

    #[test]
    fn entries_equal_after_normalising_merge_and_the_later_wins() {
        let (_root, store) = store();
        fs::write(
            store.config_path(),
            format!(
                "{CONFIG_HEADER}\nwarn 90\nuser a@example.test 10\nuser A@Example.test. 20\n\
                 domain example.test 100\ndomain Example.TEST. 200\n"
            ),
        )
        .unwrap();
        let config = store.load_config().unwrap();
        assert_eq!(config.users, vec![("A@Example.test.".to_owned(), 20)]);
        assert_eq!(config.domains, vec![("Example.TEST.".to_owned(), 200)]);
        // It saves again, so quota API edits keep working on such a file.
        store.save_config(&config).unwrap();
    }

    #[test]
    fn config_round_trips_in_order() {
        let (_root, store) = store();
        let config = QuotaConfig {
            users: vec![
                ("alice@example.test".into(), 1_073_741_824),
                ("bob@example.test".into(), 2_147_483_648),
            ],
            domains: vec![("example.test".into(), 10_737_418_240)],
            warn_percent: 85,
        };
        store.save_config(&config).unwrap();
        assert_eq!(store.load_config().unwrap(), config);

        let text = fs::read_to_string(store.config_path()).unwrap();
        assert!(text.starts_with("rmail-quota-config 1\nwarn 85\n"));
        assert!(text.contains("user alice@example.test 1073741824\n"));
        assert!(text.contains("domain example.test 10737418240\n"));

        // Replacing an existing file is atomic and leaves no temp behind.
        let mut changed = config.clone();
        changed.warn_percent = 75;
        store.save_config(&changed).unwrap();
        assert_eq!(store.load_config().unwrap(), changed);
        let names: Vec<String> = fs::read_dir(store.root())
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names.len(), 1, "{names:?}");
        assert_eq!(names[0], "config");
    }

    #[test]
    fn state_round_trips_every_state() {
        let (_root, store) = store();
        let report = QuotaReport {
            users: vec![
                UserUsage {
                    address: "alice@example.test".into(),
                    used_bytes: 10,
                    limit_bytes: Some(100),
                    state: QuotaState::Within,
                    truncated: false,
                },
                UserUsage {
                    address: "bob@example.test".into(),
                    used_bytes: 0,
                    limit_bytes: Some(100),
                    state: QuotaState::Missing,
                    truncated: false,
                },
                UserUsage {
                    address: "carol@example.test".into(),
                    used_bytes: 200,
                    limit_bytes: Some(100),
                    state: QuotaState::Exceeded,
                    truncated: false,
                },
                UserUsage {
                    address: "dave@example.test".into(),
                    used_bytes: 9,
                    limit_bytes: None,
                    state: QuotaState::Unlimited,
                    truncated: false,
                },
                UserUsage {
                    address: "erin@example.test".into(),
                    used_bytes: 100,
                    limit_bytes: Some(100),
                    state: QuotaState::Truncated,
                    truncated: true,
                },
            ],
            domains: vec![
                DomainUsage {
                    domain: "example.test".into(),
                    used_bytes: 300,
                    limit_bytes: Some(1000),
                    state: QuotaState::Warning,
                    users: 4,
                },
                DomainUsage {
                    domain: "other.test".into(),
                    used_bytes: 1,
                    limit_bytes: None,
                    state: QuotaState::Unlimited,
                    users: 1,
                },
            ],
            total_bytes: 319,
        };
        store.save_state(&report).unwrap();
        assert_eq!(store.load_state().unwrap(), report);
        let text = fs::read_to_string(store.state_path()).unwrap();
        assert!(text.contains("user alice@example.test 10 100 within 0\n"));
        assert!(text.contains("user dave@example.test 9 - unlimited 0\n"));
        assert!(text.contains("domain example.test 300 1000 warning 4\n"));
    }

    #[test]
    fn missing_and_corrupt_files_fail_closed() {
        let (_root, store) = store();
        assert_eq!(store.load_config(), Err(QuotaStoreError::Missing));
        assert_eq!(store.load_state(), Err(QuotaStoreError::Missing));

        fs::write(store.config_path(), "wrong header\n").unwrap();
        assert_eq!(store.load_config(), Err(QuotaStoreError::Corrupt));

        fs::write(
            store.config_path(),
            "rmail-quota-config 1\nwarn 90\nuser alice@example.test 10\n",
        )
        .unwrap();
        assert_eq!(store.load_config().unwrap().users.len(), 1);
        // A trailing empty line is corrupt rather than silently ignored.
        fs::write(
            store.config_path(),
            "rmail-quota-config 1\nwarn 90\nuser alice@example.test 10\n\n",
        )
        .unwrap();
        assert_eq!(store.load_config(), Err(QuotaStoreError::Corrupt));
    }

    #[test]
    fn config_validation_rejects_duplicates_and_bad_values() {
        let (_root, store) = store();
        let cases = [
            QuotaConfig {
                users: vec![
                    ("alice@example.test".into(), 10),
                    ("ALICE@example.test".into(), 20),
                ],
                ..QuotaConfig::default()
            },
            QuotaConfig {
                domains: vec![("example.test".into(), 10), ("Example.Test".into(), 20)],
                ..QuotaConfig::default()
            },
            QuotaConfig {
                users: vec![("no-at".into(), 10)],
                ..QuotaConfig::default()
            },
            QuotaConfig {
                users: vec![("a b@example.test".into(), 10)],
                ..QuotaConfig::default()
            },
            QuotaConfig {
                users: vec![("alice@example.test".into(), 0)],
                ..QuotaConfig::default()
            },
            QuotaConfig {
                warn_percent: 0,
                ..QuotaConfig::default()
            },
            QuotaConfig {
                warn_percent: 100,
                ..QuotaConfig::default()
            },
        ];
        for config in cases {
            assert!(store.save_config(&config).is_err(), "accepted {config:?}");
        }
        assert!(!store.config_path().exists());
    }

    #[test]
    fn state_parsing_rejects_unknown_fields_and_bad_values() {
        let (_root, store) = store();
        let header = "rmail-quota-state 1\ntotal 1\n";
        for line in [
            "user a@example.test 1 2 unknown 0\n",
            "user a@example.test 1 0 within 0\n",
            "user a@example.test 1 - within 2\n",
            "user a@example.test 1 - within\n",
            "domain example.test 1 2 within -1\n",
            "other value\n",
            "user a@example.test 1 - within 0\nuser a@example.test 2 - within 0\n",
        ] {
            fs::write(store.state_path(), format!("{header}{line}")).unwrap();
            assert!(store.load_state().is_err(), "accepted {line:?}");
        }
        fs::write(
            store.state_path(),
            "rmail-quota-state 1\ntotal 1\ntotal 2\n",
        )
        .unwrap();
        assert_eq!(store.load_state(), Err(QuotaStoreError::Corrupt));
    }

    #[test]
    fn oversized_files_and_symlinks_are_rejected() {
        let (root, store) = store();
        fs::write(store.config_path(), vec![b'x'; MAX_FILE_BYTES + 1]).unwrap();
        assert_eq!(store.load_config(), Err(QuotaStoreError::TooLarge));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let target = root.path().join("outside");
            fs::write(&target, "rmail-quota-config 1\nwarn 90\n").unwrap();
            fs::remove_file(store.config_path()).unwrap();
            symlink(&target, store.config_path()).unwrap();
            assert_eq!(store.load_config(), Err(QuotaStoreError::InvalidRoot));
            assert_eq!(
                store.save_config(&QuotaConfig::default()),
                Err(QuotaStoreError::InvalidRoot)
            );
            let link = root.path().join("linked");
            symlink(root.path(), &link).unwrap();
            assert_eq!(QuotaStore::open(&link), Err(QuotaStoreError::InvalidRoot));
        }
    }
}
