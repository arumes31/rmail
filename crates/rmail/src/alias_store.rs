//! Bounded persisted alias/catch-all/forward-domain configuration.
//!
//! One versioned text file per store:
//!
//! ```text
//! rmail-alias-config 1
//! mailbox alice@example.test
//! alias team@example.test alice@example.test bob@example.test
//! catch-all example.test alice@example.test
//! forward-domain forwarded.test outside@example.org
//! ```
//!
//! Writes validate by building an [`AliasResolver`] and replace the file
//! atomically. Loads reject symlinks, oversized files, duplicate keys, unknown
//! fields, malformed targets and resolver-bound violations.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::alias_resolver::{AliasResolver, ResolverLimits};

pub const HEADER: &str = "rmail-alias-config 1";
pub const MAX_FILE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_ENTRIES: usize = 10_000;
pub const MAX_TARGETS: usize = 64;
const CONFIG_FILE: &str = "config";

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AliasConfig {
    pub mailboxes: Vec<String>,
    pub aliases: Vec<(String, Vec<String>)>,
    pub catch_all: Vec<(String, Vec<String>)>,
    pub domain_forward: Vec<(String, Vec<String>)>,
}

impl AliasConfig {
    pub fn entry_count(&self) -> usize {
        self.mailboxes.len() + self.aliases.len() + self.catch_all.len() + self.domain_forward.len()
    }

    pub fn to_resolver(&self) -> Result<AliasResolver, AliasStoreError> {
        let mut resolver = AliasResolver::new(ResolverLimits {
            max_entries: MAX_ENTRIES,
            max_targets: MAX_TARGETS,
            max_depth: 8,
        })
        .map_err(|_| AliasStoreError::InvalidConfig)?;
        let mut seen = BTreeSet::new();
        for mailbox in &self.mailboxes {
            if !seen.insert(format!("mailbox:{mailbox}")) {
                return Err(AliasStoreError::Duplicate);
            }
            resolver
                .add_mailbox(mailbox)
                .map_err(|_| AliasStoreError::InvalidConfig)?;
        }
        for (address, targets) in &self.aliases {
            if !seen.insert(format!("alias:{address}")) {
                return Err(AliasStoreError::Duplicate);
            }
            resolver
                .add_alias(address, targets)
                .map_err(|_| AliasStoreError::InvalidConfig)?;
        }
        for (domain, targets) in &self.catch_all {
            if !seen.insert(format!("catch:{domain}")) {
                return Err(AliasStoreError::Duplicate);
            }
            resolver
                .add_catch_all(domain, targets)
                .map_err(|_| AliasStoreError::InvalidConfig)?;
        }
        for (domain, targets) in &self.domain_forward {
            if !seen.insert(format!("domain:{domain}")) {
                return Err(AliasStoreError::Duplicate);
            }
            resolver
                .forward_domain(domain, targets)
                .map_err(|_| AliasStoreError::InvalidConfig)?;
        }
        Ok(resolver)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AliasStoreError {
    InvalidRoot,
    Missing,
    Io,
    Corrupt,
    InvalidConfig,
    Duplicate,
    TooLarge,
}

impl fmt::Display for AliasStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidRoot => "invalid alias store root",
            Self::Missing => "alias store file is missing",
            Self::Io => "alias store I/O failed",
            Self::Corrupt => "alias store file is corrupt",
            Self::InvalidConfig => "alias configuration is invalid",
            Self::Duplicate => "duplicate alias entry",
            Self::TooLarge => "alias store file exceeds the size limit",
        })
    }
}

impl std::error::Error for AliasStoreError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AliasStore {
    root: PathBuf,
}

impl AliasStore {
    pub fn create(root: impl Into<PathBuf>) -> Result<Self, AliasStoreError> {
        let root = root.into();
        match fs::symlink_metadata(&root) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(AliasStoreError::InvalidRoot);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::create_dir_all(&root).map_err(|_| AliasStoreError::Io)?;
                require_dir(&root)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
                        .map_err(|_| AliasStoreError::Io)?;
                }
            }
            Err(_) => return Err(AliasStoreError::Io),
        }
        Self::open(root)
    }

    pub fn open(root: impl Into<PathBuf>) -> Result<Self, AliasStoreError> {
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

    pub fn save(&self, config: &AliasConfig) -> Result<(), AliasStoreError> {
        if config.entry_count() > MAX_ENTRIES {
            return Err(AliasStoreError::TooLarge);
        }
        config.to_resolver()?;
        let mut out = String::new();
        out.push_str(HEADER);
        out.push('\n');
        for mailbox in &config.mailboxes {
            out.push_str(&format!("mailbox {mailbox}\n"));
        }
        for (address, targets) in &config.aliases {
            out.push_str(&format!("alias {address} {}\n", targets.join(" ")));
        }
        for (domain, targets) in &config.catch_all {
            out.push_str(&format!("catch-all {domain} {}\n", targets.join(" ")));
        }
        for (domain, targets) in &config.domain_forward {
            out.push_str(&format!("forward-domain {domain} {}\n", targets.join(" ")));
        }
        if out.len() > MAX_FILE_BYTES {
            return Err(AliasStoreError::TooLarge);
        }
        self.write_atomic(out.as_bytes())
    }

    pub fn load(&self) -> Result<AliasConfig, AliasStoreError> {
        let path = self.config_path();
        let metadata = fs::symlink_metadata(&path).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                AliasStoreError::Missing
            } else {
                AliasStoreError::Io
            }
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(AliasStoreError::InvalidRoot);
        }
        if metadata.len() > MAX_FILE_BYTES as u64 {
            return Err(AliasStoreError::TooLarge);
        }
        let text = fs::read_to_string(&path).map_err(|_| AliasStoreError::Io)?;
        let mut lines = text.lines();
        if lines.next() != Some(HEADER) {
            return Err(AliasStoreError::Corrupt);
        }
        let mut config = AliasConfig::default();
        let mut keys = BTreeSet::new();
        for line in lines {
            if line.is_empty() {
                return Err(AliasStoreError::Corrupt);
            }
            let mut fields = line.split(' ');
            let kind = fields.next().ok_or(AliasStoreError::Corrupt)?;
            match kind {
                "mailbox" => {
                    let address = fields.next().ok_or(AliasStoreError::Corrupt)?;
                    if fields.next().is_some() {
                        return Err(AliasStoreError::Corrupt);
                    }
                    if !keys.insert(format!("mailbox:{address}")) {
                        return Err(AliasStoreError::Duplicate);
                    }
                    config.mailboxes.push(address.to_owned());
                }
                "alias" | "catch-all" | "forward-domain" => {
                    let key = fields.next().ok_or(AliasStoreError::Corrupt)?;
                    let targets = collect_targets(fields)?;
                    if !keys.insert(format!("{kind}:{key}")) {
                        return Err(AliasStoreError::Duplicate);
                    }
                    let entry = (key.to_owned(), targets);
                    match kind {
                        "alias" => config.aliases.push(entry),
                        "catch-all" => config.catch_all.push(entry),
                        _ => config.domain_forward.push(entry),
                    }
                }
                _ => return Err(AliasStoreError::Corrupt),
            }
            if config.entry_count() > MAX_ENTRIES {
                return Err(AliasStoreError::TooLarge);
            }
        }
        config.to_resolver()?;
        Ok(config)
    }

    /// Load the configuration and build the resolver used by the listener.
    pub fn resolver(&self) -> Result<AliasResolver, AliasStoreError> {
        self.load()?.to_resolver()
    }

    fn write_atomic(&self, bytes: &[u8]) -> Result<(), AliasStoreError> {
        if bytes.len() > MAX_FILE_BYTES {
            return Err(AliasStoreError::TooLarge);
        }
        let target = self.config_path();
        if let Ok(metadata) = fs::symlink_metadata(&target)
            && (metadata.file_type().is_symlink() || !metadata.is_file())
        {
            return Err(AliasStoreError::InvalidRoot);
        }
        let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temp = self
            .root
            .join(format!(".config.{}.{}.tmp", std::process::id(), counter));
        let _ = fs::remove_file(&temp);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file: File = options.open(&temp).map_err(|_| AliasStoreError::Io)?;
        let outcome = (|| -> Result<(), AliasStoreError> {
            file.write_all(bytes).map_err(|_| AliasStoreError::Io)?;
            file.sync_all().map_err(|_| AliasStoreError::Io)?;
            drop(file);
            fs::rename(&temp, &target).map_err(|_| AliasStoreError::Io)?;
            sync_dir(&self.root);
            Ok(())
        })();
        if outcome.is_err() {
            let _ = fs::remove_file(&temp);
        }
        outcome
    }
}

fn collect_targets<'a>(
    fields: impl Iterator<Item = &'a str>,
) -> Result<Vec<String>, AliasStoreError> {
    let targets: Vec<String> = fields.map(str::to_owned).collect();
    if targets.is_empty() || targets.len() > MAX_TARGETS {
        return Err(AliasStoreError::InvalidConfig);
    }
    Ok(targets)
}

fn require_dir(path: &Path) -> Result<(), AliasStoreError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| AliasStoreError::InvalidRoot)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(AliasStoreError::InvalidRoot);
    }
    Ok(())
}

#[cfg(unix)]
fn sync_dir(path: &Path) {
    if let Ok(directory) = File::open(path) {
        let _ = directory.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_dir(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, AliasStore) {
        let root = tempfile::tempdir().unwrap();
        let store = AliasStore::create(root.path().join("aliases")).unwrap();
        (root, store)
    }

    fn config() -> AliasConfig {
        AliasConfig {
            mailboxes: vec!["alice@example.test".into(), "bob@example.test".into()],
            aliases: vec![(
                "team@example.test".into(),
                vec!["alice@example.test".into(), "bob@example.test".into()],
            )],
            catch_all: vec![("example.test".into(), vec!["alice@example.test".into()])],
            domain_forward: vec![("forwarded.test".into(), vec!["outside@example.org".into()])],
        }
    }

    #[test]
    fn round_trips_and_builds_a_resolver() {
        let (_root, store) = store();
        let config = config();
        store.save(&config).unwrap();
        assert_eq!(store.load().unwrap(), config);
        let resolver = store.resolver().unwrap();
        let team = resolver.resolve("team@example.test").unwrap().unwrap();
        assert_eq!(team.local, vec!["alice@example.test", "bob@example.test"]);
        let forward = resolver.resolve("x@forwarded.test").unwrap().unwrap();
        assert_eq!(forward.forward, vec!["outside@example.org"]);
        let catch = resolver.resolve("x@example.test").unwrap().unwrap();
        assert_eq!(catch.local, vec!["alice@example.test"]);
        let text = fs::read_to_string(store.config_path()).unwrap();
        assert!(text.starts_with("rmail-alias-config 1\n"));
        assert!(text.contains("alias team@example.test alice@example.test bob@example.test\n"));
    }

    #[test]
    fn duplicates_and_bad_entries_fail_closed() {
        let (_root, store) = store();
        let mut duplicate = config();
        duplicate.mailboxes.push("alice@example.test".into());
        assert_eq!(store.save(&duplicate), Err(AliasStoreError::Duplicate));

        let mut bad = config();
        bad.aliases = vec![("no-at".into(), vec!["alice@example.test".into()])];
        assert_eq!(store.save(&bad), Err(AliasStoreError::InvalidConfig));

        let mut empty = config();
        empty.aliases = vec![("team@example.test".into(), Vec::new())];
        assert_eq!(store.save(&empty), Err(AliasStoreError::InvalidConfig));

        let mut too_many = config();
        too_many.aliases = vec![(
            "bulk@example.test".into(),
            (0..=MAX_TARGETS)
                .map(|index| format!("u{index}@example.test"))
                .collect(),
        )];
        assert_eq!(store.save(&too_many), Err(AliasStoreError::InvalidConfig));
        assert!(!store.config_path().exists());
    }

    #[test]
    fn corrupt_files_and_symlinks_are_rejected() {
        let (root, store) = store();
        assert_eq!(store.load(), Err(AliasStoreError::Missing));
        fs::write(store.config_path(), "wrong\n").unwrap();
        assert_eq!(store.load(), Err(AliasStoreError::Corrupt));
        fs::write(
            store.config_path(),
            "rmail-alias-config 1\nalias team@example.test\n",
        )
        .unwrap();
        assert_eq!(store.load(), Err(AliasStoreError::InvalidConfig));
        fs::write(
            store.config_path(),
            "rmail-alias-config 1\nalias team@example.test a@example.test a@example.test\n",
        )
        .unwrap();
        // Duplicate targets are deduplicated by the resolver; valid config.
        assert!(store.load().is_ok());
        fs::write(store.config_path(), vec![b'x'; MAX_FILE_BYTES + 1]).unwrap();
        assert_eq!(store.load(), Err(AliasStoreError::TooLarge));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let target = root.path().join("target");
            fs::write(&target, "rmail-alias-config 1\n").unwrap();
            fs::remove_file(store.config_path()).unwrap();
            symlink(&target, store.config_path()).unwrap();
            assert_eq!(store.load(), Err(AliasStoreError::InvalidRoot));
            let link = root.path().join("linked");
            symlink(root.path(), &link).unwrap();
            assert_eq!(AliasStore::open(&link), Err(AliasStoreError::InvalidRoot));
        }
    }
}
