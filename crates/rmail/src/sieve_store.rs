//! Bounded per-user Sieve scripts loaded from a directory.
//!
//! One file per recipient address: `<address>.sieve` (lower-case address, or
//! any case for the file name). Every script is parsed, validated and checked
//! against the supported execution subset at load time; a script that cannot be
//! executed fails the whole load instead of being silently ignored. Symlinks,
//! oversized files, non-UTF-8 names and duplicate case-insensitive addresses
//! are rejected.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::Path;

use crate::sieve::{self, Limits, Script};
use crate::sieve_exec::check_supported;

pub const MAX_SCRIPTS: usize = 10_000;
pub const MAX_SCRIPT_BYTES: usize = 65_536;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SieveStoreError {
    InvalidRoot,
    Io,
    InvalidName,
    Duplicate,
    TooMany,
    InvalidScript,
    Unsupported,
}

impl fmt::Display for SieveStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidRoot => "invalid sieve script root",
            Self::Io => "sieve script I/O failed",
            Self::InvalidName => "invalid sieve script file name",
            Self::Duplicate => "duplicate sieve script address",
            Self::TooMany => "too many sieve scripts",
            Self::InvalidScript => "sieve script is invalid",
            Self::Unsupported => "sieve script uses an unsupported construct",
        })
    }
}

impl std::error::Error for SieveStoreError {}

pub struct SieveScripts {
    scripts: BTreeMap<String, Script>,
}

impl fmt::Debug for SieveScripts {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SieveScripts")
            .field("scripts", &self.scripts.len())
            .finish()
    }
}

impl SieveScripts {
    pub fn empty() -> Self {
        Self {
            scripts: BTreeMap::new(),
        }
    }

    pub fn get(&self, address: &str) -> Option<&Script> {
        self.scripts.get(&normalize(address).ok()?)
    }

    pub fn len(&self) -> usize {
        self.scripts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.scripts.is_empty()
    }

    /// Load every `*.sieve` file in `root`.
    pub fn load(root: &Path) -> Result<Self, SieveStoreError> {
        let metadata = fs::symlink_metadata(root).map_err(|_| SieveStoreError::InvalidRoot)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(SieveStoreError::InvalidRoot);
        }
        let mut scripts = BTreeMap::new();
        for entry in fs::read_dir(root).map_err(|_| SieveStoreError::Io)? {
            let entry = entry.map_err(|_| SieveStoreError::Io)?;
            let file = entry.file_type().map_err(|_| SieveStoreError::Io)?;
            if file.is_symlink() {
                return Err(SieveStoreError::InvalidRoot);
            }
            if !file.is_file() {
                continue;
            }
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| SieveStoreError::InvalidName)?;
            let Some(address) = name.strip_suffix(".sieve") else {
                continue;
            };
            let address = normalize(address).map_err(|_| SieveStoreError::InvalidName)?;
            if scripts.contains_key(&address) {
                return Err(SieveStoreError::Duplicate);
            }
            let size = entry.metadata().map_err(|_| SieveStoreError::Io)?.len();
            if size > MAX_SCRIPT_BYTES as u64 {
                return Err(SieveStoreError::TooMany);
            }
            let bytes = fs::read(entry.path()).map_err(|_| SieveStoreError::Io)?;
            let script = sieve::Validator::new(Limits::default())
                .map_err(|_| SieveStoreError::InvalidScript)?
                .validate(&bytes)
                .map_err(|_| SieveStoreError::InvalidScript)?;
            check_supported(&script).map_err(|_| SieveStoreError::Unsupported)?;
            scripts.insert(address, script);
            if scripts.len() > MAX_SCRIPTS {
                return Err(SieveStoreError::TooMany);
            }
        }
        Ok(Self { scripts })
    }
}

fn normalize(address: &str) -> Result<String, SieveStoreError> {
    let address = address.trim();
    let Some((local, domain)) = address.split_once('@') else {
        return Err(SieveStoreError::InvalidName);
    };
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || address.len() > 320
        || address
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err(SieveStoreError::InvalidName);
    }
    Ok(address.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn root() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn loads_valid_scripts_by_address() {
        let directory = root();
        fs::write(
            directory.path().join("alice@example.test.sieve"),
            "require [\"fileinto\"];\nif header :contains \"subject\" \"spam\" { fileinto \"Junk\"; }\n",
        )
        .unwrap();
        fs::write(directory.path().join("Bob@Example.Test.sieve"), "keep;\n").unwrap();
        let scripts = SieveScripts::load(directory.path()).unwrap();
        assert_eq!(scripts.len(), 2);
        assert!(scripts.get("alice@example.test").is_some());
        assert!(scripts.get("ALICE@EXAMPLE.TEST").is_some());
        assert!(scripts.get("bob@example.test").is_some());
        assert!(scripts.get("missing@example.test").is_none());
    }

    #[test]
    fn invalid_unsupported_and_duplicate_scripts_fail_closed() {
        let directory = root();
        fs::write(directory.path().join("a@b.sieve"), "this is not sieve;\n").unwrap();
        assert_eq!(
            SieveScripts::load(directory.path()).err(),
            Some(SieveStoreError::InvalidScript)
        );

        let directory = root();
        fs::write(
            directory.path().join("a@b.sieve"),
            "require [\"vacation\"];\nvacation \"away\";\n",
        )
        .unwrap();
        assert_eq!(
            SieveScripts::load(directory.path()).err(),
            Some(SieveStoreError::Unsupported)
        );

        let directory = root();
        fs::write(directory.path().join("A@b.sieve"), "keep;\n").unwrap();
        fs::write(directory.path().join("a@b.sieve"), "keep;\n").unwrap();
        assert_eq!(
            SieveScripts::load(directory.path()).err(),
            Some(SieveStoreError::Duplicate)
        );

        let directory = root();
        fs::write(directory.path().join("no-at.sieve"), "keep;\n").unwrap();
        assert_eq!(
            SieveScripts::load(directory.path()).err(),
            Some(SieveStoreError::InvalidName)
        );

        let directory = root();
        fs::write(
            directory.path().join("a@b.sieve"),
            vec![b'x'; MAX_SCRIPT_BYTES + 1],
        )
        .unwrap();
        assert_eq!(
            SieveScripts::load(directory.path()).err(),
            Some(SieveStoreError::TooMany)
        );

        assert_eq!(
            SieveScripts::load(&PathBuf::from("relative")).err(),
            Some(SieveStoreError::InvalidRoot)
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_scripts_are_rejected() {
        use std::os::unix::fs::symlink;
        let directory = root();
        let target = directory.path().join("target.sieve");
        fs::write(&target, "keep;\n").unwrap();
        symlink(&target, directory.path().join("a@b.sieve")).unwrap();
        assert_eq!(
            SieveScripts::load(directory.path()).err(),
            Some(SieveStoreError::InvalidRoot)
        );
    }
}
