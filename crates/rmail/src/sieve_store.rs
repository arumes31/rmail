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

/// The scripts of one directory, shared by delivery, webmail and ManageSieve:
/// writes are validated before they reach disk, and every writer reloads the
/// one shared instance, so the next delivery uses the new script. A reload
/// that fails (e.g. a hand-edited bad file) keeps the previous scripts.
pub struct SieveLibrary {
    root: std::path::PathBuf,
    current: std::sync::RwLock<std::sync::Arc<SieveScripts>>,
}

impl fmt::Debug for SieveLibrary {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SieveLibrary")
            .field("root", &self.root)
            .finish()
    }
}

type Registry =
    std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, std::sync::Arc<SieveLibrary>>>;

static LIBRARIES: std::sync::OnceLock<Registry> = std::sync::OnceLock::new();

impl SieveLibrary {
    /// The process-wide library for `root`, loaded on first use.
    pub fn shared(root: &Path) -> Result<std::sync::Arc<Self>, SieveStoreError> {
        let registry = LIBRARIES.get_or_init(Default::default);
        let mut map = registry.lock().map_err(|_| SieveStoreError::Io)?;
        if let Some(library) = map.get(root) {
            return Ok(library.clone());
        }
        // A configured directory that does not exist yet is created; a
        // symlink or file in its place is still refused by `load`.
        if matches!(fs::symlink_metadata(root), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        {
            fs::create_dir_all(root).map_err(|_| SieveStoreError::Io)?;
        }
        let library = std::sync::Arc::new(Self {
            root: root.to_path_buf(),
            current: std::sync::RwLock::new(std::sync::Arc::new(SieveScripts::load(root)?)),
        });
        map.insert(root.to_path_buf(), library.clone());
        Ok(library)
    }

    pub fn current(&self) -> std::sync::Arc<SieveScripts> {
        self.current
            .read()
            .map(|scripts| scripts.clone())
            .unwrap_or_else(|_| std::sync::Arc::new(SieveScripts::empty()))
    }

    /// Reload the shared library of `root` if one is loaded; a no-op (and no
    /// directory scan) otherwise. For writers that change files directly.
    pub fn reload_shared(root: &Path) -> Result<(), SieveStoreError> {
        let library = LIBRARIES
            .get()
            .and_then(|registry| registry.lock().ok()?.get(root).cloned());
        library.map_or(Ok(()), |library| library.reload())
    }

    /// Re-read the directory; on failure the previous scripts stay active.
    pub fn reload(&self) -> Result<(), SieveStoreError> {
        let scripts = SieveScripts::load(&self.root)?;
        if let Ok(mut current) = self.current.write() {
            *current = std::sync::Arc::new(scripts);
        }
        Ok(())
    }

    fn file_for(&self, address: &str) -> Result<std::path::PathBuf, SieveStoreError> {
        let address = normalize(address)?;
        if address.starts_with('.') || address.contains(['/', '\\']) {
            return Err(SieveStoreError::InvalidName);
        }
        Ok(self.root.join(format!("{address}.sieve")))
    }

    /// The stored script text for `address`, if any.
    pub fn read(&self, address: &str) -> Result<Option<String>, SieveStoreError> {
        match fs::read(self.file_for(address)?) {
            Ok(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(SieveStoreError::Io),
        }
    }

    /// Validate and store `text` as the script of `address` (atomic), then reload.
    pub fn write(&self, address: &str, text: &str) -> Result<(), SieveStoreError> {
        let path = self.file_for(address)?;
        if text.len() > MAX_SCRIPT_BYTES {
            return Err(SieveStoreError::TooMany);
        }
        let script = sieve::Validator::new(Limits::default())
            .map_err(|_| SieveStoreError::InvalidScript)?
            .validate(text.as_bytes())
            .map_err(|_| SieveStoreError::InvalidScript)?;
        check_supported(&script).map_err(|_| SieveStoreError::Unsupported)?;
        let temp = path.with_extension("sieve.tmp");
        fs::write(&temp, text).map_err(|_| SieveStoreError::Io)?;
        fs::rename(&temp, &path).map_err(|_| {
            let _ = fs::remove_file(&temp);
            SieveStoreError::Io
        })?;
        self.reload()
    }

    /// Remove the script of `address` (no error when there is none), then reload.
    pub fn remove(&self, address: &str) -> Result<(), SieveStoreError> {
        match fs::remove_file(self.file_for(address)?) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(SieveStoreError::Io),
        }
        self.reload()
    }
}

/// Pick up script files changed outside rmail (e.g. a restore) every minute.
pub async fn reload_loop(
    library: std::sync::Arc<SieveLibrary>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(), &'static str> {
    loop {
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return Ok(());
                }
            }
            _ = tokio::time::sleep(std::time::Duration::from_secs(60)) => {
                if library.reload().is_err() {
                    eprintln!("sieve: reload failed; the previous scripts stay active");
                }
            }
        }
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
    #[test]
    fn a_missing_store_directory_is_created_but_a_file_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("sieve");
        assert!(super::SieveLibrary::shared(&missing).is_ok());
        assert!(missing.is_dir());
        let file = directory.path().join("not-a-dir");
        std::fs::write(&file, b"x").unwrap();
        assert!(super::SieveLibrary::shared(&file).is_err());
    }

    #[test]
    fn library_writes_validated_scripts_and_reloads() {
        let directory = root();
        let library = SieveLibrary::shared(directory.path()).unwrap();
        assert!(library.current().get("ann@example.test").is_none());
        library
            .write(
                "Ann@Example.test",
                "require [\"fileinto\"];
fileinto \"Archive\";
",
            )
            .unwrap();
        assert!(library.current().get("ann@example.test").is_some());
        assert!(
            library
                .read("ann@example.test")
                .unwrap()
                .unwrap()
                .contains("Archive")
        );
        assert_eq!(
            library.write("ann@example.test", "not sieve {"),
            Err(SieveStoreError::InvalidScript)
        );
        assert_eq!(
            library.write("../x@example.test", "keep;"),
            Err(SieveStoreError::InvalidName)
        );
        // The same root gives the same instance.
        assert!(
            SieveLibrary::shared(directory.path())
                .unwrap()
                .current()
                .get("ann@example.test")
                .is_some()
        );
        library.remove("ann@example.test").unwrap();
        assert!(library.current().get("ann@example.test").is_none());
    }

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
            "require [\"vacation\"];\nvacation :mime \"away\";\n",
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
