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
    /// Shared, so a one-script change copies pointers, not every script.
    scripts: BTreeMap<String, std::sync::Arc<Script>>,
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
        self.scripts.get(&normalize(address).ok()?).map(|s| &**s)
    }

    pub fn len(&self) -> usize {
        self.scripts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.scripts.is_empty()
    }

    /// Load every `*.sieve` file in `root`. A file that is not a valid,
    /// supported script for one address is skipped with a warning (that
    /// mailbox then gets plain delivery, as Dovecot does on a compile
    /// error), so one bad file cannot stop the server. Two files for the
    /// same address are both skipped: which one applies would be a guess.
    /// A symlink or too many scripts still fail the whole load.
    pub fn load(root: &Path) -> Result<Self, SieveStoreError> {
        let metadata = fs::symlink_metadata(root).map_err(|_| SieveStoreError::InvalidRoot)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(SieveStoreError::InvalidRoot);
        }
        let mut scripts = BTreeMap::new();
        let mut duplicates = std::collections::BTreeSet::new();
        let skip = |name: &str, error: SieveStoreError| {
            eprintln!("rmail: sieve script {name:?} skipped: {error}");
        };
        for entry in fs::read_dir(root).map_err(|_| SieveStoreError::Io)? {
            let entry = entry.map_err(|_| SieveStoreError::Io)?;
            let meta = fs::symlink_metadata(entry.path()).map_err(|_| SieveStoreError::Io)?;
            if meta.file_type().is_symlink() {
                return Err(SieveStoreError::InvalidRoot);
            }
            if !meta.is_file() {
                continue;
            }
            let Ok(name) = entry.file_name().into_string() else {
                skip(
                    &entry.file_name().to_string_lossy(),
                    SieveStoreError::InvalidName,
                );
                continue;
            };
            let Some(address) = name.strip_suffix(".sieve") else {
                continue;
            };
            let Ok(address) = normalize(address) else {
                skip(&name, SieveStoreError::InvalidName);
                continue;
            };
            if duplicates.contains(&address) || scripts.remove(&address).is_some() {
                duplicates.insert(address);
                skip(&name, SieveStoreError::Duplicate);
                continue;
            }
            let size = entry.metadata().map_err(|_| SieveStoreError::Io)?.len();
            if size > MAX_SCRIPT_BYTES as u64 {
                skip(&name, SieveStoreError::TooMany);
                continue;
            }
            let bytes = fs::read(entry.path()).map_err(|_| SieveStoreError::Io)?;
            let script = match sieve::Validator::new(Limits::default())
                .map_err(|_| SieveStoreError::InvalidScript)?
                .validate(&bytes)
            {
                Ok(script) => script,
                Err(_) => {
                    skip(&name, SieveStoreError::InvalidScript);
                    continue;
                }
            };
            if check_supported(&script).is_err() {
                skip(&name, SieveStoreError::Unsupported);
                continue;
            }
            scripts.insert(address, std::sync::Arc::new(script));
            if scripts.len() > MAX_SCRIPTS {
                return Err(SieveStoreError::TooMany);
            }
        }
        Ok(Self { scripts })
    }
}

/// Subdirectory with each user's ManageSieve state; [`SieveScripts::load`]
/// skips directories, so delivery never runs these scripts.
const STATE_DIR: &str = "managesieve";
/// Upper bound for one user's stored ManageSieve state.
const MAX_STATE_BYTES: u64 = 4 * 1024 * 1024;

/// What ManageSieve keeps beyond the active script (which lives in
/// `<address>.sieve` for delivery): the active script's name and the user's
/// inactive scripts, so they survive the end of the session.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ManageSieveState {
    #[serde(default)]
    pub active_name: Option<String>,
    #[serde(default)]
    pub inactive: Vec<(String, String)>,
}

/// The scripts of one directory, shared by delivery, webmail and ManageSieve:
/// writes are validated before they reach disk, and every writer reloads the
/// one shared instance, so the next delivery uses the new script. A reload
/// that fails (e.g. a hand-edited bad file) keeps the previous scripts.
pub struct SieveLibrary {
    root: std::path::PathBuf,
    current: std::sync::RwLock<std::sync::Arc<SieveScripts>>,
    /// Serialises script writes, so [`Self::update`] never loses another one.
    writes: std::sync::Mutex<()>,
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
            writes: std::sync::Mutex::new(()),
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
        // Held over read and install: a write in between would be undone by
        // this older snapshot (a deleted script would keep running).
        let _guard = self.write_guard();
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
        use std::io::Read as _;
        let path = self.file_for(address)?;
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
                return Err(SieveStoreError::InvalidRoot);
            }
            Ok(meta) if meta.len() > MAX_SCRIPT_BYTES as u64 => {
                return Err(SieveStoreError::TooMany);
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(SieveStoreError::Io),
        }
        let file = fs::File::open(&path).map_err(|_| SieveStoreError::Io)?;
        let mut bytes = Vec::new();
        file.take(MAX_SCRIPT_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| SieveStoreError::Io)?;
        if bytes.len() > MAX_SCRIPT_BYTES {
            return Err(SieveStoreError::TooMany);
        }
        Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
    }

    fn write_guard(&self) -> std::sync::MutexGuard<'_, ()> {
        self.writes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Validate and store `text` as the script of `address` (atomic), then reload.
    pub fn write(&self, address: &str, text: &str) -> Result<(), SieveStoreError> {
        let _guard = self.write_guard();
        self.store(address, text)
    }

    /// Read, change and write the script of `address` with no other write in
    /// between; `change` may refuse with its own error.
    pub fn update<E>(
        &self,
        address: &str,
        change: impl FnOnce(Option<String>) -> Result<String, E>,
    ) -> Result<Result<(), E>, SieveStoreError> {
        let _guard = self.write_guard();
        match change(self.read(address)?) {
            Ok(text) => self.store(address, &text).map(Ok),
            Err(refused) => Ok(Err(refused)),
        }
    }

    fn store(&self, address: &str, text: &str) -> Result<(), SieveStoreError> {
        let path = self.file_for(address)?;
        if text.len() > MAX_SCRIPT_BYTES {
            return Err(SieveStoreError::TooMany);
        }
        let script = sieve::Validator::new(Limits::default())
            .map_err(|_| SieveStoreError::InvalidScript)?
            .validate(text.as_bytes())
            .map_err(|_| SieveStoreError::InvalidScript)?;
        check_supported(&script).map_err(|_| SieveStoreError::Unsupported)?;
        // Before the write: a file past the limit would fail every later full load.
        let current = self.current();
        if current.get(&normalize(address)?).is_none() && current.scripts.len() >= MAX_SCRIPTS {
            return Err(SieveStoreError::TooMany);
        }
        crate::util::write_atomic(&path, text.as_bytes(), 0o600)
            .map_err(|_| SieveStoreError::Io)?;
        self.change(address, Some(script))
    }

    /// Put (or drop) one address's script in the loaded set. Re-reading the
    /// whole directory per write let one user make the server parse every
    /// script over and over; [`reload_loop`] still picks up outside changes.
    fn change(&self, address: &str, script: Option<Script>) -> Result<(), SieveStoreError> {
        let address = normalize(address)?;
        let mut current = self.current.write().map_err(|_| SieveStoreError::Io)?;
        let mut scripts = current.scripts.clone();
        match script {
            Some(script) => scripts.insert(address, std::sync::Arc::new(script)),
            None => scripts.remove(&address),
        };
        if scripts.len() > MAX_SCRIPTS {
            return Err(SieveStoreError::TooMany);
        }
        *current = std::sync::Arc::new(SieveScripts { scripts });
        Ok(())
    }

    fn state_file(&self, address: &str) -> Result<std::path::PathBuf, SieveStoreError> {
        let file = self.file_for(address)?;
        let name = file
            .file_stem()
            .and_then(|stem| stem.to_str())
            .ok_or(SieveStoreError::InvalidName)?;
        Ok(self.root.join(STATE_DIR).join(format!("{name}.json")))
    }

    /// The ManageSieve state of `address` beyond its active script (empty
    /// when none was stored).
    pub fn read_state(&self, address: &str) -> Result<ManageSieveState, SieveStoreError> {
        use std::io::Read as _;
        let path = self.state_file(address)?;
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
                return Err(SieveStoreError::InvalidRoot);
            }
            Ok(meta) if meta.len() > MAX_STATE_BYTES => return Err(SieveStoreError::TooMany),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(ManageSieveState::default());
            }
            Err(_) => return Err(SieveStoreError::Io),
        }
        let file = fs::File::open(&path).map_err(|_| SieveStoreError::Io)?;
        let mut bytes = Vec::new();
        file.take(MAX_STATE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| SieveStoreError::Io)?;
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err(SieveStoreError::TooMany);
        }
        serde_json::from_slice(&bytes).map_err(|_| SieveStoreError::InvalidScript)
    }

    /// Store (atomically) or, when empty, remove the ManageSieve state of
    /// `address`. Delivery never reads it.
    pub fn write_state(
        &self,
        address: &str,
        state: &ManageSieveState,
    ) -> Result<(), SieveStoreError> {
        let path = self.state_file(address)?;
        if state.active_name.is_none() && state.inactive.is_empty() {
            return match fs::remove_file(&path) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(_) => Err(SieveStoreError::Io),
            };
        }
        let bytes = serde_json::to_vec(state).map_err(|_| SieveStoreError::Io)?;
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err(SieveStoreError::TooMany);
        }
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).map_err(|_| SieveStoreError::Io)?;
        }
        crate::util::write_atomic(&path, &bytes, 0o600).map_err(|_| SieveStoreError::Io)
    }

    /// Remove the script of `address` (no error when there is none), then reload.
    pub fn remove(&self, address: &str) -> Result<(), SieveStoreError> {
        let _guard = self.write_guard();
        match fs::remove_file(self.file_for(address)?) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(SieveStoreError::Io),
        }
        self.change(address, None)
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
                let library = library.clone();
                if !matches!(tokio::task::spawn_blocking(move || library.reload()).await, Ok(Ok(()))) {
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
        // A full reload takes the write lock too, and agrees with the writes.
        library.reload().unwrap();
        assert!(library.current().get("ann@example.test").is_some());
        library.remove("ann@example.test").unwrap();
        assert!(library.current().get("ann@example.test").is_none());
        library.reload().unwrap();
        assert!(library.current().get("ann@example.test").is_none());
    }

    #[test]
    fn a_new_script_past_the_limit_is_refused_before_it_is_written() {
        let directory = root();
        let library = SieveLibrary::shared(directory.path()).unwrap();
        library.write("ann@example.test", "keep;\n").unwrap();
        let script = library.current().scripts["ann@example.test"].clone();
        let mut scripts = library.current().scripts.clone();
        for index in scripts.len()..MAX_SCRIPTS {
            scripts.insert(format!("u{index}@example.test"), script.clone());
        }
        *library.current.write().unwrap() = std::sync::Arc::new(SieveScripts { scripts });
        assert_eq!(
            library.write("new@example.test", "keep;\n"),
            Err(SieveStoreError::TooMany)
        );
        assert!(!directory.path().join("new@example.test.sieve").exists());
        // Replacing an existing script is still allowed at the limit.
        library.write("ann@example.test", "discard;\n").unwrap();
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
    fn invalid_unsupported_and_duplicate_scripts_are_skipped() {
        // One bad file must not stop the server: it is skipped, the valid
        // scripts next to it still load.
        let directory = root();
        fs::write(directory.path().join("ok@b.sieve"), "keep;\n").unwrap();
        fs::write(directory.path().join("a@b.sieve"), "this is not sieve;\n").unwrap();
        fs::write(
            directory.path().join("v@b.sieve"),
            "require [\"vacation\"];\nvacation :mime \"away\";\n",
        )
        .unwrap();
        fs::write(directory.path().join("no-at.sieve"), "keep;\n").unwrap();
        fs::write(
            directory.path().join("big@b.sieve"),
            vec![b'x'; MAX_SCRIPT_BYTES + 1],
        )
        .unwrap();
        // Two files for one address: neither is used.
        fs::write(directory.path().join("D@b.sieve"), "discard;\n").unwrap();
        fs::write(directory.path().join("d@b.sieve"), "keep;\n").unwrap();
        let scripts = SieveScripts::load(directory.path()).unwrap();
        assert_eq!(scripts.len(), 1);
        assert!(scripts.get("ok@b").is_some());
        assert!(scripts.get("d@b").is_none());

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
