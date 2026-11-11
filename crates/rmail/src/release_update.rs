//! Bounded release manifest, staged activation and rollback pointer.
//!
//! Layout under one releases root:
//!
//! ```text
//! state                         # atomic current/previous pointer
//! 2026.11.10/                   # one release directory per validated id
//!    manifest
//!    rmail                  # artifact paths are release-relative
//! ```
//!
//! `manifest` is a versioned text file:
//!
//! ```text
//! rmail-release 1
//! id 2026.11.10
//! artifact rmail <sha256> 12345678
//! ```
//!
//! Activation verifies the id, every artifact's regular-file status, exact size
//! and SHA-256, then replaces a single state file atomically. `rollback` swaps
//! current and previous after re-verifying the previous release. This module
//! does not stop a process, run migrations, copy artifacts or restart a service.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path};
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};

pub const STATE_HEADER: &str = "rmail-release-state 1";
pub const MANIFEST_HEADER: &str = "rmail-release 1";
pub const MAX_STATE_BYTES: usize = 4 * 1024;
pub const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
pub const MAX_ID_BYTES: usize = 64;
pub const MAX_LIMIT_BYTES: u64 = 4 * 1024 * 1024 * 1024;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseLimits {
    pub max_artifacts: usize,
    pub max_artifact_bytes: u64,
    pub max_total_bytes: u64,
    pub max_path_bytes: usize,
}

impl Default for ReleaseLimits {
    fn default() -> Self {
        Self {
            max_artifacts: 1024,
            max_artifact_bytes: 1024 * 1024 * 1024,
            max_total_bytes: 4 * 1024 * 1024 * 1024,
            max_path_bytes: 512,
        }
    }
}

impl ReleaseLimits {
    pub fn validate(self) -> Result<(), UpdateError> {
        if !(1..=4096).contains(&self.max_artifacts)
            || !(1..=MAX_LIMIT_BYTES).contains(&self.max_artifact_bytes)
            || !(1..=MAX_LIMIT_BYTES).contains(&self.max_total_bytes)
            || self.max_artifact_bytes > self.max_total_bytes
            || !(1..=4096).contains(&self.max_path_bytes)
        {
            return Err(UpdateError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Artifact {
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseManifest {
    pub id: String,
    pub artifacts: Vec<Artifact>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseState {
    pub current: String,
    pub previous: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateError {
    InvalidLimits,
    InvalidId,
    InvalidState,
    InvalidManifest,
    Symlink,
    Corrupt,
    Missing,
    ArtifactMismatch,
    NoPrevious,
    Io,
}

impl fmt::Display for UpdateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid release limits",
            Self::InvalidId => "invalid release id",
            Self::InvalidState => "invalid release state file",
            Self::InvalidManifest => "invalid release manifest",
            Self::Symlink => "symlink is not allowed in a release",
            Self::Corrupt => "release file is corrupt",
            Self::Missing => "release is missing",
            Self::ArtifactMismatch => "release artifact does not match the manifest",
            Self::NoPrevious => "no previous release to roll back to",
            Self::Io => "release I/O failed",
        })
    }
}

impl std::error::Error for UpdateError {}

/// Validated release id: 1–64 ASCII alphanumerics plus `.`, `_`, `-`, and not a
/// traversal name.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_BYTES
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Read and validate `<release_dir>/manifest`.
pub fn load_manifest(
    release_dir: &Path,
    limits: ReleaseLimits,
) -> Result<ReleaseManifest, UpdateError> {
    limits.validate()?;
    require_dir(release_dir)?;
    let manifest = release_dir.join("manifest");
    let metadata = symlink_meta(&manifest)?;
    if metadata.file_type().is_symlink() {
        return Err(UpdateError::Symlink);
    }
    if !metadata.is_file() {
        return Err(UpdateError::InvalidManifest);
    }
    if metadata.len() > MAX_MANIFEST_BYTES as u64 {
        return Err(UpdateError::InvalidManifest);
    }
    let text = fs::read_to_string(&manifest).map_err(|_| UpdateError::Io)?;
    parse_manifest(&text, limits)
}

fn parse_manifest(text: &str, limits: ReleaseLimits) -> Result<ReleaseManifest, UpdateError> {
    let mut lines = text.lines();
    if lines.next() != Some(MANIFEST_HEADER) {
        return Err(UpdateError::InvalidManifest);
    }
    let id_line = lines.next().ok_or(UpdateError::InvalidManifest)?;
    let id = id_line
        .strip_prefix("id ")
        .ok_or(UpdateError::InvalidManifest)?;
    if !valid_id(id) {
        return Err(UpdateError::InvalidManifest);
    }
    let mut artifacts = Vec::new();
    let mut total = 0u64;
    for line in lines {
        if line.is_empty() {
            return Err(UpdateError::InvalidManifest);
        }
        let mut fields = line.split(' ');
        if fields.next() != Some("artifact") {
            return Err(UpdateError::InvalidManifest);
        }
        let path = fields.next().ok_or(UpdateError::InvalidManifest)?;
        let sha256 = fields.next().ok_or(UpdateError::InvalidManifest)?;
        let bytes = fields.next().ok_or(UpdateError::InvalidManifest)?;
        if fields.next().is_some() {
            return Err(UpdateError::InvalidManifest);
        }
        validate_relative(path, limits.max_path_bytes)?;
        if sha256.len() != 64 || !sha256.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(UpdateError::InvalidManifest);
        }
        let bytes: u64 = bytes.parse().map_err(|_| UpdateError::InvalidManifest)?;
        if bytes > limits.max_artifact_bytes {
            return Err(UpdateError::InvalidManifest);
        }
        total = total
            .checked_add(bytes)
            .filter(|total| *total <= limits.max_total_bytes)
            .ok_or(UpdateError::InvalidManifest)?;
        if artifacts.len() >= limits.max_artifacts {
            return Err(UpdateError::InvalidManifest);
        }
        if artifacts.iter().any(|known: &Artifact| known.path == path) {
            return Err(UpdateError::InvalidManifest);
        }
        artifacts.push(Artifact {
            path: path.to_owned(),
            sha256: sha256.to_ascii_lowercase(),
            bytes,
        });
    }
    Ok(ReleaseManifest {
        id: id.to_owned(),
        artifacts,
    })
}

/// Verify every artifact of `manifest` below `release_dir`.
pub fn verify_artifacts(
    release_dir: &Path,
    manifest: &ReleaseManifest,
    limits: ReleaseLimits,
) -> Result<u64, UpdateError> {
    limits.validate()?;
    require_dir(release_dir)?;
    let mut total = 0u64;
    for artifact in &manifest.artifacts {
        let path = release_dir.join(&artifact.path);
        let metadata = symlink_meta(&path)?;
        if metadata.file_type().is_symlink() {
            return Err(UpdateError::Symlink);
        }
        if !metadata.is_file() || metadata.len() != artifact.bytes {
            return Err(UpdateError::ArtifactMismatch);
        }
        let mut file = File::open(&path).map_err(|_| UpdateError::Io)?;
        let mut hasher = Sha256::new();
        let mut buffer = [0u8; 64 * 1024];
        let mut bytes = 0u64;
        loop {
            let read = file.read(&mut buffer).map_err(|_| UpdateError::Io)?;
            if read == 0 {
                break;
            }
            bytes = bytes.saturating_add(read as u64);
            if bytes > artifact.bytes {
                return Err(UpdateError::ArtifactMismatch);
            }
            hasher.update(&buffer[..read]);
        }
        if bytes != artifact.bytes || hex(&hasher.finalize()) != artifact.sha256 {
            return Err(UpdateError::ArtifactMismatch);
        }
        total = total.saturating_add(bytes);
    }
    Ok(total)
}

/// Read and validate the atomic current/previous state.
pub fn read_state(root: &Path) -> Result<ReleaseState, UpdateError> {
    require_dir(root)?;
    let path = root.join("state");
    let metadata = symlink_meta(&path)?;
    if metadata.file_type().is_symlink() {
        return Err(UpdateError::Symlink);
    }
    if !metadata.is_file() || metadata.len() > MAX_STATE_BYTES as u64 {
        return Err(UpdateError::InvalidState);
    }
    let text = fs::read_to_string(&path).map_err(|_| UpdateError::Io)?;
    parse_state(&text)
}

fn parse_state(text: &str) -> Result<ReleaseState, UpdateError> {
    let mut lines = text.lines();
    if lines.next() != Some(STATE_HEADER) {
        return Err(UpdateError::InvalidState);
    }
    let current = lines
        .next()
        .and_then(|line| line.strip_prefix("current "))
        .ok_or(UpdateError::InvalidState)?;
    if !valid_id(current) {
        return Err(UpdateError::InvalidState);
    }
    let previous = lines
        .next()
        .and_then(|line| line.strip_prefix("previous "))
        .ok_or(UpdateError::InvalidState)?;
    if lines.next().is_some() {
        return Err(UpdateError::InvalidState);
    }
    let previous = match previous {
        "-" => None,
        id if valid_id(id) && id != current => Some(id.to_owned()),
        _ => return Err(UpdateError::InvalidState),
    };
    Ok(ReleaseState {
        current: current.to_owned(),
        previous,
    })
}

/// Verify `id` and activate it, recording the old current as previous.
pub fn activate(root: &Path, id: &str, limits: ReleaseLimits) -> Result<ReleaseState, UpdateError> {
    limits.validate()?;
    if !valid_id(id) {
        return Err(UpdateError::InvalidId);
    }
    require_dir(root)?;
    let release_dir = root.join(id);
    let manifest = load_manifest(&release_dir, limits)?;
    if manifest.id != id {
        return Err(UpdateError::InvalidManifest);
    }
    verify_artifacts(&release_dir, &manifest, limits)?;
    let previous = match read_state(root) {
        Ok(state) => {
            if state.current == id {
                // Idempotent: keep the pointer pair untouched.
                return Ok(state);
            }
            Some(state.current)
        }
        Err(UpdateError::Missing) => None,
        Err(error) => return Err(error),
    };
    let state = ReleaseState {
        current: id.to_owned(),
        previous,
    };
    write_state(root, &state)?;
    Ok(state)
}

/// Swap current and previous after re-verifying the previous release.
pub fn rollback(root: &Path, limits: ReleaseLimits) -> Result<ReleaseState, UpdateError> {
    limits.validate()?;
    require_dir(root)?;
    let state = read_state(root)?;
    let previous = state.previous.clone().ok_or(UpdateError::NoPrevious)?;
    let release_dir = root.join(&previous);
    let manifest = load_manifest(&release_dir, limits)?;
    if manifest.id != previous {
        return Err(UpdateError::InvalidManifest);
    }
    verify_artifacts(&release_dir, &manifest, limits)?;
    let next = ReleaseState {
        current: previous,
        previous: Some(state.current),
    };
    write_state(root, &next)?;
    Ok(next)
}

fn write_state(root: &Path, state: &ReleaseState) -> Result<(), UpdateError> {
    let text = format!(
        "{STATE_HEADER}\ncurrent {}\nprevious {}\n",
        state.current,
        state.previous.as_deref().unwrap_or("-")
    );
    if text.len() > MAX_STATE_BYTES {
        return Err(UpdateError::InvalidState);
    }
    let target = root.join("state");
    if let Ok(metadata) = fs::symlink_metadata(&target)
        && (metadata.file_type().is_symlink() || !metadata.is_file())
    {
        return Err(UpdateError::Symlink);
    }
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp = root.join(format!(".state.{}.{}.tmp", std::process::id(), counter));
    let _ = fs::remove_file(&temp);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp).map_err(|_| UpdateError::Io)?;
    let outcome = (|| -> Result<(), UpdateError> {
        file.write_all(text.as_bytes())
            .map_err(|_| UpdateError::Io)?;
        file.sync_all().map_err(|_| UpdateError::Io)?;
        drop(file);
        fs::rename(&temp, &target).map_err(|_| UpdateError::Io)?;
        sync_dir(root);
        Ok(())
    })();
    if outcome.is_err() {
        let _ = fs::remove_file(&temp);
    }
    outcome
}

fn validate_relative(value: &str, max_path_bytes: usize) -> Result<(), UpdateError> {
    if value.is_empty()
        || value.len() > max_path_bytes
        || value.starts_with('/')
        || value.contains('\\')
        || value.chars().any(char::is_control)
    {
        return Err(UpdateError::InvalidManifest);
    }
    let path = Path::new(value);
    if path.is_absolute() {
        return Err(UpdateError::InvalidManifest);
    }
    for component in path.components() {
        match component {
            Component::Normal(_) => {}
            _ => return Err(UpdateError::InvalidManifest),
        }
    }
    Ok(())
}

fn require_dir(path: &Path) -> Result<(), UpdateError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(UpdateError::Symlink),
        Ok(metadata) if metadata.is_dir() => Ok(()),
        Ok(_) => Err(UpdateError::InvalidState),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Err(UpdateError::Missing),
        Err(_) => Err(UpdateError::Io),
    }
}

fn symlink_meta(path: &Path) -> Result<fs::Metadata, UpdateError> {
    fs::symlink_metadata(path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            UpdateError::Missing
        } else {
            UpdateError::Io
        }
    })
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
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

    fn release(root: &Path, id: &str, files: &[(&str, &[u8])]) {
        let dir = root.join(id);
        fs::create_dir_all(&dir).unwrap();
        let mut manifest = format!("{MANIFEST_HEADER}\nid {id}\n");
        for (name, bytes) in files {
            let path = dir.join(name);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&path, bytes).unwrap();
            manifest.push_str(&format!(
                "artifact {name} {} {}\n",
                hex(&Sha256::digest(bytes)),
                bytes.len()
            ));
        }
        fs::write(dir.join("manifest"), manifest).unwrap();
    }

    fn temp_root() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn activation_records_current_and_previous_and_rollback_swaps() {
        let directory = temp_root();
        let root = directory.path();
        release(root, "2026.11.10", &[("rmail", b"first")]);
        release(root, "2026.11.11", &[("rmail", b"second")]);

        let state = activate(root, "2026.11.10", ReleaseLimits::default()).unwrap();
        assert_eq!(state.current, "2026.11.10");
        assert_eq!(state.previous, None);
        assert_eq!(read_state(root).unwrap(), state);

        let state = activate(root, "2026.11.11", ReleaseLimits::default()).unwrap();
        assert_eq!(state.current, "2026.11.11");
        assert_eq!(state.previous.as_deref(), Some("2026.11.10"));
        // Re-activating the current release is idempotent.
        assert_eq!(
            activate(root, "2026.11.11", ReleaseLimits::default()).unwrap(),
            state
        );

        let state = rollback(root, ReleaseLimits::default()).unwrap();
        assert_eq!(state.current, "2026.11.10");
        assert_eq!(state.previous.as_deref(), Some("2026.11.11"));
        assert_eq!(
            std::fs::read_to_string(root.join("state")).unwrap(),
            "rmail-release-state 1\ncurrent 2026.11.10\nprevious 2026.11.11\n"
        );
        let names: Vec<String> = fs::read_dir(root)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with('.'))
            .collect();
        assert!(names.is_empty(), "{names:?}");
    }

    #[test]
    fn mismatched_artifacts_and_bad_ids_fail_without_switching() {
        let directory = temp_root();
        let root = directory.path();
        release(root, "a", &[("rmail", b"first")]);
        activate(root, "a", ReleaseLimits::default()).unwrap();

        release(root, "b", &[("rmail", b"second")]);
        fs::write(root.join("b").join("rmail"), b"tampered").unwrap();
        assert_eq!(
            activate(root, "b", ReleaseLimits::default()),
            Err(UpdateError::ArtifactMismatch)
        );
        assert_eq!(read_state(root).unwrap().current, "a");

        let dir = root.join("c");
        fs::create_dir_all(&dir).unwrap();
        let bytes = b"third";
        fs::write(dir.join("rmail"), bytes).unwrap();
        fs::write(
            dir.join("manifest"),
            format!(
                "{MANIFEST_HEADER}\nid other\nartifact rmail {} {}\n",
                hex(&Sha256::digest(bytes)),
                bytes.len()
            ),
        )
        .unwrap();
        assert_eq!(
            activate(root, "c", ReleaseLimits::default()),
            Err(UpdateError::InvalidManifest)
        );

        for id in ["", ".", "..", "a/b", "a\\b", " with space", &"x".repeat(65)] {
            assert!(!valid_id(id), "{id:?}");
            assert_eq!(
                activate(root, id, ReleaseLimits::default()),
                Err(UpdateError::InvalidId)
            );
        }
    }

    #[test]
    fn manifest_paths_escape_attempts_are_rejected() {
        let directory = temp_root();
        let root = directory.path();
        let dir = root.join("r");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("x"), b"x").unwrap();
        let digest = hex(&Sha256::digest(b"x"));
        for path in ["../escape", "/abs", "a/../../b", "a\\\\b"] {
            fs::write(
                dir.join("manifest"),
                format!("{MANIFEST_HEADER}\nid r\nartifact {path} {digest} 1\n"),
            )
            .unwrap();
            assert_eq!(
                load_manifest(&dir, ReleaseLimits::default()),
                Err(UpdateError::InvalidManifest),
                "{path}"
            );
        }
    }

    #[test]
    fn rollback_without_previous_and_corrupt_state_fail_closed() {
        let directory = temp_root();
        let root = directory.path();
        release(root, "a", &[("rmail", b"first")]);
        activate(root, "a", ReleaseLimits::default()).unwrap();
        assert_eq!(
            rollback(root, ReleaseLimits::default()),
            Err(UpdateError::NoPrevious)
        );

        fs::write(root.join("state"), "bogus\n").unwrap();
        assert_eq!(read_state(root), Err(UpdateError::InvalidState));
        assert_eq!(
            rollback(root, ReleaseLimits::default()),
            Err(UpdateError::InvalidState)
        );
        // A corrupt pointer is never silently replaced by an activation.
        assert_eq!(
            activate(root, "a", ReleaseLimits::default()),
            Err(UpdateError::InvalidState)
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_artifacts_and_state_are_rejected() {
        use std::os::unix::fs::symlink;
        let directory = temp_root();
        let root = directory.path();
        release(root, "a", &[("rmail", b"first")]);
        fs::remove_file(root.join("a").join("rmail")).unwrap();
        let outside = root.join("outside");
        fs::write(&outside, b"first").unwrap();
        symlink(&outside, root.join("a").join("rmail")).unwrap();
        assert_eq!(
            activate(root, "a", ReleaseLimits::default()),
            Err(UpdateError::Symlink)
        );

        let second = temp_root();
        let root = second.path();
        release(root, "a", &[("rmail", b"first")]);
        activate(root, "a", ReleaseLimits::default()).unwrap();
        fs::remove_file(root.join("state")).unwrap();
        let outside = root.join("outside-state");
        fs::write(&outside, "rmail-release-state 1\ncurrent a\nprevious -\n").unwrap();
        symlink(&outside, root.join("state")).unwrap();
        assert_eq!(read_state(root), Err(UpdateError::Symlink));
    }
}
