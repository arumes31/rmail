//! Layout and initialization of the `/data` directory.
//!
//! `/data` holds persistent storage organized as:
//! - `mail`: user Maildirs (`/data/mail/{domain}/{user}/Maildir`)
//! - `log`: service and audit logs, including `/data/log/dmarc` for aggregate reports
//! - `ssl`: TLS certificates and keys (`server.crt`, `server.key`, `ca.crt`)
//! - `queue`: durable mail queue spool directories
//! - `quarantine`: quarantined messages and virus holds
//! - `instance-id`: persistent anonymous instance UUID

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

/// Error encountered during data layout initialization or verification.
#[derive(Debug)]
pub enum DataLayoutError {
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    InvalidInstanceId(String),
    NotADirectory(PathBuf),
}

impl fmt::Display for DataLayoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(f, "data layout I/O error at {}: {}", path.display(), source)
            }
            Self::InvalidInstanceId(id) => {
                write!(f, "invalid instance ID content: '{id}'")
            }
            Self::NotADirectory(path) => {
                write!(f, "path exists but is not a directory: {}", path.display())
            }
        }
    }
}

impl std::error::Error for DataLayoutError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Paths of the `/data` directory layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataLayout {
    pub root: PathBuf,
    pub mail: PathBuf,
    pub log: PathBuf,
    pub log_dmarc: PathBuf,
    pub ssl: PathBuf,
    pub queue: PathBuf,
    pub quarantine: PathBuf,
    pub instance_id: PathBuf,
}

/// Summary produced after successful initialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataLayoutSummary {
    pub root: PathBuf,
    pub instance_id: String,
    pub directories_created_or_verified: usize,
}

impl DataLayout {
    /// Construct layout paths anchored at `root`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        Self {
            mail: root.join("mail"),
            log: root.join("log"),
            log_dmarc: root.join("log").join("dmarc"),
            ssl: root.join("ssl"),
            queue: root.join("queue"),
            quarantine: root.join("quarantine"),
            instance_id: root.join("instance-id"),
            root,
        }
    }

    /// List all directories that must exist in the `/data` hierarchy.
    pub fn required_directories(&self) -> [&Path; 7] {
        [
            &self.root,
            &self.mail,
            &self.log,
            &self.log_dmarc,
            &self.ssl,
            &self.queue,
            &self.quarantine,
        ]
    }

    /// List directories that should have restricted permissions (0700 on Unix).
    pub fn restricted_directories(&self) -> [&Path; 4] {
        [&self.ssl, &self.queue, &self.quarantine, &self.mail]
    }

    /// Initialize the complete data layout: create directories, apply permissions,
    /// and ensure a persistent instance-id exists.
    pub fn initialize(&self) -> Result<DataLayoutSummary, DataLayoutError> {
        let mut count = 0;

        // 1. Create base and required directories
        for dir in self.required_directories() {
            if !dir.exists() {
                fs::create_dir_all(dir).map_err(|source| DataLayoutError::Io {
                    path: dir.to_path_buf(),
                    source,
                })?;
            } else if !dir.is_dir() {
                return Err(DataLayoutError::NotADirectory(dir.to_path_buf()));
            }
            count += 1;
        }

        // 2. Apply restricted permissions on Unix
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for dir in self.restricted_directories() {
                let permissions = fs::Permissions::from_mode(0o700);
                let _ = fs::set_permissions(dir, permissions);
            }
        }

        // 3. Ensure persistent instance-id
        let id = self.ensure_instance_id()?;

        Ok(DataLayoutSummary {
            root: self.root.clone(),
            instance_id: id,
            directories_created_or_verified: count,
        })
    }

    /// Read the existing instance ID or generate and persist a new one.
    ///
    /// Only a missing or empty file (the artifact of an interrupted legacy
    /// non-atomic write) is (re)generated. Non-empty invalid content is an
    /// error, so an operator-set ID is never replaced.
    pub fn ensure_instance_id(&self) -> Result<String, DataLayoutError> {
        let io = |source| DataLayoutError::Io {
            path: self.instance_id.clone(),
            source,
        };
        let was_empty = match fs::read_to_string(&self.instance_id) {
            Ok(existing) => {
                let trimmed = existing.trim();
                if is_valid_instance_id(trimmed) {
                    return Ok(trimmed.to_string());
                }
                if !trimmed.is_empty() {
                    return Err(DataLayoutError::InvalidInstanceId(trimmed.to_string()));
                }
                true
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(io(error)),
        };

        let new_id = generate_instance_id();
        if was_empty {
            crate::util::write_atomic(&self.instance_id, format!("{new_id}\n").as_bytes(), 0o600)
                .map_err(io)?;
            return Ok(new_id);
        }
        let nonce = crate::util::random_hex(8).unwrap_or_else(|| new_id.clone());
        let parent = self.instance_id.parent().unwrap_or_else(|| Path::new("."));
        let temp = parent.join(format!(".instance-id.{nonce}.tmp"));
        // Stage, fsync, and hard-link atomically so concurrent startups agree on one ID.
        let staged = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .and_then(|mut file| {
                use std::io::Write as _;
                file.write_all(format!("{new_id}\n").as_bytes())?;
                file.sync_all()
            });
        let linked = match staged {
            Ok(()) => match fs::hard_link(&temp, &self.instance_id) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
                Err(err) => Err(err),
            },
            Err(err) => Err(err),
        };
        let _ = fs::remove_file(&temp);
        linked.map_err(io)?;
        match fs::read_to_string(&self.instance_id) {
            Ok(existing) => {
                let trimmed = existing.trim();
                if is_valid_instance_id(trimmed) {
                    Ok(trimmed.to_string())
                } else {
                    Err(DataLayoutError::InvalidInstanceId(trimmed.to_string()))
                }
            }
            Err(err) => Err(io(err)),
        }
    }

    /// Read current instance ID if present.
    #[cfg(test)]
    pub fn read_instance_id(&self) -> Option<String> {
        if let Ok(content) = fs::read_to_string(&self.instance_id) {
            let trimmed = content.trim();
            if is_valid_instance_id(trimmed) {
                return Some(trimmed.to_string());
            }
        }
        None
    }
}

/// Validate that an instance ID follows expected format (non-empty alphanumeric, hyphens, <= 64 chars).
pub fn is_valid_instance_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Generate a valid UUID v4 instance identifier.
fn generate_instance_id() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(kernel_uuid) = fs::read_to_string("/proc/sys/kernel/random/uuid") {
            let trimmed = kernel_uuid.trim();
            if is_valid_instance_id(trimmed) {
                return trimmed.to_string();
            }
        }
    }

    // Fallback: create a deterministic or timestamp-mixed UUID v4 using sha2
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    hasher.update(now.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    let hash = hasher.finalize();

    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&hash[0..16]);
    // Set version 4
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    // Set variant (RFC 4122)
    bytes[8] = (bytes[8] & 0x3f) | 0x80;

    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_data_layout_initialization_and_verification() {
        let temp = tempdir().expect("tempdir");
        let layout = DataLayout::new(temp.path());

        assert!(!layout.mail.exists());
        assert!(!layout.instance_id.exists());

        let summary = layout.initialize().expect("initialize data layout");
        assert_eq!(summary.root, temp.path());
        assert!(summary.directories_created_or_verified >= 7);
        assert!(is_valid_instance_id(&summary.instance_id));

        // Verify that all directories exist
        assert!(layout.mail.is_dir());
        assert!(layout.log.is_dir());
        assert!(layout.log_dmarc.is_dir());
        assert!(layout.ssl.is_dir());
        assert!(layout.queue.is_dir());
        assert!(layout.quarantine.is_dir());
        assert!(layout.instance_id.is_file());

        // Idempotent: running initialize again preserves existing instance ID
        let second = layout.initialize().expect("second initialize");
        assert_eq!(second.instance_id, summary.instance_id);
    }

    #[test]
    fn test_instance_id_validation() {
        assert!(is_valid_instance_id("550e8400-e29b-41d4-a716-446655440000"));
        assert!(is_valid_instance_id("custom-instance_123.test"));
        assert!(!is_valid_instance_id(""));
        assert!(!is_valid_instance_id("has space"));
        assert!(!is_valid_instance_id("has/slash"));
        assert!(!is_valid_instance_id(&"a".repeat(65)));
    }

    #[test]
    fn test_custom_instance_id_preservation() {
        let temp = tempdir().expect("tempdir");
        let layout = DataLayout::new(temp.path());
        fs::create_dir_all(&layout.root).expect("create root");
        fs::write(&layout.instance_id, b"pre-existing-instance-uuid\n").expect("write instance-id");

        let summary = layout.initialize().expect("initialize with existing id");
        assert_eq!(summary.instance_id, "pre-existing-instance-uuid");
        assert_eq!(
            layout.read_instance_id(),
            Some("pre-existing-instance-uuid".into())
        );
    }

    #[test]
    fn instance_id_repairs_empty_file_but_rejects_corrupt_content() {
        let temp = tempdir().expect("tempdir");
        let layout = DataLayout::new(temp.path());
        fs::write(&layout.instance_id, b"").expect("write empty instance-id");
        let id = layout.ensure_instance_id().expect("repair empty file");
        assert!(is_valid_instance_id(&id));
        assert_eq!(layout.read_instance_id(), Some(id));
        assert!(!layout.instance_id.with_extension("tmp").exists());

        fs::write(&layout.instance_id, b"bad id/").expect("write corrupt instance-id");
        assert!(matches!(
            layout.ensure_instance_id(),
            Err(DataLayoutError::InvalidInstanceId(_))
        ));
        assert_eq!(fs::read(&layout.instance_id).expect("read"), b"bad id/");
    }
}
