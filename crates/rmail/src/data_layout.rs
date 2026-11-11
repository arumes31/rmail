//! Layout and initialization of the the legacy server-compatible `/data` directory.
//!
//! the legacy server expects `/data` to host persistent storage organized as:
//! - `mail`: user Maildirs (`/data/mail/{domain}/{user}/Maildir`)
//! - `log`: service and audit logs, including `/data/log/dmarc` for aggregate reports
//! - `ssl`: TLS certificates and keys (`server.crt`, `server.key`, `ca.crt`)
//! - `queue`: durable mail queue spool directories
//! - `quarantine`: quarantined messages and virus holds
//! - `redis`: Redis persistent dumps (`dump.rdb`)
//! - `roundcube`: Roundcube database, session files, and temporary attachments
//! - `var/rspamd`: Rspamd custom maps, Bayes filter state, and fuzzy hashes
//! - `instance-id`: persistent anonymous instance UUID
//! - `server.ini`: legacy and import configuration file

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
    InvalidRoot(PathBuf),
    InvalidInstanceId(String),
    NotADirectory(PathBuf),
}

impl fmt::Display for DataLayoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(f, "data layout I/O error at {}: {}", path.display(), source)
            }
            Self::InvalidRoot(path) => {
                write!(f, "invalid data root path: {}", path.display())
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

/// Paths of the the legacy server-compatible `/data` directory layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataLayout {
    pub root: PathBuf,
    pub mail: PathBuf,
    pub log: PathBuf,
    pub log_dmarc: PathBuf,
    pub ssl: PathBuf,
    pub queue: PathBuf,
    pub quarantine: PathBuf,
    pub redis: PathBuf,
    pub roundcube: PathBuf,
    pub rspamd: PathBuf,
    pub rspamd_maps: PathBuf,
    pub instance_id: PathBuf,
    pub server_ini: PathBuf,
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
            redis: root.join("redis"),
            roundcube: root.join("roundcube"),
            rspamd: root.join("var").join("rspamd"),
            rspamd_maps: root.join("var").join("rspamd").join("maps"),
            instance_id: root.join("instance-id"),
            server_ini: root.join("server.ini"),
            root,
        }
    }

    /// List all directories that must exist in the `/data` hierarchy.
    pub fn required_directories(&self) -> [&Path; 9] {
        [
            &self.root,
            &self.mail,
            &self.log,
            &self.log_dmarc,
            &self.ssl,
            &self.queue,
            &self.quarantine,
            &self.redis,
            &self.roundcube,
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

        // 2. Create Rspamd state and map directories
        for dir in [&self.rspamd, &self.rspamd_maps] {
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

        // 3. Apply restricted permissions on Unix
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for dir in self.restricted_directories() {
                let permissions = fs::Permissions::from_mode(0o700);
                let _ = fs::set_permissions(dir, permissions);
            }
        }

        // 4. Ensure persistent instance-id
        let id = self.ensure_instance_id()?;

        Ok(DataLayoutSummary {
            root: self.root.clone(),
            instance_id: id,
            directories_created_or_verified: count,
        })
    }

    /// Verify that the layout directories exist and are accessible.
    pub fn verify(&self) -> Result<(), DataLayoutError> {
        if !self.root.is_dir() {
            return Err(DataLayoutError::NotADirectory(self.root.clone()));
        }
        for dir in self.required_directories() {
            if !dir.is_dir() {
                return Err(DataLayoutError::NotADirectory(dir.to_path_buf()));
            }
        }
        for dir in [&self.rspamd, &self.rspamd_maps] {
            if !dir.is_dir() {
                return Err(DataLayoutError::NotADirectory(dir.to_path_buf()));
            }
        }
        if self.instance_id.exists() {
            let id =
                fs::read_to_string(&self.instance_id).map_err(|source| DataLayoutError::Io {
                    path: self.instance_id.clone(),
                    source,
                })?;
            let trimmed = id.trim();
            if !is_valid_instance_id(trimmed) {
                return Err(DataLayoutError::InvalidInstanceId(trimmed.to_string()));
            }
        }
        Ok(())
    }

    /// Read the existing instance ID or generate and persist a new one.
    ///
    /// Only a missing or empty file (the artifact of an interrupted legacy
    /// non-atomic write) is (re)generated. Non-empty invalid content is an
    /// error, as in [`Self::verify`], so an operator-set ID is never replaced.
    pub fn ensure_instance_id(&self) -> Result<String, DataLayoutError> {
        let io = |source| DataLayoutError::Io {
            path: self.instance_id.clone(),
            source,
        };
        match fs::read_to_string(&self.instance_id) {
            Ok(existing) => {
                let trimmed = existing.trim();
                if is_valid_instance_id(trimmed) {
                    return Ok(trimmed.to_string());
                }
                if !trimmed.is_empty() {
                    return Err(DataLayoutError::InvalidInstanceId(trimmed.to_string()));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(io(error)),
        }

        let new_id = generate_instance_id();
        write_atomically(&self.instance_id, format!("{new_id}\n").as_bytes()).map_err(io)?;
        Ok(new_id)
    }

    /// Read current instance ID if present.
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

/// Write via same-directory temp file, fsync, rename and (Unix) directory
/// fsync, so a crash leaves either the old file or the complete new one.
fn write_atomically(path: &Path, content: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| {
        let mut file = options.open(&tmp)?;
        file.write_all(content)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result?;
    #[cfg(unix)]
    {
        if let Some(dir) = path.parent() {
            fs::File::open(dir)?.sync_all()?;
        }
    }
    Ok(())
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
        assert!(summary.directories_created_or_verified >= 11);
        assert!(is_valid_instance_id(&summary.instance_id));

        // Verify that all directories exist
        assert!(layout.mail.is_dir());
        assert!(layout.log.is_dir());
        assert!(layout.log_dmarc.is_dir());
        assert!(layout.ssl.is_dir());
        assert!(layout.queue.is_dir());
        assert!(layout.quarantine.is_dir());
        assert!(layout.redis.is_dir());
        assert!(layout.roundcube.is_dir());
        assert!(layout.rspamd.is_dir());
        assert!(layout.rspamd_maps.is_dir());
        assert!(layout.instance_id.is_file());

        // Verify passes
        layout.verify().expect("verify data layout");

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
