//! Bounded import of operator Haraka overrides.
//!
//! Legacy allows per-lane customization under `/data/haraka/{smtp,submission}`.
//! This module validates and reads those overrides before a mail runtime would
//! apply them; it starts no JavaScript, executes no plugin and contacts no
//! service.
//!
//! Contract:
//! - Only a lane's immediate regular files are read; subdirectories are refused.
//! - The lane directory itself must not be a symlink; symlinked files are
//!   skipped and counted, never followed.
//! - `plugins` is a newline list with `#` comments; names use Haraka's
//!   `plugin` or `group/plugin` shape and are de-duplicated in order.
//! - Every other file is a text config, stored verbatim under its file name.
//! - File count, per-file size, total size, plugin count and name lengths are
//!   bounded and validated before any content is returned.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub const MAX_PLUGIN_BYTES: usize = 64;
pub const MAX_NAME_BYTES: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HarakaLimits {
    pub max_files: usize,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    pub max_plugins: usize,
}

impl Default for HarakaLimits {
    fn default() -> Self {
        Self {
            max_files: 64,
            max_file_bytes: 256 * 1024,
            max_total_bytes: 1024 * 1024,
            max_plugins: 128,
        }
    }
}

impl HarakaLimits {
    pub fn validate(self) -> Result<(), HarakaError> {
        if !(1..=1024).contains(&self.max_files)
            || !(1..=16 * 1024 * 1024).contains(&self.max_file_bytes)
            || !(1..=64 * 1024 * 1024).contains(&self.max_total_bytes)
            || self.max_file_bytes > self.max_total_bytes
            || !(1..=4096).contains(&self.max_plugins)
        {
            return Err(HarakaError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum HarakaLaneName {
    Smtp,
    Submission,
}

impl HarakaLaneName {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Smtp => "smtp",
            Self::Submission => "submission",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HarakaLane {
    /// Extra plugin names appended after the built-in order, in file order.
    pub plugins: Vec<String>,
    /// Text config files keyed by exact file name.
    pub configs: BTreeMap<String, String>,
    pub symlinks_skipped: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HarakaImport {
    pub smtp: HarakaLane,
    pub submission: HarakaLane,
    /// Lanes whose directory does not exist.
    pub absent: Vec<HarakaLaneName>,
    pub files_read: usize,
    pub bytes_read: u64,
}

impl HarakaImport {
    pub fn lane(&self, lane: HarakaLaneName) -> &HarakaLane {
        match lane {
            HarakaLaneName::Smtp => &self.smtp,
            HarakaLaneName::Submission => &self.submission,
        }
    }

    /// Built-in order plus the operator's extra plugins for one lane.
    pub fn plugin_order(&self, lane: HarakaLaneName, built_in: &[&str]) -> Vec<String> {
        let mut order: Vec<String> = built_in.iter().map(|name| (*name).to_owned()).collect();
        for plugin in &self.lane(lane).plugins {
            if !order.iter().any(|known| known == plugin) {
                order.push(plugin.clone());
            }
        }
        order
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HarakaError {
    Io,
    InvalidRoot,
    InvalidLimits,
    SymlinkedLane,
    UnsupportedEntry,
    InvalidName,
    InvalidUtf8,
    TooManyFiles,
    FileTooLarge,
    TotalTooLarge,
    InvalidPlugin,
    DuplicatePlugin,
}

impl std::fmt::Display for HarakaError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Io => "Haraka override I/O failed",
            Self::InvalidRoot => "invalid Haraka override root",
            Self::InvalidLimits => "invalid Haraka override limits",
            Self::SymlinkedLane => "Haraka lane directory is a symlink",
            Self::UnsupportedEntry => "Haraka lane contains a subdirectory",
            Self::InvalidName => "invalid Haraka override file or plugin name",
            Self::InvalidUtf8 => "Haraka override is not valid UTF-8",
            Self::TooManyFiles => "too many Haraka override files",
            Self::FileTooLarge => "Haraka override file exceeds its limit",
            Self::TotalTooLarge => "Haraka overrides exceed the total size limit",
            Self::InvalidPlugin => "invalid Haraka plugin name",
            Self::DuplicatePlugin => "duplicate Haraka plugin name",
        })
    }
}

impl std::error::Error for HarakaError {}

/// Read `/data/haraka/smtp` and `/data/haraka/submission` below `data_root`.
pub fn load(data_root: &Path, limits: HarakaLimits) -> Result<HarakaImport, HarakaError> {
    limits.validate()?;
    let root = data_root.join("haraka");
    match fs::symlink_metadata(&root) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(HarakaError::InvalidRoot);
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(HarakaImport {
                smtp: HarakaLane::default(),
                submission: HarakaLane::default(),
                absent: vec![HarakaLaneName::Smtp, HarakaLaneName::Submission],
                files_read: 0,
                bytes_read: 0,
            });
        }
        Err(_) => return Err(HarakaError::Io),
    }

    let mut import = HarakaImport::default();
    for lane in [HarakaLaneName::Smtp, HarakaLaneName::Submission] {
        let path = root.join(lane.as_str());
        let loaded = match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(HarakaError::SymlinkedLane);
            }
            Ok(metadata) if !metadata.is_dir() => return Err(HarakaError::InvalidRoot),
            Ok(_) => read_lane(&path, limits, &mut import)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                import.absent.push(lane);
                HarakaLane::default()
            }
            Err(_) => return Err(HarakaError::Io),
        };
        match lane {
            HarakaLaneName::Smtp => import.smtp = loaded,
            HarakaLaneName::Submission => import.submission = loaded,
        }
    }
    Ok(import)
}

fn read_lane(
    directory: &Path,
    limits: HarakaLimits,
    totals: &mut HarakaImport,
) -> Result<HarakaLane, HarakaError> {
    let mut lane = HarakaLane::default();
    let entries = fs::read_dir(directory).map_err(|_| HarakaError::Io)?;
    let mut seen = 0usize;
    for entry in entries {
        let entry = entry.map_err(|_| HarakaError::Io)?;
        let path = entry.path();
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(_) => return Err(HarakaError::Io),
        };
        if metadata.file_type().is_symlink() {
            lane.symlinks_skipped = lane.symlinks_skipped.saturating_add(1);
            continue;
        }
        if metadata.is_dir() {
            return Err(HarakaError::UnsupportedEntry);
        }
        if !metadata.is_file() {
            return Err(HarakaError::UnsupportedEntry);
        }
        if seen >= limits.max_files {
            return Err(HarakaError::TooManyFiles);
        }
        if metadata.len() > limits.max_file_bytes {
            return Err(HarakaError::FileTooLarge);
        }
        let name = entry
            .file_name()
            .to_str()
            .filter(|name| valid_name(name))
            .ok_or(HarakaError::InvalidName)?
            .to_owned();
        let bytes = fs::read(&path).map_err(|_| HarakaError::Io)?;
        if bytes.len() as u64 > limits.max_file_bytes {
            return Err(HarakaError::FileTooLarge);
        }
        totals.bytes_read = totals.bytes_read.saturating_add(bytes.len() as u64);
        if totals.bytes_read > limits.max_total_bytes {
            return Err(HarakaError::TotalTooLarge);
        }
        let text = String::from_utf8(bytes).map_err(|_| HarakaError::InvalidUtf8)?;
        if name == "plugins" {
            lane.plugins = parse_plugins(&text, limits.max_plugins)?;
        } else {
            lane.configs.insert(name, text);
        }
        seen = seen.saturating_add(1);
        totals.files_read = totals.files_read.saturating_add(1);
    }
    Ok(lane)
}

fn parse_plugins(text: &str, max_plugins: usize) -> Result<Vec<String>, HarakaError> {
    let mut plugins: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !valid_plugin(line) {
            return Err(HarakaError::InvalidPlugin);
        }
        if plugins.iter().any(|known| known == line) {
            return Err(HarakaError::DuplicatePlugin);
        }
        if plugins.len() >= max_plugins {
            return Err(HarakaError::InvalidPlugin);
        }
        plugins.push(line.to_owned());
    }
    Ok(plugins)
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_BYTES
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn valid_plugin(name: &str) -> bool {
    if name.is_empty()
        || name.len() > MAX_PLUGIN_BYTES
        || name.starts_with('/')
        || name.ends_with('/')
        || name.contains("..")
        || name.contains('\\')
    {
        return false;
    }
    name.split('/').all(|part| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, lane: &str, name: &str, content: &str) {
        let directory = root.join("haraka").join(lane);
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join(name), content).unwrap();
    }

    #[test]
    fn reads_plugins_and_configs_for_both_lanes() {
        let root = tempfile::tempdir().unwrap();
        write(
            root.path(),
            "smtp",
            "plugins",
            "# extra plugins\ncustom/first\n\ncustom/second\n",
        );
        write(root.path(), "smtp", "karma.ini", "enabled=true\n");
        write(root.path(), "submission", "plugins", "auth/legacy\n");
        write(
            root.path(),
            "submission",
            "strict_from.ini",
            "mode=strict\n",
        );

        let import = load(root.path(), HarakaLimits::default()).unwrap();
        assert!(import.absent.is_empty());
        assert_eq!(import.smtp.plugins, vec!["custom/first", "custom/second"]);
        assert_eq!(
            import.smtp.configs.get("karma.ini").map(String::as_str),
            Some("enabled=true\n")
        );
        assert_eq!(import.submission.plugins, vec!["auth/legacy"]);
        assert_eq!(import.files_read, 4);
        assert!(import.bytes_read > 0);
        assert_eq!(
            import.plugin_order(HarakaLaneName::Smtp, &["custom/first", "limits"]),
            vec!["custom/first", "limits", "custom/second"]
        );
    }

    #[test]
    fn absent_root_and_lanes_are_empty_not_errors() {
        let root = tempfile::tempdir().unwrap();
        let import = load(root.path(), HarakaLimits::default()).unwrap();
        assert_eq!(
            import.absent,
            vec![HarakaLaneName::Smtp, HarakaLaneName::Submission]
        );
        assert!(import.smtp.plugins.is_empty());

        fs::create_dir_all(root.path().join("haraka").join("smtp")).unwrap();
        let import = load(root.path(), HarakaLimits::default()).unwrap();
        assert_eq!(import.absent, vec![HarakaLaneName::Submission]);
    }

    #[test]
    fn invalid_plugin_names_and_duplicates_are_rejected() {
        let root = tempfile::tempdir().unwrap();
        for content in [
            "../escape",
            "/absolute",
            "bad name",
            "group//double",
            "a\\b",
            "custom/..",
        ] {
            write(root.path(), "smtp", "plugins", content);
            assert_eq!(
                load(root.path(), HarakaLimits::default()),
                Err(HarakaError::InvalidPlugin),
                "{content:?}"
            );
        }
        write(root.path(), "smtp", "plugins", "custom/one\ncustom/one\n");
        assert_eq!(
            load(root.path(), HarakaLimits::default()),
            Err(HarakaError::DuplicatePlugin)
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_lanes_are_refused_and_symlinked_files_are_skipped() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let outside = root.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::create_dir_all(root.path().join("haraka")).unwrap();
        symlink(&outside, root.path().join("haraka").join("smtp")).unwrap();
        assert_eq!(
            load(root.path(), HarakaLimits::default()),
            Err(HarakaError::SymlinkedLane)
        );

        fs::remove_file(root.path().join("haraka").join("smtp")).unwrap();
        write(root.path(), "smtp", "plugins", "custom/one\n");
        let target = root.path().join("outside.ini");
        fs::write(&target, "secret").unwrap();
        symlink(
            &target,
            root.path().join("haraka").join("smtp").join("extra.ini"),
        )
        .unwrap();
        let import = load(root.path(), HarakaLimits::default()).unwrap();
        assert_eq!(import.smtp.symlinks_skipped, 1);
        assert!(!import.smtp.configs.contains_key("extra.ini"));
        assert_eq!(fs::read_to_string(&target).unwrap(), "secret");
    }

    #[test]
    fn bounds_names_utf8_and_subdirectories_are_enforced() {
        let root = tempfile::tempdir().unwrap();
        write(root.path(), "smtp", "plugins", "custom/one\n");
        fs::create_dir(root.path().join("haraka").join("smtp").join("nested")).unwrap();
        assert_eq!(
            load(root.path(), HarakaLimits::default()),
            Err(HarakaError::UnsupportedEntry)
        );

        fs::remove_dir(root.path().join("haraka").join("smtp").join("nested")).unwrap();
        write(root.path(), "smtp", "bad name.ini", "x");
        assert_eq!(
            load(root.path(), HarakaLimits::default()),
            Err(HarakaError::InvalidName)
        );
        fs::remove_file(root.path().join("haraka").join("smtp").join("bad name.ini")).unwrap();

        fs::write(
            root.path().join("haraka").join("smtp").join("binary.ini"),
            [0xff, 0xfe],
        )
        .unwrap();
        assert_eq!(
            load(root.path(), HarakaLimits::default()),
            Err(HarakaError::InvalidUtf8)
        );
        fs::remove_file(root.path().join("haraka").join("smtp").join("binary.ini")).unwrap();

        fs::write(
            root.path().join("haraka").join("smtp").join("big.ini"),
            vec![b'x'; 32],
        )
        .unwrap();
        let small = HarakaLimits {
            max_file_bytes: 16,
            max_total_bytes: 1024,
            ..HarakaLimits::default()
        };
        assert_eq!(load(root.path(), small), Err(HarakaError::FileTooLarge));
    }

    #[test]
    fn file_and_total_limits_are_enforced() {
        let root = tempfile::tempdir().unwrap();
        write(root.path(), "smtp", "a.ini", "a");
        write(root.path(), "smtp", "b.ini", "b");
        let limits = HarakaLimits {
            max_files: 1,
            ..HarakaLimits::default()
        };
        assert_eq!(load(root.path(), limits), Err(HarakaError::TooManyFiles));

        let limits = HarakaLimits {
            max_files: 10,
            max_file_bytes: 1,
            max_total_bytes: 1,
            ..HarakaLimits::default()
        };
        assert_eq!(load(root.path(), limits), Err(HarakaError::TotalTooLarge));
    }

    #[test]
    fn invalid_limits_are_rejected() {
        assert!(HarakaLimits::default().validate().is_ok());
        for limits in [
            HarakaLimits {
                max_files: 0,
                ..HarakaLimits::default()
            },
            HarakaLimits {
                max_file_bytes: 0,
                ..HarakaLimits::default()
            },
            HarakaLimits {
                max_plugins: 0,
                ..HarakaLimits::default()
            },
            HarakaLimits {
                max_file_bytes: 2048,
                max_total_bytes: 1024,
                ..HarakaLimits::default()
            },
        ] {
            assert_eq!(limits.validate(), Err(HarakaError::InvalidLimits));
        }
        let root = tempfile::tempdir().unwrap();
        assert_eq!(
            load(
                root.path(),
                HarakaLimits {
                    max_files: 0,
                    ..HarakaLimits::default()
                }
            ),
            Err(HarakaError::InvalidLimits)
        );
    }
}
