//! Dovecot high-performance mode configuration.
//!
//! The drop-in is `etc/dovecot/opt/99-performance.conf`, with
//! `%{system:cpu_count}` set to the host CPU count. This module renders the
//! document with an explicit operator-supplied count and installs/removes it
//! atomically at a caller-supplied path.
//!
//! It does not edit `dovecot.conf`, validate Dovecot syntax or reload the
//! service; the caller owns the include and the reload. Only the performance
//! drop-in file is touched.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub const MAX_CPU_COUNT: u32 = 1_024;
pub const MAX_RENDER_BYTES: usize = 16 * 1024;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PerformanceError {
    InvalidCpuCount,
    InvalidPath,
    Io,
}

impl fmt::Display for PerformanceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidCpuCount => "invalid high-performance CPU count",
            Self::InvalidPath => "invalid high-performance config path",
            Self::Io => "high-performance config I/O failed",
        })
    }
}

impl std::error::Error for PerformanceError {}

/// Render the high-performance drop-in with an explicit CPU count.
pub fn render(cpu_count: u32) -> Result<String, PerformanceError> {
    if !(1..=MAX_CPU_COUNT).contains(&cpu_count) {
        return Err(PerformanceError::InvalidCpuCount);
    }
    let text = format!(
        "# --- high-performance mode---\n\
         \n\
         service imap-login {{\n\
         \x20 restart_request_count = unlimited\n\
         \x20 client_limit = 10000\n\
         \x20 process_min_avail = {cpu_count}\n\
         \x20 process_limit     = {cpu_count}\n\
         \x20 vsz_limit = 1G\n\
         }}\n\
         \n\
         service pop3-login {{\n\
         \x20 restart_request_count = unlimited\n\
         \x20 client_limit = 10000\n\
         \x20 process_min_avail = {cpu_count}\n\
         \x20 process_limit     = {cpu_count}\n\
         \x20 vsz_limit = 1G\n\
         }}\n\
         \n\
         service auth {{\n\
         \x20 client_limit = 10000\n\
         }}\n\
         \n\
         service imap {{\n\
         \x20 client_limit = 1\n\
         }}\n\
         service pop3 {{\n\
         \x20 client_limit = 1\n\
         }}\n\
         service lmtp {{\n\
         \x20 client_limit = 1\n\
         }}\n\
         \n\
         service imap {{\n\
         \x20 restart_request_count = 100\n\
         }}\n\
         service pop3 {{\n\
         \x20 restart_request_count = 100\n\
         }}\n\
         service managesieve {{\n\
         \x20 restart_request_count = 100\n\
         }}\n"
    );
    if text.len() > MAX_RENDER_BYTES {
        return Err(PerformanceError::InvalidCpuCount);
    }
    Ok(text)
}

/// Atomically install (or replace) the drop-in.
pub fn enable(path: &Path, cpu_count: u32) -> Result<(), PerformanceError> {
    let text = render(cpu_count)?;
    let parent = path.parent().ok_or(PerformanceError::InvalidPath)?;
    require_dir(parent)?;
    if let Ok(metadata) = fs::symlink_metadata(path)
        && (metadata.file_type().is_symlink() || !metadata.is_file())
    {
        return Err(PerformanceError::InvalidPath);
    }
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp = parent.join(format!(
        ".99-performance.{}.{}.tmp",
        std::process::id(),
        counter
    ));
    let _ = fs::remove_file(&temp);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o644);
    }
    let mut file: File = options.open(&temp).map_err(|_| PerformanceError::Io)?;
    // The process umask (0o077) narrows the open mode; Dovecot must read this file.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if file
            .set_permissions(fs::Permissions::from_mode(0o644))
            .is_err()
        {
            drop(file);
            let _ = fs::remove_file(&temp);
            return Err(PerformanceError::Io);
        }
    }
    let outcome = (|| -> Result<(), PerformanceError> {
        file.write_all(text.as_bytes())
            .map_err(|_| PerformanceError::Io)?;
        file.sync_all().map_err(|_| PerformanceError::Io)?;
        drop(file);
        fs::rename(&temp, path).map_err(|_| PerformanceError::Io)?;
        sync_dir(parent);
        Ok(())
    })();
    if outcome.is_err() {
        let _ = fs::remove_file(&temp);
    }
    outcome
}

/// Remove the drop-in. Returns `false` when it was already absent.
pub fn disable(path: &Path) -> Result<bool, PerformanceError> {
    let parent = path.parent().ok_or(PerformanceError::InvalidPath)?;
    require_dir(parent)?;
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(PerformanceError::InvalidPath);
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(PerformanceError::Io),
    }
    fs::remove_file(path).map_err(|_| PerformanceError::Io)?;
    sync_dir(parent);
    Ok(true)
}

fn require_dir(path: &Path) -> Result<(), PerformanceError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| PerformanceError::InvalidPath)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(PerformanceError::InvalidPath);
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

pub const MAX_CONF_BYTES: usize = 1024 * 1024;
pub const MAX_RELOAD_PROGRAM_BYTES: usize = 512;
pub const MAX_RELOAD_ARGS: usize = 32;
pub const MAX_RELOAD_ARG_BYTES: usize = 1024;
pub const MIN_RELOAD_TIMEOUT: Duration = Duration::from_millis(100);
pub const MAX_RELOAD_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PerformanceMode {
    On,
    Off,
}

impl PerformanceMode {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "on" => Some(Self::On),
            "off" => Some(Self::Off),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReloadSpec {
    /// Absolute path to `dovecot` (no PATH lookup).
    pub program: String,
    pub args: Vec<String>,
    pub timeout: Duration,
}

impl ReloadSpec {
    pub fn validate(&self) -> Result<(), SettingsError> {
        if self.program.is_empty()
            || self.program.len() > MAX_RELOAD_PROGRAM_BYTES
            || !Path::new(&self.program).is_absolute()
            || self.program.chars().any(char::is_control)
        {
            return Err(SettingsError::InvalidReload);
        }
        if self.args.len() > MAX_RELOAD_ARGS
            || self.args.iter().any(|argument| {
                argument.len() > MAX_RELOAD_ARG_BYTES || argument.chars().any(char::is_control)
            })
        {
            return Err(SettingsError::InvalidReload);
        }
        if self.timeout < MIN_RELOAD_TIMEOUT || self.timeout > MAX_RELOAD_TIMEOUT {
            return Err(SettingsError::InvalidReload);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveSettings {
    pub mode: PerformanceMode,
    /// The main Dovecot configuration that must include the drop-in.
    pub dovecot_conf: PathBuf,
    /// The high-performance drop-in path (normally in `conf.d`).
    pub drop_in: PathBuf,
    pub cpu_count: u32,
    pub reload: ReloadSpec,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Applied {
    pub changed: bool,
    pub reloaded: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsError {
    InvalidMode,
    InvalidPath,
    InvalidReload,
    IncludeMissing,
    Io,
    Reload,
}

impl fmt::Display for SettingsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidMode => "invalid high-performance mode",
            Self::InvalidPath => "invalid high-performance configuration path",
            Self::InvalidReload => "invalid Dovecot reload command",
            Self::IncludeMissing => "the Dovecot configuration does not include the drop-in",
            Self::Io => "high-performance settings I/O failed",
            Self::Reload => "Dovecot reload failed",
        })
    }
}

impl std::error::Error for SettingsError {}

impl From<PerformanceError> for SettingsError {
    fn from(error: PerformanceError) -> Self {
        match error {
            PerformanceError::InvalidCpuCount => Self::InvalidPath,
            PerformanceError::InvalidPath => Self::InvalidPath,
            PerformanceError::Io => Self::Io,
        }
    }
}

pub trait ReloadRunner {
    fn reload(&mut self, spec: &ReloadSpec) -> Result<(), ReloadError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReloadError;

impl fmt::Display for ReloadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Dovecot reload failed")
    }
}

impl std::error::Error for ReloadError {}

/// Real reload runner: no shell, discarded output, bounded timeout and kill.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProcessReloadRunner;

impl ReloadRunner for ProcessReloadRunner {
    fn reload(&mut self, spec: &ReloadSpec) -> Result<(), ReloadError> {
        spec.validate().map_err(|_| ReloadError)?;
        let mut child = Command::new(&spec.program)
            .args(&spec.args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| ReloadError)?;
        let deadline = Instant::now() + spec.timeout;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    return if status.success() {
                        Ok(())
                    } else {
                        Err(ReloadError)
                    };
                }
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(ReloadError);
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(ReloadError);
                }
            }
        }
    }
}

impl LiveSettings {
    /// `DOVECOT_PERFORMANCE_MODE=on|off`; unset means no action.
    pub fn from_env() -> Result<Option<Self>, SettingsError> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    fn from_lookup<F>(lookup: F) -> Result<Option<Self>, SettingsError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let Some(raw_mode) = lookup("DOVECOT_PERFORMANCE_MODE") else {
            return Ok(None);
        };
        let mode = PerformanceMode::parse(raw_mode.trim()).ok_or(SettingsError::InvalidMode)?;
        let dovecot_conf =
            lookup("DOVECOT_CONF").unwrap_or_else(|| "/etc/dovecot/dovecot.conf".to_owned());
        let drop_in = lookup("DOVECOT_PERFORMANCE_CONF")
            .unwrap_or_else(|| "/etc/dovecot/conf.d/99-performance.conf".to_owned());
        let cpu_count = match lookup("DOVECOT_PERFORMANCE_CPU_COUNT") {
            Some(value) => value
                .parse::<u32>()
                .map_err(|_| SettingsError::InvalidPath)?,
            None => std::thread::available_parallelism()
                .map(|count| count.get() as u32)
                .unwrap_or(1)
                .min(MAX_CPU_COUNT),
        };
        let reload_program =
            lookup("DOVECOT_RELOAD_PROGRAM").unwrap_or_else(|| "/usr/bin/dovecot".to_owned());
        let reload_timeout = match lookup("DOVECOT_RELOAD_TIMEOUT_SECS") {
            Some(value) => Duration::from_secs(
                value
                    .parse::<u64>()
                    .map_err(|_| SettingsError::InvalidReload)?,
            ),
            None => Duration::from_secs(10),
        };
        let settings = Self {
            mode,
            dovecot_conf: PathBuf::from(dovecot_conf),
            drop_in: PathBuf::from(drop_in),
            cpu_count,
            reload: ReloadSpec {
                program: reload_program,
                args: vec!["reload".to_owned()],
                timeout: reload_timeout,
            },
        };
        settings.validate()?;
        Ok(Some(settings))
    }

    pub fn validate(&self) -> Result<(), SettingsError> {
        if !(1..=MAX_CPU_COUNT).contains(&self.cpu_count)
            || !self.dovecot_conf.is_absolute()
            || !self.drop_in.is_absolute()
        {
            return Err(SettingsError::InvalidPath);
        }
        self.reload.validate()
    }
}

/// Verify that `dovecot_conf` includes the drop-in (exact or a matching
/// `dir/*` / `dir/*.conf` line), for example
/// `!include_try conf.d/*.conf`.
pub fn check_include(dovecot_conf: &Path, drop_in: &Path) -> Result<(), SettingsError> {
    let metadata = fs::symlink_metadata(dovecot_conf).map_err(|_| SettingsError::InvalidPath)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(SettingsError::InvalidPath);
    }
    if metadata.len() > MAX_CONF_BYTES as u64 {
        return Err(SettingsError::InvalidPath);
    }
    let text = fs::read_to_string(dovecot_conf).map_err(|_| SettingsError::Io)?;
    let base = dovecot_conf.parent().ok_or(SettingsError::InvalidPath)?;
    let parent = drop_in.parent().ok_or(SettingsError::InvalidPath)?;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(rest) = line
            .strip_prefix("!include_try")
            .or_else(|| line.strip_prefix("!include"))
        else {
            continue;
        };
        let pattern = rest.trim();
        if pattern.is_empty() {
            continue;
        }
        let pattern = Path::new(pattern);
        let resolved = if pattern.is_absolute() {
            pattern.to_path_buf()
        } else {
            base.join(pattern)
        };
        if resolved == drop_in {
            return Ok(());
        }
        if let (Some(name), Some(directory)) = (resolved.file_name(), resolved.parent())
            && (name == "*.conf" || name == "*")
            && directory == parent
        {
            return Ok(());
        }
    }
    Err(SettingsError::IncludeMissing)
}

/// Apply the mode, verify the include and reload only when the file changed.
pub fn apply(
    settings: &LiveSettings,
    runner: &mut impl ReloadRunner,
) -> Result<Applied, SettingsError> {
    settings.validate()?;
    check_include(&settings.dovecot_conf, &settings.drop_in)?;
    let changed = match settings.mode {
        PerformanceMode::On => {
            let desired = render(settings.cpu_count)?;
            let current = fs::read_to_string(&settings.drop_in).ok();
            if current.as_deref() == Some(desired.as_str()) {
                false
            } else {
                enable(&settings.drop_in, settings.cpu_count)?;
                true
            }
        }
        PerformanceMode::Off => disable(&settings.drop_in)?,
    };
    if changed {
        runner
            .reload(&settings.reload)
            .map_err(|_| SettingsError::Reload)?;
    }
    Ok(Applied {
        changed,
        reloaded: changed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn directory() -> (tempfile::TempDir, std::path::PathBuf) {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("99-performance.conf");
        (root, path)
    }

    #[test]
    fn renders_the_extracted_vendor_document_with_explicit_cpu_counts() {
        let text = render(4).unwrap();
        assert!(text.starts_with("# --- high-performance mode---\n"));
        assert!(text.contains(
            "service imap-login {\n  restart_request_count = unlimited\n  client_limit = 10000\n  process_min_avail = 4\n  process_limit     = 4\n  vsz_limit = 1G\n}"
        ));
        assert!(text.contains(
            "service pop3-login {\n  restart_request_count = unlimited\n  client_limit = 10000\n  process_min_avail = 4\n  process_limit     = 4\n  vsz_limit = 1G\n}"
        ));
        assert!(text.contains("service auth {\n  client_limit = 10000\n}"));
        assert!(text.contains("service imap {\n  client_limit = 1\n}"));
        assert!(text.contains("service pop3 {\n  client_limit = 1\n}"));
        assert!(text.contains("service lmtp {\n  client_limit = 1\n}"));
        assert!(text.contains("service imap {\n  restart_request_count = 100\n}"));
        assert!(text.contains("service managesieve {\n  restart_request_count = 100\n}"));
        assert!(text.ends_with("}\n"));
        assert!(text.len() < MAX_RENDER_BYTES);
        assert_eq!(
            render(1).unwrap().matches("process_limit     = 1").count(),
            2
        );
        assert!(text.contains("process_limit     = 4"));
    }

    #[test]
    fn enable_and_disable_are_atomic_and_idempotent() {
        let (root, path) = directory();
        enable(&path, 2).unwrap();
        let first = fs::read_to_string(&path).unwrap();
        assert_eq!(first, render(2).unwrap());

        enable(&path, 8).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), render(8).unwrap());
        let names: Vec<String> = fs::read_dir(root.path())
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["99-performance.conf"]);

        assert!(disable(&path).unwrap());
        assert!(!path.exists());
        assert!(!disable(&path).unwrap());
    }

    #[test]
    fn invalid_counts_and_paths_fail_closed() {
        for count in [0, MAX_CPU_COUNT + 1] {
            assert_eq!(render(count), Err(PerformanceError::InvalidCpuCount));
        }
        let (root, path) = directory();
        assert_eq!(enable(&path, 0), Err(PerformanceError::InvalidCpuCount));
        assert!(!path.exists());
        assert_eq!(
            enable(&root.path().join("missing").join("x.conf"), 2),
            Err(PerformanceError::InvalidPath)
        );
        let parent_file = root.path().join("file");
        fs::write(&parent_file, b"x").unwrap();
        assert_eq!(
            enable(&parent_file.join("x.conf"), 2),
            Err(PerformanceError::InvalidPath)
        );
        fs::create_dir(root.path().join("dir")).unwrap();
        assert_eq!(
            enable(&root.path().join("dir"), 2),
            Err(PerformanceError::InvalidPath)
        );
        assert_eq!(
            disable(&root.path().join("dir")),
            Err(PerformanceError::InvalidPath)
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let target = root.path().join("target.conf");
            fs::write(&target, b"keep").unwrap();
            let link = root.path().join("link.conf");
            symlink(&target, &link).unwrap();
            assert_eq!(enable(&link, 2), Err(PerformanceError::InvalidPath));
            assert_eq!(disable(&link), Err(PerformanceError::InvalidPath));
            assert_eq!(fs::read(&target).unwrap(), b"keep");
        }
    }

    struct FakeReload {
        calls: usize,
        fail: bool,
    }

    impl FakeReload {
        fn new() -> Self {
            Self {
                calls: 0,
                fail: false,
            }
        }

        fn failing() -> Self {
            Self {
                calls: 0,
                fail: true,
            }
        }
    }

    impl ReloadRunner for FakeReload {
        fn reload(&mut self, _spec: &ReloadSpec) -> Result<(), ReloadError> {
            self.calls += 1;
            if self.fail { Err(ReloadError) } else { Ok(()) }
        }
    }

    fn live() -> (tempfile::TempDir, LiveSettings) {
        let root = tempfile::tempdir().unwrap();
        let etc = root.path().join("etc").join("dovecot");
        fs::create_dir_all(etc.join("conf.d")).unwrap();
        fs::write(etc.join("dovecot.conf"), "!include_try conf.d/*.conf\n").unwrap();
        let settings = LiveSettings {
            mode: PerformanceMode::On,
            dovecot_conf: etc.join("dovecot.conf"),
            drop_in: etc.join("conf.d").join("99-performance.conf"),
            cpu_count: 2,
            reload: ReloadSpec {
                program: "/bin/sh".into(),
                args: vec!["-c".into(), "exit 0".into()],
                timeout: Duration::from_secs(1),
            },
        };
        (root, settings)
    }

    #[test]
    fn include_matching_accepts_vendor_patterns_and_fails_closed() {
        let (root, settings) = live();
        check_include(&settings.dovecot_conf, &settings.drop_in).unwrap();
        fs::write(
            &settings.dovecot_conf,
            format!("!include {}\n", settings.drop_in.display()),
        )
        .unwrap();
        check_include(&settings.dovecot_conf, &settings.drop_in).unwrap();
        fs::write(
            &settings.dovecot_conf,
            format!(
                "!include {}\n",
                settings.drop_in.parent().unwrap().display()
            ),
        )
        .unwrap();
        assert_eq!(
            check_include(&settings.dovecot_conf, &settings.drop_in),
            Err(SettingsError::IncludeMissing)
        );
        fs::write(&settings.dovecot_conf, "!include other/*.conf\n").unwrap();
        assert_eq!(
            check_include(&settings.dovecot_conf, &settings.drop_in),
            Err(SettingsError::IncludeMissing)
        );
        fs::write(&settings.dovecot_conf, vec![b'x'; MAX_CONF_BYTES + 1]).unwrap();
        assert_eq!(
            check_include(&settings.dovecot_conf, &settings.drop_in),
            Err(SettingsError::InvalidPath)
        );
        assert_eq!(
            check_include(&root.path().join("missing.conf"), &settings.drop_in),
            Err(SettingsError::InvalidPath)
        );
    }

    #[test]
    fn apply_writes_reloads_and_only_reloads_on_change() {
        let (root, settings) = live();
        let mut runner = FakeReload::new();
        let applied = apply(&settings, &mut runner).unwrap();
        assert_eq!(
            applied,
            Applied {
                changed: true,
                reloaded: true
            }
        );
        assert_eq!(
            fs::read_to_string(&settings.drop_in).unwrap(),
            render(2).unwrap()
        );
        assert_eq!(runner.calls, 1);

        let applied = apply(&settings, &mut runner).unwrap();
        assert_eq!(
            applied,
            Applied {
                changed: false,
                reloaded: false
            }
        );
        assert_eq!(runner.calls, 1);

        let mut off = settings.clone();
        off.mode = PerformanceMode::Off;
        let applied = apply(&off, &mut runner).unwrap();
        assert!(applied.changed);
        assert!(!settings.drop_in.exists());
        assert_eq!(runner.calls, 2);
        let applied = apply(&off, &mut runner).unwrap();
        assert!(!applied.changed);
        assert_eq!(runner.calls, 2);

        let _ = root;
    }

    #[test]
    fn include_or_reload_failures_are_reported() {
        let (root, mut settings) = live();
        fs::write(&settings.dovecot_conf, "!include other/*.conf\n").unwrap();
        let mut runner = FakeReload::new();
        assert_eq!(
            apply(&settings, &mut runner),
            Err(SettingsError::IncludeMissing)
        );
        assert!(!settings.drop_in.exists());
        assert_eq!(runner.calls, 0);

        fs::write(&settings.dovecot_conf, "!include_try conf.d/*.conf\n").unwrap();
        let mut failing = FakeReload::failing();
        assert_eq!(apply(&settings, &mut failing), Err(SettingsError::Reload));
        assert!(settings.drop_in.exists());
        assert_eq!(failing.calls, 1);

        settings.mode = PerformanceMode::Off;
        fs::remove_file(&settings.drop_in).unwrap();
        let mut failing = FakeReload::failing();
        assert_eq!(
            apply(&settings, &mut failing),
            Ok(Applied {
                changed: false,
                reloaded: false
            })
        );
        let _ = root;
    }

    #[test]
    fn environment_parsing_is_explicit_and_bounded() {
        use std::collections::BTreeMap;
        let unset = LiveSettings::from_lookup(|_| None).unwrap();
        assert!(unset.is_none());

        let values = BTreeMap::from([
            ("DOVECOT_PERFORMANCE_MODE", "on"),
            ("DOVECOT_CONF", "/etc/dovecot/dovecot.conf"),
            (
                "DOVECOT_PERFORMANCE_CONF",
                "/etc/dovecot/conf.d/99-performance.conf",
            ),
            ("DOVECOT_PERFORMANCE_CPU_COUNT", "4"),
            ("DOVECOT_RELOAD_PROGRAM", "/usr/bin/dovecot"),
            ("DOVECOT_RELOAD_TIMEOUT_SECS", "5"),
        ]);
        let settings =
            LiveSettings::from_lookup(|key| values.get(key).map(|value| (*value).to_owned()))
                .unwrap()
                .unwrap();
        assert_eq!(settings.mode, PerformanceMode::On);
        assert_eq!(settings.cpu_count, 4);
        assert_eq!(settings.reload.args, vec!["reload"]);
        assert_eq!(settings.reload.timeout, Duration::from_secs(5));
        assert_eq!(settings.validate(), Ok(()));

        for (field, value) in [
            ("DOVECOT_PERFORMANCE_MODE", "sometimes"),
            ("DOVECOT_PERFORMANCE_CPU_COUNT", "0"),
            ("DOVECOT_PERFORMANCE_CPU_COUNT", "x"),
            ("DOVECOT_RELOAD_PROGRAM", "dovecot"),
            ("DOVECOT_RELOAD_TIMEOUT_SECS", "0"),
            ("DOVECOT_RELOAD_TIMEOUT_SECS", "61"),
        ] {
            let mut values = values.clone();
            values.insert(field, value);
            assert!(
                LiveSettings::from_lookup(|key| {
                    values.get(key).map(|value| (*value).to_owned())
                })
                .is_err(),
                "{field}={value}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn process_reload_runner_classifies_and_times_out() {
        let mut runner = ProcessReloadRunner;
        let ok = ReloadSpec {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), "exit 0".into()],
            timeout: Duration::from_secs(1),
        };
        assert_eq!(runner.reload(&ok), Ok(()));
        let failing = ReloadSpec {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), "exit 7".into()],
            timeout: Duration::from_secs(1),
        };
        assert_eq!(runner.reload(&failing), Err(ReloadError));
        let slow = ReloadSpec {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), "exec sleep 5".into()],
            timeout: Duration::from_millis(100),
        };
        let started = Instant::now();
        assert_eq!(runner.reload(&slow), Err(ReloadError));
        assert!(started.elapsed() < Duration::from_secs(3));
        let missing = ReloadSpec {
            program: "/nonexistent/dovecot".into(),
            args: Vec::new(),
            timeout: Duration::from_secs(1),
        };
        assert_eq!(runner.reload(&missing), Err(ReloadError));
    }
}
