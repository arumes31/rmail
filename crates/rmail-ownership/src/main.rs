//! Bounded the legacy server UID/GID reconciliation for the Rmail data tree.
//!
//! Audit is the default; `--apply` requires effective UID 0 and changes only
//! exact `(8,8)` mail and `(88,88)` delivery owner pairs to `(10001,10001)`.
//! Symlinks are never followed or changed. Unknown owner pairs are counted and
//! preserved. The walk is bounded by entry count and depth.
//!
//! This binary depends only on std and rustix (for descriptor-relative,
//! symlink-safe traversal) so it can be built independently of the library.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

pub const LEGACY_MAIL_UID: u32 = 8;
pub const LEGACY_MAIL_GID: u32 = 8;
pub const LEGACY_DELIVERY_UID: u32 = 88;
pub const LEGACY_DELIVERY_GID: u32 = 88;
pub const RMAIL_DATA_UID: u32 = 10_001;
pub const RMAIL_DATA_GID: u32 = 10_001;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnershipDecision {
    LegacyMail,
    LegacyDelivery,
    AlreadyMapped,
    Unsupported,
}

impl OwnershipDecision {
    pub fn target(self) -> Option<(u32, u32)> {
        match self {
            Self::LegacyMail | Self::LegacyDelivery => Some((RMAIL_DATA_UID, RMAIL_DATA_GID)),
            Self::AlreadyMapped | Self::Unsupported => None,
        }
    }
}

/// Exact owner-pair mapping. Mixed pairs are intentionally unsupported.
pub fn map_legacy_owner(uid: u32, gid: u32) -> OwnershipDecision {
    match (uid, gid) {
        (LEGACY_MAIL_UID, LEGACY_MAIL_GID) => OwnershipDecision::LegacyMail,
        (LEGACY_DELIVERY_UID, LEGACY_DELIVERY_GID) => OwnershipDecision::LegacyDelivery,
        (RMAIL_DATA_UID, RMAIL_DATA_GID) => OwnershipDecision::AlreadyMapped,
        _ => OwnershipDecision::Unsupported,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnershipLimits {
    pub max_entries: u64,
    pub max_depth: u32,
}

impl Default for OwnershipLimits {
    fn default() -> Self {
        Self {
            max_entries: 1_000_000,
            max_depth: 64,
        }
    }
}

impl OwnershipLimits {
    pub fn validate(self) -> Result<(), OwnershipError> {
        if !(1..=10_000_000).contains(&self.max_entries) || !(1..=128).contains(&self.max_depth) {
            return Err(OwnershipError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnershipMode {
    Audit,
    Apply,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OwnershipSummary {
    pub entries_scanned: u64,
    pub legacy_mail_entries: u64,
    pub legacy_delivery_entries: u64,
    pub already_mapped_entries: u64,
    pub unsupported_entries: u64,
    pub remap_candidates: u64,
    pub mapped_entries: u64,
    pub symlinks_skipped: u64,
    pub errors: u64,
    pub truncated: bool,
    pub completed: bool,
}

#[derive(Debug)]
pub enum OwnershipError {
    InvalidLimits,
    UnsupportedPlatform,
    NotRoot,
    InvalidRoot(PathBuf),
    Io(std::io::Error),
}

impl fmt::Display for OwnershipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits => f.write_str("invalid ownership migration limits"),
            Self::UnsupportedPlatform => {
                f.write_str("ownership reconciliation is only supported on Unix")
            }
            Self::NotRoot => f.write_str("--apply requires effective UID 0"),
            Self::InvalidRoot(path) => write!(f, "invalid ownership root: {}", path.display()),
            Self::Io(error) => write!(f, "ownership migration I/O error: {error}"),
        }
    }
}

impl std::error::Error for OwnershipError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

/// Audit or apply the bounded ownership reconciliation.
pub fn reconcile_ownership(
    root: &Path,
    mode: OwnershipMode,
    limits: OwnershipLimits,
) -> Result<OwnershipSummary, OwnershipError> {
    limits.validate()?;
    if !root.is_dir() {
        return Err(OwnershipError::InvalidRoot(root.to_path_buf()));
    }

    #[cfg(unix)]
    {
        if mode == OwnershipMode::Apply && effective_uid() != Some(0) {
            return Err(OwnershipError::NotRoot);
        }
        let mut summary = OwnershipSummary::default();
        walk_ownership(root, mode, limits, &mut summary).map_err(OwnershipError::Io)?;
        summary.completed = !summary.truncated && summary.errors == 0;
        Ok(summary)
    }

    #[cfg(not(unix))]
    {
        let _ = (root, mode, limits);
        Err(OwnershipError::UnsupportedPlatform)
    }
}

#[cfg(unix)]
fn effective_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata("/proc/self")
        .ok()
        .map(|metadata| metadata.uid())
}

/// Open-file-descriptor walk: every entry is resolved relative to an already
/// opened parent directory with `O_NOFOLLOW`, and owners are read and changed
/// through the opened descriptor (`fstat`/`fchown`). Swapping a checked path
/// for a symlink or a different object therefore cannot redirect root.
#[cfg(unix)]
fn walk_ownership(
    root: &Path,
    mode: OwnershipMode,
    limits: OwnershipLimits,
    summary: &mut OwnershipSummary,
) -> std::io::Result<()> {
    use rustix::fs::{AtFlags, CWD, FileType, OFlags, statat};

    let stat = statat(CWD, root, AtFlags::SYMLINK_NOFOLLOW)?;
    if FileType::from_raw_mode(stat.st_mode) == FileType::Symlink {
        summary.symlinks_skipped = summary.symlinks_skipped.saturating_add(1);
        return Ok(());
    }
    let fd = rustix::fs::openat(
        CWD,
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?;
    visit_fd(fd, 0, mode, limits, summary)
}

#[cfg(unix)]
fn record_decision(summary: &mut OwnershipSummary, uid: u32, gid: u32) -> OwnershipDecision {
    summary.entries_scanned = summary.entries_scanned.saturating_add(1);
    let decision = map_legacy_owner(uid, gid);
    match decision {
        OwnershipDecision::LegacyMail => {
            summary.legacy_mail_entries = summary.legacy_mail_entries.saturating_add(1);
            summary.remap_candidates = summary.remap_candidates.saturating_add(1);
        }
        OwnershipDecision::LegacyDelivery => {
            summary.legacy_delivery_entries = summary.legacy_delivery_entries.saturating_add(1);
            summary.remap_candidates = summary.remap_candidates.saturating_add(1);
        }
        OwnershipDecision::AlreadyMapped => {
            summary.already_mapped_entries = summary.already_mapped_entries.saturating_add(1);
        }
        OwnershipDecision::Unsupported => {
            summary.unsupported_entries = summary.unsupported_entries.saturating_add(1);
        }
    }
    decision
}

#[cfg(unix)]
fn apply_result(summary: &mut OwnershipSummary, result: rustix::io::Result<()>) {
    match result {
        Ok(()) => summary.mapped_entries = summary.mapped_entries.saturating_add(1),
        Err(_) => summary.errors = summary.errors.saturating_add(1),
    }
}

#[cfg(unix)]
fn ids(target: (u32, u32)) -> (Option<rustix::fs::Uid>, Option<rustix::fs::Gid>) {
    (
        Some(rustix::fs::Uid::from_raw(target.0)),
        Some(rustix::fs::Gid::from_raw(target.1)),
    )
}

/// Classify and (in apply mode) remap an opened object, then descend if it is
/// a directory. `fd` is the object itself, never a path that could change.
#[cfg(unix)]
fn visit_fd(
    fd: std::os::fd::OwnedFd,
    depth: u32,
    mode: OwnershipMode,
    limits: OwnershipLimits,
    summary: &mut OwnershipSummary,
) -> std::io::Result<()> {
    use rustix::fs::{FileType, fchown, fstat};

    if summary.entries_scanned >= limits.max_entries {
        summary.truncated = true;
        return Ok(());
    }
    let stat = fstat(&fd)?;
    let decision = record_decision(summary, stat.st_uid, stat.st_gid);
    if mode == OwnershipMode::Apply
        && let Some(target) = decision.target()
    {
        let (uid, gid) = ids(target);
        apply_result(summary, fchown(&fd, uid, gid));
    }
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Ok(());
    }
    if depth >= limits.max_depth {
        summary.truncated = true;
        return Ok(());
    }
    let entries = match rustix::fs::Dir::read_from(&fd) {
        Ok(entries) => entries,
        Err(_) => {
            summary.errors = summary.errors.saturating_add(1);
            return Ok(());
        }
    };
    for entry in entries {
        let Ok(entry) = entry else {
            summary.errors = summary.errors.saturating_add(1);
            continue;
        };
        let name = entry.file_name();
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        if summary.entries_scanned >= limits.max_entries {
            summary.truncated = true;
            return Ok(());
        }
        if visit_entry(&fd, name, depth.saturating_add(1), mode, limits, summary).is_err() {
            summary.errors = summary.errors.saturating_add(1);
        }
    }
    Ok(())
}

#[cfg(unix)]
fn visit_entry(
    parent: &std::os::fd::OwnedFd,
    name: &std::ffi::CStr,
    depth: u32,
    mode: OwnershipMode,
    limits: OwnershipLimits,
    summary: &mut OwnershipSummary,
) -> std::io::Result<()> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags, chownat, openat, statat};

    let stat = statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
    let kind = FileType::from_raw_mode(stat.st_mode);
    match kind {
        FileType::Symlink => {
            summary.symlinks_skipped = summary.symlinks_skipped.saturating_add(1);
            Ok(())
        }
        FileType::Directory | FileType::RegularFile => {
            // NOFOLLOW: a symlink swapped in after statat fails with ELOOP.
            let mut flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NOCTTY;
            flags |= if kind == FileType::Directory {
                OFlags::DIRECTORY
            } else {
                OFlags::NONBLOCK
            };
            let fd = openat(parent, name, flags, Mode::empty())?;
            visit_fd(fd, depth, mode, limits, summary)
        }
        _ => {
            // FIFOs, sockets and devices are not opened. chownat stays inside
            // the opened parent and never follows a symlink; the remaining
            // stat-to-chown window can only target another entry of this same
            // directory.
            let decision = record_decision(summary, stat.st_uid, stat.st_gid);
            if mode == OwnershipMode::Apply
                && let Some(target) = decision.target()
            {
                let (uid, gid) = ids(target);
                apply_result(
                    summary,
                    chownat(parent, name, uid, gid, AtFlags::SYMLINK_NOFOLLOW),
                );
            }
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    match run(std::env::args_os().skip(1)) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(message) => {
            eprintln!("rmail-ownership: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(mut args: impl Iterator<Item = std::ffi::OsString>) -> Result<bool, String> {
    let mut root = None;
    let mut mode = OwnershipMode::Audit;
    let mut limits = OwnershipLimits::default();
    let mut json = false;

    while let Some(argument) = args.next() {
        match argument.to_str() {
            Some("--audit") => mode = OwnershipMode::Audit,
            Some("--apply") => mode = OwnershipMode::Apply,
            Some("--json") => json = true,
            Some("--help" | "-h") => {
                print_usage();
                return Ok(true);
            }
            Some("--max-entries") => {
                limits.max_entries = next_u64(&mut args, "--max-entries")?;
            }
            Some("--max-depth") => {
                limits.max_depth = next_u32(&mut args, "--max-depth")?;
            }
            Some(flag) if flag.starts_with('-') => {
                return Err(format!("unknown option {flag}"));
            }
            _ => {
                if root.is_some() {
                    return Err("unexpected extra argument".to_owned());
                }
                root = Some(PathBuf::from(argument));
            }
        }
    }

    let Some(root) = root else {
        return Err("missing <data-root>".to_owned());
    };
    let summary = reconcile_ownership(&root, mode, limits).map_err(|error| error.to_string())?;
    if json {
        println!(
            "{{\"entries_scanned\":{},\"legacy_mail_entries\":{},\"legacy_delivery_entries\":{},\
             \"already_mapped_entries\":{},\"unsupported_entries\":{},\"remap_candidates\":{},\
             \"mapped_entries\":{},\"symlinks_skipped\":{},\"errors\":{},\"truncated\":{},\
             \"completed\":{}}}",
            summary.entries_scanned,
            summary.legacy_mail_entries,
            summary.legacy_delivery_entries,
            summary.already_mapped_entries,
            summary.unsupported_entries,
            summary.remap_candidates,
            summary.mapped_entries,
            summary.symlinks_skipped,
            summary.errors,
            summary.truncated,
            summary.completed
        );
    } else {
        let action = match mode {
            OwnershipMode::Audit => "audit",
            OwnershipMode::Apply => "apply",
        };
        println!(
            "ownership {action}: scanned={} legacy_mail={} legacy_delivery={} \
             already_mapped={} unsupported={} candidates={} mapped={} \
             symlinks_skipped={} errors={} truncated={} completed={}",
            summary.entries_scanned,
            summary.legacy_mail_entries,
            summary.legacy_delivery_entries,
            summary.already_mapped_entries,
            summary.unsupported_entries,
            summary.remap_candidates,
            summary.mapped_entries,
            summary.symlinks_skipped,
            summary.errors,
            summary.truncated,
            summary.completed
        );
    }
    Ok(summary.completed)
}

fn next_u64(
    args: &mut impl Iterator<Item = std::ffi::OsString>,
    flag: &str,
) -> Result<u64, String> {
    let value = args
        .next()
        .ok_or_else(|| format!("{flag} requires a number"))?
        .into_string()
        .map_err(|_| format!("{flag} must be valid Unicode"))?;
    value
        .parse()
        .map_err(|_| format!("{flag} requires a positive integer"))
}

fn next_u32(
    args: &mut impl Iterator<Item = std::ffi::OsString>,
    flag: &str,
) -> Result<u32, String> {
    let value = args
        .next()
        .ok_or_else(|| format!("{flag} requires a number"))?
        .into_string()
        .map_err(|_| format!("{flag} must be valid Unicode"))?;
    value
        .parse()
        .map_err(|_| format!("{flag} requires a positive integer"))
}

fn print_usage() {
    println!(
        "usage: rmail-ownership <data-root> [--audit|--apply] [--max-entries N] \
         [--max-depth N] [--json]"
    );
    println!();
    println!("Audit is the default. --apply requires effective UID 0 and remaps only");
    println!("exact Legacy (8:8) mail and (88:88) delivery owners to (10001:10001).");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_tree() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("rmail-ownership-{}-{nanos}", std::process::id()));
        fs::create_dir_all(root.join("mail")).expect("create tree");
        fs::write(root.join("mail").join("message"), b"body").expect("write file");
        root
    }

    #[test]
    fn legacy_pairs_are_exact_and_fail_closed() {
        assert_eq!(
            map_legacy_owner(LEGACY_MAIL_UID, LEGACY_MAIL_GID),
            OwnershipDecision::LegacyMail
        );
        assert_eq!(
            map_legacy_owner(LEGACY_DELIVERY_UID, LEGACY_DELIVERY_GID),
            OwnershipDecision::LegacyDelivery
        );
        assert_eq!(
            map_legacy_owner(RMAIL_DATA_UID, RMAIL_DATA_GID),
            OwnershipDecision::AlreadyMapped
        );
        assert_eq!(
            OwnershipDecision::LegacyMail.target(),
            Some((RMAIL_DATA_UID, RMAIL_DATA_GID))
        );
        for pair in [(8, 88), (88, 8), (0, 0), (1000, 1000), (8, 0)] {
            assert_eq!(
                map_legacy_owner(pair.0, pair.1),
                OwnershipDecision::Unsupported,
                "mixed/unknown pair {pair:?} must not be guessed"
            );
        }
    }

    #[test]
    fn limits_are_bounded() {
        assert!(OwnershipLimits::default().validate().is_ok());
        for limits in [
            OwnershipLimits {
                max_entries: 0,
                ..OwnershipLimits::default()
            },
            OwnershipLimits {
                max_entries: 10_000_001,
                ..OwnershipLimits::default()
            },
            OwnershipLimits {
                max_depth: 0,
                ..OwnershipLimits::default()
            },
            OwnershipLimits {
                max_depth: 129,
                ..OwnershipLimits::default()
            },
        ] {
            assert!(matches!(
                limits.validate(),
                Err(OwnershipError::InvalidLimits)
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn audit_scans_without_changing_owners() {
        use std::os::unix::fs::MetadataExt;

        let root = temp_tree();
        let file = root.join("mail").join("message");
        let before = fs::metadata(&file).expect("metadata").uid();
        let summary = reconcile_ownership(&root, OwnershipMode::Audit, OwnershipLimits::default())
            .expect("audit");
        assert!(summary.entries_scanned >= 3);
        assert_eq!(summary.mapped_entries, 0);
        assert_eq!(summary.errors, 0);
        assert!(summary.completed);
        assert_eq!(fs::metadata(&file).expect("metadata").uid(), before);
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn apply_remaps_only_exact_legacy_pairs() {
        use std::os::unix::fs::{MetadataExt, chown};

        if effective_uid() != Some(0) {
            return;
        }
        let root = temp_tree();
        let mail_file = root.join("mail").join("message");
        let delivery_file = root.join("mail").join("delivery");
        let mixed_file = root.join("mail").join("mixed");
        fs::write(&delivery_file, b"delivery").expect("write delivery");
        fs::write(&mixed_file, b"mixed").expect("write mixed");
        chown(&mail_file, Some(8), Some(8)).expect("chown mail");
        chown(&delivery_file, Some(88), Some(88)).expect("chown delivery");
        chown(&mixed_file, Some(8), Some(88)).expect("chown mixed");

        let summary = reconcile_ownership(&root, OwnershipMode::Apply, OwnershipLimits::default())
            .expect("apply");
        assert_eq!(summary.legacy_mail_entries, 1);
        assert_eq!(summary.legacy_delivery_entries, 1);
        assert_eq!(summary.mapped_entries, 2);
        // The root and mail directories are root-owned and the mixed file is an
        // unknown pair; all three are preserved and counted.
        assert_eq!(summary.unsupported_entries, 3);
        assert!(summary.completed);
        assert_eq!(
            fs::metadata(&mail_file).expect("metadata").uid(),
            RMAIL_DATA_UID
        );
        assert_eq!(
            fs::metadata(&delivery_file).expect("metadata").uid(),
            RMAIL_DATA_UID
        );
        assert_eq!(fs::metadata(&mixed_file).expect("metadata").uid(), 8);
        assert_eq!(fs::metadata(&mixed_file).expect("metadata").gid(), 88);
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn apply_never_follows_symlinks_out_of_the_tree() {
        use std::os::unix::fs::{MetadataExt, chown, symlink};

        if effective_uid() != Some(0) {
            return;
        }
        let root = temp_tree();
        let outside = root.with_extension("outside");
        fs::write(&outside, b"secret").expect("write outside");
        chown(&outside, Some(8), Some(8)).expect("chown outside");
        symlink(&outside, root.join("mail").join("link")).expect("symlink");

        let summary = reconcile_ownership(&root, OwnershipMode::Apply, OwnershipLimits::default())
            .expect("apply");
        assert_eq!(summary.symlinks_skipped, 1);
        assert_eq!(fs::metadata(&outside).expect("metadata").uid(), 8);
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_file(outside);
    }
}
