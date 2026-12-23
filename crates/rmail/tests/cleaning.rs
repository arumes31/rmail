//! Bounded log-cleaning tests. No live service or external path is involved.

use std::fs::{self, File, FileTimes};
use std::path::Path;
use std::time::{Duration, SystemTime};

use rmail::cleaning::{
    CleaningError, CleaningLimits, CleaningPolicy, CleaningSummary, RotationPolicy, clean_logs,
    rotate_logs, run,
};
use tempfile::tempdir;

fn old_file(path: &Path, age_days: u64) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, b"old bytes").unwrap();
    let old = SystemTime::now()
        .checked_sub(Duration::from_secs(age_days * 86_400))
        .unwrap();
    let file = File::options().write(true).open(path).unwrap();
    file.set_times(FileTimes::new().set_modified(old)).unwrap();
}

fn fresh_file(path: &Path) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, b"fresh bytes").unwrap();
}

fn policy() -> CleaningPolicy {
    CleaningPolicy {
        log_retention: Duration::from_secs(30 * 86_400),
        rotated_retention: Duration::from_secs(14 * 86_400),
    }
}

#[test]
fn cleans_only_old_rotated_and_expired_category_files() {
    let root = tempdir().unwrap();
    let log = root.path().join("log");
    old_file(&log.join("dmarc").join("old.json"), 40);
    fresh_file(&log.join("dmarc").join("new.json"));
    old_file(&log.join("dmarc").join("nested").join("old.xml"), 40);
    old_file(&log.join("junk").join("old.eml"), 40);
    old_file(&log.join("trash").join("old.eml"), 40);
    old_file(&log.join("auth.log.1"), 40);
    old_file(&log.join("delivery.log.gz"), 40);
    old_file(&log.join("debug.log.9"), 40);
    fresh_file(&log.join("active.log.1"));
    old_file(&log.join("auth.log"), 40);
    old_file(&log.join("legacy.log"), 40);

    let outside = tempdir().unwrap();
    let target = outside.path().join("keep.txt");
    fs::write(&target, b"outside").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, log.join("dmarc").join("link")).unwrap();

    let summary = clean_logs(
        root.path(),
        policy(),
        CleaningLimits::default(),
        SystemTime::now(),
    )
    .expect("clean");

    assert!(summary.completed, "{summary:?}");
    assert_eq!(summary.errors, 0);
    assert!(summary.files_deleted >= 7, "{summary:?}");
    assert!(summary.bytes_deleted > 0);
    for deleted in [
        log.join("dmarc").join("old.json"),
        log.join("dmarc").join("nested").join("old.xml"),
        log.join("junk").join("old.eml"),
        log.join("trash").join("old.eml"),
        log.join("auth.log.1"),
        log.join("delivery.log.gz"),
        log.join("debug.log.9"),
    ] {
        assert!(!deleted.exists(), "{} should be deleted", deleted.display());
    }
    for kept in [
        log.join("dmarc").join("new.json"),
        log.join("active.log.1"),
        log.join("auth.log"),
        log.join("legacy.log"),
    ] {
        assert!(kept.exists(), "{} must be preserved", kept.display());
    }
    assert!(target.exists(), "symlink target must never be touched");
    #[cfg(unix)]
    assert_eq!(summary.symlinks_skipped, 1);
}

#[test]
fn deletion_bound_truncates_and_never_claims_completion() {
    let root = tempdir().unwrap();
    let log = root.path().join("log");
    old_file(&log.join("auth.log.1"), 40);
    old_file(&log.join("mail.log.2"), 40);
    let summary = clean_logs(
        root.path(),
        policy(),
        CleaningLimits {
            max_deletions: 1,
            ..CleaningLimits::default()
        },
        SystemTime::now(),
    )
    .unwrap();
    assert!(summary.truncated, "{summary:?}");
    assert!(!summary.completed);
    assert_eq!(summary.files_deleted, 1);
    let remaining = [
        log.join("auth.log.1").exists(),
        log.join("mail.log.2").exists(),
    ]
    .into_iter()
    .filter(|exists| *exists)
    .count();
    assert_eq!(remaining, 1);
}

#[test]
fn invalid_policy_limits_and_root_are_rejected() {
    let root = tempdir().unwrap();
    assert_eq!(
        clean_logs(
            root.path(),
            CleaningPolicy {
                log_retention: Duration::from_secs(10),
                ..policy()
            },
            CleaningLimits::default(),
            SystemTime::now(),
        ),
        Err(CleaningError::InvalidPolicy)
    );
    assert_eq!(
        clean_logs(
            root.path(),
            policy(),
            CleaningLimits {
                max_entries: 0,
                ..CleaningLimits::default()
            },
            SystemTime::now(),
        ),
        Err(CleaningError::InvalidLimits)
    );
    assert_eq!(
        clean_logs(
            &root.path().join("missing"),
            policy(),
            CleaningLimits::default(),
            SystemTime::now(),
        ),
        Err(CleaningError::InvalidRoot)
    );
}

#[test]
fn summary_is_copy_and_bounded() {
    fn assert_copy<T: Copy>() {}
    assert_copy::<CleaningSummary>();
    assert_copy::<CleaningLimits>();
    assert!(!CleaningSummary::default().completed);
}

#[tokio::test]
async fn run_returns_immediately_when_already_stopped() {
    let root = tempdir().unwrap();
    let (_stop, receiver) = tokio::sync::watch::channel(true);
    tokio::time::timeout(
        Duration::from_secs(1),
        run(
            root.path().to_owned(),
            Duration::from_secs(60),
            policy(),
            RotationPolicy {
                max_bytes: 10,
                max_age: Duration::ZERO,
                generations: 3,
            },
            None,
            receiver,
        ),
    )
    .await
    .expect("run stops")
    .expect("clean stop");
}

#[test]
fn rotates_full_active_log_and_shifts_generations() {
    let root = tempdir().unwrap();
    let log = root.path().join("log");
    fs::create_dir_all(&log).unwrap();
    fs::write(log.join("auth.log"), b"active-content-1234").unwrap();
    fs::write(log.join("auth.log.1"), b"one").unwrap();
    fs::write(log.join("auth.log.2"), b"two").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(log.join("auth.log"), fs::Permissions::from_mode(0o640)).unwrap();
    }

    let summary = rotate_logs(
        &log,
        RotationPolicy {
            max_bytes: 10,
            max_age: Duration::ZERO,
            generations: 3,
        },
        CleaningLimits::default(),
        SystemTime::now(),
    )
    .unwrap();
    assert!(summary.completed, "{summary:?}");
    assert_eq!(summary.files_rotated, 1);
    assert_eq!(fs::read(log.join("auth.log")).unwrap(), b"");
    assert_eq!(
        fs::read(log.join("auth.log.1")).unwrap(),
        b"active-content-1234"
    );
    assert_eq!(fs::read(log.join("auth.log.2")).unwrap(), b"one");
    assert_eq!(fs::read(log.join("auth.log.3")).unwrap(), b"two");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(log.join("auth.log"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o640);
    }
}

#[test]
fn rotates_by_age_but_only_known_names_and_skips_symlinks() {
    let root = tempdir().unwrap();
    let log = root.path().join("log");
    fs::create_dir_all(&log).unwrap();
    fresh_file(&log.join("auth.log"));
    fresh_file(&log.join("custom.log"));

    #[cfg(unix)]
    {
        let outside = tempdir().unwrap();
        let target = outside.path().join("outside.log");
        fs::write(&target, b"outside").unwrap();
        std::os::unix::fs::symlink(&target, log.join("debug.log")).unwrap();
    }

    let rotation = RotationPolicy {
        max_bytes: 0,
        max_age: Duration::from_secs(7 * 86_400),
        generations: 2,
    };
    let summary =
        rotate_logs(&log, rotation, CleaningLimits::default(), SystemTime::now()).unwrap();
    assert!(summary.completed, "{summary:?}");
    assert_eq!(
        summary.files_rotated, 0,
        "a freshly started log is not aged"
    );

    // Eight days later; the active log was written up to that moment, so its
    // mtime is fresh while the file itself was started eight days earlier.
    let later = SystemTime::now() + Duration::from_secs(8 * 86_400);
    let has_birth_time = fs::metadata(log.join("auth.log"))
        .unwrap()
        .created()
        .is_ok();
    if has_birth_time {
        File::options()
            .write(true)
            .open(log.join("auth.log"))
            .unwrap()
            .set_times(FileTimes::new().set_modified(later))
            .unwrap();
    }
    let summary = rotate_logs(&log, rotation, CleaningLimits::default(), later).unwrap();
    assert!(summary.completed, "{summary:?}");
    assert_eq!(summary.files_rotated, 1);
    assert_eq!(fs::read(log.join("auth.log")).unwrap(), b"");
    assert_eq!(fs::read(log.join("auth.log.1")).unwrap(), b"fresh bytes");
    assert_eq!(
        fs::read(log.join("custom.log")).unwrap(),
        b"fresh bytes",
        "unknown names never rotate"
    );
    #[cfg(unix)]
    assert_eq!(summary.symlinks_skipped, 1);
}

#[test]
fn rotation_bound_truncates_and_policy_is_validated() {
    let root = tempdir().unwrap();
    let log = root.path().join("log");
    fs::create_dir_all(&log).unwrap();
    fs::write(log.join("auth.log"), b"x").unwrap();
    fs::write(log.join("delivery.log"), b"y").unwrap();
    let summary = rotate_logs(
        &log,
        RotationPolicy {
            max_bytes: 1,
            max_age: Duration::ZERO,
            generations: 2,
        },
        CleaningLimits {
            max_entries: 1,
            ..CleaningLimits::default()
        },
        SystemTime::now(),
    )
    .unwrap();
    assert!(summary.truncated);
    assert!(!summary.completed);
    assert_eq!(summary.entries_scanned, 1);

    for rotation in [
        RotationPolicy {
            max_bytes: 2 * 1024 * 1024 * 1024,
            ..RotationPolicy {
                max_bytes: 1,
                max_age: Duration::ZERO,
                generations: 2,
            }
        },
        RotationPolicy {
            max_age: Duration::from_secs(10),
            ..RotationPolicy {
                max_bytes: 1,
                max_age: Duration::from_secs(7 * 86_400),
                generations: 2,
            }
        },
        RotationPolicy {
            generations: 0,
            ..RotationPolicy {
                max_bytes: 1,
                max_age: Duration::ZERO,
                generations: 2,
            }
        },
    ] {
        assert!(rotation.validate().is_err(), "{rotation:?}");
    }
}
