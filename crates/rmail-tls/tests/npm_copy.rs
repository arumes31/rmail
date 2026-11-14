#[cfg(target_os = "linux")]
mod linux {
    use rcgen::generate_simple_self_signed;
    use rmail_config::TlsFiles;
    use rmail_tls::{
        load,
        npm::{NpmCopier, NpmError},
    };
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
        path::{Path, PathBuf},
    };

    struct Fixture {
        _root: tempfile::TempDir,
        source: PathBuf,
        targets: TlsFiles,
    }
    /// 0755 whatever the umask: target parents must not be group-writable.
    fn mkdir(path: &Path) {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(path)
            .unwrap();
    }
    fn certificate(directory: &Path) {
        mkdir(directory);
        let cert = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        fs::write(directory.join("cert.pem"), cert.cert.pem()).unwrap();
        fs::write(directory.join("fullchain.pem"), cert.cert.pem()).unwrap();
        fs::write(
            directory.join("privkey.pem"),
            cert.signing_key.serialize_pem(),
        )
        .unwrap();
    }
    fn fixture() -> Fixture {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("source");
        certificate(&source);
        let cert_dir = root.path().join("certificates");
        let key_dir = root.path().join("keys");
        mkdir(&cert_dir);
        mkdir(&key_dir);
        let targets = TlsFiles {
            cert_file: cert_dir.join("server.crt"),
            key_file: key_dir.join("server.key"),
            chain_file: Some(cert_dir.join("ca.crt")),

            policy: rmail_config::TlsPolicy::default(),
        };
        Fixture {
            _root: root,
            source,
            targets,
        }
    }
    fn install_existing(f: &Fixture) {
        fs::copy(f.source.join("cert.pem"), &f.targets.cert_file).unwrap();
        fs::copy(f.source.join("privkey.pem"), &f.targets.key_file).unwrap();
        fs::copy(
            f.source.join("fullchain.pem"),
            f.targets.chain_file.as_ref().unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn publishes_complete_generation_at_separate_target_paths_without_source_changes() {
        let f = fixture();
        let source_key = fs::read(f.source.join("privkey.pem")).unwrap();
        let copier = NpmCopier::open(&f.source, &f.targets).unwrap();
        let loaded = copier.refresh().unwrap();
        assert_eq!(
            copier.load_current().unwrap().fingerprint,
            loaded.fingerprint
        );
        assert_eq!(load(&f.targets).unwrap().fingerprint, loaded.fingerprint);
        assert!(
            fs::symlink_metadata(&f.targets.cert_file)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(
            fs::symlink_metadata(&f.targets.key_file)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(f.source.join("privkey.pem")).unwrap(), source_key);
        assert_eq!(
            fs::metadata(&f.targets.key_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(f.targets.cert_file.parent().unwrap().join(".rmail-npm"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    #[test]
    fn adopts_valid_existing_targets_when_source_is_unavailable_and_keeps_them_on_bad_refresh() {
        let f = fixture();
        install_existing(&f);
        let expected = load(&f.targets).unwrap().fingerprint;
        fs::rename(&f.source, f.source.with_extension("offline")).unwrap();
        let copier = NpmCopier::open(&f.source, &f.targets).unwrap();
        assert_eq!(copier.load_current().unwrap().fingerprint, expected);
        assert!(copier.refresh().is_err());
        assert_eq!(copier.load_current().unwrap().fingerprint, expected);
        drop(copier);
        assert_eq!(
            NpmCopier::open(&f.source, &f.targets)
                .unwrap()
                .load_current()
                .unwrap()
                .fingerprint,
            expected
        );
    }

    #[test]
    fn writer_lock_prevents_competing_publishers_and_releases_on_drop() {
        let f = fixture();
        let first = NpmCopier::open(&f.source, &f.targets).unwrap();
        assert!(matches!(
            NpmCopier::open(&f.source, &f.targets),
            Err(NpmError::WriterBusy)
        ));
        first.refresh().unwrap();
        drop(first);
        assert!(
            NpmCopier::open(&f.source, &f.targets)
                .unwrap()
                .load_current()
                .is_ok()
        );
    }

    #[test]
    fn source_hardlinks_and_foreign_target_symlinks_are_rejected_before_publication() {
        let f = fixture();
        fs::hard_link(f.source.join("cert.pem"), &f.targets.cert_file).unwrap();
        assert!(matches!(
            NpmCopier::open(&f.source, &f.targets),
            Err(NpmError::SourceAlias)
        ));
        assert!(
            !f.targets
                .cert_file
                .parent()
                .unwrap()
                .join(".rmail-npm")
                .exists()
        );
        fs::remove_file(&f.targets.cert_file).unwrap();
        symlink(f.source.join("cert.pem"), &f.targets.cert_file).unwrap();
        assert!(NpmCopier::open(&f.source, &f.targets).is_err());
        assert!(
            fs::read(f.source.join("privkey.pem"))
                .unwrap()
                .starts_with(b"-----BEGIN PRIVATE KEY-----")
        );
    }

    #[test]
    fn invalid_source_never_replaces_a_complete_committed_generation() {
        let f = fixture();
        let copier = NpmCopier::open(&f.source, &f.targets).unwrap();
        let first = copier.refresh().unwrap().fingerprint;
        fs::write(f.source.join("privkey.pem"), b"invalid source").unwrap();
        assert!(matches!(copier.refresh(), Err(NpmError::InvalidMaterial)));
        assert_eq!(copier.load_current().unwrap().fingerprint, first);
        assert_eq!(load(&f.targets).unwrap().fingerprint, first);
    }

    #[test]
    fn rotates_generation_and_persists_it_across_reopen() {
        let f = fixture();
        let copier = NpmCopier::open(&f.source, &f.targets).unwrap();
        let first = copier.refresh().unwrap().fingerprint;
        certificate(&f.source);
        let next = copier.refresh().unwrap().fingerprint;
        assert_ne!(first, next);
        drop(copier);
        let reopened = NpmCopier::open(&f.source, &f.targets).unwrap();
        assert_eq!(reopened.load_current().unwrap().fingerprint, next);
    }

    #[test]
    fn valid_source_repairs_invalid_old_material_without_accepting_it_as_fallback() {
        let f = fixture();
        let copier = NpmCopier::open(&f.source, &f.targets).unwrap();
        let valid = copier.refresh().unwrap().fingerprint;
        fs::write(&f.targets.cert_file, b"invalid old material").unwrap();
        assert!(matches!(
            copier.load_current(),
            Err(NpmError::InvalidMaterial)
        ));
        drop(copier);
        let reopened = NpmCopier::open(&f.source, &f.targets).unwrap();
        assert!(matches!(
            reopened.load_current(),
            Err(NpmError::InvalidMaterial)
        ));
        assert_eq!(reopened.refresh().unwrap().fingerprint, valid);
        assert_eq!(load(&f.targets).unwrap().fingerprint, valid);
    }

    #[test]
    fn missing_committed_pointer_does_not_silently_restore_obsolete_backup() {
        let f = fixture();
        install_existing(&f);
        let copier = NpmCopier::open(&f.source, &f.targets).unwrap();
        certificate(&f.source);
        copier.refresh().unwrap();
        drop(copier);
        fs::remove_file(
            f.targets
                .cert_file
                .parent()
                .unwrap()
                .join(".rmail-npm/current"),
        )
        .unwrap();
        assert!(matches!(
            NpmCopier::open(&f.source, &f.targets),
            Err(NpmError::UnsafePath)
        ));
    }

    #[test]
    fn committed_state_without_ownership_manifest_is_not_readopted() {
        let f = fixture();
        let copier = NpmCopier::open(&f.source, &f.targets).unwrap();
        copier.refresh().unwrap();
        drop(copier);
        fs::remove_file(
            f.targets
                .cert_file
                .parent()
                .unwrap()
                .join(".rmail-npm/manifest.json"),
        )
        .unwrap();
        assert!(matches!(
            NpmCopier::open(&f.source, &f.targets),
            Err(NpmError::UnsafePath)
        ));
    }

    fn state_entries(directory: &Path) -> Vec<std::ffi::OsString> {
        let mut entries: Vec<_> = fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        entries.sort();
        entries
    }

    #[test]
    fn active_refresh_rejects_deleted_committed_pointer_without_republishing() {
        let f = fixture();
        let copier = NpmCopier::open(&f.source, &f.targets).unwrap();
        copier.refresh().unwrap();
        let state = f.targets.cert_file.parent().unwrap().join(".rmail-npm");
        let cert_link = fs::read_link(&f.targets.cert_file).unwrap();
        let key_link = fs::read_link(&f.targets.key_file).unwrap();
        fs::remove_file(state.join("current")).unwrap();
        let entries = state_entries(&state);

        // The source remains valid: integrity loss must not be treated as a
        // first publication and silently repaired from that source.
        assert!(matches!(copier.refresh(), Err(NpmError::UnsafePath)));
        assert!(fs::symlink_metadata(state.join("current")).is_err());
        assert_eq!(state_entries(&state), entries);
        assert_eq!(fs::read_link(&f.targets.cert_file).unwrap(), cert_link);
        assert_eq!(fs::read_link(&f.targets.key_file).unwrap(), key_link);
    }

    #[test]
    fn active_load_rejects_deleted_committed_pointer_as_fatal_integrity_loss() {
        let f = fixture();
        let copier = NpmCopier::open(&f.source, &f.targets).unwrap();
        copier.refresh().unwrap();
        let state = f.targets.cert_file.parent().unwrap().join(".rmail-npm");
        fs::remove_file(state.join("current")).unwrap();
        let entries = state_entries(&state);

        assert!(matches!(copier.load_current(), Err(NpmError::UnsafePath)));
        assert!(fs::symlink_metadata(state.join("current")).is_err());
        assert_eq!(state_entries(&state), entries);
    }

    fn assert_active_manifest_change_rejected(remove: bool) {
        for refresh in [false, true] {
            let f = fixture();
            let copier = NpmCopier::open(&f.source, &f.targets).unwrap();
            let original = copier.refresh().unwrap().fingerprint;
            certificate(&f.source);
            let state = f.targets.cert_file.parent().unwrap().join(".rmail-npm");
            let manifest_path = state.join("manifest.json");
            let replacement = if remove {
                fs::remove_file(&manifest_path).unwrap();
                None
            } else {
                let mut manifest: serde_json::Value =
                    serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
                manifest["version"] = serde_json::json!(2);
                let bytes = serde_json::to_vec(&manifest).unwrap();
                fs::write(&manifest_path, &bytes).unwrap();
                Some(bytes)
            };
            let pointer = fs::read_link(state.join("current")).unwrap();
            let entries = state_entries(&state);
            let result = if refresh {
                copier.refresh()
            } else {
                copier.load_current()
            };

            assert!(matches!(result, Err(NpmError::UnsafePath)));
            assert_eq!(fs::read_link(state.join("current")).unwrap(), pointer);
            assert_eq!(state_entries(&state), entries);
            assert_eq!(load(&f.targets).unwrap().fingerprint, original);
            match replacement {
                Some(bytes) => assert_eq!(fs::read(&manifest_path).unwrap(), bytes),
                None => assert!(!manifest_path.exists()),
            }
        }
    }

    #[test]
    fn active_copier_rejects_deleted_manifest_without_recreating_it() {
        assert_active_manifest_change_rejected(true);
    }

    #[test]
    fn active_copier_rejects_changed_manifest_without_republishing() {
        assert_active_manifest_change_rejected(false);
    }

    #[test]
    fn active_copier_rejects_missing_or_replaced_writer_lock_before_publication() {
        use std::os::unix::fs::OpenOptionsExt;

        for replace in [false, true] {
            for refresh in [false, true] {
                let f = fixture();
                let copier = NpmCopier::open(&f.source, &f.targets).unwrap();
                let original = copier.refresh().unwrap().fingerprint;
                certificate(&f.source);
                let state = f.targets.cert_file.parent().unwrap().join(".rmail-npm");
                let lock = state.join("writer.lock");
                fs::remove_file(&lock).unwrap();
                if replace {
                    fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(&lock)
                        .unwrap();
                }
                let pointer = fs::read_link(state.join("current")).unwrap();
                let entries = state_entries(&state);
                let result = if refresh {
                    copier.refresh()
                } else {
                    copier.load_current()
                };

                assert!(matches!(result, Err(NpmError::UnsafePath)));
                assert_eq!(fs::read_link(state.join("current")).unwrap(), pointer);
                assert_eq!(state_entries(&state), entries);
                assert_eq!(load(&f.targets).unwrap().fingerprint, original);
                assert_eq!(lock.exists(), replace);
            }
        }
    }

    #[test]
    fn state_integrity_failure_is_not_hidden_by_missing_or_invalid_source() {
        for missing_source in [false, true] {
            for removed in ["current", "manifest.json", "writer.lock"] {
                let f = fixture();
                let copier = NpmCopier::open(&f.source, &f.targets).unwrap();
                copier.refresh().unwrap();
                if missing_source {
                    fs::rename(&f.source, f.source.with_extension("offline")).unwrap();
                } else {
                    fs::write(f.source.join("privkey.pem"), b"invalid source").unwrap();
                }
                // Source failure alone remains a recoverable candidate error.
                assert!(matches!(copier.refresh(), Err(NpmError::InvalidMaterial)));
                let state = f.targets.cert_file.parent().unwrap().join(".rmail-npm");
                fs::remove_file(state.join(removed)).unwrap();
                let entries = state_entries(&state);
                assert!(matches!(copier.refresh(), Err(NpmError::UnsafePath)));
                assert!(matches!(copier.load_current(), Err(NpmError::UnsafePath)));
                assert_eq!(state_entries(&state), entries);
            }
        }
    }

    #[test]
    fn legitimate_unpublished_state_can_wait_for_a_valid_source() {
        let f = fixture();
        fs::rename(&f.source, f.source.with_extension("offline")).unwrap();
        let copier = NpmCopier::open(&f.source, &f.targets).unwrap();
        assert!(matches!(copier.refresh(), Err(NpmError::InvalidMaterial)));
        assert!(matches!(
            copier.load_current(),
            Err(NpmError::InvalidMaterial)
        ));
        certificate(&f.source);
        let published = copier.refresh().unwrap().fingerprint;
        assert_eq!(copier.load_current().unwrap().fingerprint, published);
    }

    #[test]
    fn replaced_facade_and_world_readable_state_fail_closed() {
        let f = fixture();
        let copier = NpmCopier::open(&f.source, &f.targets).unwrap();
        copier.refresh().unwrap();
        let bytes = fs::read(&f.targets.key_file).unwrap();
        fs::remove_file(&f.targets.key_file).unwrap();
        fs::write(&f.targets.key_file, bytes).unwrap();
        assert!(matches!(copier.refresh(), Err(NpmError::UnsafePath)));
        assert!(matches!(copier.load_current(), Err(NpmError::UnsafePath)));
        drop(copier);
        let state = f.targets.cert_file.parent().unwrap().join(".rmail-npm");
        fs::set_permissions(&state, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            NpmCopier::open(&f.source, &f.targets),
            Err(NpmError::UnsafePath)
        ));
    }

    #[test]
    fn reserved_state_and_source_directory_targets_are_rejected_without_mutation() {
        let mut f = fixture();
        f.targets.cert_file = f.targets.cert_file.parent().unwrap().join(".rmail-npm");
        assert!(matches!(
            NpmCopier::open(&f.source, &f.targets),
            Err(NpmError::InvalidLayout)
        ));
        assert!(!f.targets.cert_file.exists());
        f.targets.cert_file = f.source.join("new-target.pem");
        assert!(matches!(
            NpmCopier::open(&f.source, &f.targets),
            Err(NpmError::SourceAlias)
        ));
        assert!(!f.source.join(".rmail-npm").exists());
    }

    #[test]
    fn same_material_reuses_generation_and_two_file_targets_are_supported() {
        let mut f = fixture();
        f.targets.chain_file = None;
        let copier = NpmCopier::open(&f.source, &f.targets).unwrap();
        let loaded = copier.refresh().unwrap().fingerprint;
        let pointer = f
            .targets
            .cert_file
            .parent()
            .unwrap()
            .join(".rmail-npm/current");
        let first = fs::read_link(&pointer).unwrap();
        assert_eq!(copier.refresh().unwrap().fingerprint, loaded);
        assert_eq!(fs::read_link(&pointer).unwrap(), first);
        assert_eq!(load(&f.targets).unwrap().fingerprint, loaded);
    }

    #[test]
    fn concurrent_readers_observe_only_complete_committed_generations() {
        let f = fixture();
        let copier = NpmCopier::open(&f.source, &f.targets).unwrap();
        let first = copier.refresh().unwrap().fingerprint;
        certificate(&f.source);
        let next = rmail_tls::load_npm(&f.source, true).unwrap().fingerprint();
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..20 {
                        let observed = copier.load_current().unwrap().fingerprint;
                        assert!(observed == first || observed == next);
                    }
                });
            }
            scope.spawn(|| assert_eq!(copier.refresh().unwrap().fingerprint, next));
        });
        assert_eq!(copier.load_current().unwrap().fingerprint, next);
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn unsupported_platform_fails_before_creating_files() {
    use rmail_config::TlsFiles;
    use rmail_tls::npm::{NpmCopier, NpmError};
    let root = tempfile::tempdir().unwrap();
    let targets = TlsFiles {
        cert_file: root.path().join("cert.pem"),
        key_file: root.path().join("key.pem"),
        chain_file: None,

        policy: rmail_config::TlsPolicy::default(),
    };
    assert!(matches!(
        NpmCopier::open(&root.path().join("source"), &targets),
        Err(NpmError::Unsupported)
    ));
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
}
