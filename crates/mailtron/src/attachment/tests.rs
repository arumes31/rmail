use super::*;

fn units(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
fn policy() -> AttachmentPolicy {
    AttachmentPolicy {
        source_key: "captured-attachment-test".into(),
        version: 1,
        timeout: Duration::from_secs(10),
        archive_extensions: units(".ZIP; tar,7Z"),
        max_depth: 5,
        max_total_bytes: 104_857_600,
        max_total_entries: 1000,
        allow_encrypted_archives: false,
        disallowed_extensions: units("exe; scr"),
        filename_regex: vec![units("["), units(r"(?<=blocked)\.bin$")],
        ctype_regex: vec![],
        archive_filename_regex: vec![],
    }
}

#[test]
fn source_whitespace_normalization_preserves_regex_fragments_and_surrogates() {
    let source = [
        b' ' as u16,
        b'e' as u16,
        b'x' as u16,
        b'e' as u16,
        0xfeff,
        b';' as u16,
        0xd800,
        b',' as u16,
        b'(' as u16,
        b'x' as u16,
        b')' as u16,
    ];
    assert_eq!(
        options(&source),
        vec![units("exe"), vec![0xd800], units("(x)")]
    );
    assert_eq!(
        bad_extension_pattern(&source).unwrap(),
        [units(r"\.(?:exe|"), vec![0xd800], units("|(x))$")].concat()
    );
}

#[test]
fn archive_list_split_matches_optional_cr_before_newline_without_trimming_final_cr() {
    assert_eq!(
        archive_lines(b"one\r\n\nlast\r", 10).unwrap(),
        vec![units("one"), units("last\r")]
    );
    assert_eq!(archive_lines(b"a\nb\n", 1), Err(AttachmentError::Resource));
}

#[test]
fn incremental_md5_and_bytes_cover_actual_decoded_chunks_not_wire_encoding() {
    let mut part = Part::new(7, units("text/plain"), units("hello.txt"), None);
    part.update(b"he").unwrap();
    part.update(b"llo").unwrap();
    assert_eq!(part.bytes, 5);
    assert_eq!(
        hex(&part.hasher.take().unwrap().finalize()),
        "5d41402abc4b2a76b9719d911017c592"
    );
}

#[test]
fn source_archive_flags_preserve_priority_and_do_not_turn_target_error_into_relay_allow() {
    assert_eq!(
        archive_error(ArchiveError::Resource),
        AttachmentError::Resource
    );
    assert_eq!(
        archive_error(ArchiveError::CleanupUnknown),
        AttachmentError::CleanupUnknown
    );
    assert_eq!(
        primitive_error(PrimitiveError::Timeout),
        AttachmentError::Timeout
    );
    let mut context = ArchiveContext {
        encrypted: true,
        ..Default::default()
    };
    assert_eq!(context.failure(), Some(ArchiveFailure::Other));
    context.depth_exceeded = true;
    assert_eq!(context.failure(), Some(ArchiveFailure::Depth));
    context.entries_exceeded = true;
    assert_eq!(context.failure(), Some(ArchiveFailure::Entries));
    context.bytes_exceeded = true;
    assert_eq!(context.failure(), Some(ArchiveFailure::Bytes));
    context.timeouted = true;
    assert_eq!(context.failure(), Some(ArchiveFailure::Other));
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[tokio::test]
async fn actual_node_policy_compilation_skips_only_invalid_list_patterns() {
    let primitives = AttachmentPrimitiveFactory::new()
        .await
        .expect("verified actual Node");
    let compiled = CompiledPolicy::compile(policy(), &primitives, AttachmentHardCaps::default())
        .await
        .unwrap();
    assert_eq!(compiled.invalid_patterns, vec![(PatternList::Filename, 0)]);
    assert_eq!(compiled.filename_regex.len(), 1);
    assert_eq!(
        compiled.archive_extensions,
        vec![units(".zip"), units("tar"), units("7z")]
    );
    assert!(
        !compiled.is_archive(&units("zip")),
        "Source does not add a dot to dotless ext"
    );
    assert!(compiled.is_archive(&units(".zip")));
    assert_eq!(
        primitives
            .regex_i(
                compiled.bad_extension.as_ref().unwrap(),
                &units("RUN.EXE"),
                Duration::from_secs(2)
            )
            .await,
        Ok(RegexResult::Match(true))
    );
    let mut invalid = policy();
    invalid.disallowed_extensions = units("[");
    assert!(matches!(
        CompiledPolicy::compile(invalid, &primitives, AttachmentHardCaps::default()).await,
        Err(AttachmentError::InvalidPolicy)
    ));
    let mut defaults = policy();
    defaults.timeout = Duration::ZERO;
    defaults.max_depth = 0;
    defaults.max_total_bytes = 0;
    defaults.max_total_entries = 0;
    defaults.archive_extensions.clear();
    let normalized = CompiledPolicy::compile(defaults, &primitives, AttachmentHardCaps::default())
        .await
        .unwrap();
    assert_eq!(
        (
            normalized.policy.timeout,
            normalized.policy.max_depth,
            normalized.policy.max_total_bytes,
            normalized.policy.max_total_entries
        ),
        (Duration::from_secs(30), 5, 104_857_600, 1000)
    );
    assert!(normalized.is_archive(&units("zip")));
    let mut negative = policy();
    negative.max_depth = -1;
    negative.max_total_bytes = -2;
    negative.max_total_entries = -3;
    let negative = CompiledPolicy::compile(negative, &primitives, AttachmentHardCaps::default())
        .await
        .unwrap();
    assert_eq!(
        (
            negative.policy.max_depth,
            negative.policy.max_total_bytes,
            negative.policy.max_total_entries
        ),
        (-1, -2, -3)
    );
    primitives.close().await.expect("actual child reaped");
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[tokio::test]
async fn actual_ecmascript_matching_is_pattern_first_and_preserves_original_item() {
    let primitives = AttachmentPrimitiveFactory::new()
        .await
        .expect("verified actual Node");
    let patterns = vec![units("later"), units("first")];
    let items = vec![units("FIRST.bin"), units("LATER.EXE")];
    let mut tests = 10;
    let result = match_patterns(
        &primitives,
        &patterns,
        &items,
        &mut tests,
        Instant::now() + Duration::from_secs(5),
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert_eq!(result, Some(units("LATER.EXE")));
    assert_eq!(tests, 8);
    let mut none = 0;
    assert_eq!(
        match_patterns(
            &primitives,
            &patterns,
            &items,
            &mut none,
            Instant::now() + Duration::from_secs(5),
            Duration::from_secs(2)
        )
        .await,
        Err(AttachmentError::Resource)
    );
    primitives.close().await.expect("actual child reaped");
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires pinned actual bsdtar manifest, Linux UID10001 and isolated tmp"]
async fn actual_persisted_part_startup_cancel_retains_cleanup_capability() {
    use crate::attachment_archive::{ArchiveComponent, ArchiveHardCaps, BsdtarLaunch};
    use std::path::PathBuf;
    let manifest = std::env::var("MAILTRON_TEST_BSDTAR_MANIFEST")
        .expect("explicit independently pinned read-only bsdtar manifest");
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(manifest).unwrap()).unwrap();
    fn component(value: &serde_json::Value) -> ArchiveComponent {
        let hex = value["sha256"].as_str().unwrap();
        assert_eq!(hex.len(), 64);
        let mut sha256 = [0; 32];
        for (index, byte) in sha256.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap();
        }
        ArchiveComponent {
            path: PathBuf::from(value["path"].as_str().unwrap()),
            sha256,
        }
    }
    let launch = BsdtarLaunch {
        root: PathBuf::from(manifest["root"].as_str().unwrap()),
        executable: component(&manifest["executable"]),
        loader: (!manifest["loader"].is_null()).then(|| component(&manifest["loader"])),
        library_directory: manifest["library_directory"].as_str().map(PathBuf::from),
        libraries: manifest["libraries"]
            .as_array()
            .unwrap()
            .iter()
            .map(component)
            .collect(),
    };
    let root = tempfile::tempdir().unwrap();
    let provider = VerifiedBsdtar::new(
        launch,
        root.path().into(),
        ArchiveHardCaps {
            runs: 1,
            upload_bytes: 65_536,
            temp_bytes: 131_072,
            temp_files: 8,
            commands: 16,
            max_inflight_commands: 4,
            max_pending_commands: 16,
            stdout_bytes: 4096,
            stderr_bytes: 4096,
            member_units: 1024,
            command_timeout: Duration::from_secs(3),
            run_timeout: Duration::from_secs(15),
        },
    )
    .await
    .expect("actual pinned provider/version probe");
    let gate = provider.test_hold_startup().unwrap();
    // A real persisted controller Part, not an AUTH/EOF/Allowed test stub.
    let mut parts = [Part::new(
        17,
        units("application/x-tar"),
        units("actual.tar"),
        None,
    )];
    let mut starting = Box::pin(start_archive(&mut parts[0], &provider));
    let reached = tokio::select! {
        biased;
        _=starting.as_mut()=>false,
        ()=gate.entered.notified()=>true,
        ()=tokio::time::sleep(Duration::from_secs(3))=>false,
    };
    drop(starting);
    if parts[0].archive.is_none() {
        gate.release.notify_one();
        gate.cleanup_release.notify_one();
        provider
            .close()
            .await
            .expect("cleanup before missing-Part assertion");
        panic!("Part must own cleanup before its first startup await");
    }
    let mut closing = Box::pin(parts[0].archive.as_mut().unwrap().close());
    let held = tokio::select! {
        biased;
        _=closing.as_mut()=>false,
        ()=gate.cleanup_started.notified()=>true,
        ()=tokio::time::sleep(Duration::from_secs(3))=>false,
    };
    drop(closing);
    let retained_dir = std::fs::read_dir(root.path()).unwrap().next().is_some();
    let retained_slot = matches!(provider.begin_open(), Err(ArchiveError::Busy));
    let retained_part = parts[0].archive.is_some();
    gate.cleanup_release.notify_one();
    let cleaned = parts[0].archive.as_mut().unwrap().close().await;
    let repeated = parts[0].archive.as_mut().unwrap().close().await;
    let empty = std::fs::read_dir(root.path()).unwrap().next().is_none();
    let shutdown = provider.close().await;
    assert!(
        reached && held,
        "test requires actual private-directory and cleanup barriers"
    );
    assert!(
        retained_dir && retained_slot && retained_part,
        "cancel must not lose resources or Part capability"
    );
    assert!(
        cleaned.is_ok() && repeated.is_ok() && shutdown.is_ok() && empty,
        "known cleanup precedes reuse"
    );
}

fn diagnostic_notes() -> AttachmentNotes {
    AttachmentNotes {
        message_uuid: "actual-stream-observation.7".into(),
        source_key: "diagnostic-fixture".into(),
        policy_version: 42,
        attachments: vec![],
        ctypes: vec![],
        files: vec![],
        archive_files: vec![],
        invalid_patterns: vec![],
        configured_allow_encrypted_archives: true,
    }
}

#[test]
fn diagnostic_ring_bounds_record_count_and_preserves_drop_provenance() {
    let mut ring = diagnostics::DiagnosticRing::default();
    let mut notes = diagnostic_notes();
    notes.invalid_patterns = (0..200)
        .map(|index| (PatternList::Filename, index))
        .collect();
    for version in 1..=200 {
        notes.policy_version = version;
        ring.profile(&notes);
    }
    let snapshot = ring.snapshot();
    assert_eq!(snapshot.records().len(), 128);
    assert_eq!(snapshot.dropped_records(), 72);
    assert!(snapshot.retained_units() <= 65_536);
    match &snapshot.records()[0] {
        AttachmentDiagnosticRecord::Profile {
            message_uuid,
            source_key,
            policy_version,
            configured_allow_encrypted_archives,
            invalid_patterns,
            omitted_patterns,
        } => {
            assert_eq!(message_uuid.units(), units("actual-stream-observation.7"));
            assert_eq!(source_key.units(), units("diagnostic-fixture"));
            assert_eq!(*policy_version, 73);
            assert!(*configured_allow_encrypted_archives);
            assert_eq!(invalid_patterns.len(), 128);
            assert_eq!(*omitted_patterns, 72);
        }
        _ => panic!("actual inserted profile record"),
    }
}

#[test]
fn diagnostic_ring_bounds_aggregate_utf16_and_exposes_text_omissions() {
    let notes = diagnostic_notes();
    let item = AttachmentItem {
        filename: vec![0xd800; 20_000],
        ctype: vec![b'A' as u16; 20_000],
        extension: vec![b'z' as u16; 20_000],
        md5: "5d41402abc4b2a76b9719d911017c592".into(),
        bytes: 5,
    };
    let mut ring = diagnostics::DiagnosticRing::default();
    for _ in 0..20 {
        ring.attachment(&notes, &item);
        assert!(ring.snapshot().retained_units() <= 65_536);
    }
    let snapshot = ring.snapshot();
    assert!(snapshot.records().len() < 20 && snapshot.dropped_records() > 0);
    match snapshot.records().last().unwrap() {
        AttachmentDiagnosticRecord::Attachment {
            filename,
            ctype,
            extension,
            md5,
            bytes,
            ..
        } => {
            assert_eq!(filename.units().len(), 4096);
            assert_eq!(filename.omitted_units(), 15_904);
            assert!(filename.is_truncated() && ctype.is_truncated() && extension.is_truncated());
            assert_eq!(
                filename.units()[0],
                0xd800,
                "UTF16 observation is not lossy UTF8"
            );
            assert_eq!(md5.units(), units("5d41402abc4b2a76b9719d911017c592"));
            assert!(!md5.is_truncated());
            assert_eq!(*bytes, 5);
        }
        _ => panic!("actual inserted attachment record"),
    }
}

#[test]
fn diagnostic_ring_retains_end_observation_before_later_denied_completion() {
    let mut notes = diagnostic_notes();
    let mut part = Part::new(3, units("text/plain"), units("blocked.exe"), None);
    part.update(b"he").unwrap();
    part.update(b"llo").unwrap();
    let item = AttachmentItem {
        filename: part.filename,
        ctype: part.ctype,
        extension: units("exe"),
        md5: hex(&part.hasher.take().unwrap().finalize()),
        bytes: part.bytes,
    };
    let mut ring = diagnostics::DiagnosticRing::default();
    ring.profile(&notes);
    ring.attachment(&notes, &item);
    notes.files.push(item.filename.clone());
    notes.ctypes.push(item.ctype.clone());
    notes.attachments.push(item);
    ring.completion(&notes, AttachmentDiagnosticDisposition::Denied);
    let snapshot = ring.snapshot();
    assert_eq!(snapshot.records().len(), 3);
    match &snapshot.records()[1] {
        AttachmentDiagnosticRecord::Attachment {
            filename,
            md5,
            bytes,
            ..
        } => {
            assert_eq!(filename.units(), units("blocked.exe"));
            assert_eq!(md5.units(), units("5d41402abc4b2a76b9719d911017c592"));
            assert_eq!(*bytes, 5);
        }
        _ => panic!("End data must remain before the later policy denial"),
    }
    assert!(matches!(
        &snapshot.records()[2],
        AttachmentDiagnosticRecord::Completion {
            disposition: AttachmentDiagnosticDisposition::Denied,
            attachments: 1,
            files: 1,
            ..
        }
    ));
    // This is a sink contract, not an invented Origin/FinishedDataInput or wire
    // proof. The separate real Core wire test checks End then actual550.
}

#[test]
fn group_completion_order_preserves_sibling_resolution_sequence() {
    let mut groups = vec![
        GroupNode {
            parent_id: None,
            file: ArchiveFileId::test_new(0),
            prefix: units("root.tar"),
            depth: 0,
            items: vec![units("root.tar/ordinary.exe")],
            pending_children: 2,
            listed: true,
        },
        GroupNode {
            parent_id: Some(0),
            file: ArchiveFileId::test_new(1),
            prefix: units("root.tar/slow.tar"),
            depth: 1,
            items: vec![
                units("root.tar/slow.tar"),
                units("root.tar/slow.tar/slow-hit.exe"),
            ],
            pending_children: 0,
            listed: true,
        },
        GroupNode {
            parent_id: Some(0),
            file: ArchiveFileId::test_new(2),
            prefix: units("root.tar/fast.tar"),
            depth: 1,
            items: vec![
                units("root.tar/fast.tar"),
                units("root.tar/fast.tar/fast-hit.exe"),
            ],
            pending_children: 0,
            listed: true,
        },
    ];

    // If fast finishes first:
    assert_eq!(complete_group(2, &mut groups), None);
    assert_eq!(groups[0].pending_children, 1);
    assert_eq!(
        groups[0]
            .items
            .iter()
            .map(|u| String::from_utf16_lossy(u))
            .collect::<Vec<_>>(),
        vec![
            "root.tar/ordinary.exe",
            "root.tar/fast.tar",
            "root.tar/fast.tar/fast-hit.exe"
        ]
    );

    // Then slow finishes:
    assert_eq!(complete_group(1, &mut groups), Some(0));
    assert_eq!(groups[0].pending_children, 0);
    assert_eq!(
        groups[0]
            .items
            .iter()
            .map(|u| String::from_utf16_lossy(u))
            .collect::<Vec<_>>(),
        vec![
            "root.tar/ordinary.exe",
            "root.tar/fast.tar",
            "root.tar/fast.tar/fast-hit.exe",
            "root.tar/slow.tar",
            "root.tar/slow.tar/slow-hit.exe"
        ]
    );
}

#[test]
fn group_completion_order_slow_before_fast() {
    let mut groups = vec![
        GroupNode {
            parent_id: None,
            file: ArchiveFileId::test_new(0),
            prefix: units("root.tar"),
            depth: 0,
            items: vec![units("root.tar/ordinary.exe")],
            pending_children: 2,
            listed: true,
        },
        GroupNode {
            parent_id: Some(0),
            file: ArchiveFileId::test_new(1),
            prefix: units("root.tar/slow.tar"),
            depth: 1,
            items: vec![
                units("root.tar/slow.tar"),
                units("root.tar/slow.tar/slow-hit.exe"),
            ],
            pending_children: 0,
            listed: true,
        },
        GroupNode {
            parent_id: Some(0),
            file: ArchiveFileId::test_new(2),
            prefix: units("root.tar/fast.tar"),
            depth: 1,
            items: vec![
                units("root.tar/fast.tar"),
                units("root.tar/fast.tar/fast-hit.exe"),
            ],
            pending_children: 0,
            listed: true,
        },
    ];

    // If slow finishes first:
    assert_eq!(complete_group(1, &mut groups), None);
    assert_eq!(groups[0].pending_children, 1);
    assert_eq!(
        groups[0]
            .items
            .iter()
            .map(|u| String::from_utf16_lossy(u))
            .collect::<Vec<_>>(),
        vec![
            "root.tar/ordinary.exe",
            "root.tar/slow.tar",
            "root.tar/slow.tar/slow-hit.exe"
        ]
    );

    // Then fast finishes:
    assert_eq!(complete_group(2, &mut groups), Some(0));
    assert_eq!(groups[0].pending_children, 0);
    assert_eq!(
        groups[0]
            .items
            .iter()
            .map(|u| String::from_utf16_lossy(u))
            .collect::<Vec<_>>(),
        vec![
            "root.tar/ordinary.exe",
            "root.tar/slow.tar",
            "root.tar/slow.tar/slow-hit.exe",
            "root.tar/fast.tar",
            "root.tar/fast.tar/fast-hit.exe"
        ]
    );
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux_interleaving_tests {
    use super::*;
    use crate::attachment_archive::{
        ArchiveComponent, ArchiveHardCaps, BsdtarLaunch, ProcessControl, SpawnBarrier,
        VerifiedBsdtar,
    };
    use std::path::{Path, PathBuf};
    use std::sync::atomic::Ordering;

    fn launch() -> BsdtarLaunch {
        let path = std::env::var("MAILTRON_TEST_BSDTAR_MANIFEST")
            .expect("actual read-only bsdtar manifest required for DATA wire fixture");
        let manifest: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).expect("read actual bsdtar manifest"))
                .expect("actual bsdtar manifest JSON");
        fn component(value: &serde_json::Value) -> ArchiveComponent {
            let hex = value["sha256"].as_str().unwrap();
            assert_eq!(hex.len(), 64);
            let mut sha256 = [0; 32];
            for (index, byte) in sha256.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap();
            }
            ArchiveComponent {
                path: PathBuf::from(value["path"].as_str().unwrap()),
                sha256,
            }
        }
        BsdtarLaunch {
            root: PathBuf::from(manifest["root"].as_str().unwrap()),
            executable: component(&manifest["executable"]),
            loader: (!manifest["loader"].is_null()).then(|| component(&manifest["loader"])),
            library_directory: manifest["library_directory"].as_str().map(PathBuf::from),
            libraries: manifest["libraries"]
                .as_array()
                .unwrap()
                .iter()
                .map(component)
                .collect(),
        }
    }

    fn test_caps() -> ArchiveHardCaps {
        ArchiveHardCaps {
            runs: 4,
            upload_bytes: 1_048_576,
            temp_bytes: 2_097_152,
            temp_files: 32,
            commands: 64,
            max_inflight_commands: 4,
            max_pending_commands: 16,
            stdout_bytes: 65_536,
            stderr_bytes: 65_536,
            member_units: 1024,
            command_timeout: Duration::from_secs(5),
            run_timeout: Duration::from_secs(30),
        }
    }

    fn tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for &(name, body) in entries {
            assert!(name.len() < 100);
            let mut header = [0u8; 512];
            header[..name.len()].copy_from_slice(name.as_bytes());
            header[100..108].copy_from_slice(b"0000600\0");
            header[108..116].copy_from_slice(b"0000000\0");
            header[116..124].copy_from_slice(b"0000000\0");
            header[124..136].copy_from_slice(format!("{:011o}\0", body.len()).as_bytes());
            header[136..148].copy_from_slice(b"00000000000\0");
            header[148..156].fill(b' ');
            header[156] = b'0';
            header[257..263].copy_from_slice(b"ustar\0");
            header[263..265].copy_from_slice(b"00");
            let sum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
            header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            bytes.extend_from_slice(&header);
            bytes.extend_from_slice(body);
            bytes.resize(bytes.len().div_ceil(512) * 512, 0);
        }
        bytes.resize(bytes.len() + 1024, 0);
        bytes
    }

    async fn upload_fixture(
        provider: &VerifiedBsdtar,
        bytes: &[u8],
    ) -> (ArchiveRun, ArchiveFileId) {
        let mut run = provider.open().await.unwrap();
        run.append(bytes.to_vec()).await.unwrap();
        let file = run.finish_upload().await.unwrap();
        (run, file)
    }

    fn empty(path: &Path) {
        assert!(
            std::fs::read_dir(path).unwrap().next().is_none(),
            "private archive resources remained"
        );
    }

    fn interleaving_policy() -> AttachmentPolicy {
        AttachmentPolicy {
            source_key: "interleaving-test".into(),
            version: 1,
            timeout: Duration::from_secs(10),
            archive_extensions: units("tar"),
            max_depth: 5,
            max_total_bytes: 104_857_600,
            max_total_entries: 1000,
            allow_encrypted_archives: false,
            disallowed_extensions: vec![],
            filename_regex: vec![],
            ctype_regex: vec![],
            archive_filename_regex: vec![units(r"(?:slow|fast)-hit\.exe$")],
        }
    }

    #[tokio::test]
    #[ignore = "requires pinned actual bsdtar bundle, Linux UID10001 and isolated tmp"]
    async fn actual_bsdtar_fast_before_slow_completion_order() {
        let slow_tar = tar(&[("slow-hit.exe", b"slow-payload")]);
        let fast_tar = tar(&[("fast-hit.exe", b"fast-payload")]);
        let outer_bytes = tar(&[
            ("slow.tar", &slow_tar),
            ("ordinary.exe", b"binary-data"),
            ("fast.tar", &fast_tar),
        ]);

        let root = tempfile::tempdir().unwrap();
        let provider = VerifiedBsdtar::new(launch(), root.path().into(), test_caps())
            .await
            .unwrap();
        let (mut run, file) = upload_fixture(&provider, &outer_bytes).await;
        let commands = run.commands().unwrap();

        let primitives = AttachmentPrimitiveFactory::new().await.unwrap();
        let compiled = CompiledPolicy::compile(
            interleaving_policy(),
            &primitives,
            AttachmentHardCaps::default(),
        )
        .await
        .unwrap();
        let stamp = SubmissionStamp::test_live();

        let barriers = Arc::new(ScanBarriers::default());
        let barrier_slow = Arc::new(SpawnBarrier::default());
        let barrier_fast = Arc::new(SpawnBarrier::default());
        barriers.set_extract(
            "slow.tar",
            ProcessControl {
                spawned: Some(barrier_slow.clone()),
            },
        );
        barriers.set_extract(
            "fast.tar",
            ProcessControl {
                spawned: Some(barrier_fast.clone()),
            },
        );

        let task = tokio::spawn(scan_archive_task(TopLevelScanRequest {
            part_id: 1,
            commands,
            file,
            filename: units("outer.tar"),
            primitives: primitives.clone(),
            compiled: compiled.clone(),
            caps: AttachmentHardCaps::default(),
            hard_deadline: Instant::now() + Duration::from_secs(30),
            source_deadline: Instant::now() + Duration::from_secs(10),
            stamp: Arc::downgrade(&stamp),
            barriers: barriers.clone(),
        }));

        barrier_slow.started.notified().await;
        barrier_fast.started.notified().await;
        let pid_slow = barrier_slow.pid.load(Ordering::Acquire);
        let pid_fast = barrier_fast.pid.load(Ordering::Acquire);
        assert!(pid_slow > 0 && pid_fast > 0);
        assert_ne!(pid_slow, pid_fast);
        assert!(
            Path::new("/proc")
                .join(pid_slow.to_string())
                .try_exists()
                .unwrap()
        );
        assert!(
            Path::new("/proc")
                .join(pid_fast.to_string())
                .try_exists()
                .unwrap()
        );

        // Fast completes first
        barrier_fast.release.notify_one();
        tokio::time::sleep(Duration::from_millis(50)).await;
        barrier_slow.release.notify_one();

        let outcome = task.await.unwrap();
        assert!(outcome.result.is_ok());

        let item_strings: Vec<String> = outcome
            .items
            .iter()
            .map(|it| String::from_utf16_lossy(it))
            .collect();
        assert_eq!(
            item_strings,
            vec![
                "outer.tar/ordinary.exe",
                "outer.tar/fast.tar",
                "outer.tar/fast.tar/fast-hit.exe",
                "outer.tar/slow.tar",
                "outer.tar/slow.tar/slow-hit.exe",
            ]
        );

        let mut regex_tests = 100;
        let matched = match_patterns(
            &primitives,
            &compiled.archive_filename_regex,
            &outcome.items,
            &mut regex_tests,
            Instant::now() + Duration::from_secs(5),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(matched, Some(units("outer.tar/fast.tar/fast-hit.exe")));
        let text = reply_text(
            "Message contains unacceptable attachment (",
            &matched.unwrap(),
            ")",
            1024,
        )
        .unwrap();
        assert_eq!(
            String::from_utf16_lossy(&text),
            "Message contains unacceptable attachment (outer.tar/fast.tar/fast-hit.exe)"
        );

        assert!(
            !Path::new("/proc")
                .join(pid_slow.to_string())
                .try_exists()
                .unwrap()
        );
        assert!(
            !Path::new("/proc")
                .join(pid_fast.to_string())
                .try_exists()
                .unwrap()
        );

        run.close().await.unwrap();
        provider.close().await.unwrap();
        primitives.close().await.unwrap();
        empty(root.path());
    }

    #[tokio::test]
    #[ignore = "requires pinned actual bsdtar bundle, Linux UID10001 and isolated tmp"]
    async fn actual_bsdtar_slow_before_fast_completion_order() {
        let slow_tar = tar(&[("slow-hit.exe", b"slow-payload")]);
        let fast_tar = tar(&[("fast-hit.exe", b"fast-payload")]);
        let outer_bytes = tar(&[
            ("slow.tar", &slow_tar),
            ("ordinary.exe", b"binary-data"),
            ("fast.tar", &fast_tar),
        ]);

        let root = tempfile::tempdir().unwrap();
        let provider = VerifiedBsdtar::new(launch(), root.path().into(), test_caps())
            .await
            .unwrap();
        let (mut run, file) = upload_fixture(&provider, &outer_bytes).await;
        let commands = run.commands().unwrap();

        let primitives = AttachmentPrimitiveFactory::new().await.unwrap();
        let compiled = CompiledPolicy::compile(
            interleaving_policy(),
            &primitives,
            AttachmentHardCaps::default(),
        )
        .await
        .unwrap();
        let stamp = SubmissionStamp::test_live();

        let barriers = Arc::new(ScanBarriers::default());
        let barrier_slow = Arc::new(SpawnBarrier::default());
        let barrier_fast = Arc::new(SpawnBarrier::default());
        barriers.set_extract(
            "slow.tar",
            ProcessControl {
                spawned: Some(barrier_slow.clone()),
            },
        );
        barriers.set_extract(
            "fast.tar",
            ProcessControl {
                spawned: Some(barrier_fast.clone()),
            },
        );

        let task = tokio::spawn(scan_archive_task(TopLevelScanRequest {
            part_id: 1,
            commands,
            file,
            filename: units("outer.tar"),
            primitives: primitives.clone(),
            compiled: compiled.clone(),
            caps: AttachmentHardCaps::default(),
            hard_deadline: Instant::now() + Duration::from_secs(30),
            source_deadline: Instant::now() + Duration::from_secs(10),
            stamp: Arc::downgrade(&stamp),
            barriers: barriers.clone(),
        }));

        barrier_slow.started.notified().await;
        barrier_fast.started.notified().await;
        let pid_slow = barrier_slow.pid.load(Ordering::Acquire);
        let pid_fast = barrier_fast.pid.load(Ordering::Acquire);
        assert!(pid_slow > 0 && pid_fast > 0);
        assert_ne!(pid_slow, pid_fast);

        // Slow completes first
        barrier_slow.release.notify_one();
        tokio::time::sleep(Duration::from_millis(50)).await;
        barrier_fast.release.notify_one();

        let outcome = task.await.unwrap();
        assert!(outcome.result.is_ok());

        let item_strings: Vec<String> = outcome
            .items
            .iter()
            .map(|it| String::from_utf16_lossy(it))
            .collect();
        assert_eq!(
            item_strings,
            vec![
                "outer.tar/ordinary.exe",
                "outer.tar/slow.tar",
                "outer.tar/slow.tar/slow-hit.exe",
                "outer.tar/fast.tar",
                "outer.tar/fast.tar/fast-hit.exe",
            ]
        );

        let mut regex_tests = 100;
        let matched = match_patterns(
            &primitives,
            &compiled.archive_filename_regex,
            &outcome.items,
            &mut regex_tests,
            Instant::now() + Duration::from_secs(5),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(matched, Some(units("outer.tar/slow.tar/slow-hit.exe")));
        let text = reply_text(
            "Message contains unacceptable attachment (",
            &matched.unwrap(),
            ")",
            1024,
        )
        .unwrap();
        assert_eq!(
            String::from_utf16_lossy(&text),
            "Message contains unacceptable attachment (outer.tar/slow.tar/slow-hit.exe)"
        );

        assert!(
            !Path::new("/proc")
                .join(pid_slow.to_string())
                .try_exists()
                .unwrap()
        );
        assert!(
            !Path::new("/proc")
                .join(pid_fast.to_string())
                .try_exists()
                .unwrap()
        );

        run.close().await.unwrap();
        provider.close().await.unwrap();
        primitives.close().await.unwrap();
        empty(root.path());
    }

    #[tokio::test]
    #[ignore = "requires pinned actual bsdtar bundle, Linux UID10001 and isolated tmp"]
    async fn actual_bsdtar_nested_siblings_completion_order() {
        let slow_tar = tar(&[("slow-hit.exe", b"nested-slow")]);
        let fast_tar = tar(&[("fast-hit.exe", b"nested-fast")]);
        let inner_container = tar(&[
            ("slow.tar", &slow_tar),
            ("middle.txt", b"text"),
            ("fast.tar", &fast_tar),
        ]);
        let outer_bytes = tar(&[("nested.tar", &inner_container), ("root.bin", b"binary")]);

        let root = tempfile::tempdir().unwrap();
        let provider = VerifiedBsdtar::new(launch(), root.path().into(), test_caps())
            .await
            .unwrap();
        let (mut run, file) = upload_fixture(&provider, &outer_bytes).await;
        let commands = run.commands().unwrap();

        let primitives = AttachmentPrimitiveFactory::new().await.unwrap();
        let compiled = CompiledPolicy::compile(
            interleaving_policy(),
            &primitives,
            AttachmentHardCaps::default(),
        )
        .await
        .unwrap();
        let stamp = SubmissionStamp::test_live();

        let barriers = Arc::new(ScanBarriers::default());
        let barrier_slow = Arc::new(SpawnBarrier::default());
        let barrier_fast = Arc::new(SpawnBarrier::default());
        barriers.set_extract(
            "slow.tar",
            ProcessControl {
                spawned: Some(barrier_slow.clone()),
            },
        );
        barriers.set_extract(
            "fast.tar",
            ProcessControl {
                spawned: Some(barrier_fast.clone()),
            },
        );

        let task = tokio::spawn(scan_archive_task(TopLevelScanRequest {
            part_id: 1,
            commands,
            file,
            filename: units("outer.tar"),
            primitives: primitives.clone(),
            compiled: compiled.clone(),
            caps: AttachmentHardCaps::default(),
            hard_deadline: Instant::now() + Duration::from_secs(30),
            source_deadline: Instant::now() + Duration::from_secs(10),
            stamp: Arc::downgrade(&stamp),
            barriers: barriers.clone(),
        }));

        barrier_slow.started.notified().await;
        barrier_fast.started.notified().await;

        barrier_fast.release.notify_one();
        tokio::time::sleep(Duration::from_millis(50)).await;
        barrier_slow.release.notify_one();

        let outcome = task.await.unwrap();
        assert!(outcome.result.is_ok());

        let item_strings: Vec<String> = outcome
            .items
            .iter()
            .map(|it| String::from_utf16_lossy(it))
            .collect();
        assert_eq!(
            item_strings,
            vec![
                "outer.tar/root.bin",
                "outer.tar/nested.tar",
                "outer.tar/nested.tar/middle.txt",
                "outer.tar/nested.tar/fast.tar",
                "outer.tar/nested.tar/fast.tar/fast-hit.exe",
                "outer.tar/nested.tar/slow.tar",
                "outer.tar/nested.tar/slow.tar/slow-hit.exe",
            ]
        );

        run.close().await.unwrap();
        provider.close().await.unwrap();
        primitives.close().await.unwrap();
        empty(root.path());
    }

    #[tokio::test]
    #[ignore = "requires pinned actual bsdtar bundle, Linux UID10001 and isolated tmp"]
    async fn actual_bsdtar_multiple_top_level_attachments_interleaving() {
        let first_bytes = tar(&[("first-doc.pdf", b"doc1")]);
        let second_bytes = tar(&[("second-doc.pdf", b"doc2")]);

        let root = tempfile::tempdir().unwrap();
        let provider = VerifiedBsdtar::new(launch(), root.path().into(), test_caps())
            .await
            .unwrap();
        let (mut run1, file1) = upload_fixture(&provider, &first_bytes).await;
        let (mut run2, file2) = upload_fixture(&provider, &second_bytes).await;
        let commands1 = run1.commands().unwrap();
        let commands2 = run2.commands().unwrap();

        let primitives = AttachmentPrimitiveFactory::new().await.unwrap();
        let compiled = CompiledPolicy::compile(
            interleaving_policy(),
            &primitives,
            AttachmentHardCaps::default(),
        )
        .await
        .unwrap();
        let stamp = SubmissionStamp::test_live();

        let barriers = Arc::new(ScanBarriers::default());
        let barrier1 = Arc::new(SpawnBarrier::default());
        let barrier2 = Arc::new(SpawnBarrier::default());
        barriers.set_list(
            "first.tar",
            ProcessControl {
                spawned: Some(barrier1.clone()),
            },
        );
        barriers.set_list(
            "second.tar",
            ProcessControl {
                spawned: Some(barrier2.clone()),
            },
        );

        let mut scan_tasks = tokio::task::JoinSet::new();
        scan_tasks.spawn(scan_archive_task(TopLevelScanRequest {
            part_id: 1,
            commands: commands1,
            file: file1,
            filename: units("first.tar"),
            primitives: primitives.clone(),
            compiled: compiled.clone(),
            caps: AttachmentHardCaps::default(),
            hard_deadline: Instant::now() + Duration::from_secs(30),
            source_deadline: Instant::now() + Duration::from_secs(10),
            stamp: Arc::downgrade(&stamp),
            barriers: barriers.clone(),
        }));
        scan_tasks.spawn(scan_archive_task(TopLevelScanRequest {
            part_id: 2,
            commands: commands2,
            file: file2,
            filename: units("second.tar"),
            primitives: primitives.clone(),
            compiled: compiled.clone(),
            caps: AttachmentHardCaps::default(),
            hard_deadline: Instant::now() + Duration::from_secs(30),
            source_deadline: Instant::now() + Duration::from_secs(10),
            stamp: Arc::downgrade(&stamp),
            barriers: barriers.clone(),
        }));

        barrier1.started.notified().await;
        barrier2.started.notified().await;

        // Release part 2 first, hold part 1
        barrier2.release.notify_one();
        tokio::time::sleep(Duration::from_millis(50)).await;
        barrier1.release.notify_one();

        let mut collected_items = Vec::new();
        while let Some(res) = scan_tasks.join_next().await {
            let outcome = res.unwrap();
            assert!(outcome.result.is_ok());
            for item in outcome.items {
                collected_items.push(String::from_utf16_lossy(&item));
            }
        }

        assert_eq!(
            collected_items,
            vec!["second.tar/second-doc.pdf", "first.tar/first-doc.pdf"]
        );

        run1.close().await.unwrap();
        run2.close().await.unwrap();
        provider.close().await.unwrap();
        primitives.close().await.unwrap();
        empty(root.path());
    }

    #[tokio::test]
    #[ignore = "requires pinned actual bsdtar bundle, Linux UID10001 and isolated tmp"]
    async fn actual_bsdtar_command_cancel_reaps_child_and_sibling_completes() {
        let slow_tar = tar(&[("slow.txt", b"slow")]);
        let fast_tar = tar(&[("fast.txt", b"fast")]);
        let outer_bytes = tar(&[("slow.tar", &slow_tar), ("fast.tar", &fast_tar)]);

        let root = tempfile::tempdir().unwrap();
        let provider = VerifiedBsdtar::new(launch(), root.path().into(), test_caps())
            .await
            .unwrap();
        let (mut run, file) = upload_fixture(&provider, &outer_bytes).await;
        let commands = run.commands().unwrap();

        let barrier_slow = Arc::new(SpawnBarrier::default());
        let barrier_fast = Arc::new(SpawnBarrier::default());

        let cmd1 = commands.clone();
        let f1 = file.clone();
        let b1 = barrier_slow.clone();
        let task_slow = tokio::spawn(async move {
            cmd1.test_extract_with_control(
                &f1,
                &units("slow.tar"),
                Instant::now() + Duration::from_secs(5),
                ProcessControl { spawned: Some(b1) },
            )
            .await
        });

        let cmd2 = commands.clone();
        let f2 = file.clone();
        let b2 = barrier_fast.clone();
        let task_fast = tokio::spawn(async move {
            cmd2.test_extract_with_control(
                &f2,
                &units("fast.tar"),
                Instant::now() + Duration::from_secs(5),
                ProcessControl { spawned: Some(b2) },
            )
            .await
        });

        barrier_slow.started.notified().await;
        barrier_fast.started.notified().await;
        let pid_slow = barrier_slow.pid.load(Ordering::Acquire);
        let pid_fast = barrier_fast.pid.load(Ordering::Acquire);
        assert!(pid_slow > 0 && pid_fast > 0);

        // Cancel task_slow by aborting
        task_slow.abort();
        let _ = task_slow.await;

        // Verify slow child is reaped
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !Path::new("/proc")
                .join(pid_slow.to_string())
                .try_exists()
                .unwrap()
        );

        // Release fast child - it should complete successfully
        barrier_fast.release.notify_one();
        let res_fast = task_fast.await.unwrap();
        assert!(res_fast.is_ok());

        assert!(
            !Path::new("/proc")
                .join(pid_fast.to_string())
                .try_exists()
                .unwrap()
        );

        run.close().await.unwrap();
        provider.close().await.unwrap();
        empty(root.path());
    }

    #[tokio::test]
    #[ignore = "requires pinned actual bsdtar bundle, Linux UID10001 and isolated tmp"]
    async fn actual_bsdtar_run_close_during_active_commands_terminates_cleanly() {
        let slow_tar = tar(&[("slow.txt", b"slow")]);
        let outer_bytes = tar(&[("slow.tar", &slow_tar)]);

        let root = tempfile::tempdir().unwrap();
        let provider = VerifiedBsdtar::new(launch(), root.path().into(), test_caps())
            .await
            .unwrap();
        let (mut run, file) = upload_fixture(&provider, &outer_bytes).await;
        let commands = run.commands().unwrap();

        let barrier = Arc::new(SpawnBarrier::default());
        let b = barrier.clone();
        let task = tokio::spawn(async move {
            commands
                .test_extract_with_control(
                    &file,
                    &units("slow.tar"),
                    Instant::now() + Duration::from_secs(5),
                    ProcessControl { spawned: Some(b) },
                )
                .await
        });

        barrier.started.notified().await;
        let pid = barrier.pid.load(Ordering::Acquire);
        assert!(pid > 0);
        assert!(
            Path::new("/proc")
                .join(pid.to_string())
                .try_exists()
                .unwrap()
        );

        // Close the run while command is active
        run.close().await.unwrap();

        // Process must be reaped and directory cleaned
        assert!(
            !Path::new("/proc")
                .join(pid.to_string())
                .try_exists()
                .unwrap()
        );
        provider.close().await.unwrap();
        empty(root.path());

        let res = task.await.unwrap();
        assert!(matches!(res, Err(ArchiveError::Closed)));
    }
}
