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
