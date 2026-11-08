//! Actual pinned bsdtar only; no substitute executable or fabricated verdict.
use super::*;
use serde_json::Value;
use std::{os::unix::fs::PermissionsExt, sync::atomic::Ordering};

// The isolated runner supplies its independently frozen package/file manifest.
// Shape: {root,executable:{path,sha256},loader:{path,sha256}|null,
// library_directory:string|null,libraries:[{path,sha256}]}.
fn launch() -> BsdtarLaunch {
    let path = std::env::var("MAILTRON_TEST_BSDTAR_MANIFEST")
        .expect("actual read-only bsdtar manifest required");
    let value: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    fn component(value: &Value) -> ArchiveComponent {
        let hex = value["sha256"].as_str().unwrap();
        assert_eq!(hex.len(), 64);
        let mut sha256 = [0u8; 32];
        for (index, byte) in sha256.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap();
        }
        ArchiveComponent {
            path: PathBuf::from(value["path"].as_str().unwrap()),
            sha256,
        }
    }
    BsdtarLaunch {
        root: PathBuf::from(value["root"].as_str().unwrap()),
        executable: component(&value["executable"]),
        loader: (!value["loader"].is_null()).then(|| component(&value["loader"])),
        library_directory: value["library_directory"].as_str().map(PathBuf::from),
        libraries: value["libraries"]
            .as_array()
            .unwrap()
            .iter()
            .map(component)
            .collect(),
    }
}
fn caps() -> ArchiveHardCaps {
    ArchiveHardCaps {
        runs: 2,
        upload_bytes: 4_194_304,
        temp_bytes: 8_388_608,
        temp_files: 32,
        commands: 64,
        max_inflight_commands: 4,
        max_pending_commands: 16,
        stdout_bytes: 65_536,
        stderr_bytes: 4096,
        member_units: 1024,
        command_timeout: Duration::from_secs(3),
        run_timeout: Duration::from_secs(15),
    }
}

// Minimal independently authored USTAR fixture; actual provider never parses it.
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

async fn upload(provider: &VerifiedBsdtar, bytes: &[u8]) -> (ArchiveRun, ArchiveFileId) {
    let mut run = provider.open().await.unwrap();
    for chunk in bytes.chunks(CHUNK) {
        run.append(chunk.to_vec()).await.unwrap();
    }
    let file = run.finish_upload().await.unwrap();
    (run, file)
}
fn success(observed: &RawArchiveObservation) {
    assert_eq!(observed.stop, ArchiveStop::Exited);
    assert_eq!(observed.exit_code, Some(0));
    assert_eq!(observed.signal, None);
}
fn empty(path: &Path) {
    assert!(
        std::fs::read_dir(path).unwrap().next().is_none(),
        "private archive resources remained"
    );
}

#[tokio::test]
#[ignore = "requires actual pinned read-only bsdtar 3.6.2 bundle, Linux UID10001 and isolated tmp"]
async fn actual_bsdtar_list_extract_nested_and_capability_contract() {
    let root = tempfile::tempdir().unwrap();
    let mut wrong = launch();
    wrong.executable.sha256[0] ^= 1;
    assert!(matches!(
        VerifiedBsdtar::new(wrong, root.path().into(), caps()).await,
        Err(ArchiveError::PinMismatch)
    ));
    empty(root.path());
    let provider = VerifiedBsdtar::new(launch(), root.path().into(), caps())
        .await
        .unwrap();
    let nested = tar(&[("inside.exe", b"actual nested payload")]);
    let input = tar(&[("first.txt", b"hello"), ("nested.tar", &nested)]);
    let (mut run, file) = upload(&provider, &input).await;
    let list = run
        .list(&file, Instant::now() + Duration::from_secs(3))
        .await
        .unwrap();
    success(&list);
    assert_eq!(&*list.stdout, b"first.txt\nnested.tar\n");
    assert_eq!(list.output_bytes, list.stdout.len() as u64);
    let nested_file = run
        .extract(
            &file,
            &"nested.tar".encode_utf16().collect::<Vec<_>>(),
            Instant::now() + Duration::from_secs(3),
        )
        .await
        .unwrap();
    success(&nested_file.observation);
    assert_eq!(nested_file.observation.output_bytes, nested.len() as u64);
    assert!(
        nested_file.observation.stdout.is_empty(),
        "extract accumulated a second payload in memory"
    );
    let nested_list = run
        .list(&nested_file.file, Instant::now() + Duration::from_secs(3))
        .await
        .unwrap();
    success(&nested_list);
    assert_eq!(&*nested_list.stdout, b"inside.exe\n");
    assert!(matches!(
        run.extract(&file, &[0], Instant::now() + Duration::from_secs(1))
            .await,
        Err(ArchiveError::InvalidInput)
    ));
    let mut foreign = provider.open().await.unwrap();
    assert!(matches!(
        foreign
            .list(&file, Instant::now() + Duration::from_secs(1))
            .await,
        Err(ArchiveError::InvalidInput)
    ));
    foreign.close().await.unwrap();
    for directory in std::fs::read_dir(root.path()).unwrap() {
        let directory = directory.unwrap();
        assert_eq!(
            directory.metadata().unwrap().permissions().mode() & 0o777,
            0o700
        );
        for file in std::fs::read_dir(directory.path()).unwrap() {
            assert_eq!(
                file.unwrap().metadata().unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
    run.close().await.unwrap();
    provider.close().await.unwrap();
    empty(root.path());
}

#[tokio::test]
#[ignore = "requires actual pinned read-only bsdtar bundle and isolated tmp"]
async fn actual_bsdtar_raw_error_and_target_limits_contract() {
    let root = tempfile::tempdir().unwrap();
    let provider = VerifiedBsdtar::new(launch(), root.path().into(), caps())
        .await
        .unwrap();
    let (mut invalid, file) = upload(&provider, b"not a tar archive\n").await;
    let observed = invalid
        .list(&file, Instant::now() + Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(observed.stop, ArchiveStop::Exited);
    assert_ne!(observed.exit_code, Some(0));
    assert!(!observed.stderr.is_empty());
    invalid.close().await.unwrap();
    provider.close().await.unwrap();
    empty(root.path());
    let limits = ArchiveHardCaps {
        stdout_bytes: 8,
        ..caps()
    };
    let provider = VerifiedBsdtar::new(launch(), root.path().into(), limits)
        .await
        .unwrap();
    let bytes = tar(&[("a-long-actual-filename.txt", b"payload")]);
    let (mut run, file) = upload(&provider, &bytes).await;
    let observed = run
        .list(&file, Instant::now() + Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(observed.stop, ArchiveStop::TargetCap(ArchiveCap::Stdout));
    assert_eq!(&*observed.stdout, b"a-long-a");
    assert_eq!(observed.output_bytes, 8);
    run.close().await.unwrap();
    run.close().await.unwrap();
    assert!(matches!(
        run.list(&file, Instant::now() + Duration::from_secs(1))
            .await,
        Err(ArchiveError::Closed)
    ));
    provider.close().await.unwrap();
    empty(root.path());
    let limits = ArchiveHardCaps {
        upload_bytes: 2048,
        temp_bytes: 2051,
        ..caps()
    };
    let provider = VerifiedBsdtar::new(launch(), root.path().into(), limits)
        .await
        .unwrap();
    let bytes = tar(&[("body", b"0123456789")]);
    assert_eq!(bytes.len(), 2048);
    let (mut run, file) = upload(&provider, &bytes).await;
    let extracted = run
        .extract(
            &file,
            &"body".encode_utf16().collect::<Vec<_>>(),
            Instant::now() + Duration::from_secs(3),
        )
        .await
        .unwrap();
    assert_eq!(
        extracted.observation.stop,
        ArchiveStop::TargetCap(ArchiveCap::TempBytes)
    );
    assert_eq!(extracted.observation.output_bytes, 3);
    run.close().await.unwrap();
    run.close().await.unwrap();
    provider.close().await.unwrap();
    empty(root.path());
}

async fn spawned<F: std::future::Future>(
    future: &mut std::pin::Pin<Box<F>>,
    barrier: &SpawnBarrier,
) {
    tokio::select! {
        biased;
        _=future.as_mut()=>panic!("actual helper operation ended before its spawn barrier"),
        ()=barrier.started.notified()=>{},
    }
    let pid = barrier.pid.load(Ordering::Acquire);
    assert!(pid > 0);
    assert!(
        Path::new("/proc")
            .join(pid.to_string())
            .try_exists()
            .unwrap(),
        "actual helper PID absent at explicit spawn barrier"
    );
}
fn reaped(barrier: &SpawnBarrier) {
    let pid = barrier.pid.load(Ordering::Acquire);
    assert!(
        !Path::new("/proc")
            .join(pid.to_string())
            .try_exists()
            .unwrap(),
        "actual helper PID was not reaped"
    );
}

#[tokio::test]
#[ignore = "requires actual pinned read-only bsdtar bundle; explicit actual-spawn gate, not a fake child"]
async fn actual_bsdtar_cancel_deadline_reap_and_slot_contract() {
    let root = tempfile::tempdir().unwrap();
    let limits = ArchiveHardCaps { runs: 1, ..caps() };
    let provider = VerifiedBsdtar::new(launch(), root.path().into(), limits)
        .await
        .unwrap();
    let bytes = tar(&[("actual", b"bytes")]);
    let (mut run, file) = upload(&provider, &bytes).await;
    let barrier = Arc::new(SpawnBarrier::default());
    barrier.hold_cleanup.store(true, Ordering::Release);
    let mut pending = Box::pin(run.request(|reply| {
        Request::List(
            file.index,
            Instant::now() + Duration::from_secs(3),
            ProcessControl {
                spawned: Some(barrier.clone()),
            },
            reply,
        )
    }));
    spawned(&mut pending, &barrier).await;
    assert_eq!(provider.inner.slots.available_permits(), 0);
    assert!(matches!(provider.open().await, Err(ArchiveError::Busy)));
    drop(pending);
    let mut closing = Box::pin(run.close());
    tokio::select! {
        biased;
        _=closing.as_mut()=>panic!("run close completed before actual private directory cleanup"),
        ()=barrier.cleanup_started.notified()=>{},
    }
    drop(closing);
    reaped(&barrier);
    assert_eq!(
        provider.inner.slots.available_permits(),
        0,
        "cancelled close released a retained cleanup slot"
    );
    assert!(std::fs::read_dir(root.path()).unwrap().next().is_some());
    assert!(run.done.borrow().is_none());
    assert!(matches!(
        run.list(&file, Instant::now() + Duration::from_secs(1))
            .await,
        Err(ArchiveError::Closed)
    ));
    barrier.cleanup_release.notify_one();
    run.close().await.unwrap();
    run.close().await.unwrap();
    empty(root.path());
    assert_eq!(provider.inner.slots.available_permits(), 1);
    provider.close().await.unwrap();
    let deadline_limits = ArchiveHardCaps {
        command_timeout: Duration::from_millis(500),
        ..limits
    };
    let provider = VerifiedBsdtar::new(launch(), root.path().into(), deadline_limits)
        .await
        .unwrap();
    let (mut run, file) = upload(&provider, &bytes).await;
    let barrier = Arc::new(SpawnBarrier::default());
    let mut pending = Box::pin(run.request(|reply| {
        Request::List(
            file.index,
            Instant::now() + Duration::from_secs(3),
            ProcessControl {
                spawned: Some(barrier.clone()),
            },
            reply,
        )
    }));
    spawned(&mut pending, &barrier).await;
    // Deliberately withhold reading a real child's pipes. Its actual process
    // deadline must still kill/wait; no scheduler delay is the arrival proof.
    let observed = timeout_at(Instant::now() + Duration::from_secs(5), pending)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        observed.stop,
        ArchiveStop::Deadline(ArchiveDeadline::TargetCommand)
    );
    run.close().await.unwrap();
    run.close().await.unwrap();
    provider.close().await.unwrap();
    reaped(&barrier);
    empty(root.path());
    assert_eq!(provider.inner.slots.available_permits(), 1);
}

#[tokio::test]
#[ignore = "requires pinned actual bsdtar bundle, isolated UID10001 and private tmp"]
async fn actual_bsdtar_startup_cancel_and_private_creation_contract() {
    let root = tempfile::tempdir().unwrap();
    let provider = VerifiedBsdtar::new(
        launch(),
        root.path().into(),
        ArchiveHardCaps { runs: 1, ..caps() },
    )
    .await
    .unwrap();
    let barrier = provider.test_hold_startup().unwrap();
    let mut run = provider.begin_open().unwrap();
    assert_eq!(run.append(vec![1]).await, Err(ArchiveError::InvalidInput));
    let mut starting = Box::pin(run.started());
    tokio::select! {
        biased;
        _=starting.as_mut()=>panic!("startup completed before real private-directory barrier"),
        ()=barrier.entered.notified()=>{},
    }
    let directory = std::fs::read_dir(root.path())
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(
        directory.metadata().unwrap().permissions().mode() & 0o777,
        0o700
    );
    drop(starting);
    let mut closing = Box::pin(run.close());
    tokio::select! {
        biased;
        _=closing.as_mut()=>panic!("cancelled startup close certified resources before cleanup"),
        ()=barrier.cleanup_started.notified()=>{},
    }
    drop(closing);
    assert!(run.done.borrow().is_none());
    assert_eq!(provider.inner.slots.available_permits(), 0);
    assert!(std::fs::read_dir(root.path()).unwrap().next().is_some());
    barrier.cleanup_release.notify_one();
    run.close().await.unwrap();
    run.close().await.unwrap();
    empty(root.path());
    assert_eq!(provider.inner.slots.available_permits(), 1);

    // Real filesystem denial of the first tempfile: the startup error must
    // arrive only after the directory is actually removed, not before cleanup.
    let barrier = provider.test_hold_startup().unwrap();
    let mut failed = provider.begin_open().unwrap();
    let mut starting = Box::pin(failed.started());
    tokio::select! {
        biased;
        _=starting.as_mut()=>panic!("startup bypassed first-tempfile barrier"),
        ()=barrier.entered.notified()=>{},
    }
    let directory = std::fs::read_dir(root.path())
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
    barrier.release.notify_one();
    assert_eq!(starting.await, Err(ArchiveError::Io));
    empty(root.path());
    failed.close().await.unwrap();
    failed.close().await.unwrap();
    assert_eq!(provider.inner.slots.available_permits(), 1);
    provider.close().await.unwrap();
}
