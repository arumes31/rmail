//! Injected real Tokio task panics exercise registry ownership, not OS file I/O.
use super::*;

fn injected_panicking_job(id: u64) -> Job {
    Job {
        id,
        task: tokio::spawn(async { panic!("injected spool registry worker panic") }),
    }
}

// In a failing pre-fix run, a consumed handle must not reach the Drop fallback
// and cause an unrelated second background panic. Record the actual registry
// state before removing only our already-finished injected test task.
async fn record_empty_and_contain_injected_handle(service: &SpoolService) -> bool {
    let mut jobs = service.state.jobs.lock().await;
    let empty = jobs.is_empty();
    if !empty {
        assert!(jobs.iter().all(|job| job.task.is_finished()));
        jobs.clear();
    }
    empty
}

#[tokio::test]
async fn shutdown_removes_injected_panicked_worker_before_reporting_join_error() {
    let directory = tempfile::tempdir().unwrap();
    let mut service = SpoolService::new(directory.path().to_path_buf(), 1).unwrap();
    service
        .state
        .jobs
        .lock()
        .await
        .push(injected_panicking_job(41));

    let first = service.shutdown().await;
    let empty_after_first = record_empty_and_contain_injected_handle(&service).await;
    assert!(matches!(first, Err(StreamError::Io)));
    assert!(
        empty_after_first,
        "shutdown must remove a consumed JoinHandle even when the worker panicked"
    );
    assert!(service.shutdown().await.is_ok());
}

#[tokio::test]
async fn disk_close_removes_injected_panicked_worker_before_reporting_join_error() {
    let directory = tempfile::tempdir().unwrap();
    let mut service = SpoolService::new(directory.path().to_path_buf(), 1).unwrap();
    let id = 42;
    service
        .state
        .jobs
        .lock()
        .await
        .push(injected_panicking_job(id));
    let (tx, _rx) = mpsc::channel(1);
    let mut disk = Disk {
        service: service.state.clone(),
        id,
        tx,
        closing: Arc::new(Closing::default()),
    };

    let first = disk
        .close(tokio::time::Instant::now() + Duration::from_secs(1))
        .await;
    let empty_after_first = record_empty_and_contain_injected_handle(&service).await;
    assert!(matches!(first, Err(StreamError::Io)));
    assert!(
        empty_after_first,
        "Disk::close must remove a consumed JoinHandle before propagating JoinError"
    );
    assert!(
        disk.close(tokio::time::Instant::now() + Duration::from_secs(1))
            .await
            .is_ok()
    );
    drop(disk);
    assert!(service.shutdown().await.is_ok());
}

#[tokio::test]
async fn admission_reaper_removes_injected_panicked_worker_before_reporting_join_error() {
    let directory = tempfile::tempdir().unwrap();
    let mut service = SpoolService::new(directory.path().to_path_buf(), 1).unwrap();
    let job = injected_panicking_job(43);
    tokio::time::timeout(Duration::from_secs(1), async {
        while !job.task.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the injected Tokio task must actually finish before admission");
    service.state.jobs.lock().await.push(job);

    let reference = service.reference().unwrap();
    let first = reference
        .open(tokio::time::Instant::now() + Duration::from_secs(1))
        .await;
    let empty_after_first = record_empty_and_contain_injected_handle(&service).await;
    assert!(matches!(first, Err(StreamError::Io)));
    assert!(
        empty_after_first,
        "the admission reaper must remove a consumed JoinHandle before propagating JoinError"
    );
    // Repeat cleanup without opening a real OS file: this test isolates task
    // ownership and never claims an O_TMPFILE/Delete-on-close witness.
    drop(reference);
    assert!(service.shutdown().await.is_ok());
    assert!(service.shutdown().await.is_ok());
}
