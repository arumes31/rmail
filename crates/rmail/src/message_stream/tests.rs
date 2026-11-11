//! Private index resource contracts, not socket or filesystem fidelity tests.
use super::*;

#[tokio::test]
async fn existing_index_key_comparison_requires_remaining_work_budget() {
    let directory = tempfile::tempdir().unwrap();
    let mut service = SpoolService::new(directory.path().to_path_buf(), 1).unwrap();
    let mut stream = MessageStream::new(
        &service,
        "private-index-work",
        MessageStreamProfile { spool_after: None },
        StreamLimits::default(),
    )
    .unwrap();
    stream.body = true;
    stream.index.push(StreamIndexEntry {
        key: "aaaaaa".to_owned(),
        start: Some(0),
        end: None,
    });
    stream.bytes = b"--aaaaaa\r\n".len() as u64;
    stream.work = 10;

    // Six units can admit the candidate. Comparing an existing six-byte key
    // and its bookkeeping must not be free once only four units remain.
    let result = stream.record_index(b"--aaaaaa\r\n");
    let retained_entries = stream.index.len();
    let cleanup = stream.close().await;
    let shutdown = service.shutdown().await;

    assert!(matches!(result, Err(StreamError::Resource)));
    assert_eq!(retained_entries, 1);
    assert!(cleanup.is_ok() && shutdown.is_ok());
    assert_eq!(service.active_files(), 0);
}

#[tokio::test]
async fn new_index_key_and_metadata_must_fit_the_memory_budget() {
    let directory = tempfile::tempdir().unwrap();
    let mut service = SpoolService::new(directory.path().to_path_buf(), 1).unwrap();
    let mut stream = MessageStream::new(
        &service,
        "private-index-memory",
        MessageStreamProfile { spool_after: None },
        StreamLimits {
            memory_bytes: 5,
            ..StreamLimits::default()
        },
    )
    .unwrap();
    stream.body = true;
    stream.bytes = b"--aaaaaa\r\n".len() as u64;

    // The six-byte key alone exceeds five bytes, before entry metadata.
    // No future implementation-specific index-byte accounting field is used.
    let result = stream.record_index(b"--aaaaaa\r\n");
    let retained_entries = stream.index.len();
    let cleanup = stream.close().await;
    let shutdown = service.shutdown().await;

    assert!(matches!(result, Err(StreamError::Resource)));
    assert_eq!(retained_entries, 0);
    assert!(cleanup.is_ok() && shutdown.is_ok());
    assert_eq!(service.active_files(), 0);
}
