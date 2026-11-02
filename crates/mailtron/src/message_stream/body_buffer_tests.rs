//! Source indexes one logical add_line buffer, not internal storage chunks.
use super::*;

#[tokio::test]
async fn empty_logical_buffers_keep_the_operation_deadline_and_fail_closed() {
    let directory = tempfile::tempdir().unwrap();
    let mut service = SpoolService::new(directory.path().to_path_buf(), 1).unwrap();
    let mut control = MessageStream::new(
        &service,
        "empty-control",
        MessageStreamProfile::default(),
        StreamLimits::default(),
    )
    .unwrap();
    control.add_body_buffer(&[]).await.unwrap();
    assert_eq!(control.bytes_read(), 0);
    assert!(control.index().is_empty());
    control.close().await.unwrap();
    for body_output in [false, true] {
        let mut stream = MessageStream::new(
            &service,
            "empty-expired",
            MessageStreamProfile::default(),
            StreamLimits {
                operation_timeout: Duration::from_nanos(1),
                ..StreamLimits::default()
            },
        )
        .unwrap();
        let result = if body_output {
            stream.add_body_buffer(&[]).await
        } else {
            stream.add_line(&[]).await
        };
        assert_eq!(result, Err(StreamError::Timeout));
        assert_eq!(
            stream.add_line(b"later\r\n").await,
            Err(StreamError::Closed)
        );
        stream.close().await.unwrap();
    }
    assert_eq!(service.active_files(), 0);
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn logical_body_buffer_does_not_index_a_boundary_at_an_internal_chunk_edge() {
    let directory = tempfile::tempdir().unwrap();
    let mut service = SpoolService::new(directory.path().to_path_buf(), 1).unwrap();
    for spool_after in [None, Some(0)] {
        let mut stream = MessageStream::new(
            &service,
            "one-logical-body",
            MessageStreamProfile { spool_after },
            StreamLimits {
                max_line_bytes: 8,
                ..StreamLimits::default()
            },
        )
        .unwrap();
        stream.add_line(b"X:v\r\n").await.unwrap();
        stream.add_line(b"\r\n").await.unwrap();
        // Splitting this one Source buffer into add_line(8-byte) calls would
        // incorrectly interpret the second chunk as a MIME boundary.
        stream.add_body_buffer(b"xxxxxxxx--fake\r\n").await.unwrap();
        assert_eq!(stream.bytes_read(), 23);
        assert_eq!(
            stream
                .index()
                .iter()
                .map(|entry| entry.key.as_str())
                .collect::<Vec<_>>(),
            ["headers", "body"]
        );
        stream.finish().await.unwrap();
        let mut wire = Vec::new();
        stream
            .replay_to(
                &[],
                ReplayOptions {
                    dot_stuffed: Some(false),
                    ..ReplayOptions::default()
                },
                &mut wire,
            )
            .await
            .unwrap();
        assert_eq!(wire, b"X:v\r\n\r\nxxxxxxxx--fake\r\n");
        stream.close().await.unwrap();
        assert_eq!(service.active_files(), 0);
    }
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn logical_buffer_tail_crlf_is_not_a_separator_but_a_whole_crlf_buffer_is() {
    let directory = tempfile::tempdir().unwrap();
    let mut service = SpoolService::new(directory.path().to_path_buf(), 1).unwrap();
    for spool_after in [None, Some(0)] {
        let mut stream = MessageStream::new(
            &service,
            "one-logical-header",
            MessageStreamProfile { spool_after },
            StreamLimits {
                max_line_bytes: 8,
                ..StreamLimits::default()
            },
        )
        .unwrap();
        stream.add_line(b"X:v\r\n").await.unwrap();
        // The original whole buffer is not CRLF. A synthetic final two-byte
        // storage chunk must not move Source HEADERS state to BODY.
        stream.add_body_buffer(b"xxxxxxxx\r\n").await.unwrap();
        assert!(stream.index().is_empty());
        assert_eq!(stream.bytes_read(), 15);
        stream.add_body_buffer(b"\r\n").await.unwrap();
        assert_eq!(stream.index().len(), 2);
        assert_eq!(stream.index()[0].key, "headers");
        assert_eq!(stream.index()[0].end, Some(15));
        assert_eq!(stream.index()[1].key, "body");
        assert_eq!(stream.index()[1].start, Some(17));
        stream.finish().await.unwrap();
        let mut wire = Vec::new();
        stream
            .replay_to(
                &[],
                ReplayOptions {
                    dot_stuffed: Some(false),
                    ..ReplayOptions::default()
                },
                &mut wire,
            )
            .await
            .unwrap();
        assert_eq!(wire, b"X:v\r\nxxxxxxxx\r\n\r\n");
        stream.close().await.unwrap();
        assert_eq!(service.active_files(), 0);
    }
    service.shutdown().await.unwrap();
}
