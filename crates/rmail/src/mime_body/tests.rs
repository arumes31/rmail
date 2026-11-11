//! Actual concrete factory; synthetic retained events isolate the resource
//! accounting contract. This is no socket/OS-I/O/attachment-completion witness.
use super::*;
use crate::{
    data_headers::{DataCollectionProfile, DataCollectorLimits},
    header_decode::HeaderPlacement,
    smtp_input::BufferEncoding,
};

async fn root_headers(
    headers: &HeaderDecodeFactory,
    content_type: &str,
) -> DecodedDataHeaderCollector {
    let mut root = DecodedDataHeaderCollector::new(
        headers,
        DataCollectionProfile {
            transaction_encoding: BufferEncoding::Utf8,
            source_max_header_lines: Some(1000),
            max_message_bytes: None,
            max_mime_parts: 1000,
        },
        DataCollectorLimits::default(),
        HeaderDecodeLimits::default(),
    )
    .await
    .unwrap();
    root.add_header("Content-Type", content_type, HeaderPlacement::Append)
        .await
        .unwrap();
    root
}

#[tokio::test]
async fn retained_event_traversal_is_admitted_by_the_same_lifetime_work_budget() {
    let headers = Arc::new(HeaderDecodeFactory::new().await.unwrap());
    let factory = BodyFactory::new(
        headers.clone(),
        BodyProfile::default(),
        BodyLimits::default(),
    )
    .unwrap();
    let mut tree = BodyTree::new(&factory, BodyOptions::default()).unwrap();
    tree.budget.deadline = Some(tokio::time::Instant::now() + Duration::from_secs(30));
    tree.budget.work = 256;
    assert!(
        tree.reserve(0).is_ok(),
        "the empty-event control must fit this budget"
    );
    tree.events
        .extend((0..128).map(|_| BodyEvent::AttachmentEnd { part: 0 }));
    tree.budget.work = 256;

    // The old reserve cost of one part (32) admits this call, while the actual
    // stored() walk visits 128 retained events without charging any of them.
    let result = tree.reserve(0);
    let cleanup = tree.close().await;
    let shutdown = headers.close().await;

    assert!(matches!(result, Err(BodyError::Resource)));
    assert!(cleanup.is_ok() && shutdown.is_ok());
}

#[tokio::test]
async fn paused_attachment_end_is_a_control_operation_and_resume_delivers_the_prefix() {
    let headers = Arc::new(HeaderDecodeFactory::new().await.unwrap());
    let factory = BodyFactory::new(
        headers.clone(),
        BodyProfile::default(),
        BodyLimits::default(),
    )
    .unwrap();
    let mut root = root_headers(&headers, "application/octet-stream").await;
    let mut tree = BodyTree::new(
        &factory,
        BodyOptions {
            attachment_events: true,
            start_attachments_paused: true,
            ..BodyOptions::default()
        },
    )
    .unwrap();
    tree.parse_more(b"payload\n", &root).await.unwrap();
    assert!(tree.is_paused());
    assert!(matches!(
        tree.drain_events().as_slice(),
        [BodyEvent::AttachmentStart {
            state: BodyState::Start,
            ..
        }]
    ));

    // Actual Body.parse_end flushes into the paused AttachmentStream's FIFO
    // and defers its End event. It is not another incoming network frame.
    let ended = tree.parse_end(&[], &root).await;
    let deferred = tree.drain_events();
    let encoding = tree.part(0).unwrap().body_encoding.map(<[u16]>::to_vec);
    let resumed = tree.resume_attachment(0);
    let events = tree.drain_events();
    let cleanup = tree.close().await;
    let root_cleanup = root.close().await;
    let shutdown = headers.close().await;

    assert!(ended.is_ok());
    assert!(deferred.is_empty());
    assert_eq!(encoding, Some("UTF-8".encode_utf16().collect()));
    assert!(resumed.is_ok());
    assert!(
        matches!(events.as_slice(), [BodyEvent::AttachmentData {data,..}, BodyEvent::AttachmentEnd {..}] if data == b"payload\n")
    );
    assert!(cleanup.is_ok() && root_cleanup.is_ok() && shutdown.is_ok());
}

#[tokio::test]
async fn child_raw_header_parser_cannot_commit_beyond_the_remaining_body_work() {
    let headers = Arc::new(HeaderDecodeFactory::new().await.unwrap());
    let factory = BodyFactory::new(
        headers.clone(),
        BodyProfile::default(),
        BodyLimits::default(),
    )
    .unwrap();
    let mut root = root_headers(&headers, "multipart/mixed; boundary=outer").await;
    let mut tree = BodyTree::new(&factory, BodyOptions::default()).unwrap();
    tree.parse_more(b"--outer\n", &root).await.unwrap();
    let mut line = b"X-Long: ".to_vec();
    line.extend(std::iter::repeat_n(b'a', 20_000));
    line.push(b'\n');
    tree.parse_more(&line, &root).await.unwrap();
    tree.budget.work = 5000;

    let result = tree.parse_more(b"\n", &root).await;
    let revision = tree.parts[1]
        .headers
        .as_ref()
        .map(HeaderDecodeSession::revision);
    let cleanup = tree.close().await;
    let root_cleanup = root.close().await;
    let shutdown = headers.close().await;

    assert!(result.is_err());
    assert_eq!(
        revision,
        Some(0),
        "the raw parser must receive the same remaining work cap BEFORE its commit"
    );
    assert!(cleanup.is_ok() && root_cleanup.is_ok() && shutdown.is_ok());
}

#[tokio::test]
async fn owner_configuration_handoff_keeps_one_work_ledger_and_absolute_residency() {
    let headers = Arc::new(HeaderDecodeFactory::new().await.unwrap());
    let limits = BodyLimits::default();
    let factory = BodyFactory::new(headers.clone(), BodyProfile::default(), limits).unwrap();
    let rejected = BodyTree::new_with_owner_config(
        &factory,
        BodyOptions::default(),
        0,
        limits.max_buffer_bytes - std::mem::size_of::<Part>() + 1,
    );
    assert!(matches!(rejected, Err(BodyError::Resource)));
    let mut tree = BodyTree::new_with_owner_config(
        &factory,
        BodyOptions::default(),
        limits.work_units - 128,
        0,
    )
    .unwrap();
    assert_eq!(
        tree.budget.work, 128,
        "preconfiguration must not receive another fresh work budget"
    );
    let work_rejected = tree.admit_owner_config(129, 0);
    assert!(matches!(work_rejected, Err(BodyError::Resource)));
    tree.close().await.unwrap();

    let mut resident = BodyTree::new(&factory, BodyOptions::default()).unwrap();
    resident.admit_owner_config(0, 1024).unwrap();
    resident.admit_owner_config(0, 1024).unwrap();
    assert_eq!(
        resident.owner_config_bytes, 1024,
        "residency is absolute, not additive"
    );
    resident.admit_owner_config(0, 0).unwrap();
    assert_eq!(resident.owner_config_bytes, 0);
    let cleanup = resident.close().await;
    let shutdown = headers.close().await;
    assert!(cleanup.is_ok() && shutdown.is_ok());
}

#[tokio::test]
async fn codec_admission_charges_the_concrete_facade_encode_and_decode_formulas() {
    let headers = Arc::new(HeaderDecodeFactory::new().await.unwrap());
    let factory = BodyFactory::new(
        headers.clone(),
        BodyProfile::default(),
        BodyLimits::default(),
    )
    .unwrap();
    let mut tree = BodyTree::new(&factory, BodyOptions::default()).unwrap();
    tree.budget.deadline = Some(tokio::time::Instant::now() + Duration::from_secs(30));
    tree.budget.work = 592;
    tree.codec_admission(4, 5, true).unwrap();
    assert_eq!(tree.budget.work, 0);
    tree.budget.work = 400;
    tree.codec_admission(4, 5, false).unwrap();
    assert_eq!(tree.budget.work, 0);
    tree.budget.work = 320;
    tree.codec_admission(4, 0, false).unwrap();
    assert_eq!(tree.budget.work, 0);
    let cleanup = tree.close().await;
    let shutdown = headers.close().await;
    assert!(cleanup.is_ok() && shutdown.is_ok());
}
