//! Native profile tests, executed by the existing serialized Linux runner.
//! Expected values describe whole source conversions, not upload segmentation.
use super::*;
use crate::header_decode::HeaderDecodeFactory;
use std::{future::poll_fn, task::Poll};

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(180)
}
fn units(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

#[tokio::test]
async fn actual_charset_branches_and_empty_outputs_are_retained() {
    let factory = HeaderDecodeFactory::new()
        .await
        .expect("actual native worker");
    let mut codecs = factory.body_codecs(BodyCodecLimits::default()).unwrap();
    let result = codecs
        .decode_charset(&[0xE9], &units("latin1"), deadline(), 1)
        .await
        .unwrap();
    assert_eq!(result.units, [0xE9]);
    assert_eq!(result.branch, CharsetBranch::Lite);
    let result = codecs
        .encode_charset(&[0xE9], &units("latin1"), deadline(), 1)
        .await
        .unwrap();
    assert_eq!(result.bytes, [0xE9]);
    assert_eq!(result.branch, CharsetBranch::Lite);
    let result = codecs
        .decode_charset(&[0xFF], &units("no-such-body-charset"), deadline(), 1)
        .await
        .unwrap();
    assert_eq!(result.units, [0xFFFD]);
    assert_eq!(result.branch, CharsetBranch::Utf8Fallback);
    let result = codecs
        .encode_charset(&[0xD800], &units("no-such-body-charset"), deadline(), 3)
        .await
        .unwrap();
    assert_eq!(result.bytes, [0xEF, 0xBF, 0xBD]);
    assert_eq!(result.branch, CharsetBranch::Utf8Fallback);
    assert!(
        codecs
            .decode_charset(&[], &units("utf8"), deadline(), 0)
            .await
            .unwrap()
            .units
            .is_empty()
    );
    assert!(
        codecs
            .encode_charset(&[], &units("utf8"), deadline(), 0)
            .await
            .unwrap()
            .bytes
            .is_empty()
    );
    assert!(
        codecs
            .decode_base64(&[], deadline(), 0)
            .await
            .unwrap()
            .is_empty()
    );
    // Node consumes UTF16 code units itself; no Rust lenient-base64 surrogate.
    assert_eq!(
        codecs
            .decode_base64(&units("AA=="), deadline(), 1)
            .await
            .unwrap(),
        [0]
    );
    factory.close().await.expect("worker reaped");
}

#[tokio::test]
async fn actual_stateful_native_conversion_occurs_once_across_upload_boundaries() {
    let factory = HeaderDecodeFactory::new()
        .await
        .expect("actual native worker");
    let mut codecs = factory.body_codecs(BodyCodecLimits::default()).unwrap();
    let charset = units("ISO-2022-JP");
    // Upload offset8192 splits a two-byte JIS character after the leading ESC.
    let mut encoded = Vec::with_capacity(10_006);
    encoded.extend_from_slice(b"\x1b$B");
    for _ in 0..5000 {
        encoded.extend_from_slice(&[0x24, 0x22]);
    }
    encoded.extend_from_slice(b"\x1b(B");
    let decoded = codecs
        .decode_charset(&encoded, &charset, deadline(), 5000)
        .await
        .unwrap();
    assert_eq!(decoded.branch, CharsetBranch::Native);
    assert_eq!(decoded.units.len(), 5000);
    assert!(decoded.units.iter().all(|&u| u == 0x3042));

    let input = vec![0x3042; 9000];
    let encoded = codecs
        .encode_charset(&input, &charset, deadline(), 18_006)
        .await
        .unwrap();
    assert_eq!(encoded.branch, CharsetBranch::Native);
    assert_eq!(encoded.bytes.len(), 18_006);
    assert_eq!(&encoded.bytes[..3], b"\x1b$B");
    assert_eq!(&encoded.bytes[18_003..], b"\x1b(B");
    let (pairs, remainder) = encoded.bytes[3..18_003].as_chunks::<2>();
    assert!(remainder.is_empty());
    assert!(pairs.iter().all(|pair| *pair == [0x24, 0x22]));
    factory.close().await.expect("worker reaped");
}

#[tokio::test]
async fn full_sixty_four_mib_decode_uses_actual_whole_codec_without_header_caps() {
    let factory = HeaderDecodeFactory::new()
        .await
        .expect("actual native worker");
    let mut codecs = factory.body_codecs(BodyCodecLimits::default()).unwrap();
    let charset = units("utf8");
    let input = vec![b'A'; BODY_MAX];
    let started = std::time::Instant::now();
    eprintln!("body-codec64 decode begin");
    let result = codecs
        .decode_charset(&input, &charset, deadline(), BODY_MAX)
        .await;
    eprintln!(
        "body-codec64 decode end elapsed_ms={} ok={}",
        started.elapsed().as_millis(),
        result.is_ok()
    );
    let output = result.unwrap();
    assert_eq!(output.branch, CharsetBranch::Lite);
    assert_eq!(output.units.len(), BODY_MAX);
    assert!(output.units.iter().all(|&u| u == u16::from(b'A')));
    factory.close().await.expect("worker reaped");
}

#[tokio::test]
async fn full_sixty_four_mib_encode_uses_actual_whole_codec_without_header_caps() {
    let factory = HeaderDecodeFactory::new()
        .await
        .expect("actual native worker");
    let mut codecs = factory.body_codecs(BodyCodecLimits::default()).unwrap();
    let charset = units("utf8");
    let input = vec![u16::from(b'A'); BODY_MAX];
    let started = std::time::Instant::now();
    eprintln!("body-codec64 encode begin");
    let result = codecs
        .encode_charset(&input, &charset, deadline(), BODY_MAX)
        .await;
    eprintln!(
        "body-codec64 encode end elapsed_ms={} ok={}",
        started.elapsed().as_millis(),
        result.is_ok()
    );
    let output = result.unwrap();
    assert_eq!(output.branch, CharsetBranch::Lite);
    assert_eq!(output.bytes.len(), BODY_MAX);
    assert!(output.bytes.iter().all(|&b| b == b'A'));
    factory.close().await.expect("worker reaped");
}

#[tokio::test]
async fn full_sixty_four_mib_base64_uses_actual_whole_codec_without_header_caps() {
    let factory = HeaderDecodeFactory::new()
        .await
        .expect("actual native worker");
    let mut codecs = factory.body_codecs(BodyCodecLimits::default()).unwrap();
    let mut input = vec![0u16; BODY_MAX];
    let (quartets, remainder) = input.as_chunks_mut::<4>();
    assert!(remainder.is_empty());
    for quartet in quartets {
        quartet.copy_from_slice(&[81, 85, 70, 66]);
    }
    let started = std::time::Instant::now();
    eprintln!("body-codec64 base64 begin");
    let result = codecs.decode_base64(&input, deadline(), BODY_MAX).await;
    eprintln!(
        "body-codec64 base64 end elapsed_ms={} ok={}",
        started.elapsed().as_millis(),
        result.is_ok()
    );
    let output = result.unwrap();
    assert_eq!(output.len(), BODY_MAX / 4 * 3);
    assert!(output.iter().all(|&b| b == b'A'));
    factory.close().await.expect("worker reaped");
}

#[tokio::test]
async fn body_limits_poison_only_the_actual_facade_before_worker_use() {
    let factory = HeaderDecodeFactory::new()
        .await
        .expect("actual native worker");
    let invalid = BodyCodecLimits {
        max_input_units: BODY_MAX + 1,
        ..BodyCodecLimits::default()
    };
    assert!(matches!(
        factory.body_codecs(invalid),
        Err(HeaderDecodeError::InvalidLimits)
    ));
    let mut codecs = factory.body_codecs(BodyCodecLimits::default()).unwrap();
    assert!(matches!(
        codecs
            .decode_charset(b"AB", &units("utf8"), deadline(), 1)
            .await,
        Err(HeaderDecodeError::LimitExceeded)
    ));
    assert!(matches!(
        codecs.decode_base64(&[], deadline(), 0).await,
        Err(HeaderDecodeError::InvalidState)
    ));
    let mut fresh = factory.body_codecs(BodyCodecLimits::default()).unwrap();
    assert_eq!(
        fresh
            .decode_base64(&units("QQ=="), deadline(), 1)
            .await
            .unwrap(),
        b"A"
    );
    factory.close().await.expect("worker reaped");
}

#[tokio::test]
async fn absolute_deadline_includes_the_actual_worker_mutex_wait() {
    let factory = HeaderDecodeFactory::new()
        .await
        .expect("actual native worker");
    let held = factory.codec.lease(Duration::from_secs(1)).await.unwrap();
    let mut codecs = factory.body_codecs(BodyCodecLimits::default()).unwrap();
    let result = codecs
        .decode_base64(
            &units("QQ=="),
            Instant::now() + Duration::from_millis(20),
            1,
        )
        .await;
    assert!(matches!(result, Err(HeaderDecodeError::CodecTimeout)));
    drop(held);
    assert!(matches!(
        codecs.decode_base64(&[], deadline(), 0).await,
        Err(HeaderDecodeError::InvalidState)
    ));
    factory.close().await.expect("worker reaped");
}

#[tokio::test]
async fn cancelling_a_facade_wait_does_not_kill_another_lease() {
    let factory = HeaderDecodeFactory::new()
        .await
        .expect("actual native worker");
    let held = factory.codec.lease(Duration::from_secs(1)).await.unwrap();
    let mut codecs = factory.body_codecs(BodyCodecLimits::default()).unwrap();
    let input = units("QQ==");
    let mut conversion = Box::pin(codecs.decode_base64(&input, deadline(), 1));
    poll_fn(|cx| match conversion.as_mut().poll(cx) {
        Poll::Pending => Poll::Ready(()),
        Poll::Ready(_) => panic!("held real worker lease must keep conversion pending"),
    })
    .await;
    drop(conversion);
    drop(held);
    assert!(matches!(
        codecs.decode_base64(&[], deadline(), 0).await,
        Err(HeaderDecodeError::InvalidState)
    ));
    let mut fresh = factory.body_codecs(BodyCodecLimits::default()).unwrap();
    assert_eq!(
        fresh.decode_base64(&input, deadline(), 1).await.unwrap(),
        b"A"
    );
    factory.close().await.expect("worker reaped");
}

async fn begin_real_batch(lease: &mut super::super::codec::CodecLease<'_>, epoch: &str) {
    lease.begin_body().unwrap();
    let (id, response): (_, Wire) = lease
        .body_exchange(
            &Operation::BodyBegin {
                direction: Direction::Decode,
                input_length: 1,
                output_cap: 1,
                charset: &units("utf8"),
            },
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert!(matches!(response.validate(id, epoch), Ok(Kind::Upload(0))));
}

#[tokio::test]
async fn dropping_an_actual_uploaded_batch_kills_it_and_rejects_reuse() {
    let factory = HeaderDecodeFactory::new()
        .await
        .expect("actual native worker");
    let mut lease = factory.codec.lease(Duration::from_secs(1)).await.unwrap();
    begin_real_batch(&mut lease, factory.codec.epoch()).await;
    let (id, response): (_, Wire) = lease
        .body_exchange(
            &Operation::PushBytes {
                offset: 0,
                bytes: b"A",
            },
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert!(matches!(
        response.validate(id, factory.codec.epoch()),
        Ok(Kind::Upload(1))
    ));
    drop(lease);
    assert!(matches!(
        factory.codec.lease(Duration::from_secs(1)).await,
        Err(HeaderDecodeError::CodecUnavailable)
    ));
    factory.close().await.expect("killed worker reaped");
}

#[tokio::test]
async fn actual_worker_rejects_wrong_upload_offset_without_a_fake_backend() {
    let factory = HeaderDecodeFactory::new()
        .await
        .expect("actual native worker");
    let mut lease = factory.codec.lease(Duration::from_secs(1)).await.unwrap();
    begin_real_batch(&mut lease, factory.codec.epoch()).await;
    let (id, response): (_, Wire) = lease
        .body_exchange(
            &Operation::PushBytes {
                offset: 1,
                bytes: b"A",
            },
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert!(matches!(
        response.validate(id, factory.codec.epoch()),
        Err(HeaderDecodeError::CodecProtocol)
    ));
    drop(lease);
    factory.close().await.expect("failed worker reaped");
}

#[test]
fn body_descriptors_reject_nulls_unknown_fields_and_oversized_chunks() {
    for json in [
        r#"{"v":1,"id":1,"epoch":"e","ok":true,"status":"upload","offset":null}"#,
        r#"{"v":1,"id":1,"epoch":"e","ok":true,"status":"upload","offset":0,"extra":1}"#,
    ] {
        assert!(serde_json::from_str::<Wire>(json).is_err());
    }
    let mut json = String::from(
        r#"{"v":1,"id":1,"epoch":"e","ok":true,"status":"chunk","offset":0,"units":["#,
    );
    for i in 0..=CHUNK {
        if i != 0 {
            json.push(',');
        }
        json.push('0');
    }
    json.push_str("]}");
    assert!(serde_json::from_str::<Wire>(&json).is_err());
    let response: Wire = serde_json::from_str(
        r#"{"v":1,"id":1,"epoch":"e","ok":true,"status":"released","offset":0}"#,
    )
    .unwrap();
    assert!(matches!(
        response.validate(1, "e"),
        Err(HeaderDecodeError::CodecProtocol)
    ));
}
