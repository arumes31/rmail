//! Normal-sized short-line mail with unchanged default resource limits.
//! Chunk boundaries follow the copied haraka-message-stream2.0.8 ChunkEmitter:
//! a final full64KiB buffer is retained until another input byte or end().
//! These are actual Rust RAM/file tests, not SMTP or durable-queue acceptance.
use mailtron::message_stream::{
    ChunkEmitter, MessageStream, MessageStreamProfile, ReplayOptions, SpoolService, StreamError,
    StreamLimits, TransformLimits,
};
use sha2::{Digest, Sha256};

const SIZE: usize = 1024 * 1024;
const CHUNK: usize = 65_536;
const EXPECTED_SHA256: &str = "3c5ced4eae7609d7a4109d1e7920408c177432b02adf1dda9cf16302d7c35006";

fn short_line_mail() -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut wire = Vec::with_capacity(SIZE);
    // Empty original header section; the remaining body uses base64-shaped
    // ASCII lines of76 characters plus CRLF (only the final line is shorter).
    wire.extend_from_slice(b"\r\n");
    let mut offset = 0;
    while wire.len() < SIZE {
        let count = 76.min(SIZE - wire.len() - 2);
        for i in 0..count {
            wire.push(ALPHABET[(offset + i) % ALPHABET.len()]);
        }
        offset += count;
        wire.extend_from_slice(b"\r\n");
    }
    assert_eq!(wire.len(), SIZE);
    assert_eq!(sha256(&wire), EXPECTED_SHA256);
    wire
}

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn default_chunk_emitter_accepts_one_mib_of_short_lines_with_exact_source_boundaries() {
    let wire = short_line_mail();
    let mut emitter = ChunkEmitter::new(0, TransformLimits::default()).unwrap();
    let mut chunks = Vec::new();
    for (i, line) in wire.split_inclusive(|byte| *byte == b'\n').enumerate() {
        assert!(line.ends_with(b"\r\n") && line.len() <= 78);
        chunks.extend(
            emitter
                .feed(line)
                .unwrap_or_else(|error| panic!("default short-line feed{i}: {error}")),
        );
    }
    assert_eq!(chunks.len(), SIZE / CHUNK - 1);
    assert!(chunks.iter().all(|chunk| chunk.len() == CHUNK));
    let last = emitter.finish().unwrap();
    assert_eq!(last.len(), 1);
    assert_eq!(last[0].len(), CHUNK);
    chunks.extend(last);
    let output = chunks.concat();
    assert_eq!(output, wire);
    assert_eq!(sha256(&output), EXPECTED_SHA256);
    assert!(emitter.finish().unwrap().is_empty());
}

async fn assert_stream(profile: MessageStreamProfile, expected_spooling: bool) {
    let wire = short_line_mail();
    let directory = tempfile::tempdir().unwrap();
    let mut service = SpoolService::new(directory.path().to_path_buf(), 1).unwrap();
    let mut stream = MessageStream::new(
        &service,
        "one-mib-short-lines",
        profile,
        StreamLimits::default(),
    )
    .unwrap();
    let actual: Result<_, StreamError> = async {
        for line in wire.split_inclusive(|byte| *byte == b'\n') {
            stream.add_line(line).await?;
        }
        stream.finish().await?;
        let metadata = (
            stream.bytes_read(),
            stream.is_finished(),
            stream.spooling(),
            service.active_files(),
        );
        let mut output = Vec::new();
        let summary = stream
            .replay_to(
                &[],
                ReplayOptions {
                    dot_stuffed: Some(false),
                    ..ReplayOptions::default()
                },
                &mut output,
            )
            .await?;
        Ok((metadata, summary, output))
    }
    .await;
    // Reap even when the normal-mail contract fails, before reporting RED.
    let closed = stream.close().await;
    let remaining_files = service.active_files();
    let shutdown = service.shutdown().await;
    assert!(closed.is_ok(), "stream close: {closed:?}");
    assert_eq!(remaining_files, 0, "close must reap the actual file worker");
    assert!(shutdown.is_ok(), "service shutdown: {shutdown:?}");
    assert_eq!(service.active_files(), 0);
    assert!(
        std::fs::read_dir(directory.path())
            .unwrap()
            .next()
            .is_none()
    );
    let (metadata, summary, output) = actual.unwrap_or_else(|error| {
        panic!("one-MiB normal mail under default limits, disk={expected_spooling}: {error}")
    });
    assert_eq!(
        metadata,
        (
            SIZE as u64,
            true,
            expected_spooling,
            usize::from(expected_spooling)
        )
    );
    assert_eq!(summary.bytes_written, SIZE as u64);
    assert_eq!(output, wire);
    assert_eq!(sha256(&output), EXPECTED_SHA256);
}

#[tokio::test]
async fn default_ram_stream_accepts_and_replays_one_mib_of_short_lines() {
    assert_stream(MessageStreamProfile::default(), false).await;
}

#[tokio::test]
async fn spool_after_zero_accepts_and_replays_one_mib_then_closes_actual_file() {
    assert_stream(
        MessageStreamProfile {
            spool_after: Some(0),
        },
        true,
    )
    .await;
}
