//! DATA byte framing and socket quarantine do not certify SMTP acceptance.
use mailtron::smtp_data::{
    DataFramer, DataFramingError, DataFramingLimits, DataFramingPhase, DataFramingProfile,
    DataSocketError, DataSocketReader, DataSocketTimeouts, MAX_POST_DATA_BYTES,
};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::timeout;

fn profile(line_length: usize) -> DataFramingProfile {
    DataFramingProfile { line_length }
}

fn framer(line_length: usize) -> DataFramer {
    DataFramer::new(profile(line_length), DataFramingLimits::default()).unwrap()
}

#[test]
fn typed_profiles_limits_and_socket_errors_exist_without_a_listener() {
    let _: DataFramingLimits = DataFramingLimits::default();
    let _ = DataSocketTimeouts {
        idle: Duration::from_secs(5),
        total: Duration::from_secs(30),
    };
    assert_eq!(MAX_POST_DATA_BYTES, 8192);
    assert_eq!(DataFramingPhase::Receiving, framer(4).phase());
    for invalid in [0, 1, 2, 3, 65537, usize::MAX] {
        assert!(matches!(
            DataFramer::new(profile(invalid), DataFramingLimits::default()),
            Err(DataFramingError::InvalidProfile)
        ));
    }
    for invalid in [
        DataFramingLimits {
            max_wire_bytes: 0,
            ..DataFramingLimits::default()
        },
        DataFramingLimits {
            max_frames: 0,
            ..DataFramingLimits::default()
        },
        DataFramingLimits {
            work_units: 0,
            ..DataFramingLimits::default()
        },
    ] {
        assert!(matches!(
            DataFramer::new(profile(65536), invalid),
            Err(DataFramingError::InvalidLimits)
        ));
    }
    assert!(matches!(
        DataSocketError::Framing(DataFramingError::PostDataFlood),
        DataSocketError::Framing(DataFramingError::PostDataFlood)
    ));
}

#[test]
fn one_frame_per_feed_reports_exact_consumption_and_preserves_wire_bytes() {
    let mut reader = framer(32);
    let first = reader
        .feed(b"X:\0\xff\rinside\r\nbody\r\n.\r\nNOOP\r\n")
        .unwrap();
    assert_eq!(first.consumed(), 13);
    let frame = first.into_frame().unwrap();
    assert_eq!(frame.bytes(), b"X:\0\xff\rinside\r\n");
    assert!(!frame.is_dot());
    assert!(!frame.is_bare_lf());
    assert_eq!(reader.wire_bytes(), 13);
    assert_eq!(reader.emitted_bytes(), 13);
    assert_eq!(reader.frames(), 1);
    assert!(reader.pending_bytes().is_empty());
    assert_eq!(reader.phase(), DataFramingPhase::Receiving);
}

fn collect_chunks(chunks: &[&[u8]], line_length: usize) -> (Vec<Vec<u8>>, DataFramer) {
    let mut state = framer(line_length);
    let mut frames = Vec::new();
    for chunk in chunks {
        let mut offset = 0;
        while offset < chunk.len() {
            let outcome = state.feed(&chunk[offset..]).unwrap();
            let consumed = outcome.consumed();
            assert!(consumed <= chunk.len() - offset);
            let frame = outcome.into_frame();
            assert!(consumed > 0 || frame.is_some(), "feed must make progress");
            offset += consumed;
            if let Some(frame) = frame {
                frames.push(frame.bytes().to_vec());
            }
        }
        while state.phase() == DataFramingPhase::Receiving {
            let outcome = state.feed(&[]).unwrap();
            assert_eq!(outcome.consumed(), 0);
            match outcome.into_frame() {
                Some(frame) => frames.push(frame.bytes().to_vec()),
                None => break,
            }
        }
    }
    (frames, state)
}

#[test]
fn source_wrapping_is_chunk_invariant_and_accounts_for_injected_crlf_space() {
    let wire = b"abcdefghi\r\n.\r\n";
    let expected = [
        b"abcdef\r\n".to_vec(),
        b" ghi\r\n".to_vec(),
        b".\r\n".to_vec(),
    ];
    for split in 0..=wire.len() {
        let (actual, state) = collect_chunks(&[&wire[..split], &wire[split..]], 8);
        assert_eq!(actual, expected, "split={split}");
        assert_eq!(state.phase(), DataFramingPhase::AwaitingReply);
        assert_eq!(state.wire_bytes(), wire.len() as u64);
        assert_eq!(state.emitted_bytes(), 17);
        assert_eq!(state.frames(), 3);
        assert!(state.line_length_exceeded());
    }
    let bytes: Vec<&[u8]> = wire.chunks(1).collect();
    assert_eq!(collect_chunks(&bytes, 8).0, expected);
}

#[test]
fn exact_limit_waits_and_only_an_extra_byte_triggers_source_wrap() {
    let mut state = framer(8);
    assert!(state.feed(b"abcdefgh").unwrap().into_frame().is_none());
    assert_eq!(state.pending_bytes(), b"abcdefgh");
    assert!(!state.line_length_exceeded());
    let extra = state.feed(b"i").unwrap();
    assert_eq!(extra.consumed(), 1);
    assert_eq!(extra.into_frame().unwrap().bytes(), b"abcdef\r\n");
    assert_eq!(state.pending_bytes(), b" ghi");
    assert!(state.line_length_exceeded());
    let (exact, state) = collect_chunks(&[b"abcdef\r\n"], 8);
    assert_eq!(exact, [b"abcdef\r\n".to_vec()]);
    assert!(!state.line_length_exceeded());
}

#[test]
fn a_wrapped_complete_tail_drains_even_when_no_new_socket_bytes_arrive() {
    let mut state = framer(4);
    let first = state.feed(b"abc\r\n").unwrap();
    assert_eq!(first.consumed(), 5);
    assert_eq!(first.into_frame().unwrap().bytes(), b"ab\r\n");
    assert_eq!(state.pending_bytes(), b" c\r\n");
    let tail = state.feed(&[]).unwrap();
    assert_eq!(tail.consumed(), 0);
    assert_eq!(tail.into_frame().unwrap().bytes(), b" c\r\n");
    assert!(state.feed(&[]).unwrap().into_frame().is_none());
    assert_eq!(state.wire_bytes(), 5);
    assert_eq!(state.emitted_bytes(), 8);
}

#[test]
fn dot_is_exact_and_bare_lf_is_an_emitted_terminal_rejection() {
    for wire in [b".\n".as_slice(), b"x\n", b"\n"] {
        let mut state = framer(32);
        let outcome = state.feed(wire).unwrap();
        let frame = outcome.into_frame().unwrap();
        assert_eq!(frame.bytes(), wire);
        assert!(!frame.is_dot());
        assert!(frame.is_bare_lf());
        assert_eq!(state.phase(), DataFramingPhase::RejectedBareLf);
        assert!(state.pending_bytes().is_empty());
        assert!(matches!(
            state.feed(b"ignored\r\n"),
            Err(DataFramingError::InvalidState)
        ));
        assert!(matches!(
            state.reply_boundary(),
            Err(DataFramingError::InvalidState)
        ));
    }
    let (frames, state) = collect_chunks(&[b"..\r\n. \r\n.\r\n"], 32);
    assert_eq!(
        frames,
        [b"..\r\n".to_vec(), b". \r\n".to_vec(), b".\r\n".to_vec()]
    );
    assert_eq!(state.phase(), DataFramingPhase::AwaitingReply);
}

#[test]
fn post_dot_quarantine_counts_every_lf_and_discards_partial_commands() {
    let mut state = framer(8);
    let dot = state.feed(b".\r\nNOOP\r\n").unwrap();
    assert_eq!(dot.consumed(), 3);
    assert!(dot.into_frame().unwrap().is_dot());
    let pipelined = b"NOOP\r\n\nRSET\r\npartial";
    let outcome = state.feed(pipelined).unwrap();
    assert_eq!(outcome.consumed(), pipelined.len());
    assert!(outcome.into_frame().is_none());
    assert_eq!(state.wire_bytes(), 3);
    assert_eq!(state.emitted_bytes(), 3);
    assert_eq!(state.frames(), 1);
    assert!(!state.line_length_exceeded());
    let boundary = state.reply_boundary().unwrap();
    assert_eq!(boundary.buffered_bytes, pipelined.len());
    assert_eq!(boundary.refused_commands, 3);
    assert!(state.pending_bytes().is_empty());
    assert_eq!(state.phase(), DataFramingPhase::ReplyBoundary);
    assert!(matches!(
        state.feed(b"NOOP\r\n"),
        Err(DataFramingError::InvalidState)
    ));
    assert!(matches!(
        state.reply_boundary(),
        Err(DataFramingError::InvalidState)
    ));
}

#[test]
fn post_dot_8192_is_allowed_but_8193_fails_closed() {
    let mut state = framer(8);
    state.feed(b".\r\n").unwrap();
    assert!(
        state
            .feed(&vec![b'x'; 8192])
            .unwrap()
            .into_frame()
            .is_none()
    );
    assert_eq!(state.pending_bytes().len(), 8192);
    assert_eq!(state.reply_boundary().unwrap().buffered_bytes, 8192);
    let mut state = framer(8);
    state.feed(b".\r\n").unwrap();
    state.feed(&vec![b'x'; 8192]).unwrap();
    assert!(matches!(
        state.feed(b"x"),
        Err(DataFramingError::PostDataFlood)
    ));
    assert_eq!(state.phase(), DataFramingPhase::Failed);
    assert!(matches!(
        state.reply_boundary(),
        Err(DataFramingError::InvalidState)
    ));
}

#[test]
fn resource_limits_fail_closed_without_inventing_a_boundary() {
    let mut wire = DataFramer::new(
        profile(32),
        DataFramingLimits {
            max_wire_bytes: 3,
            ..DataFramingLimits::default()
        },
    )
    .unwrap();
    wire.feed(b"x\r\n").unwrap();
    assert!(matches!(wire.feed(b"x"), Err(DataFramingError::WireLimit)));
    let mut frames = DataFramer::new(
        profile(32),
        DataFramingLimits {
            max_frames: 1,
            ..DataFramingLimits::default()
        },
    )
    .unwrap();
    frames.feed(b"x\r\n").unwrap();
    assert!(matches!(
        frames.feed(b"y\r\n"),
        Err(DataFramingError::FrameLimit)
    ));
    let mut work = DataFramer::new(
        profile(32),
        DataFramingLimits {
            work_units: 1,
            ..DataFramingLimits::default()
        },
    )
    .unwrap();
    assert!(matches!(work.feed(b"xx"), Err(DataFramingError::WorkLimit)));
    for mut state in [wire, frames, work] {
        assert_eq!(state.phase(), DataFramingPhase::Failed);
        assert!(matches!(
            state.reply_boundary(),
            Err(DataFramingError::InvalidState)
        ));
    }
}

async fn socket_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (client, server) = tokio::join!(TcpStream::connect(address), listener.accept());
    (client.unwrap(), server.unwrap().0)
}

/// Delegates actual socket reads unchanged. The notification observes bytes
/// already returned by TcpStream; it neither invents readiness nor delays reads.
struct ObservedSocket {
    socket: TcpStream,
    read_bytes: usize,
    target: usize,
    observed: Option<oneshot::Sender<()>>,
}

impl AsyncRead for ObservedSocket {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buffer.filled().len();
        let result = Pin::new(&mut this.socket).poll_read(cx, buffer);
        if matches!(result, Poll::Ready(Ok(()))) {
            this.read_bytes += buffer.filled().len() - before;
            if this.read_bytes >= this.target
                && let Some(observed) = this.observed.take()
            {
                let _ = observed.send(());
            }
        }
        result
    }
}

fn observe_socket(socket: TcpStream, target: usize) -> (ObservedSocket, oneshot::Receiver<()>) {
    let (observed, receiver) = oneshot::channel();
    (
        ObservedSocket {
            socket,
            read_bytes: 0,
            target,
            observed: Some(observed),
        },
        receiver,
    )
}

async fn await_socket_read(observed: oneshot::Receiver<()>) {
    timeout(Duration::from_secs(5), observed)
        .await
        .expect("reader must continue actual TCP reads after Dot")
        .expect("reader observed all declared bytes before reply boundary");
}

fn timeouts() -> DataSocketTimeouts {
    DataSocketTimeouts {
        idle: Duration::from_secs(5),
        total: Duration::from_secs(10),
    }
}

#[tokio::test]
async fn real_socket_fragmentation_wraps_without_normalizing_bytes() {
    let (mut writer, reader) = socket_pair().await;
    let mut reader =
        DataSocketReader::start(reader, profile(8), DataFramingLimits::default(), timeouts())
            .unwrap();
    let sender = tokio::spawn(async move {
        for byte in b"abcdefghi\r\nX:\0\xff\r\n.\r\n" {
            writer.write_all(&[*byte]).await.unwrap();
            tokio::task::yield_now().await;
        }
        writer
    });
    for expected in [
        b"abcdef\r\n".as_slice(),
        b" ghi\r\n",
        b"X:\0\xff\r\n",
        b".\r\n",
    ] {
        let frame = reader.next_frame().await.unwrap();
        assert_eq!(frame.bytes(), expected);
    }
    let _writer = sender.await.unwrap();
    let boundary = reader.reply_boundary().await.unwrap();
    assert_eq!(boundary.summary().buffered_bytes, 0);
    let _same_reader: TcpStream = boundary.into_reader();
}

#[tokio::test]
async fn real_socket_late_pipeline_is_quarantined_before_reader_handoff() {
    let (mut writer, socket) = socket_pair().await;
    let pipelined = b"MAIL FROM:<wrong@example.invalid>\r\n\npartial";
    let (socket, observed) = observe_socket(socket, 3 + pipelined.len());
    let mut reader = DataSocketReader::start(
        socket,
        profile(32),
        DataFramingLimits::default(),
        timeouts(),
    )
    .unwrap();
    writer.write_all(b".\r\n").await.unwrap();
    assert!(reader.next_frame().await.unwrap().is_dot());
    // This write happens only after the caller has observed Dot. The reader task
    // must keep observing the socket while the caller performs downstream work.
    // Peer write_all alone does not establish the source oracle's completed
    // process_data-before-respond ordering. Await actual reads, without sleeps.
    writer.write_all(pipelined).await.unwrap();
    await_socket_read(observed).await;
    let boundary = reader.reply_boundary().await.unwrap();
    assert_eq!(boundary.summary().refused_commands, 2);
    assert_eq!(boundary.summary().buffered_bytes, pipelined.len());
    let mut same_reader = boundary.into_reader();
    writer.write_all(b"NOOP\r\n").await.unwrap();
    let mut new_command = [0; 6];
    timeout(
        Duration::from_secs(5),
        same_reader.read_exact(&mut new_command),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(&new_command, b"NOOP\r\n");
}

#[tokio::test]
async fn real_socket_post_dot_exact_limit_and_late_flood() {
    let (mut writer, socket) = socket_pair().await;
    let (socket, observed) = observe_socket(socket, 3 + 8192);
    let mut reader =
        DataSocketReader::start(socket, profile(8), DataFramingLimits::default(), timeouts())
            .unwrap();
    writer.write_all(b".\r\n").await.unwrap();
    reader.next_frame().await.unwrap();
    writer.write_all(&vec![b'x'; 8192]).await.unwrap();
    await_socket_read(observed).await;
    assert_eq!(
        reader
            .reply_boundary()
            .await
            .unwrap()
            .summary()
            .buffered_bytes,
        8192
    );

    let (mut writer, socket) = socket_pair().await;
    let (socket, observed) = observe_socket(socket, 3 + 8193);
    let mut reader =
        DataSocketReader::start(socket, profile(8), DataFramingLimits::default(), timeouts())
            .unwrap();
    writer.write_all(b".\r\n").await.unwrap();
    reader.next_frame().await.unwrap();
    writer.write_all(&vec![b'x'; 8193]).await.unwrap();
    await_socket_read(observed).await;
    assert!(matches!(
        reader.reply_boundary().await,
        Err(DataSocketError::Framing(DataFramingError::PostDataFlood))
    ));
}

#[tokio::test]
async fn real_socket_eof_before_dot_and_bare_lf_do_not_produce_completion() {
    let (mut writer, socket) = socket_pair().await;
    let mut reader = DataSocketReader::start(
        socket,
        profile(32),
        DataFramingLimits::default(),
        timeouts(),
    )
    .unwrap();
    writer.write_all(b"unfinished").await.unwrap();
    writer.shutdown().await.unwrap();
    assert!(matches!(
        reader.next_frame().await,
        Err(DataSocketError::Closed)
    ));

    let (mut writer, socket) = socket_pair().await;
    let mut reader = DataSocketReader::start(
        socket,
        profile(32),
        DataFramingLimits::default(),
        timeouts(),
    )
    .unwrap();
    writer.write_all(b".\n").await.unwrap();
    let original = reader.next_frame().await.unwrap();
    assert_eq!(original.bytes(), b".\n");
    assert!(original.is_bare_lf());
    assert!(!original.is_dot());
    assert!(matches!(
        reader.next_frame().await,
        Err(DataSocketError::BareLf)
    ));
    assert!(matches!(
        reader.reply_boundary().await,
        Err(DataSocketError::BareLf)
    ));
}

#[tokio::test]
async fn real_socket_idle_total_deadline_and_cancel_are_terminal() {
    for timeouts in [
        DataSocketTimeouts {
            idle: Duration::from_nanos(1),
            total: Duration::from_secs(5),
        },
        DataSocketTimeouts {
            idle: Duration::from_secs(5),
            total: Duration::from_nanos(1),
        },
    ] {
        let (_writer, socket) = socket_pair().await;
        let mut reader =
            DataSocketReader::start(socket, profile(32), DataFramingLimits::default(), timeouts)
                .unwrap();
        assert!(matches!(
            reader.next_frame().await,
            Err(DataSocketError::Timeout)
        ));
        assert!(matches!(
            reader.reply_boundary().await,
            Err(DataSocketError::Timeout)
        ));
    }
    let (mut writer, socket) = socket_pair().await;
    let mut reader = DataSocketReader::start(
        socket,
        profile(32),
        DataFramingLimits::default(),
        timeouts(),
    )
    .unwrap();
    reader.cancel();
    assert!(matches!(
        reader.next_frame().await,
        Err(DataSocketError::Aborted)
    ));
    let mut byte = [0];
    assert_eq!(
        timeout(Duration::from_secs(5), writer.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn socket_deadlines_validate_zero_and_unrepresentable_instants() {
    for invalid in [
        DataSocketTimeouts {
            idle: Duration::ZERO,
            total: Duration::from_secs(5),
        },
        DataSocketTimeouts {
            idle: Duration::from_secs(5),
            total: Duration::ZERO,
        },
        DataSocketTimeouts {
            idle: Duration::MAX,
            total: Duration::from_secs(5),
        },
        DataSocketTimeouts {
            idle: Duration::from_secs(5),
            total: Duration::MAX,
        },
    ] {
        let (_writer, socket) = socket_pair().await;
        assert!(matches!(
            DataSocketReader::start(socket, profile(32), DataFramingLimits::default(), invalid),
            Err(DataSocketError::Framing(DataFramingError::InvalidLimits))
        ));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn finish_request_cannot_turn_an_observed_eof_into_a_boundary() {
    // A real async pipe makes EOF synchronously observable without relying on
    // TCP reactor ordering. Finish and EOF are both ready at the next task poll.
    let (mut peer, endpoint) = tokio::io::duplex(64);
    let mut reader = DataSocketReader::start(
        endpoint,
        profile(32),
        DataFramingLimits::default(),
        timeouts(),
    )
    .unwrap();
    peer.write_all(b".\r\n").await.unwrap();
    assert!(reader.next_frame().await.unwrap().is_dot());
    drop(peer);
    assert!(matches!(
        reader.reply_boundary().await,
        Err(DataSocketError::Closed)
    ));
}
