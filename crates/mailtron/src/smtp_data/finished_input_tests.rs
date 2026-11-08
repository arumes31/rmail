//! The private view requires actual stream frames, finish and live owned I/O.
#![cfg(target_os = "linux")]
use super::*;
use crate::{
    data_headers::{DataCollectionProfile, DataCollectorLimits, LineDisposition},
    header_decode::{HeaderDecodeFactory, HeaderDecodeLimits},
    message_stream::{MessageStreamProfile, SpoolService, StreamLimits},
    smtp_input::BufferEncoding,
    submission::{SenderInputSettings, SenderStreamSettings},
};
use mailtron_config::{SmtpAddressProfile, SmtpInputProfile};
use tokio::io::{AsyncWriteExt, DuplexStream};

const WAIT: Duration = Duration::from_secs(10);

async fn input(factory: &HeaderDecodeFactory, spool: Option<&SpoolService>) -> SenderMessageInput {
    let settings = SenderInputSettings {
        mail: SmtpInputProfile {
            rfc1869_strict: true,
            address_profile: SmtpAddressProfile::Strict,
            max_message_bytes: 0,
            max_command_bytes: 65_536,
        },
        data: DataCollectionProfile {
            transaction_encoding: BufferEncoding::Utf8,
            source_max_header_lines: Some(1000),
            max_message_bytes: None,
            max_mime_parts: 1000,
        },
        collection: DataCollectorLimits::default(),
        decoding: HeaderDecodeLimits::default(),
    };
    if let Some(service) = spool {
        SenderMessageInput::from_mail_command_with_stream(
            factory,
            "FROM:<a@example.invalid>",
            true,
            settings,
            SenderStreamSettings {
                service,
                uuid: "finished-data-input",
                profile: MessageStreamProfile {
                    spool_after: Some(0),
                },
                limits: StreamLimits::default(),
            },
        )
        .await
        .unwrap()
    } else {
        SenderMessageInput::from_mail_command(factory, "FROM:<a@example.invalid>", true, settings)
            .await
            .unwrap()
    }
}

async fn start<'a>(
    actor: &'a mut ConnectionIoActor<DuplexStream>,
    input: &'a mut SenderMessageInput,
) -> DataResponseSession<'a, DuplexStream> {
    actor
        .prepare_data_entry(
            input,
            DataFramingProfile { line_length: 64 },
            DataFramingLimits::default(),
            DataSocketTimeouts {
                idle: WAIT,
                total: WAIT,
            },
            DataResponseLimits::default(),
            Instant::now() + WAIT,
        )
        .unwrap()
        .write_354_and_start()
        .await
        .unwrap()
}

#[tokio::test]
async fn only_actual_stream_dot_then_session_finish_mints_readonly_input_view() {
    let factory = HeaderDecodeFactory::new().await.unwrap();
    let directory = tempfile::tempdir().unwrap();
    let mut spool = SpoolService::new(directory.path().to_path_buf(), 2).unwrap();
    let mut input = input(&factory, Some(&spool)).await;
    let (mut peer, socket) = tokio::io::duplex(4096);
    let mut actor = ConnectionIoActor::new(socket);
    let mut session = start(&mut actor, &mut input).await;
    assert!(session.finished_input().is_err());
    peer.write_all(b"From: a@example.invalid\r\n\r\nbody\r\n.\r\n")
        .await
        .unwrap();
    loop {
        let line = session.next_stream_line().await.unwrap();
        if line.disposition() == LineDisposition::EndSeen {
            break;
        }
        assert!(session.finished_input().is_err());
    }
    assert!(
        session.finished_input().is_err(),
        "Dot alone manufactured stream finish"
    );
    session.finish_stream().await.unwrap();
    {
        let view = session.finished_input().unwrap();
        assert!(std::ptr::eq(view.input(), session.input()));
        assert_eq!(view.input().headers().phase(), DataPhase::RawFinished);
        assert!(view.input().stream_metadata().unwrap().is_finished());
        assert_eq!(
            view.input().stream_metadata().unwrap().uuid(),
            "finished-data-input"
        );
    }
    let completion = session
        .write_final_refusal(RefusalReply::TemporaryFailure)
        .await
        .unwrap();
    actor.complete_final_refusal(completion).unwrap();
    input.close().await.unwrap();
    spool.shutdown().await.unwrap();
    factory.close().await.unwrap();
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn reference_and_manual_input_finishes_cannot_mint_stream_view() {
    let factory = HeaderDecodeFactory::new().await.unwrap();
    let directory = tempfile::tempdir().unwrap();
    let mut spool = SpoolService::new(directory.path().to_path_buf(), 2).unwrap();
    for path in ["reference", "manual-dot", "manual-finish"] {
        let mut input = input(&factory, (path != "reference").then_some(&spool)).await;
        let (mut peer, socket) = tokio::io::duplex(4096);
        let mut actor = ConnectionIoActor::new(socket);
        let mut session = start(&mut actor, &mut input).await;
        match path {
            "reference" => {
                peer.write_all(b".\r\n").await.unwrap();
                assert_eq!(
                    session.next_line(0).await.unwrap().disposition(),
                    LineDisposition::EndSeen
                );
                session.finish_reference_headers().await.unwrap();
            }
            "manual-dot" => {
                // Real owner calls, but no Dot was delivered by this session's
                // actual network/framer observation path.
                assert_eq!(
                    session.input.observe_stream_line(b".\r\n").await.unwrap(),
                    LineDisposition::EndSeen
                );
                session.finish_stream().await.unwrap();
                assert!(session.input().stream_metadata().unwrap().is_finished());
            }
            "manual-finish" => {
                peer.write_all(b".\r\n").await.unwrap();
                assert_eq!(
                    session.next_stream_line().await.unwrap().disposition(),
                    LineDisposition::EndSeen
                );
                session.input.finish_stream().await.unwrap();
                assert!(session.input().stream_metadata().unwrap().is_finished());
            }
            _ => unreachable!(),
        }
        assert_eq!(session.input().headers().phase(), DataPhase::RawFinished);
        assert!(
            session.finished_input().is_err(),
            "non-session finish path minted proof: {path}"
        );
        drop(session);
        input.close().await.unwrap();
    }
    spool.shutdown().await.unwrap();
    factory.close().await.unwrap();
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn completed_stream_cannot_mint_after_actual_post_dot_reader_failure() {
    let factory = HeaderDecodeFactory::new().await.unwrap();
    let directory = tempfile::tempdir().unwrap();
    let mut spool = SpoolService::new(directory.path().to_path_buf(), 2).unwrap();
    let mut input = input(&factory, Some(&spool)).await;
    let (mut peer, socket) = tokio::io::duplex(4096);
    let mut actor = ConnectionIoActor::new(socket);
    let mut session = start(&mut actor, &mut input).await;
    peer.write_all(b".\r\n").await.unwrap();
    assert_eq!(
        session.next_stream_line().await.unwrap().disposition(),
        LineDisposition::EndSeen
    );
    session.finish_stream().await.unwrap();
    assert!(session.finished_input().is_ok());
    peer.shutdown().await.unwrap();
    tokio::time::timeout(WAIT, async {
        while session
            .io
            .as_ref()
            .unwrap()
            .reader
            .as_ref()
            .unwrap()
            .awaiting_reply_is_live()
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(session.finished_input().is_err());
    drop(session);
    input.close().await.unwrap();
    spool.shutdown().await.unwrap();
    factory.close().await.unwrap();
}
