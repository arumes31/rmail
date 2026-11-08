//! Bounded policy text, actual negative writes and actor-bound completions.
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const WAIT: Duration = Duration::from_secs(10);

fn prepared(reply: RefusalReply, text: &str) -> PreparedPolicyRefusal {
    PreparedPolicyRefusal::new(reply, &text.encode_utf16().collect::<Vec<_>>(), 4096).unwrap()
}

#[test]
fn policy_reply_formats_source_lf_lines_and_ecmascript_blank_filter() {
    let reply = prepared(
        RefusalReply::Denied,
        "first\n\n\t\u{a0}\u{feff}\n second \n\u{2028}\u{2029}\nlast",
    );
    assert_eq!(&*reply.bytes, b"550-first\r\n550- second \r\n550 last\r\n");
    assert_eq!(
        &*prepared(RefusalReply::SoftFailure, "retry").bytes,
        b"450 retry\r\n"
    );
    assert_eq!(
        &*prepared(RefusalReply::TemporaryFailure, "error").bytes,
        b"451 error\r\n"
    );
    assert_eq!(
        &*prepared(RefusalReply::Denied, "a\u{2028}b").bytes,
        "550 a\u{2028}b\r\n".as_bytes()
    );
}

#[test]
fn policy_reply_utf16_replacement_and_byte_caps_include_wire_framing() {
    let text = [0xd83d, 0xde00, 0xd800, u16::from(b'x'), 0xdc00];
    let reply = PreparedPolicyRefusal::new(RefusalReply::Denied, &text, 17).unwrap();
    assert_eq!(&*reply.bytes, "550 😀�x�\r\n".as_bytes());
    assert!(matches!(
        PreparedPolicyRefusal::new(RefusalReply::Denied, &text, 16),
        Err(DataResponseError::ReplyLimit)
    ));
    assert!(matches!(
        PreparedPolicyRefusal::new(RefusalReply::Denied, &[u16::from(b'x')], 6),
        Err(DataResponseError::ReplyLimit)
    ));
    assert_eq!(
        PreparedPolicyRefusal::new(RefusalReply::Denied, &[u16::from(b'x')], 7)
            .unwrap()
            .bytes
            .len(),
        7
    );
    assert!(matches!(
        PreparedPolicyRefusal::new(RefusalReply::Denied, &[u16::from(b'x')], 0),
        Err(DataResponseError::InvalidLimits)
    ));
    assert!(matches!(
        PreparedPolicyRefusal::new(RefusalReply::Denied, &[u16::from(b'x')], 1_048_577),
        Err(DataResponseError::InvalidLimits)
    ));
}

#[test]
fn policy_reply_rejects_cr_protocol_controls_and_absent_negative_line() {
    for text in [
        "x\r\n250 forged",
        "\r",
        "x\u{0}y",
        "x\u{1b}y",
        "x\u{7f}y",
        "x\u{85}y",
        "",
        " \n\t\u{a0}\u{feff}\n",
    ] {
        assert!(matches!(
            PreparedPolicyRefusal::new(
                RefusalReply::Denied,
                &text.encode_utf16().collect::<Vec<_>>(),
                4096
            ),
            Err(DataResponseError::InvalidState)
        ));
    }
    let excess_work = vec![u16::from(b' '); 4097];
    assert!(matches!(
        PreparedPolicyRefusal::new(RefusalReply::Denied, &excess_work, 4096),
        Err(DataResponseError::ReplyLimit)
    ));
}

#[tokio::test]
async fn dynamic_550_and_450_use_actual_socket_and_final_ack() {
    for (reply, text, expected) in [
        (
            RefusalReply::Denied,
            "Attachment invoice.exe denied\narchive blocked",
            b"550-Attachment invoice.exe denied\r\n550 archive blocked\r\n".as_slice(),
        ),
        (
            RefusalReply::SoftFailure,
            "Archive inspection timed out",
            b"450 Archive inspection timed out\r\n".as_slice(),
        ),
    ] {
        let (mut peer, socket) = tokio::io::duplex(4096);
        let mut actor = ConnectionIoActor::new(socket);
        let identity = actor.transport_identity();
        peer.write_all(b".\r\n").await.unwrap();
        let mut guard = actor
            .begin_declared_data(
                DataFramingProfile { line_length: 64 },
                DataFramingLimits::default(),
                DataSocketTimeouts {
                    idle: WAIT,
                    total: WAIT,
                },
                DataResponseLimits::default(),
            )
            .unwrap();
        assert!(guard.next_frame().await.unwrap().is_dot());
        let completion =
            tokio::time::timeout(WAIT, guard.write_policy_refusal(prepared(reply, text)))
                .await
                .unwrap()
                .unwrap();
        assert!(identity.is_live() && actor.command_transport_available());
        let mut actual = vec![0; expected.len()];
        peer.read_exact(&mut actual).await.unwrap();
        assert_eq!(&actual, expected);
        assert_eq!(
            actor
                .complete_final_refusal(completion)
                .unwrap()
                .refused_commands,
            0
        );
    }
}

#[tokio::test]
async fn dynamic_reply_and_deferred_503_share_prewrite_reply_budget() {
    let text = prepared(RefusalReply::Denied, "denied");
    let refused = b"503 Bad sequence of commands - pipelined after end of DATA\r\n";
    let response_limits = DataResponseLimits {
        reply_bytes: text.bytes.len() + refused.len() - 1,
        ..DataResponseLimits::default()
    };
    let (mut peer, socket) = tokio::io::duplex(4096);
    let mut actor = ConnectionIoActor::new(socket);
    let identity = actor.transport_identity();
    peer.write_all(b".\r\nNOOP\r\n").await.unwrap();
    let mut guard = actor
        .begin_declared_data(
            DataFramingProfile { line_length: 64 },
            DataFramingLimits::default(),
            DataSocketTimeouts {
                idle: WAIT,
                total: WAIT,
            },
            response_limits,
        )
        .unwrap();
    assert!(guard.next_frame().await.unwrap().is_dot());
    assert!(matches!(
        guard.write_policy_refusal(text).await,
        Err(DataResponseError::ReplyLimit)
    ));
    assert!(!identity.is_live() && !actor.command_transport_available());
    let mut output = Vec::new();
    tokio::time::timeout(WAIT, peer.read_to_end(&mut output))
        .await
        .unwrap()
        .unwrap();
    assert!(
        output.is_empty(),
        "budget failure wrote a partial negative reply"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn cancelled_dynamic_refusal_closes_actual_session_owner_and_actor() {
    use crate::{
        data_headers::{DataCollectionProfile, DataCollectorLimits, DataPhase, LineDisposition},
        header_decode::{HeaderDecodeFactory, HeaderDecodeLimits},
        smtp_input::BufferEncoding,
        submission::SenderInputSettings,
    };
    use mailtron_config::{SmtpAddressProfile, SmtpInputProfile};
    let factory = HeaderDecodeFactory::new().await.unwrap();
    let mut input = SenderMessageInput::from_mail_command(
        &factory,
        "FROM:<a@example.invalid>",
        true,
        SenderInputSettings {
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
        },
    )
    .await
    .unwrap();
    let (mut peer, socket) = tokio::io::duplex(1);
    let mut actor = ConnectionIoActor::new(socket);
    let identity = actor.transport_identity();
    let guard = actor
        .begin_declared_data(
            DataFramingProfile { line_length: 64 },
            DataFramingLimits::default(),
            DataSocketTimeouts {
                idle: WAIT,
                total: WAIT,
            },
            DataResponseLimits::default(),
        )
        .unwrap();
    let mut session = guard.bind_input(&mut input).unwrap();
    let (sent, line) = tokio::join!(peer.write_all(b".\r\n"), session.next_line(0));
    sent.unwrap();
    assert_eq!(line.unwrap().disposition(), LineDisposition::EndSeen);
    let mut pending = Box::pin(
        session.write_policy_refusal(prepared(RefusalReply::Denied, "Attachment blocked")),
    );
    tokio::time::timeout(WAIT, async {
        tokio::select! {
            _ = pending.as_mut() => panic!("partial policy reply unexpectedly completed"),
            byte = peer.read_u8() => assert_eq!(byte.unwrap(), b'5'),
        }
    })
    .await
    .unwrap();
    drop(pending);
    assert!(!identity.is_live() && !actor.command_transport_available());
    assert_eq!(input.headers().phase(), DataPhase::Incomplete);
    input.close().await.unwrap();
    factory.close().await.unwrap();
}
