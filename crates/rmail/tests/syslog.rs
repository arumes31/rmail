//! Syslog formatting and transport tests. No external syslog daemon is used.

use std::time::{Duration, UNIX_EPOCH};

use rmail::syslog::{
    SyslogEmitter, SyslogError, SyslogFormat, SyslogSettings, SyslogTarget, format_rfc3164,
    format_rfc5424,
};
use tokio::io::AsyncReadExt;

fn settings(format: SyslogFormat) -> SyslogSettings {
    SyslogSettings {
        format,
        hostname: "mail.example.test".into(),
        app_name: "rmail".into(),
        facility: 16,        // local0
        default_severity: 6, // info
    }
}

#[test]
fn rfc5424_format_is_exact() {
    let message = format_rfc5424(
        &settings(SyslogFormat::Rfc5424),
        6,
        UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        "hello",
    );
    assert_eq!(
        message,
        format!(
            "<134>1 2023-11-14T22:13:20.000Z mail.example.test rmail {} - - hello",
            std::process::id()
        )
    );
}

#[test]
fn rfc3164_format_is_exact() {
    let message = format_rfc3164(
        &settings(SyslogFormat::Rfc3164),
        6,
        UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        "hello",
    );
    assert_eq!(
        message,
        format!(
            "<134>Nov 14 22:13:20 mail.example.test rmail[{}]: hello",
            std::process::id()
        )
    );
}

#[test]
fn messages_are_sanitized_and_bounded() {
    let message = format_rfc5424(
        &settings(SyslogFormat::Rfc5424),
        6,
        UNIX_EPOCH,
        "a\r\nb\u{7}c",
    );
    assert!(message.ends_with("a  b c"), "{message}");
    assert!(!message.contains('\r') && !message.contains('\n'));

    let long = "x".repeat(5000);
    let message = format_rfc5424(&settings(SyslogFormat::Rfc5424), 6, UNIX_EPOCH, &long);
    let body = message.rsplit_once(' ').unwrap().1;
    assert!(body.len() <= 1024, "{}", body.len());
}

#[test]
fn target_parser_accepts_udp_tcp_and_rejects_ambiguous_forms() {
    let udp = SyslogTarget::parse("udp://127.0.0.1:514").unwrap();
    assert_eq!(udp.host, "127.0.0.1");
    assert_eq!(udp.port, 514);
    let tcp = SyslogTarget::parse("tcp://[::1]:6514").unwrap();
    assert_eq!(tcp.host, "::1");
    for raw in [
        "",
        "ftp://127.0.0.1:514",
        "udp://127.0.0.1",
        "udp://user@127.0.0.1:514",
        "udp://127.0.0.1:0",
        "udp://127.0.0.1:514/path",
        "udp://:514",
    ] {
        assert_eq!(
            SyslogTarget::parse(raw),
            Err(SyslogError::InvalidTarget),
            "{raw}"
        );
    }
}

#[test]
fn settings_validation_rejects_bad_names_and_numbers() {
    let mut bad = settings(SyslogFormat::Rfc5424);
    assert!(bad.validate().is_ok());
    bad.app_name = "bad app".into();
    assert_eq!(bad.validate(), Err(SyslogError::InvalidSettings));
    let mut bad = settings(SyslogFormat::Rfc5424);
    bad.facility = 24;
    assert_eq!(bad.validate(), Err(SyslogError::InvalidSettings));
    let mut bad = settings(SyslogFormat::Rfc5424);
    bad.default_severity = 8;
    assert_eq!(bad.validate(), Err(SyslogError::InvalidSettings));
    let mut bad = settings(SyslogFormat::Rfc5424);
    bad.hostname = "bad host".into();
    assert_eq!(bad.validate(), Err(SyslogError::InvalidSettings));
}

#[tokio::test]
async fn udp_emitter_sends_one_bounded_datagram() {
    let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = receiver.local_addr().unwrap();
    let target = SyslogTarget::parse(&format!("udp://{address}")).unwrap();
    let emitter = SyslogEmitter::new(
        target,
        settings(SyslogFormat::Rfc5424),
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    emitter.send("udp hello").await.unwrap();

    let mut buffer = [0u8; 2048];
    let (read, _) = tokio::time::timeout(Duration::from_secs(2), receiver.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let message = String::from_utf8_lossy(&buffer[..read]);
    assert!(message.starts_with("<134>1 "), "{message}");
    assert!(message.ends_with(" udp hello"), "{message}");
}

#[tokio::test]
async fn tcp_emitter_sends_one_newline_frame() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buffer = vec![0u8; 2048];
        let read = stream.read(&mut buffer).await.unwrap();
        String::from_utf8_lossy(&buffer[..read]).into_owned()
    });
    let target = SyslogTarget::parse(&format!("tcp://{address}")).unwrap();
    let emitter = SyslogEmitter::new(
        target,
        settings(SyslogFormat::Rfc3164),
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    emitter.send("tcp hello").await.unwrap();

    let frame = server.await.unwrap();
    assert!(frame.starts_with("<134>"), "{frame}");
    assert!(frame.ends_with(" tcp hello\n"), "{frame}");
    assert_eq!(frame.matches('\n').count(), 1);
}
