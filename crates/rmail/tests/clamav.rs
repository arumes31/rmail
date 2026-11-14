//! Local TCP integration tests for the bounded ClamAV INSTREAM client.
//! Every server is a `tokio::net::TcpListener` on 127.0.0.1; no external
//! network or real ClamAV daemon is used.

use rmail::clamav::{
    ClamAvClient, ClamAvConfig, ConfigError, ScanError, ScanResult, UnavailableReason,
};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const SERVER_DEADLINE: Duration = Duration::from_secs(5);
const JOIN_DEADLINE: Duration = Duration::from_secs(10);

#[derive(Debug, PartialEq, Eq)]
struct Observation {
    command: Vec<u8>,
    chunks: Vec<usize>,
    payload: Vec<u8>,
}

fn test_config() -> ClamAvConfig {
    ClamAvConfig {
        host: "127.0.0.1".into(),
        port: 3310,
        timeout: Duration::from_secs(2),
        max_message_bytes: 1024,
        max_chunk_bytes: 4,
        max_wire_bytes: 4096,
        max_response_bytes: 256,
    }
}

fn client_for(addr: SocketAddr, config: ClamAvConfig) -> ClamAvClient {
    ClamAvClient::new(ClamAvConfig {
        host: addr.ip().to_string(),
        port: addr.port(),
        ..config
    })
    .unwrap()
}

async fn listen() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    (listener, addr)
}

async fn read_instream(socket: &mut TcpStream) -> Observation {
    let mut command = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        timeout(SERVER_DEADLINE, socket.read_exact(&mut byte))
            .await
            .expect("command read timed out")
            .expect("command read failed");
        command.push(byte[0]);
        if byte[0] == 0 {
            break;
        }
        assert!(command.len() <= 64, "command is not NUL-terminated");
    }

    let mut chunks = Vec::new();
    let mut payload = Vec::new();
    loop {
        let mut length = [0u8; 4];
        timeout(SERVER_DEADLINE, socket.read_exact(&mut length))
            .await
            .expect("chunk length timed out")
            .expect("chunk length failed");
        let length = u32::from_be_bytes(length) as usize;
        if length == 0 {
            break;
        }
        assert!(length <= 4096, "unexpected chunk size");
        chunks.push(length);
        let mut chunk = vec![0u8; length];
        timeout(SERVER_DEADLINE, socket.read_exact(&mut chunk))
            .await
            .expect("chunk payload timed out")
            .expect("chunk payload failed");
        payload.extend_from_slice(&chunk);
    }
    Observation {
        command,
        chunks,
        payload,
    }
}

/// Runs one scan against a fake daemon that reads the complete INSTREAM body
/// and then writes `reply`.
async fn scan_with_reply(
    message: &[u8],
    reply: &[u8],
    config: ClamAvConfig,
) -> (ScanResult, Observation) {
    let (listener, addr) = listen().await;
    let reply = reply.to_vec();
    let server = tokio::spawn(async move {
        let (mut socket, _) = timeout(SERVER_DEADLINE, listener.accept())
            .await
            .expect("client did not connect")
            .expect("accept failed");
        let observation = read_instream(&mut socket).await;
        socket.write_all(&reply).await.unwrap();
        observation
    });
    let client = client_for(addr, config);
    let result = timeout(JOIN_DEADLINE, client.scan(message))
        .await
        .expect("client scan hung");
    let observation = timeout(JOIN_DEADLINE, server)
        .await
        .expect("server task hung")
        .expect("server task panicked");
    (result, observation)
}

#[tokio::test]
async fn clean_reply_is_a_clean_verdict() {
    let (result, observation) = scan_with_reply(b"hello world", b"OK\n", test_config()).await;
    assert_eq!(result, ScanResult::Clean);
    assert_eq!(observation.command.as_slice(), b"zINSTREAM\0");
    assert_eq!(observation.payload.as_slice(), b"hello world");
}

#[tokio::test]
async fn reply_terminators_newline_crlf_and_nul_are_accepted() {
    let replies: [&[u8]; 3] = [b"OK\n", b"OK\r\n", b"OK\0"];
    for reply in replies {
        let (result, _) = scan_with_reply(b"body", reply, test_config()).await;
        assert_eq!(result, ScanResult::Clean, "reply={reply:?}");
    }
}

#[tokio::test]
async fn infected_reply_returns_the_signature() {
    let (result, observation) = scan_with_reply(
        b"infected body",
        b"FOUND Eicar-Test-Signature\n",
        test_config(),
    )
    .await;
    assert_eq!(result, ScanResult::Infected("Eicar-Test-Signature".into()));
    assert_eq!(observation.payload.as_slice(), b"infected body");
    assert_eq!(result.infected_signature(), Some("Eicar-Test-Signature"));
    assert!(!result.is_clean());
}

#[tokio::test]
async fn daemon_error_replies_are_explicit() {
    let cases: [(&[u8], &str); 3] = [
        (b"ERROR\n", ""),
        (b"ERROR Database load failed\n", "Database load failed"),
        (
            b"INSTREAM size limit exceeded. ERROR\n",
            "INSTREAM size limit exceeded. ERROR",
        ),
    ];
    for (reply, expected) in cases {
        let (result, _) = scan_with_reply(b"body", reply, test_config()).await;
        assert_eq!(
            result,
            ScanResult::Error(ScanError::Daemon {
                message: expected.into()
            }),
            "reply={reply:?}"
        );
    }
}

#[tokio::test]
async fn malformed_replies_fail_closed() {
    let replies: &[&[u8]] = &[
        b"PONG\n",
        b"OK extra\n",
        b"FOUND\n",
        b"FOUND \n",
        b"\xff\xfe\n",
    ];
    for reply in replies {
        let (result, _) = scan_with_reply(b"body", reply, test_config()).await;
        assert_eq!(
            result,
            ScanResult::Error(ScanError::MalformedReply),
            "reply={reply:?}"
        );
    }
}

#[tokio::test]
async fn chunk_framing_splits_at_the_configured_chunk_size() {
    let (result, observation) = scan_with_reply(b"0123456789", b"OK\n", test_config()).await;
    assert_eq!(result, ScanResult::Clean);
    assert_eq!(observation.command.as_slice(), b"zINSTREAM\0");
    assert_eq!(observation.chunks, vec![4, 4, 2]);
    assert_eq!(observation.payload.as_slice(), b"0123456789");

    let (result, observation) = scan_with_reply(b"", b"OK\n", test_config()).await;
    assert_eq!(result, ScanResult::Clean);
    assert!(observation.chunks.is_empty());
    assert!(observation.payload.is_empty());
}

#[tokio::test]
async fn oversized_message_is_rejected_before_connecting() {
    let (listener, addr) = listen().await;
    let client = client_for(
        addr,
        ClamAvConfig {
            max_message_bytes: 4,
            max_chunk_bytes: 2,
            ..test_config()
        },
    );
    assert_eq!(
        client.scan(b"12345").await,
        ScanResult::Error(ScanError::MessageTooLarge)
    );
    assert!(
        timeout(Duration::from_millis(200), listener.accept())
            .await
            .is_err(),
        "oversized scan opened a connection"
    );
}

#[tokio::test]
async fn wire_limit_is_rejected_before_connecting() {
    let (listener, addr) = listen().await;
    let client = client_for(
        addr,
        ClamAvConfig {
            max_message_bytes: 100,
            max_chunk_bytes: 1,
            max_wire_bytes: 100,
            ..test_config()
        },
    );
    let message = [b'x'; 90];
    assert_eq!(
        client.scan(&message).await,
        ScanResult::Error(ScanError::WireLimit)
    );
    assert!(
        timeout(Duration::from_millis(200), listener.accept())
            .await
            .is_err(),
        "over-wire scan opened a connection"
    );
}

#[tokio::test]
async fn oversized_reply_is_rejected() {
    let (result, _) = scan_with_reply(
        b"body",
        b"OKOKOKOKOK\n",
        ClamAvConfig {
            max_response_bytes: 8,
            ..test_config()
        },
    )
    .await;
    assert_eq!(result, ScanResult::Error(ScanError::ResponseTooLarge));
}

#[tokio::test]
async fn partial_reply_before_eof_is_malformed() {
    let (result, _) = scan_with_reply(b"body", b"FO", test_config()).await;
    assert_eq!(result, ScanResult::Error(ScanError::MalformedReply));
}

#[tokio::test]
async fn closed_connection_without_reply_is_unavailable() {
    let (result, _) = scan_with_reply(b"body", b"", test_config()).await;
    assert_eq!(result, ScanResult::Unavailable(UnavailableReason::Closed));
}

#[tokio::test]
async fn timeout_is_reported_and_fails_closed() {
    let (listener, addr) = listen().await;
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let _ = read_instream(&mut socket).await;
        tokio::time::sleep(Duration::from_secs(30)).await;
    });
    let client = client_for(
        addr,
        ClamAvConfig {
            timeout: Duration::from_millis(150),
            ..test_config()
        },
    );
    let result = timeout(JOIN_DEADLINE, client.scan(b"body"))
        .await
        .expect("scan exceeded its own timeout");
    assert_eq!(result, ScanResult::Unavailable(UnavailableReason::TimedOut));
    server.abort();
}

#[tokio::test]
async fn connection_failure_is_unavailable() {
    let (listener, addr) = listen().await;
    drop(listener);
    let client = client_for(
        addr,
        ClamAvConfig {
            timeout: Duration::from_secs(1),
            ..test_config()
        },
    );
    assert_eq!(
        client.scan(b"body").await,
        ScanResult::Unavailable(UnavailableReason::ConnectFailed)
    );
}

#[test]
fn configuration_is_validated() {
    assert!(ClamAvConfig::default().validate().is_ok());
    assert!(
        ClamAvConfig {
            host: "localhost".into(),
            ..ClamAvConfig::default()
        }
        .validate()
        .is_ok()
    );
    assert!(
        ClamAvConfig {
            host: "::1".into(),
            ..ClamAvConfig::default()
        }
        .validate()
        .is_ok()
    );
    assert!(
        ClamAvConfig {
            host: "example.test.".into(),
            ..ClamAvConfig::default()
        }
        .validate()
        .is_ok()
    );

    let invalid: Vec<(ClamAvConfig, ConfigError)> = vec![
        (
            ClamAvConfig {
                host: String::new(),
                ..ClamAvConfig::default()
            },
            ConfigError::EmptyHost,
        ),
        (
            ClamAvConfig {
                host: "bad host".into(),
                ..ClamAvConfig::default()
            },
            ConfigError::InvalidHost,
        ),
        (
            ClamAvConfig {
                host: "-bad.example".into(),
                ..ClamAvConfig::default()
            },
            ConfigError::InvalidHost,
        ),
        (
            ClamAvConfig {
                host: "bad-.example".into(),
                ..ClamAvConfig::default()
            },
            ConfigError::InvalidHost,
        ),
        (
            ClamAvConfig {
                host: "bad/host".into(),
                ..ClamAvConfig::default()
            },
            ConfigError::InvalidHost,
        ),
        (
            ClamAvConfig {
                host: "a".repeat(254),
                ..ClamAvConfig::default()
            },
            ConfigError::InvalidHost,
        ),
        (
            ClamAvConfig {
                port: 0,
                ..ClamAvConfig::default()
            },
            ConfigError::InvalidPort,
        ),
        (
            ClamAvConfig {
                timeout: Duration::ZERO,
                ..ClamAvConfig::default()
            },
            ConfigError::InvalidTimeout,
        ),
        (
            ClamAvConfig {
                timeout: Duration::from_secs(301),
                ..ClamAvConfig::default()
            },
            ConfigError::InvalidTimeout,
        ),
        (
            ClamAvConfig {
                max_message_bytes: 0,
                ..ClamAvConfig::default()
            },
            ConfigError::InvalidLimits,
        ),
        (
            ClamAvConfig {
                max_message_bytes: 1024 * 1024 * 1024 + 1,
                ..ClamAvConfig::default()
            },
            ConfigError::InvalidLimits,
        ),
        (
            ClamAvConfig {
                max_chunk_bytes: 0,
                ..ClamAvConfig::default()
            },
            ConfigError::InvalidLimits,
        ),
        (
            ClamAvConfig {
                max_chunk_bytes: 16 * 1024 * 1024 + 1,
                ..ClamAvConfig::default()
            },
            ConfigError::InvalidLimits,
        ),
        (
            ClamAvConfig {
                max_message_bytes: 4096,
                max_wire_bytes: 2048,
                ..ClamAvConfig::default()
            },
            ConfigError::InvalidLimits,
        ),
        (
            ClamAvConfig {
                max_wire_bytes: 1024 * 1024 * 1024 + 2 * 1024 * 1024,
                ..ClamAvConfig::default()
            },
            ConfigError::InvalidLimits,
        ),
        (
            ClamAvConfig {
                max_response_bytes: 3,
                ..ClamAvConfig::default()
            },
            ConfigError::InvalidLimits,
        ),
        (
            ClamAvConfig {
                max_response_bytes: 64 * 1024 + 1,
                ..ClamAvConfig::default()
            },
            ConfigError::InvalidLimits,
        ),
    ];
    for (config, expected) in invalid {
        assert_eq!(ClamAvClient::new(config).err(), Some(expected));
    }
}
