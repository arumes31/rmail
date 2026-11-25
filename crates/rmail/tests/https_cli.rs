use rcgen::{CertifiedKey, KeyPair, generate_simple_self_signed};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use std::{
    fs,
    net::SocketAddr,
    process::{Child, Command, Stdio},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{Instant, sleep, timeout},
};
use tokio_rustls::TlsConnector;

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rmail"));
    for key in [
        "DATABASE_URL",
        "MIGRATION_DATABASE_URL",
        "HTTP_BIND",
        "HEALTH_BIND",
        "RMAIL_DATA_DIR",
        "DATA_DIR",
        "TLS_CERT_FILE",
        "TLS_KEY_FILE",
        "TLS_CHAIN_FILE",
        "TLS_RELOAD_INTERVAL",
        "NPM_CERT_SYNC_ENABLED",
        "NPM_CERT_SOURCE_DIR",
        "NPM_CERT_SYNC_INTERVAL",
        "SUBMISSION_BIND",
        "SMTPS_BIND",
        "SMTP_INPUT_PROFILE",
        "SMTP_RFC1869_STRICT",
        "SMTP_ADDRESS_PROFILE",
        "SMTP_MAX_MESSAGE_BYTES",
        "SMTP_COMMAND_LINE_BYTES",
    ] {
        command.env_remove(key);
    }
    command
}

fn connector(certificates: &[&CertifiedKey<KeyPair>]) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    for cert in certificates {
        roots.add(cert.cert.der().clone()).unwrap();
    }
    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    TlsConnector::from(Arc::new(config))
}

async fn https(address: SocketAddr, connector: &TlsConnector) -> (Vec<u8>, String) {
    timeout(Duration::from_secs(4), async {
        let socket = TcpStream::connect(address).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), socket)
            .await
            .unwrap();
        let peer = tls.get_ref().1.peer_certificates().unwrap()[0]
            .as_ref()
            .to_vec();
        tls.write_all(b"GET /livez HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        tls.read_to_end(&mut response).await.unwrap();
        (peer, String::from_utf8(response).unwrap())
    })
    .await
    .expect("CLI HTTPS request timed out")
}

async fn http(address: SocketAddr, path: &str) -> String {
    timeout(Duration::from_secs(4), async {
        let mut socket = TcpStream::connect(address).await.unwrap();
        socket
            .write_all(
                format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut response = Vec::new();
        socket.read_to_end(&mut response).await.unwrap();
        String::from_utf8(response).unwrap()
    })
    .await
    .expect("CLI loopback health request timed out")
}

#[tokio::test]
async fn executable_passes_explicit_input_profile_to_the_real_smtps_listener() {
    async fn smtp_code(stream: &mut (impl AsyncReadExt + Unpin)) -> u16 {
        timeout(Duration::from_secs(3), async {
            for _ in 0..16 {
                let mut line = Vec::new();
                while !line.ends_with(b"\r\n") {
                    assert!(line.len() < 1024);
                    line.push(stream.read_u8().await.unwrap());
                }
                assert!(line.len() >= 6 && line[..3].iter().all(u8::is_ascii_digit));
                if line[3] == b' ' {
                    return u16::from(line[0] - b'0') * 100
                        + u16::from(line[1] - b'0') * 10
                        + u16::from(line[2] - b'0');
                }
                assert_eq!(line[3], b'-');
            }
            panic!("too many SMTP response lines")
        })
        .await
        .expect("SMTP executable reply timed out")
    }

    let directory = tempfile::tempdir().unwrap();
    let certificate = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_file = directory.path().join("cert.pem");
    let key_file = directory.path().join("key.pem");
    fs::write(&cert_file, certificate.cert.pem()).unwrap();
    fs::write(&key_file, certificate.signing_key.serialize_pem()).unwrap();
    let client = connector(&[&certificate]);
    // Ports are reserved by binding and releasing them, so a parallel test can
    // take one in between; a failed TLS handshake retries with fresh ports.
    let mut passed = false;
    'attempts: for (enabled, attempt) in [(false, 0), (false, 1), (false, 2), (true, 0)] {
        if !enabled && passed {
            continue;
        }
        let reservations: Vec<_> = (0..3)
            .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let addresses: Vec<_> = reservations
            .iter()
            .map(|r| r.local_addr().unwrap())
            .collect();
        let mut server = command();
        server
            .arg("serve")
            .env("RMAIL_ALLOW_PLAINTEXT_SECRETS", "true")
            // Unprivileged test users cannot create the default /data.
            .env("RMAIL_DATA_DIR", directory.path().join("data"))
            .env("DATABASE_URL", "postgresql://lab:synthetic@127.0.0.1:9/lab")
            .env("HTTP_BIND", addresses[0].to_string())
            .env("HEALTH_BIND", addresses[1].to_string())
            .env("SMTPS_BIND", addresses[2].to_string())
            .env("TLS_CERT_FILE", &cert_file)
            .env("TLS_KEY_FILE", &key_file)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if enabled {
            server
                .env("SMTP_INPUT_PROFILE", "haraka-3.3.5")
                .env("SMTP_RFC1869_STRICT", "true")
                .env("SMTP_ADDRESS_PROFILE", "strict")
                .env("SMTP_MAX_MESSAGE_BYTES", "100")
                .env("SMTP_COMMAND_LINE_BYTES", "1024");
        }
        drop(reservations);
        let mut process = Process(server.spawn().unwrap());
        let deadline = Instant::now() + Duration::from_secs(5);
        if enabled {
            // The removed parser's settings are refused at startup.
            let status = loop {
                if let Some(status) = process.0.try_wait().unwrap() {
                    break status;
                }
                assert!(
                    Instant::now() < deadline,
                    "serve kept running with SMTP_INPUT_PROFILE"
                );
                sleep(Duration::from_millis(20)).await;
            };
            assert!(!status.success());
            continue;
        }
        // Until the stored maintenance state is read (here: an unreachable
        // database, about 30 s of retries), SMTP answers 421 4.3.2.
        let maintenance_deadline = Instant::now() + Duration::from_secs(60);
        let mut tls = loop {
            let socket = loop {
                assert!(
                    process.0.try_wait().unwrap().is_none(),
                    "serve exited before SMTPS startup"
                );
                if let Ok(socket) = TcpStream::connect(addresses[2]).await {
                    break socket;
                }
                assert!(
                    Instant::now() < deadline,
                    "serve did not open SMTPS listener"
                );
                sleep(Duration::from_millis(20)).await;
            };
            let mut tls = match timeout(
                Duration::from_secs(3),
                client.connect(ServerName::try_from("localhost").unwrap(), socket),
            )
            .await
            {
                Ok(Ok(tls)) => tls,
                _ if attempt < 2 => continue 'attempts,
                other => panic!("SMTPS handshake failed: {other:?}"),
            };
            let code = smtp_code(&mut tls).await;
            if code == 220 {
                break tls;
            }
            assert_eq!(code, 421);
            assert!(
                Instant::now() < maintenance_deadline,
                "SMTPS kept deferring after the startup retries"
            );
            sleep(Duration::from_millis(500)).await;
        };
        // SMTPS runs the shared submission session; the legacy Haraka input
        // profile no longer changes the wire behaviour.
        let commands: Vec<(&[u8], u16)> = vec![
            (b"MAIL FROM:<a@b>\r\n", 503),
            (b"EHLO client.invalid ignored\r\n", 501),
            (b"EHLO client.invalid\r\n", 250),
            (b"MAIL FROM:<a@b>\r\n", 530),
            (b"RCPT TO:<c@d>\r\n", 503),
            (b"DATA\r\n", 503),
            (b"QUIT\r\n", 221),
        ];
        for (bytes, expected) in commands {
            tls.write_all(bytes).await.unwrap();
            assert_eq!(
                smtp_code(&mut tls).await,
                expected,
                "profile enabled: {enabled}"
            );
        }
        assert!(process.0.try_wait().unwrap().is_none());
        // Passed; the remaining retries are skipped.
        passed = true;
    }
}

#[tokio::test]
async fn serve_command_uses_tls_rotates_files_and_keeps_health_local() {
    let directory = tempfile::tempdir().unwrap();
    let cert_file = directory.path().join("cert.pem");
    let key_file = directory.path().join("key.pem");
    let first = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let second = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    fs::write(&cert_file, first.cert.pem()).unwrap();
    fs::write(&key_file, first.signing_key.serialize_pem()).unwrap();
    let tls_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let health_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = tls_reservation.local_addr().unwrap();
    let health = health_reservation.local_addr().unwrap();
    let mut server = command();
    server
        .arg("serve")
        .env("RMAIL_ALLOW_PLAINTEXT_SECRETS", "true")
        // Unprivileged test users cannot create the default /data.
        .env("RMAIL_DATA_DIR", directory.path().join("data"))
        .env("DATABASE_URL", "postgresql://lab:synthetic@127.0.0.1:1/lab")
        .env("HTTP_BIND", address.to_string())
        .env("HEALTH_BIND", health.to_string())
        .env("TLS_CERT_FILE", &cert_file)
        .env("TLS_KEY_FILE", &key_file)
        .env("TLS_RELOAD_INTERVAL", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    drop((tls_reservation, health_reservation));
    let mut process = Process(server.spawn().unwrap());
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(
            process.0.try_wait().unwrap().is_none(),
            "serve exited before listening"
        );
        if TcpStream::connect(address).await.is_ok() {
            break;
        }
        assert!(Instant::now() < deadline, "serve did not open TLS listener");
        sleep(Duration::from_millis(20)).await;
    }
    let connector = connector(&[&first, &second]);
    let (peer, response) = https(address, &connector).await;
    assert_eq!(peer, first.cert.der().as_ref());
    assert!(response.starts_with("HTTP/1.1 200 "));
    assert!(response.contains("\"production_ready\":false"));
    assert!(http(health, "/livez").await.starts_with("HTTP/1.1 200 "));
    assert!(http(health, "/readyz").await.starts_with("HTTP/1.1 503 "));
    // The actual CLI probe reaches the private listener and preserves DB failure.
    let probe = command()
        .arg("healthcheck")
        .env("TLS_CERT_FILE", &cert_file)
        .env("HTTP_BIND", address.to_string())
        .env("HEALTH_BIND", health.to_string())
        .output()
        .unwrap();
    assert!(!probe.status.success());
    assert!(String::from_utf8_lossy(&probe.stderr).contains("runtime is not ready"));

    fs::write(&key_file, second.signing_key.serialize_pem()).unwrap();
    sleep(Duration::from_millis(1200)).await;
    assert_eq!(
        https(address, &connector).await.0,
        first.cert.der().as_ref()
    );
    fs::write(&cert_file, second.cert.pem()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if https(address, &connector).await.0 == second.cert.der().as_ref() {
            break;
        }
        assert!(Instant::now() < deadline, "CLI certificate never rotated");
        sleep(Duration::from_millis(100)).await;
    }
    assert!(
        process.0.try_wait().unwrap().is_none(),
        "serve exited during rotation"
    );

    #[cfg(unix)]
    {
        // Fixed shell source, PID passed as an argument, no string-built command.
        assert!(
            Command::new("sh")
                .args([
                    "-c",
                    "kill -TERM \"$1\"",
                    "rmail-test",
                    &process.0.id().to_string()
                ])
                .status()
                .unwrap()
                .success()
        );
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(status) = process.0.try_wait().unwrap() {
                assert!(
                    status.success(),
                    "TLS serve failed graceful SIGTERM: {status}"
                );
                break;
            }
            assert!(
                Instant::now() < deadline,
                "TLS serve ignored SIGTERM deadline"
            );
            sleep(Duration::from_millis(20)).await;
        }
        assert!(TcpStream::connect(address).await.is_err());
        assert!(TcpStream::connect(health).await.is_err());
    }
}
