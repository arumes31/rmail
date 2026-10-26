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
    let mut command = Command::new(env!("CARGO_BIN_EXE_mailtron"));
    for key in [
        "DATABASE_URL",
        "MIGRATION_DATABASE_URL",
        "HTTP_BIND",
        "HEALTH_BIND",
        "TLS_CERT_FILE",
        "TLS_KEY_FILE",
        "TLS_CHAIN_FILE",
        "TLS_RELOAD_INTERVAL",
        "NPM_CERT_SYNC_ENABLED",
        "NPM_CERT_SOURCE_DIR",
        "NPM_CERT_SYNC_INTERVAL",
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
                    "mailtron-test",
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
