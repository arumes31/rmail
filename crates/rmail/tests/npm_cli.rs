#![cfg(target_os = "linux")]

use rcgen::{CertifiedKey, KeyPair, generate_simple_self_signed};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use std::{
    fs,
    net::SocketAddr,
    path::Path,
    process::{Child, Command, Stdio},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{Instant, sleep, timeout, timeout_at},
};
use tokio_rustls::{TlsConnector, client::TlsStream};

/// These tests probe "free" ports chosen by bind-and-drop, so a server started
/// by a parallel test can grab the same port; run them one at a time.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn command(source: &Path, target: &Path, enabled: bool) -> (Command, SocketAddr) {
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
    ] {
        command.env_remove(key);
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let health = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    command
        .arg("serve")
        .env("RMAIL_ALLOW_PLAINTEXT_SECRETS", "true")
        // Unprivileged test users cannot create the default /data.
        .env("RMAIL_DATA_DIR", target.with_file_name("data"))
        .env("DATABASE_URL", "postgresql://lab:synthetic@127.0.0.1:1/lab")
        .env("HTTP_BIND", address.to_string())
        .env("HEALTH_BIND", health.local_addr().unwrap().to_string())
        .env("TLS_CERT_FILE", target.join("server.crt"))
        .env("TLS_KEY_FILE", target.join("server.key"))
        .env("TLS_CHAIN_FILE", target.join("chain.crt"))
        // The NPM interval, rather than the direct-file interval, must drive copying.
        .env("TLS_RELOAD_INTERVAL", "3600")
        .env(
            "NPM_CERT_SYNC_ENABLED",
            if enabled { "true" } else { "false" },
        )
        .env("NPM_CERT_SOURCE_DIR", source)
        .env("NPM_CERT_SYNC_INTERVAL", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    (command, address)
}

fn source_bytes(cert: &CertifiedKey<KeyPair>) -> [(&'static str, Vec<u8>); 3] {
    [
        ("cert.pem", cert.cert.pem().into_bytes()),
        ("fullchain.pem", cert.cert.pem().into_bytes()),
        ("privkey.pem", cert.signing_key.serialize_pem().into_bytes()),
    ]
}

fn write_source(directory: &Path, bytes: &[(&str, Vec<u8>)]) {
    for (name, contents) in bytes {
        fs::write(directory.join(name), contents).unwrap();
    }
}

fn assert_source_unchanged(directory: &Path, bytes: &[(&str, Vec<u8>)]) {
    for (name, contents) in bytes {
        assert_eq!(fs::read(directory.join(name)).unwrap(), *contents);
    }
}

fn connector(certificates: &[&CertifiedKey<KeyPair>]) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    for cert in certificates {
        roots.add(cert.cert.der().clone()).unwrap();
    }
    let mut config = ClientConfig::builder_with_provider(Arc::new(rmail_tls::crypto_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    TlsConnector::from(Arc::new(config))
}

/// `serve` binds every listener before its (slow, on a loaded host) remaining
/// startup, so a TCP connect is no readiness signal: wait for a TLS handshake.
async fn wait_listener(process: &mut Process, address: SocketAddr, connector: &TlsConnector) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        assert!(
            process.0.try_wait().unwrap().is_none(),
            "serve exited before listening"
        );
        if let Ok(socket) = TcpStream::connect(address).await {
            timeout_at(
                deadline,
                connector.connect(ServerName::try_from("localhost").unwrap(), socket),
            )
            .await
            .expect("serve did not start its TLS service")
            .expect("serve closed the TLS listener before serving");
            return;
        }
        assert!(Instant::now() < deadline, "serve did not open TLS listener");
        sleep(Duration::from_millis(20)).await;
    }
}

async fn peer(address: SocketAddr, connector: &TlsConnector) -> Vec<u8> {
    timeout(Duration::from_secs(3), async {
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
        assert!(response.starts_with(b"HTTP/1.1 200 "));
        peer
    })
    .await
    .expect("NPM HTTPS request timed out")
}

async fn keepalive(address: SocketAddr, connector: &TlsConnector) -> TlsStream<TcpStream> {
    timeout(Duration::from_secs(3), async {
        let socket = TcpStream::connect(address).await.unwrap();
        connector
            .connect(ServerName::try_from("localhost").unwrap(), socket)
            .await
            .unwrap()
    })
    .await
    .expect("persistent NPM TLS handshake timed out")
}

async fn request_existing(tls: &mut TlsStream<TcpStream>) {
    timeout(Duration::from_secs(3), async {
        tls.write_all(b"GET /livez HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
            .await
            .unwrap();
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            assert!(header.len() < 4096);
            header.push(tls.read_u8().await.unwrap());
        }
        let header = String::from_utf8(header).unwrap().to_ascii_lowercase();
        assert!(header.starts_with("http/1.1 200 "));
        let length: usize = header
            .lines()
            .find_map(|line| {
                line.strip_prefix("content-length:")
                    .map(|value| value.trim().parse().unwrap())
            })
            .unwrap();
        assert!(length < 4096);
        let mut body = vec![0; length];
        tls.read_exact(&mut body).await.unwrap();
        assert!(
            String::from_utf8(body)
                .unwrap()
                .contains("\"production_ready\":false")
        );
    })
    .await
    .expect("existing NPM TLS connection stopped serving requests")
}

async fn wait_rejection(log: &Path, previous_rejections: usize) {
    timeout(Duration::from_secs(5), async {
        loop {
            if fs::read_to_string(log)
                .unwrap()
                .matches("TLS certificate reload rejected")
                .count()
                > previous_rejections
            {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("invalid NPM source was never observed by the poller");
}

async fn terminate(process: &mut Process) {
    assert!(
        Command::new("sh")
            .args([
                "-c",
                "kill -TERM \"$1\"",
                "rmail-npm-test",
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
                "NPM serve failed graceful shutdown: {status}"
            );
            return;
        }
        assert!(
            Instant::now() < deadline,
            "NPM serve ignored shutdown deadline"
        );
        sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn npm_cold_start_rotates_retains_valid_tls_and_restarts_without_a_valid_source() {
    let _serial = SERIAL.lock().await;
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("source");
    let target = directory.path().join("target");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&target).unwrap();
    let first = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let second = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let third = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let first_bytes = source_bytes(&first);
    write_source(&source, &first_bytes);
    assert!(!target.join("server.crt").exists());
    let (mut server, address) = command(&source, &target, true);
    let log = directory.path().join("serve.log");
    server.stderr(Stdio::from(fs::File::create(&log).unwrap()));
    let mut process = Process(server.spawn().unwrap());
    let initial_pid = process.0.id();
    let connector = connector(&[&first, &second, &third]);
    wait_listener(&mut process, address, &connector).await;
    assert_eq!(peer(address, &connector).await, first.cert.der().as_ref());
    let mut existing = keepalive(address, &connector).await;
    request_existing(&mut existing).await;
    assert_source_unchanged(&source, &first_bytes);

    let mut second_bytes = source_bytes(&second);
    write_source(&source, &second_bytes);
    timeout(Duration::from_secs(5), async {
        loop {
            if peer(address, &connector).await == second.cert.der().as_ref() {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("NPM source never reached the TLS listener");
    assert_eq!(process.0.id(), initial_pid);
    assert!(process.0.try_wait().unwrap().is_none());
    assert_source_unchanged(&source, &second_bytes);
    assert_eq!(
        existing.get_ref().1.peer_certificates().unwrap()[0],
        *first.cert.der()
    );
    request_existing(&mut existing).await;

    let previous_rejections = fs::read_to_string(&log)
        .unwrap()
        .matches("TLS certificate reload rejected")
        .count();
    second_bytes[0].1 = b"DO_NOT_LOG_NPM_SOURCE_CONTENT".to_vec();
    write_source(&source, &second_bytes);
    wait_rejection(&log, previous_rejections).await;
    assert_eq!(peer(address, &connector).await, second.cert.der().as_ref());
    assert_eq!(process.0.id(), initial_pid);
    assert!(process.0.try_wait().unwrap().is_none());
    assert_source_unchanged(&source, &second_bytes);
    request_existing(&mut existing).await;
    let logs = fs::read_to_string(&log).unwrap();
    assert!(!logs.contains("DO_NOT_LOG_NPM_SOURCE_CONTENT"));
    assert!(!logs.contains(source.to_str().unwrap()));

    // A subsequent valid source proves the worker remains active after rejection.
    let third_bytes = source_bytes(&third);
    write_source(&source, &third_bytes);
    timeout(Duration::from_secs(5), async {
        loop {
            if peer(address, &connector).await == third.cert.der().as_ref() {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("NPM poller did not recover after a rejected source");
    assert_eq!(process.0.id(), initial_pid);
    assert!(process.0.try_wait().unwrap().is_none());
    assert_source_unchanged(&source, &third_bytes);
    request_existing(&mut existing).await;
    terminate(&mut process).await;

    // Reuse the last committed target generation after making the source invalid.
    write_source(&source, &second_bytes);
    let (mut restart, restarted_address) = command(&source, &target, true);
    let mut restarted = Process(restart.spawn().unwrap());
    wait_listener(&mut restarted, restarted_address, &connector).await;
    assert_eq!(
        peer(restarted_address, &connector).await,
        third.cert.der().as_ref()
    );
    assert_source_unchanged(&source, &second_bytes);
    terminate(&mut restarted).await;
}

#[tokio::test]
async fn npm_without_valid_source_or_target_fails_before_opening_either_listener() {
    let _serial = SERIAL.lock().await;
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("source");
    let target = directory.path().join("target");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&target).unwrap();
    let bytes = [
        ("cert.pem", b"DO_NOT_LOG_NPM_STARTUP_CONTENT".to_vec()),
        ("fullchain.pem", b"DO_NOT_LOG_NPM_STARTUP_CONTENT".to_vec()),
        ("privkey.pem", b"DO_NOT_LOG_NPM_STARTUP_CONTENT".to_vec()),
    ];
    write_source(&source, &bytes);
    let (mut server, address) = command(&source, &target, true);
    let health: SocketAddr = server
        .get_envs()
        .find(|(name, _)| *name == "HEALTH_BIND")
        .unwrap()
        .1
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let log = directory.path().join("startup.log");
    server.stderr(Stdio::from(fs::File::create(&log).unwrap()));
    let mut process = Process(server.spawn().unwrap());
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        assert!(
            TcpStream::connect(address).await.is_err(),
            "invalid NPM startup opened the public listener"
        );
        assert!(
            TcpStream::connect(health).await.is_err(),
            "invalid NPM startup opened the health listener"
        );
        if let Some(status) = process.0.try_wait().unwrap() {
            assert!(!status.success());
            break;
        }
        assert!(
            Instant::now() < deadline,
            "invalid NPM startup did not terminate"
        );
        sleep(Duration::from_millis(10)).await;
    }
    let error = fs::read_to_string(&log).unwrap();
    assert!(error.contains("TLS"));
    assert!(!error.contains("DO_NOT_LOG_NPM_STARTUP_CONTENT"));
    assert!(!error.contains(source.to_str().unwrap()));
    assert_source_unchanged(&source, &bytes);
}

#[tokio::test]
async fn disabled_npm_keeps_direct_tls_independent_of_an_absent_source() {
    let _serial = SERIAL.lock().await;
    let directory = tempfile::tempdir().unwrap();
    let target = directory.path().join("target");
    let absent_source = directory.path().join("absent-source");
    fs::create_dir(&target).unwrap();
    let cert = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    fs::write(target.join("server.crt"), cert.cert.pem()).unwrap();
    fs::write(target.join("chain.crt"), cert.cert.pem()).unwrap();
    fs::write(target.join("server.key"), cert.signing_key.serialize_pem()).unwrap();
    let (mut command, address) = command(&absent_source, &target, false);
    let mut process = Process(command.spawn().unwrap());
    let connector = connector(&[&cert]);
    wait_listener(&mut process, address, &connector).await;
    assert_eq!(peer(address, &connector).await, cert.cert.der().as_ref());
    assert!(!absent_source.exists());
    assert!(!target.join(".rmail-npm").exists());
    terminate(&mut process).await;
}

async fn assert_runtime_state_loss_stops_both_listeners(state_file: &str) {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("private-source-path");
    let target = directory.path().join("private-target-path");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&target).unwrap();
    let cert = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let bytes = source_bytes(&cert);
    write_source(&source, &bytes);
    let (mut server, address) = command(&source, &target, true);
    let health: SocketAddr = server
        .get_envs()
        .find(|(name, _)| *name == "HEALTH_BIND")
        .unwrap()
        .1
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let log = directory.path().join("integrity.log");
    server.stderr(Stdio::from(fs::File::create(&log).unwrap()));
    let mut process = Process(server.spawn().unwrap());
    let connector = connector(&[&cert]);
    wait_listener(&mut process, address, &connector).await;
    assert_eq!(peer(address, &connector).await, cert.cert.der().as_ref());
    timeout(Duration::from_secs(3), async {
        let mut socket = TcpStream::connect(health).await.unwrap();
        socket
            .write_all(b"GET /livez HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        socket.read_to_end(&mut response).await.unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200 "));
    })
    .await
    .expect("health listener did not serve before state loss");

    // The source stays valid: loss of ownership state must not be repaired by
    // another successful copy or silently treated as a rejected certificate.
    let removed = target.join(".rmail-npm").join(state_file);
    assert!(fs::symlink_metadata(&removed).is_ok());
    fs::remove_file(&removed).unwrap();
    let status = timeout(Duration::from_secs(15), async {
        loop {
            if let Some(status) = process.0.try_wait().unwrap() {
                break status;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("NPM ownership-state loss did not terminate serve");
    assert!(
        !status.success(),
        "ownership-state loss exited successfully"
    );
    for endpoint in [address, health] {
        assert!(
            timeout(Duration::from_secs(2), TcpStream::connect(endpoint))
                .await
                .expect("listener-close probe timed out")
                .is_err(),
            "listener remained open after ownership-state loss: {endpoint}"
        );
    }
    assert!(
        fs::symlink_metadata(&removed).is_err(),
        "missing ownership state was recreated"
    );
    assert_source_unchanged(&source, &bytes);
    let error = fs::read_to_string(log).unwrap();
    assert_eq!(
        error.lines().last(),
        Some("rmail: TLS certificate source integrity failed")
    );
    assert!(!error.contains("TLS certificate reload rejected"));
    assert!(!error.contains(source.to_str().unwrap()));
    assert!(!error.contains(target.to_str().unwrap()));
    assert!(!error.contains("BEGIN CERTIFICATE"));
    assert!(!error.contains("PRIVATE KEY"));
    assert!(!error.contains("synthetic"));
}

#[tokio::test]
async fn missing_runtime_manifest_stops_https_and_health_with_a_redacted_error() {
    let _serial = SERIAL.lock().await;
    assert_runtime_state_loss_stops_both_listeners("manifest.json").await;
}

#[tokio::test]
async fn missing_runtime_current_pointer_stops_https_and_health_with_a_redacted_error() {
    let _serial = SERIAL.lock().await;
    assert_runtime_state_loss_stops_both_listeners("current").await;
}
