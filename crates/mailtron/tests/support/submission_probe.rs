//! Real executable, synthetic database and loopback-only SMTP submission probe.
use base64::{Engine, engine::general_purpose::STANDARD};
use rcgen::{CertifiedKey, KeyPair, generate_simple_self_signed};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use sqlx::PgConnection;
use std::{
    fs,
    net::{SocketAddr, TcpListener},
    path::Path,
    process::{Child, Command, Stdio},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::{Instant, sleep, timeout},
};
use tokio_rustls::{TlsConnector, client::TlsStream};

const ADDRESS: &str = "a@example.invalid";
const IO_TIMEOUT: Duration = Duration::from_secs(3);

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub async fn run(owner: &mut PgConnection, app_url: &str, main_hash: &str, password: &[u8]) {
    timeout(
        Duration::from_secs(90),
        exercise(owner, app_url, main_hash, password),
    )
    .await
    .expect("isolated submission process probe exceeded its total deadline");
}

fn connector(certificates: &[&CertifiedKey<KeyPair>]) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    for certificate in certificates {
        roots
            .add(certificate.cert.der().clone())
            .expect("synthetic trust root");
    }
    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("test TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    TlsConnector::from(Arc::new(config))
}

fn write_certificate(directory: &Path, certificate: &CertifiedKey<KeyPair>) {
    fs::write(directory.join("cert.pem"), certificate.cert.pem())
        .expect("write synthetic certificate");
    fs::write(
        directory.join("key.pem"),
        certificate.signing_key.serialize_pem(),
    )
    .expect("write synthetic key");
}

async fn sql(owner: &mut PgConnection, statement: &'static str) {
    sqlx::raw_sql(statement)
        .execute(owner)
        .await
        .unwrap_or_else(|_| panic!("isolated submission fixture update failed"));
}

/// Read an entire SMTP reply, including multiline EHLO, under one deadline.
/// The transcript and credentials are deliberately absent from failures.
async fn reply<S: AsyncRead + Unpin>(stream: &mut S) -> u16 {
    timeout(IO_TIMEOUT, async {
        let mut first = None;
        for _ in 0..32 {
            let mut line = Vec::new();
            while !line.ends_with(b"\r\n") {
                assert!(line.len() < 2048, "submission reply line exceeded bound");
                line.push(
                    stream
                        .read_u8()
                        .await
                        .expect("submission reply read failed"),
                );
            }
            assert!(
                line.len() >= 6 && line[..3].iter().all(u8::is_ascii_digit),
                "invalid submission reply framing"
            );
            let code = u16::from(line[0] - b'0') * 100
                + u16::from(line[1] - b'0') * 10
                + u16::from(line[2] - b'0');
            assert!(
                first.is_none_or(|earlier| earlier == code),
                "inconsistent multiline reply codes"
            );
            first = Some(code);
            match line[3] {
                b' ' => return code,
                b'-' => {}
                _ => panic!("invalid submission reply separator"),
            }
        }
        panic!("submission reply exceeded line count bound")
    })
    .await
    .expect("complete submission reply timed out")
}

async fn send<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, command: &[u8], expected: u16) {
    timeout(IO_TIMEOUT, stream.write_all(command))
        .await
        .expect("submission command write timed out")
        .expect("submission command write failed");
    assert_eq!(
        reply(stream).await,
        expected,
        "unexpected submission response code"
    );
}

async fn tcp(address: SocketAddr) -> TcpStream {
    timeout(IO_TIMEOUT, TcpStream::connect(address))
        .await
        .expect("submission connect timed out")
        .expect("submission connect failed")
}

async fn encrypt(stream: TcpStream, connector: &TlsConnector) -> TlsStream<TcpStream> {
    timeout(
        IO_TIMEOUT,
        connector.connect(ServerName::try_from("localhost").unwrap(), stream),
    )
    .await
    .expect("submission TLS handshake timed out")
    .expect("submission TLS handshake failed")
}

async fn implicit(address: SocketAddr, connector: &TlsConnector) -> TlsStream<TcpStream> {
    let mut stream = encrypt(tcp(address).await, connector).await;
    assert_eq!(reply(&mut stream).await, 220, "SMTPS greeting code");
    stream
}

async fn upgrade(address: SocketAddr, connector: &TlsConnector) -> TlsStream<TcpStream> {
    let mut stream = tcp(address).await;
    assert_eq!(reply(&mut stream).await, 220, "submission greeting code");
    send(&mut stream, b"EHLO probe.invalid\r\n", 250).await;
    send(&mut stream, b"AUTH PLAIN\r\n", 530).await;
    send(&mut stream, b"STARTTLS\r\n", 220).await;
    let mut stream = encrypt(stream, connector).await;
    send(&mut stream, b"AUTH PLAIN\r\n", 503).await;
    stream
}

fn peer_is(stream: &TlsStream<TcpStream>, certificate: &CertifiedKey<KeyPair>) -> bool {
    stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
        .is_some_and(|peer| peer.as_ref() == certificate.cert.der().as_ref())
}

async fn plain(stream: &mut TlsStream<TcpStream>, password: &[u8], code: u16) {
    let mut payload = Vec::with_capacity(ADDRESS.len() + password.len() + 2);
    payload.push(0);
    payload.extend_from_slice(ADDRESS.as_bytes());
    payload.push(0);
    payload.extend_from_slice(password);
    send(
        stream,
        format!("AUTH PLAIN {}\r\n", STANDARD.encode(payload)).as_bytes(),
        code,
    )
    .await;
}

async fn login(stream: &mut TlsStream<TcpStream>, password: &[u8], code: u16) {
    send(stream, b"AUTH LOGIN\r\n", 334).await;
    send(
        stream,
        format!("{}\r\n", STANDARD.encode(ADDRESS)).as_bytes(),
        334,
    )
    .await;
    send(
        stream,
        format!("{}\r\n", STANDARD.encode(password)).as_bytes(),
        code,
    )
    .await;
}

async fn no_delivery(stream: &mut TlsStream<TcpStream>) {
    for command in [
        b"MAIL FROM:<a@example.invalid>\r\n".as_slice(),
        b"RCPT TO:<sink@example.invalid>\r\n",
        b"DATA\r\n",
    ] {
        send(stream, command, 451).await;
    }
}

async fn fresh_proof(
    address: SocketAddr,
    connector: &TlsConnector,
    password: &[u8],
    expected: u16,
) {
    let mut stream = implicit(address, connector).await;
    send(&mut stream, b"EHLO probe.invalid\r\n", 250).await;
    plain(&mut stream, password, expected).await;
    send(&mut stream, b"QUIT\r\n", 221).await;
}

async fn await_listener(child: &mut Running, address: SocketAddr) {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        assert!(
            child.0.try_wait().expect("inspect child process").is_none(),
            "submission process exited during startup"
        );
        if let Ok(Ok(stream)) =
            timeout(Duration::from_millis(200), TcpStream::connect(address)).await
        {
            drop(stream);
            return;
        }
        assert!(
            Instant::now() < deadline,
            "configured submission listener did not start"
        );
        sleep(Duration::from_millis(25)).await;
    }
}

async fn session_passwords(
    owner: &mut PgConnection,
    addresses: &[SocketAddr],
    connector: &TlsConnector,
    main_hash: &str,
    main_password: &[u8],
) {
    let session_password = crate::webauthn_fixture::PASSWORD.as_bytes();
    assert_ne!(
        main_password, session_password,
        "independent fixture passwords required"
    );
    let updated = sqlx::query("UPDATE mailtron.identity_webauthn SET box_address=$1,session_password=$2,session_password_expires_legacy='2099-01-01 00:00:00' WHERE id=11")
        .bind(ADDRESS).bind(crate::webauthn_fixture::HASH)
        .execute(&mut *owner).await.expect("install isolated session password");
    assert_eq!(
        updated.rows_affected(),
        1,
        "one credential fixture required"
    );
    // Every proof uses a new TLS connection, so cached authenticated state
    // cannot conceal expiry or revocation. Exercise both transport modes.
    for explicit in [false, true] {
        session_proof(addresses, connector, explicit, session_password, 235).await;
        session_proof(addresses, connector, explicit, main_password, 235).await;
        session_proof(
            addresses,
            connector,
            explicit,
            b"wrong-session-password",
            535,
        )
        .await;
    }
    sql(owner, "UPDATE mailtron.identity_webauthn SET session_password_expires_legacy='2000-01-01 00:00:00' WHERE id=11").await;
    for explicit in [false, true] {
        session_proof(addresses, connector, explicit, session_password, 535).await;
        session_proof(addresses, connector, explicit, main_password, 235).await;
    }
    sql(owner, "UPDATE mailtron.identity_webauthn SET session_password_expires_legacy='2099-01-01 00:00:00',session_password=NULL WHERE id=11").await;
    for explicit in [false, true] {
        session_proof(addresses, connector, explicit, session_password, 535).await;
        session_proof(addresses, connector, explicit, main_password, 235).await;
    }
    sqlx::query("UPDATE mailtron.identity_webauthn SET session_password=$1 WHERE id=11")
        .bind(crate::webauthn_fixture::HASH)
        .execute(&mut *owner)
        .await
        .expect("restore session fixture");
    sql(owner, "UPDATE mailtron.identity_users SET password='unsupported-synthetic-hash' WHERE address='a@example.invalid'").await;
    for explicit in [false, true] {
        session_proof(addresses, connector, explicit, session_password, 235).await;
    }
    sqlx::query("UPDATE mailtron.identity_users SET password=$1 WHERE address=$2")
        .bind(main_hash)
        .bind(ADDRESS)
        .execute(&mut *owner)
        .await
        .expect("restore main fixture");
    for explicit in [false, true] {
        session_proof(addresses, connector, explicit, main_password, 235).await;
        session_proof(addresses, connector, explicit, session_password, 235).await;
    }
    sql(
        owner,
        "UPDATE mailtron.identity_webauthn SET session_password=NULL WHERE id=11",
    )
    .await;
}

async fn session_proof(
    addresses: &[SocketAddr],
    connector: &TlsConnector,
    explicit: bool,
    password: &[u8],
    expected: u16,
) {
    let mut stream = if explicit {
        upgrade(addresses[2], connector).await
    } else {
        implicit(addresses[3], connector).await
    };
    send(&mut stream, b"EHLO session.invalid\r\n", 250).await;
    plain(&mut stream, password, expected).await;
    no_delivery(&mut stream).await;
    send(&mut stream, b"QUIT\r\n", 221).await;
}

async fn exercise(owner: &mut PgConnection, app_url: &str, main_hash: &str, password: &[u8]) {
    sql(
        owner,
        "UPDATE mailtron.identity_webauthn SET session_password=NULL",
    )
    .await;
    sqlx::query("UPDATE mailtron.identity_users SET password=$1,disabled=false WHERE address=$2")
        .bind(main_hash)
        .bind(ADDRESS)
        .execute(&mut *owner)
        .await
        .unwrap_or_else(|_| panic!("prepare isolated submission account"));
    let directory = tempfile::tempdir().expect("synthetic certificate directory");
    let first =
        generate_simple_self_signed(vec!["localhost".into()]).expect("first synthetic certificate");
    let second = generate_simple_self_signed(vec!["localhost".into()])
        .expect("second synthetic certificate");
    write_certificate(directory.path(), &first);
    let connector = connector(&[&first, &second]);
    // Reserve all four at once, ensuring distinct concrete loopback endpoints.
    let reservations: Vec<_> = (0..4)
        .map(|_| TcpListener::bind("127.0.0.1:0").expect("reserve loopback endpoint"))
        .collect();
    let addresses: Vec<_> = reservations
        .iter()
        .map(|listener| listener.local_addr().expect("read reserved endpoint"))
        .collect();
    let mut command = Command::new(env!("CARGO_BIN_EXE_mailtron"));
    command
        .arg("serve")
        .env_clear()
        .env("DATABASE_URL", app_url)
        .env("TLS_CERT_FILE", directory.path().join("cert.pem"))
        .env("TLS_KEY_FILE", directory.path().join("key.pem"))
        .env("TLS_RELOAD_INTERVAL", "1")
        .env("HTTP_BIND", addresses[0].to_string())
        .env("HEALTH_BIND", addresses[1].to_string())
        .env("SUBMISSION_BIND", addresses[2].to_string())
        .env("SMTPS_BIND", addresses[3].to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    drop(reservations);
    let mut child = Running(
        command
            .spawn()
            .expect("start isolated mailtron serve process"),
    );
    await_listener(&mut child, addresses[2]).await;
    await_listener(&mut child, addresses[3]).await;

    let mut starttls = upgrade(addresses[2], &connector).await;
    assert!(
        peer_is(&starttls, &first),
        "initial STARTTLS certificate mismatch"
    );
    send(&mut starttls, b"EHLO probe.invalid\r\n", 250).await;
    plain(&mut starttls, b"incorrect-synthetic-password", 535).await;
    plain(&mut starttls, password, 235).await;
    plain(&mut starttls, password, 503).await;
    no_delivery(&mut starttls).await;

    let mut smtps = implicit(addresses[3], &connector).await;
    assert!(
        peer_is(&smtps, &first),
        "initial SMTPS certificate mismatch"
    );
    send(&mut smtps, b"EHLO probe.invalid\r\n", 250).await;
    login(&mut smtps, b"incorrect-synthetic-password", 535).await;
    login(&mut smtps, password, 235).await;
    send(&mut smtps, b"AUTH LOGIN\r\n", 503).await;
    no_delivery(&mut smtps).await;

    session_passwords(owner, &addresses, &connector, main_hash, password).await;

    for state in [Some(true), None] {
        sqlx::query("UPDATE mailtron.identity_users SET disabled=$1 WHERE address=$2")
            .bind(state)
            .bind(ADDRESS)
            .execute(&mut *owner)
            .await
            .unwrap_or_else(|_| panic!("update isolated account status"));
        fresh_proof(addresses[3], &connector, password, 535).await;
    }
    sql(owner, "UPDATE mailtron.identity_users SET disabled=false WHERE address='a@example.invalid'; REVOKE SELECT ON mailtron.identity_smtp_candidates FROM mailtron_app").await;
    fresh_proof(addresses[3], &connector, password, 454).await;
    sql(
        owner,
        "GRANT SELECT ON mailtron.identity_smtp_candidates TO mailtron_app",
    )
    .await;
    fresh_proof(addresses[3], &connector, password, 235).await;

    write_certificate(directory.path(), &second);
    let rotation_deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let mut probe = implicit(addresses[3], &connector).await;
        let rotated = peer_is(&probe, &second);
        send(&mut probe, b"QUIT\r\n", 221).await;
        if rotated {
            break;
        }
        assert!(
            Instant::now() < rotation_deadline,
            "SMTPS certificate rotation did not become visible"
        );
        sleep(Duration::from_millis(100)).await;
    }
    let mut rotated = upgrade(addresses[2], &connector).await;
    assert!(
        peer_is(&rotated, &second),
        "STARTTLS did not use the shared rotated certificate"
    );
    send(&mut rotated, b"QUIT\r\n", 221).await;
    for established in [&mut starttls, &mut smtps] {
        assert!(
            peer_is(established, &first),
            "established session certificate changed"
        );
        send(established, b"NOOP\r\n", 250).await;
        send(established, b"AUTH PLAIN\r\n", 503).await;
        no_delivery(established).await;
    }
    fs::write(directory.path().join("cert.pem"), b"invalid synthetic PEM")
        .expect("write invalid replacement fixture");
    sleep(Duration::from_millis(2200)).await;
    let mut retained = implicit(addresses[3], &connector).await;
    assert!(
        peer_is(&retained, &second),
        "invalid replacement displaced valid SMTPS certificate"
    );
    send(&mut retained, b"QUIT\r\n", 221).await;
    let mut retained = upgrade(addresses[2], &connector).await;
    assert!(
        peer_is(&retained, &second),
        "invalid replacement displaced valid STARTTLS certificate"
    );
    send(&mut retained, b"QUIT\r\n", 221).await;

    // Pending implicit and explicit handshakes must not prevent shutdown.
    let mut stalled_implicit = tcp(addresses[3]).await;
    let mut stalled_starttls = tcp(addresses[2]).await;
    assert_eq!(reply(&mut stalled_starttls).await, 220);
    send(&mut stalled_starttls, b"EHLO probe.invalid\r\n", 250).await;
    send(&mut stalled_starttls, b"STARTTLS\r\n", 220).await;
    terminate(&mut child).await;
    for established in [&mut starttls, &mut smtps] {
        closed(established).await;
    }
    closed(&mut stalled_implicit).await;
    closed(&mut stalled_starttls).await;
    for address in addresses {
        assert!(
            matches!(
                timeout(IO_TIMEOUT, TcpStream::connect(address)).await,
                Ok(Err(_))
            ),
            "server listener remained open after shutdown"
        );
    }
}

async fn closed<S: AsyncRead + Unpin>(stream: &mut S) {
    let mut byte = [0];
    let result = timeout(IO_TIMEOUT, stream.read(&mut byte))
        .await
        .expect("shutdown left a connection open");
    assert!(
        matches!(result, Ok(0) | Err(_)),
        "shutdown connection unexpectedly delivered data"
    );
}

#[cfg(unix)]
async fn terminate(child: &mut Running) {
    assert!(
        child.0.try_wait().expect("inspect running child").is_none(),
        "server exited before signal test"
    );
    let pid = child.0.id();
    assert!(pid > 1, "invalid owned child process identity");
    let mut signal = Running(
        Command::new("/bin/kill")
            .args(["-TERM", &pid.to_string()])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("signal owned child process"),
    );
    timeout(Duration::from_secs(2), async {
        loop {
            if let Some(status) = signal.0.try_wait().expect("inspect signal helper") {
                assert!(status.success(), "SIGTERM helper failed");
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("signal helper timed out");
    timeout(Duration::from_secs(16), async {
        loop {
            if let Some(status) = child.0.try_wait().expect("inspect server shutdown") {
                assert!(status.success(), "SIGTERM server shutdown failed");
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("server did not drain active and stalled sessions");
}

#[cfg(not(unix))]
async fn terminate(child: &mut Running) {
    child.0.kill().expect("stop owned non-Unix test process");
    child.0.wait().expect("reap owned non-Unix test process");
}
