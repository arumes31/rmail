use axum::{Router, routing::get};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedKey, DnType, IsCa, Issuer, KeyPair,
    generate_simple_self_signed,
};
use rmail::tls_server::{serve_tls, serve_tls_preloaded};
use rmail_config::TlsFiles;
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use std::{fs, net::SocketAddr, sync::Arc, time::Duration};
use tempfile::{TempDir, tempdir};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::oneshot,
    task::JoinHandle,
    time::{Instant, sleep, timeout},
};
use tokio_rustls::{TlsConnector, client::TlsStream};

const POLL: Duration = Duration::from_millis(20);

fn certificate() -> CertifiedKey<KeyPair> {
    generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap()
}

fn files(directory: &TempDir) -> TlsFiles {
    TlsFiles {
        cert_file: directory.path().join("certificate.pem"),
        key_file: directory.path().join("private-key.pem"),
        chain_file: None,
        policy: rmail_config::TlsPolicy::default(),
    }
}

fn write_certificate(files: &TlsFiles, cert: &CertifiedKey<KeyPair>) {
    fs::write(&files.cert_file, cert.cert.pem()).unwrap();
    fs::write(&files.key_file, cert.signing_key.serialize_pem()).unwrap();
}

fn connector(certificates: &[&CertifiedKey<KeyPair>]) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    for certificate in certificates {
        roots.add(certificate.cert.der().clone()).unwrap();
    }
    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    // Each probe must inspect the currently served certificate, not a resumed session.
    config.resumption = rustls::client::Resumption::disabled();
    TlsConnector::from(Arc::new(config))
}

async fn connect(address: SocketAddr, connector: &TlsConnector) -> TlsStream<TcpStream> {
    timeout(Duration::from_secs(3), async {
        let tcp = TcpStream::connect(address).await.unwrap();
        connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap()
    })
    .await
    .expect("TLS handshake timed out")
}

fn peer_certificate(stream: &TlsStream<TcpStream>) -> &[u8] {
    stream.get_ref().1.peer_certificates().unwrap()[0].as_ref()
}

async fn request(stream: &mut TlsStream<TcpStream>) {
    timeout(Duration::from_secs(3), async {
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
            .await
            .unwrap();
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            assert!(header.len() < 4096, "unexpected HTTP response header size");
            header.push(stream.read_u8().await.unwrap());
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
        assert_eq!(length, b"TLS endpoint alive".len());
        let mut body = vec![0; length];
        stream.read_exact(&mut body).await.unwrap();
        assert_eq!(body, b"TLS endpoint alive");
    })
    .await
    .expect("HTTPS request timed out");
}

struct Running {
    address: SocketAddr,
    shutdown: oneshot::Sender<()>,
    task: JoinHandle<Result<(), &'static str>>,
}

fn start(files: TlsFiles) -> Running {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (shutdown, receiver) = oneshot::channel();
    let app = Router::new().route("/", get(|| async { "TLS endpoint alive" }));
    let task = tokio::spawn(serve_tls(listener, app, files, POLL, async {
        let _ = receiver.await;
    }));
    Running {
        address,
        shutdown,
        task,
    }
}

async fn stop(running: Running) {
    running.shutdown.send(()).unwrap();
    timeout(Duration::from_secs(3), running.task)
        .await
        .expect("idle TLS server did not shut down")
        .unwrap()
        .unwrap();
    assert!(TcpStream::connect(running.address).await.is_err());
}

#[tokio::test]
async fn serves_verified_tls_and_http_then_closes_the_listener_on_shutdown() {
    let directory = tempdir().unwrap();
    let cert = certificate();
    write_certificate(&files(&directory), &cert);
    let running = start(files(&directory));
    let mut stream = connect(running.address, &connector(&[&cert])).await;
    assert_eq!(peer_certificate(&stream), cert.cert.der().as_ref());
    assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
    request(&mut stream).await;
    // An idle keep-alive TLS connection must not prevent graceful shutdown.
    stop(running).await;
    let mut byte = [0];
    let read = timeout(Duration::from_secs(1), stream.read(&mut byte))
        .await
        .unwrap();
    assert!(matches!(read, Ok(0) | Err(_)));
}

#[tokio::test]
async fn rotates_valid_contents_without_restart_and_retains_previous_set_during_partial_updates() {
    let directory = tempdir().unwrap();
    let first = certificate();
    let second = certificate();
    let paths = files(&directory);
    write_certificate(&paths, &first);
    let connector = connector(&[&first, &second]);
    let running = start(files(&directory));
    let mut existing = connect(running.address, &connector).await;
    request(&mut existing).await;

    // A key-only intermediate state does not match the old certificate.
    fs::write(&paths.key_file, second.signing_key.serialize_pem()).unwrap();
    sleep(POLL * 6).await;
    let mut unchanged = connect(running.address, &connector).await;
    assert_eq!(peer_certificate(&unchanged), first.cert.der().as_ref());
    request(&mut unchanged).await;
    drop(unchanged);

    // The watcher must read changed file contents and swap a complete, valid set.
    fs::write(&paths.cert_file, second.cert.pem()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let mut current = connect(running.address, &connector).await;
        if peer_certificate(&current) == second.cert.der().as_ref() {
            request(&mut current).await;
            break;
        }
        assert!(
            Instant::now() < deadline,
            "TLS certificate rotation never became visible"
        );
        sleep(POLL).await;
    }

    // Swapping the acceptor configuration must preserve established connections.
    assert_eq!(peer_certificate(&existing), first.cert.der().as_ref());
    request(&mut existing).await;

    fs::write(&paths.cert_file, b"invalid PEM after rotation").unwrap();
    sleep(POLL * 6).await;
    let mut retained = connect(running.address, &connector).await;
    assert_eq!(peer_certificate(&retained), second.cert.der().as_ref());
    request(&mut retained).await;
    stop(running).await;
}

#[tokio::test]
async fn invalid_initial_material_fails_closed_with_a_redacted_tls_error() {
    let directory = tempdir().unwrap();
    let paths = files(&directory);
    fs::write(&paths.cert_file, b"DO_NOT_EXPOSE_CERTIFICATE_INPUT").unwrap();
    fs::write(&paths.key_file, b"DO_NOT_EXPOSE_PRIVATE_KEY_INPUT").unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let error = serve_tls(listener, Router::new(), paths, POLL, std::future::pending())
        .await
        .unwrap_err();
    assert!(error.contains("TLS"));
    assert!(!error.contains("DO_NOT_EXPOSE"));
    assert!(!error.contains("private-key.pem"));
    assert!(TcpStream::connect(address).await.is_err());
}

#[tokio::test]
async fn starts_from_the_validated_snapshot_and_retains_it_when_files_are_now_invalid() {
    let directory = tempdir().unwrap();
    let cert = certificate();
    let paths = files(&directory);
    write_certificate(&paths, &cert);
    let initial = rmail_tls::load(&paths).unwrap();
    fs::write(&paths.cert_file, b"invalid certificate after preflight").unwrap();
    fs::write(&paths.key_file, b"invalid private key after preflight").unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (shutdown, receiver) = oneshot::channel();
    let app = Router::new().route("/", get(|| async { "TLS endpoint alive" }));
    let task = tokio::spawn(serve_tls_preloaded(
        listener,
        app,
        paths,
        POLL,
        initial,
        async {
            let _ = receiver.await;
        },
    ));
    let running = Running {
        address,
        shutdown,
        task,
    };
    let connector = connector(&[&cert]);
    let mut existing = connect(address, &connector).await;
    assert_eq!(peer_certificate(&existing), cert.cert.der().as_ref());
    request(&mut existing).await;
    sleep(POLL * 6).await;
    let mut fresh = connect(address, &connector).await;
    assert_eq!(peer_certificate(&fresh), cert.cert.der().as_ref());
    request(&mut fresh).await;
    request(&mut existing).await;
    stop(running).await;
}

#[tokio::test]
async fn rotates_only_the_issuer_chain_without_restarting_or_replacing_leaf_and_key() {
    let directory = tempdir().unwrap();
    let issuer_key = KeyPair::generate().unwrap();
    let mut issuer_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    issuer_params
        .distinguished_name
        .push(DnType::CommonName, "TLS rotation test issuer");
    issuer_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    issuer_params.serial_number = Some(1.into());
    let original_issuer = issuer_params.self_signed(&issuer_key).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .signed_by(&leaf_key, &Issuer::from_params(&issuer_params, &issuer_key))
        .unwrap();
    // A renewed certificate for the same issuer subject and public key still
    // validates the unchanged leaf, but has different DER bytes on the wire.
    issuer_params.serial_number = Some(2.into());
    let renewed_issuer = issuer_params.self_signed(&issuer_key).unwrap();
    assert_ne!(original_issuer.der(), renewed_issuer.der());
    let root = CertifiedKey {
        cert: original_issuer,
        signing_key: issuer_key,
    };
    let connector = connector(&[&root]);
    let mut paths = files(&directory);
    let chain_path = directory.path().join("issuer-chain.pem");
    paths.chain_file = Some(chain_path.clone());
    let leaf_path = paths.cert_file.clone();
    let key_path = paths.key_file.clone();
    let leaf_pem = leaf.pem();
    let key_pem = leaf_key.serialize_pem();
    fs::write(&leaf_path, &leaf_pem).unwrap();
    fs::write(&key_path, &key_pem).unwrap();
    fs::write(&chain_path, root.cert.pem()).unwrap();
    let running = start(paths);
    let mut existing = connect(running.address, &connector).await;
    let original_chain = existing.get_ref().1.peer_certificates().unwrap();
    assert_eq!(
        original_chain,
        &[leaf.der().clone(), root.cert.der().clone()]
    );
    request(&mut existing).await;

    fs::write(&chain_path, renewed_issuer.pem()).unwrap();
    timeout(Duration::from_secs(3), async {
        loop {
            let mut current = connect(running.address, &connector).await;
            let chain = current.get_ref().1.peer_certificates().unwrap();
            assert_eq!(chain.len(), 2);
            assert_eq!(chain[0], *leaf.der());
            if chain[1] == *renewed_issuer.der() {
                request(&mut current).await;
                break;
            }
            assert_eq!(chain[1], *root.cert.der());
            sleep(POLL).await;
        }
    })
    .await
    .expect("issuer-only rotation never reached the TLS listener");
    assert_eq!(fs::read(&leaf_path).unwrap(), leaf_pem.as_bytes());
    assert_eq!(fs::read(&key_path).unwrap(), key_pem.as_bytes());
    assert_eq!(
        existing.get_ref().1.peer_certificates().unwrap(),
        &[leaf.der().clone(), root.cert.der().clone()]
    );
    request(&mut existing).await;
    stop(running).await;
}

#[cfg(unix)]
#[tokio::test]
async fn rotates_an_atomic_directory_symlink_without_restarting_or_losing_existing_connections() {
    use std::os::unix::fs::symlink;

    let directory = tempdir().unwrap();
    let first_directory = tempfile::tempdir_in(directory.path()).unwrap();
    let second_directory = tempfile::tempdir_in(directory.path()).unwrap();
    let first = certificate();
    let second = certificate();
    write_certificate(&files(&first_directory), &first);
    write_certificate(&files(&second_directory), &second);
    let current = directory.path().join("current");
    let next = directory.path().join("next");
    symlink(first_directory.path(), &current).unwrap();
    let paths = TlsFiles {
        cert_file: current.join("certificate.pem"),
        key_file: current.join("private-key.pem"),
        chain_file: None,

        policy: rmail_config::TlsPolicy::default(),
    };
    let connector = connector(&[&first, &second]);
    let running = start(paths);
    let mut existing = connect(running.address, &connector).await;
    assert_eq!(peer_certificate(&existing), first.cert.der().as_ref());
    request(&mut existing).await;

    // POSIX rename replaces the directory symlink atomically. The configured
    // certificate/key paths remain identical and the server task stays alive.
    symlink(second_directory.path(), &next).unwrap();
    fs::rename(&next, &current).unwrap();
    timeout(Duration::from_secs(3), async {
        loop {
            let mut fresh = connect(running.address, &connector).await;
            if peer_certificate(&fresh) == second.cert.der().as_ref() {
                request(&mut fresh).await;
                break;
            }
            assert_eq!(peer_certificate(&fresh), first.cert.der().as_ref());
            sleep(POLL).await;
        }
    })
    .await
    .expect("atomic directory symlink rotation never reached the TLS listener");
    assert_eq!(fs::read_link(&current).unwrap(), second_directory.path());
    assert_eq!(peer_certificate(&existing), first.cert.der().as_ref());
    request(&mut existing).await;
    stop(running).await;
}

#[tokio::test]
async fn rejects_zero_poll_interval_instead_of_panicking() {
    let directory = tempdir().unwrap();
    write_certificate(&files(&directory), &certificate());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let result = serve_tls(
        listener,
        Router::new(),
        files(&directory),
        Duration::ZERO,
        std::future::pending(),
    )
    .await;
    assert!(result.is_err());
}

#[tokio::test]
async fn shuts_down_with_an_unfinished_tls_handshake_within_the_deadline() {
    let directory = tempdir().unwrap();
    let cert = certificate();
    write_certificate(&files(&directory), &cert);
    let running = start(files(&directory));
    let mut ready = connect(running.address, &connector(&[&cert])).await;
    request(&mut ready).await;
    drop(ready);
    let mut incomplete = TcpStream::connect(running.address).await.unwrap();
    incomplete.write_all(&[0x16, 0x03]).await.unwrap();
    // A second completed request drives the accept loop beyond the incomplete
    // peer, without sleeping to consume part of its handshake timeout.
    let mut later = connect(running.address, &connector(&[&cert])).await;
    request(&mut later).await;
    drop(later);
    running.shutdown.send(()).unwrap();
    timeout(Duration::from_secs(3), running.task)
        .await
        .expect("TLS shutdown exceeded its deadline")
        .unwrap()
        .unwrap();
    let mut byte = [0];
    let read = timeout(Duration::from_millis(500), incomplete.read(&mut byte))
        .await
        .unwrap();
    assert!(matches!(read, Ok(0) | Err(_)));
    assert!(TcpStream::connect(running.address).await.is_err());
}

#[tokio::test]
async fn an_expired_startup_certificate_is_served_until_a_renewed_one_replaces_it() {
    let directory = tempdir().unwrap();
    let paths = files(&directory);
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(90);
    params.not_after = time::OffsetDateTime::now_utc() - time::Duration::days(1);
    let expired = params.self_signed(&key).unwrap();
    fs::write(&paths.cert_file, expired.pem()).unwrap();
    fs::write(&paths.key_file, key.serialize_pem()).unwrap();
    assert!(
        rmail_tls::load(&paths).is_err(),
        "strict loading refuses it"
    );
    let (initial, outside_validity) = rmail_tls::load_allow_expired(&paths).unwrap();
    assert!(outside_validity);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (shutdown, receiver) = oneshot::channel();
    let app = Router::new().route("/", get(|| async { "TLS endpoint alive" }));
    let task = tokio::spawn(serve_tls_preloaded(
        listener,
        app,
        paths.clone(),
        POLL,
        initial,
        async {
            let _ = receiver.await;
        },
    ));
    let renewed = certificate();
    let connector = connector(&[&renewed]);
    let handshake = || async {
        let tcp = TcpStream::connect(address).await.unwrap();
        timeout(
            Duration::from_secs(3),
            connector.connect(ServerName::try_from("localhost").unwrap(), tcp),
        )
        .await
        .unwrap()
    };
    // The expired certificate is what clients get, through several reload polls.
    sleep(POLL * 6).await;
    assert!(handshake().await.is_err());
    write_certificate(&paths, &renewed);
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut stream = loop {
        if let Ok(stream) = handshake().await {
            break stream;
        }
        assert!(
            Instant::now() < deadline,
            "the renewed certificate never replaced the expired one"
        );
        sleep(POLL).await;
    };
    assert_eq!(peer_certificate(&stream), renewed.cert.der().as_ref());
    request(&mut stream).await;
    stop(Running {
        address,
        shutdown,
        task,
    })
    .await;
}
