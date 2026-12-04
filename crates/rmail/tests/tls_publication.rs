use axum::{Router, routing::get};
use rcgen::{CertifiedKey, KeyPair, generate_simple_self_signed};
use rmail::tls_server::{TlsSource, serve_tls_source_published};
use rmail_config::TlsFiles;
use rustls::{ClientConfig, RootCertStore, ServerConfig, pki_types::ServerName};
use std::{fs, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    net::TcpStream,
    sync::{oneshot, watch},
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const POLL: Duration = Duration::from_millis(20);
const DEADLINE: Duration = Duration::from_secs(3);

fn certificate() -> CertifiedKey<KeyPair> {
    generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap()
}

fn write_certificate(paths: &TlsFiles, cert: &CertifiedKey<KeyPair>) {
    fs::write(&paths.cert_file, cert.cert.pem()).unwrap();
    fs::write(&paths.key_file, cert.signing_key.serialize_pem()).unwrap();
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
    config.resumption = rustls::client::Resumption::disabled();
    TlsConnector::from(Arc::new(config))
}

async fn published_certificate(config: Arc<ServerConfig>, connector: &TlsConnector) -> Vec<u8> {
    assert!(config.alpn_protocols.is_empty());
    let (client, server) = duplex(64 * 1024);
    timeout(DEADLINE, async {
        let acceptor = TlsAcceptor::from(config);
        let (client, server) = tokio::join!(
            connector.connect(ServerName::try_from("localhost").unwrap(), client),
            acceptor.accept(server)
        );
        let client = client.unwrap();
        let _server = server.unwrap();
        assert_eq!(client.get_ref().1.alpn_protocol(), None);
        client.get_ref().1.peer_certificates().unwrap()[0]
            .as_ref()
            .to_vec()
    })
    .await
    .expect("published config handshake timed out")
}

async fn https_certificate(address: SocketAddr, connector: &TlsConnector) -> Vec<u8> {
    timeout(DEADLINE, async {
        let tcp = TcpStream::connect(address).await.unwrap();
        let mut stream = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
        let certificate = stream.get_ref().1.peer_certificates().unwrap()[0]
            .as_ref()
            .to_vec();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200 "));
        assert!(response.ends_with(b"alive"));
        certificate
    })
    .await
    .expect("HTTPS probe timed out")
}

#[tokio::test]
async fn publishes_initial_and_rotated_raw_tls_retains_on_rejection_and_preserves_http_alpn() {
    let directory = tempfile::tempdir().unwrap();
    let paths = TlsFiles {
        cert_file: directory.path().join("certificate.pem"),
        key_file: directory.path().join("key.pem"),
        chain_file: None,

        policy: rmail_config::TlsPolicy::default(),
    };
    let first = certificate();
    let second = certificate();
    write_certificate(&paths, &first);
    let initial = rmail_tls::load(&paths).unwrap();
    let raw_initial = Arc::clone(&initial.server_config);
    let (published, mut receiver) = watch::channel(Arc::clone(&raw_initial));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (shutdown, stopping) = oneshot::channel();
    let task = tokio::spawn(serve_tls_source_published(
        listener,
        Router::new().route("/", get(|| async { "alive" })),
        TlsSource::File(paths.clone()),
        POLL,
        initial,
        (published, Default::default()),
        async {
            let _ = stopping.await;
        },
    ));
    timeout(DEADLINE, receiver.changed())
        .await
        .expect("initial validated config was not published")
        .unwrap();
    let received = Arc::clone(&receiver.borrow_and_update());
    assert!(Arc::ptr_eq(&raw_initial, &received));
    let client = connector(&[&first, &second]);
    assert_eq!(
        published_certificate(received, &client).await,
        first.cert.der().as_ref()
    );
    assert_eq!(
        https_certificate(address, &client).await,
        first.cert.der().as_ref()
    );
    assert!(
        timeout(POLL * 6, receiver.changed()).await.is_err(),
        "unchanged files must not republish"
    );

    fs::write(&paths.key_file, second.signing_key.serialize_pem()).unwrap();
    assert!(
        timeout(POLL * 6, receiver.changed()).await.is_err(),
        "mismatched key must not publish"
    );
    assert!(Arc::ptr_eq(&raw_initial, &receiver.borrow()));
    assert_eq!(
        https_certificate(address, &client).await,
        first.cert.der().as_ref()
    );

    fs::write(&paths.cert_file, second.cert.pem()).unwrap();
    timeout(DEADLINE, receiver.changed())
        .await
        .unwrap()
        .unwrap();
    let rotated = Arc::clone(&receiver.borrow_and_update());
    assert!(!Arc::ptr_eq(&raw_initial, &rotated));
    assert_eq!(
        published_certificate(Arc::clone(&rotated), &client).await,
        second.cert.der().as_ref()
    );
    assert_eq!(
        https_certificate(address, &client).await,
        second.cert.der().as_ref()
    );

    fs::write(&paths.cert_file, b"invalid PEM").unwrap();
    assert!(
        timeout(POLL * 6, receiver.changed()).await.is_err(),
        "invalid certificate must not publish"
    );
    assert!(Arc::ptr_eq(&rotated, &receiver.borrow()));
    assert_eq!(
        https_certificate(address, &client).await,
        second.cert.der().as_ref()
    );
    assert!(raw_initial.alpn_protocols.is_empty());
    assert!(rotated.alpn_protocols.is_empty());
    shutdown.send(()).unwrap();
    timeout(DEADLINE, task).await.unwrap().unwrap().unwrap();
    assert!(receiver.changed().await.is_err());
}
