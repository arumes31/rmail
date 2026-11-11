//! Bounded heartbeat client tests. No public network is used.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rmail::heartbeat::{HeartbeatEndpoint, HeartbeatError, HeartbeatLimits, probe, run};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

const RESPONSE: &[u8] =
    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

async fn serve_once(response: Vec<u8>) -> (SocketAddr, JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut buffer = [0u8; 512];
        loop {
            let read = stream.read(&mut buffer).await.unwrap();
            if read == 0 {
                break;
            }
            request.extend_from_slice(&buffer[..read]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        stream.write_all(&response).await.unwrap();
        stream.shutdown().await.unwrap();
        String::from_utf8_lossy(&request).into_owned()
    });
    (address, handle)
}

fn http_endpoint(address: SocketAddr, path: &str) -> HeartbeatEndpoint {
    HeartbeatEndpoint::parse(&format!("http://{address}{path}")).unwrap()
}

#[tokio::test]
async fn http_probe_sends_get_and_accepts_204() {
    let (address, server) = serve_once(RESPONSE.to_vec()).await;
    let endpoint = http_endpoint(address, "/ping/abc?token=secret");
    let status = probe(
        &endpoint,
        &RootCertStore::empty(),
        HeartbeatLimits::default(),
    )
    .await
    .expect("heartbeat");
    assert_eq!(status, 204);
    let request = server.await.unwrap();
    assert!(
        request.starts_with("GET /ping/abc?token=secret HTTP/1.1\r\n"),
        "{request}"
    );
    assert!(request.contains("Host: 127.0.0.1:"), "{request}");
    assert!(request.contains("Connection: close\r\n"), "{request}");
    assert!(request.ends_with("\r\n\r\n"), "{request}");
}

#[tokio::test]
async fn non_2xx_and_redirects_are_failures() {
    for status in ["503 Service Unavailable", "302 Found"] {
        let response =
            format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let (address, server) = serve_once(response.into_bytes()).await;
        let endpoint = http_endpoint(address, "/ping");
        let error = probe(
            &endpoint,
            &RootCertStore::empty(),
            HeartbeatLimits::default(),
        )
        .await
        .expect_err("non-2xx must fail");
        assert!(
            matches!(
                error,
                HeartbeatError::Status(503) | HeartbeatError::Status(302)
            ),
            "{error:?}"
        );
        let _ = server.await;
    }
}

#[tokio::test]
async fn oversized_response_headers_are_rejected() {
    let mut response = b"HTTP/1.1 200 OK\r\n".to_vec();
    for _ in 0..2000 {
        response.extend_from_slice(b"X-Padding: 0123456789\r\n");
    }
    let (address, server) = serve_once(response).await;
    let endpoint = http_endpoint(address, "/ping");
    let error = probe(
        &endpoint,
        &RootCertStore::empty(),
        HeartbeatLimits::default(),
    )
    .await
    .expect_err("oversized headers must fail");
    assert_eq!(error, HeartbeatError::TooLarge);
    let _ = server.await;
}

fn tls_material() -> (String, Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "rmail heartbeat test CA");
    let ca = params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::from_params(&params, &ca_key);

    let server_key = rcgen::KeyPair::generate().unwrap();
    let mut server_params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    server_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let server = server_params.signed_by(&server_key, &issuer).unwrap();

    (
        ca.pem(),
        vec![server.der().clone(), ca.der().clone()],
        PrivateKeyDer::Pkcs8(server_key.serialize_der().into()),
    )
}

#[tokio::test]
async fn https_probe_verifies_the_supplied_roots() {
    let (ca_pem, chain, key) = tls_material();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (stream, _) = listener.accept().await.unwrap();
            let Ok(mut stream) = acceptor.accept(stream).await else {
                continue;
            };
            let mut buffer = [0u8; 1024];
            let _ = stream.read(&mut buffer).await.unwrap();
            stream.write_all(RESPONSE).await.unwrap();
            stream.shutdown().await.unwrap();
        }
    });

    let endpoint = HeartbeatEndpoint::parse(&format!("https://localhost:{port}/ping")).unwrap();
    let mut roots = RootCertStore::empty();
    let ca = CertificateDer::from(pem_decode(&ca_pem));
    roots.add(ca).unwrap();
    let status = probe(&endpoint, &roots, HeartbeatLimits::default())
        .await
        .expect("private-CA HTTPS heartbeat");
    assert_eq!(status, 204);

    let error = probe(
        &endpoint,
        &RootCertStore::empty(),
        HeartbeatLimits::default(),
    )
    .await
    .expect_err("untrusted certificate must fail");
    assert_eq!(error, HeartbeatError::Tls);
    let _ = server.await;
}

fn pem_decode(pem: &str) -> Vec<u8> {
    let body = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect::<String>();
    base64::Engine::decode(&base64::engine::general_purpose::STANDARD, body).unwrap()
}

#[tokio::test]
async fn run_returns_immediately_when_already_stopped() {
    let (stop, receiver) = tokio::sync::watch::channel(true);
    let _ = stop;
    timeout(
        Duration::from_secs(1),
        run(
            "http://127.0.0.1:1/ping".to_owned(),
            Duration::from_secs(10),
            receiver,
        ),
    )
    .await
    .expect("run stops")
    .expect("clean stop");
}
