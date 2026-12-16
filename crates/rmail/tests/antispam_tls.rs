//! TLS/mTLS transport tests for the local antispam sidecar client.
//!
//! A local rustls server proves the bounded PEM loader, hostname/IP validation,
//! certificate verification, optional client authentication and the existing
//! HTTP exchange over a TLS stream. The real Laya/llama containers still speak
//! cleartext on the internal lab network; switching them to TLS is a separate
//! deployment step.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    SanType,
};
use rmail::antispam::{ClientError, HttpClient, SidecarEndpoint, SidecarTls};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;

const RESPONSE: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";

struct Pki {
    ca_der: Vec<u8>,
    ca_pem: String,
    server_der: Vec<u8>,
    server_key_der: Vec<u8>,
    client_pem: String,
    client_key_pem: String,
}

fn generate_pki() -> Pki {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "rmail antispam test CA");
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

    let server_key = KeyPair::generate().unwrap();
    let mut server_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    server_params
        .distinguished_name
        .push(DnType::CommonName, "rmail antispam test server");
    server_params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let server = server_params.signed_by(&server_key, &ca_issuer).unwrap();

    let client_key = KeyPair::generate().unwrap();
    let mut client_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    client_params
        .distinguished_name
        .push(DnType::CommonName, "rmail antispam test client");
    let client = client_params.signed_by(&client_key, &ca_issuer).unwrap();

    Pki {
        ca_der: ca.der().to_vec(),
        ca_pem: ca.pem(),
        server_der: server.der().to_vec(),
        server_key_der: server_key.serialize_der(),
        client_pem: client.pem(),
        client_key_pem: client_key.serialize_pem(),
    }
}

fn server_config(pki: &Pki, require_client: bool) -> Arc<ServerConfig> {
    let provider = Arc::new(rmail_tls::crypto_provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap();
    let builder = if require_client {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(pki.ca_der.clone())).unwrap();
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .unwrap();
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };
    let certs = vec![CertificateDer::from(pki.server_der.clone())];
    let key = PrivatePkcs8KeyDer::from(pki.server_key_der.clone());
    Arc::new(builder.with_single_cert(certs, key.into()).unwrap())
}

async fn serve_once(config: Arc<ServerConfig>) -> (u16, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = TlsAcceptor::from(config);
    let handle = tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let Ok(mut stream) = acceptor.accept(tcp).await else {
            return;
        };
        let mut request = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            let read = match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => return,
                Ok(read) => read,
            };
            request.extend_from_slice(&buffer[..read]);
            if request.len() > 64 * 1024 || request.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let _ = stream.write_all(RESPONSE).await;
        let _ = stream.shutdown().await;
    });
    (port, handle)
}

fn endpoint(port: u16, tls: SidecarTls) -> SidecarEndpoint {
    SidecarEndpoint::parse_tls(&format!("https://127.0.0.1:{port}/v1/systemone"), tls).unwrap()
}

async fn post(endpoint: SidecarEndpoint) -> Result<Vec<u8>, ClientError> {
    let client = HttpClient::new(endpoint, 1024)?;
    let response = client
        .post_json(
            b"{\"state\":\"test\"}",
            Instant::now() + Duration::from_secs(5),
        )
        .await?;
    assert_eq!(response.status, 200);
    Ok(response.body)
}

#[tokio::test]
async fn tls_round_trip_verifies_the_private_ca_and_ip_san() {
    let pki = generate_pki();
    let (port, server) = serve_once(server_config(&pki, false)).await;
    let tls = SidecarTls::from_pem(pki.ca_pem.as_bytes(), None, None).unwrap();
    let body = post(endpoint(port, tls)).await.expect("TLS request");
    assert_eq!(body.as_slice(), b"{\"ok\":true}");
    server.await.unwrap();
}

#[tokio::test]
async fn mutual_tls_presents_the_client_certificate() {
    let pki = generate_pki();
    let (port, server) = serve_once(server_config(&pki, true)).await;
    let tls = SidecarTls::from_pem(
        pki.ca_pem.as_bytes(),
        Some(pki.client_pem.as_bytes()),
        Some(pki.client_key_pem.as_bytes()),
    )
    .unwrap();
    let body = post(endpoint(port, tls)).await.expect("mTLS request");
    assert_eq!(body.as_slice(), b"{\"ok\":true}");
    server.await.unwrap();
}

#[tokio::test]
async fn mutual_tls_without_a_client_certificate_is_rejected() {
    let pki = generate_pki();
    let (port, server) = serve_once(server_config(&pki, true)).await;
    let tls = SidecarTls::from_pem(pki.ca_pem.as_bytes(), None, None).unwrap();
    let result = post(endpoint(port, tls)).await;
    assert!(
        matches!(result, Err(ClientError::Tls) | Err(ClientError::Io)),
        "a server requiring client auth must reject an anonymous client: {result:?}"
    );
    let _ = server.await;
}

#[tokio::test]
async fn wrong_root_ca_fails_closed() {
    let pki = generate_pki();
    let other = generate_pki();
    let (port, server) = serve_once(server_config(&pki, false)).await;
    let tls = SidecarTls::from_pem(other.ca_pem.as_bytes(), None, None).unwrap();
    let result = post(endpoint(port, tls)).await;
    assert!(
        matches!(result, Err(ClientError::Tls) | Err(ClientError::Io)),
        "a server certificate signed by another CA must be rejected: {result:?}"
    );
    let _ = server.await;
}

#[tokio::test]
async fn malformed_or_incomplete_pem_is_rejected() {
    let ca = generate_pki().ca_pem;
    assert!(SidecarTls::from_pem(b"", None, None).is_err());
    assert!(SidecarTls::from_pem(b"not a certificate", None, None).is_err());
    assert!(
        SidecarTls::from_pem(
            b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----",
            None,
            None
        )
        .is_err()
    );
    assert!(SidecarTls::from_pem(ca.as_bytes(), Some(b"cert"), None).is_err());
    assert!(SidecarTls::from_pem(ca.as_bytes(), None, Some(b"key")).is_err());
    assert!(
        SidecarTls::from_pem(
            ca.as_bytes(),
            Some(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"),
            Some(
                b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----"
            )
        )
        .is_err()
    );
    assert!(
        SidecarTls::from_pem(
            b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----",
            None,
            None
        )
        .is_err()
    );
    let oversized = vec![b'A'; 65 * 1024];
    assert!(SidecarTls::from_pem(&oversized, None, None).is_err());
}

#[tokio::test]
async fn endpoint_debug_redacts_tls_material_and_rejects_scheme_mismatch() {
    let pki = generate_pki();
    let tls = SidecarTls::from_pem(pki.ca_pem.as_bytes(), None, None).unwrap();
    let endpoint = endpoint(8443, tls.clone());
    let rendered = format!("{endpoint:?} {tls:?}");
    assert!(rendered.contains("tls: true"));
    assert!(!rendered.contains("CERTIFICATE"));
    assert!(!rendered.contains("BEGIN"));
    assert!(SidecarEndpoint::parse("https://127.0.0.1:8443/v1/systemone").is_err());
    assert!(SidecarEndpoint::parse_tls("http://127.0.0.1:8000/v1/systemone", tls).is_err());
    let plain = SidecarEndpoint::parse("http://127.0.0.1:8000/v1/systemone").unwrap();
    assert!(format!("{plain:?}").contains("tls: false"));
}

#[tokio::test]
async fn tls_handshake_is_bound_by_the_request_deadline() {
    let pki = generate_pki();
    let tls = SidecarTls::from_pem(pki.ca_pem.as_bytes(), None, None).unwrap();
    // A listener that accepts TCP but never completes a handshake.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let keep_open = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        drop(stream);
    });
    let client = HttpClient::new(endpoint(port, tls), 1024).unwrap();
    let started = Instant::now();
    let result = client
        .post_json(b"{}", started + Duration::from_millis(200))
        .await;
    assert_eq!(result, Err(ClientError::Timeout));
    assert!(started.elapsed() < Duration::from_secs(2));
    keep_open.abort();
}
