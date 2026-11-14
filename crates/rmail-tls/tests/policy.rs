//! TLS policy negotiation tests: minimum version and cipher allowlist.
//!
//! The handshake is driven in memory so the test needs no sockets, runtime or
//! external trust store. Certificates are generated locally with rcgen.

use std::sync::Arc;

use rmail_config::{TlsMinVersion, TlsPolicy};
use rmail_tls::{TlsError, validate_pem_with_policy};
use rustls::pki_types::ServerName;
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection,
    SupportedCipherSuite, SupportedProtocolVersion,
};

fn provider_with(suite: Option<rustls::CipherSuite>) -> rustls::crypto::CryptoProvider {
    let mut provider = rustls::crypto::ring::default_provider();
    if let Some(suite) = suite {
        provider
            .cipher_suites
            .retain(|candidate| candidate.suite() == suite);
    }
    provider
}

fn client(
    roots: RootCertStore,
    versions: &[&'static SupportedProtocolVersion],
    suite: Option<rustls::CipherSuite>,
) -> Arc<ClientConfig> {
    let config = ClientConfig::builder_with_provider(Arc::new(provider_with(suite)))
        .with_protocol_versions(versions)
        .expect("client protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config)
}

fn server(bytes: (&[u8], &[u8]), policy: &TlsPolicy) -> Arc<ServerConfig> {
    validate_pem_with_policy(bytes.0.to_vec(), bytes.1.to_vec(), None, policy)
        .expect("server TLS policy")
        .into_loaded()
        .server_config
}

fn material() -> (String, String, RootCertStore) {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert_pem = certificate.cert.pem();
    let key_pem = certificate.signing_key.serialize_pem();
    let mut roots = RootCertStore::empty();
    roots.add(certificate.cert.der().clone()).unwrap();
    (cert_pem, key_pem, roots)
}

/// Drive both rustls connections without sockets. Returns the client's
/// negotiated suite when the handshake completes.
fn handshake(
    server: Arc<ServerConfig>,
    client: Arc<ClientConfig>,
) -> Result<Option<SupportedCipherSuite>, String> {
    let mut server = ServerConnection::new(server).map_err(|error| error.to_string())?;
    let mut client = ClientConnection::new(client, ServerName::try_from("localhost").unwrap())
        .map_err(|error| error.to_string())?;
    for _ in 0..32 {
        let mut client_to_server = Vec::new();
        while client.wants_write() {
            client
                .write_tls(&mut client_to_server)
                .map_err(|error| error.to_string())?;
        }
        if !client_to_server.is_empty() {
            let mut slice = client_to_server.as_slice();
            server
                .read_tls(&mut slice)
                .map_err(|error| error.to_string())?;
            server
                .process_new_packets()
                .map_err(|error| error.to_string())?;
        }
        let mut server_to_client = Vec::new();
        while server.wants_write() {
            server
                .write_tls(&mut server_to_client)
                .map_err(|error| error.to_string())?;
        }
        if !server_to_client.is_empty() {
            let mut slice = server_to_client.as_slice();
            client
                .read_tls(&mut slice)
                .map_err(|error| error.to_string())?;
            client
                .process_new_packets()
                .map_err(|error| error.to_string())?;
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(client.negotiated_cipher_suite());
        }
        if client_to_server.is_empty() && server_to_client.is_empty() {
            return Err("handshake stalled".to_owned());
        }
    }
    Err("handshake did not complete".to_owned())
}

#[test]
fn default_policy_accepts_tls13_and_tls12() {
    let (cert, key, roots) = material();
    let server = server((cert.as_bytes(), key.as_bytes()), &TlsPolicy::default());

    let tls13 = handshake(
        server.clone(),
        client(roots.clone(), &[&rustls::version::TLS13], None),
    )
    .expect("TLS 1.3 handshake");
    assert!(
        matches!(
            tls13.map(|suite| suite.suite()),
            Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384)
                | Some(rustls::CipherSuite::TLS13_AES_128_GCM_SHA256)
                | Some(rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256)
        ),
        "TLS 1.3 must negotiate a TLS 1.3 suite"
    );

    handshake(server, client(roots, &[&rustls::version::TLS12], None)).expect("TLS 1.2 handshake");
}

#[test]
fn minimum_tls13_rejects_a_tls12_only_client() {
    let (cert, key, roots) = material();
    let policy = TlsPolicy {
        min_version: TlsMinVersion::Tls13,
        cipher_suites: Vec::new(),
    };
    let server = server((cert.as_bytes(), key.as_bytes()), &policy);
    assert!(
        handshake(
            server.clone(),
            client(roots.clone(), &[&rustls::version::TLS12], None)
        )
        .is_err(),
        "TLS 1.2 client must be rejected"
    );
    handshake(server, client(roots, &[&rustls::version::TLS13], None))
        .expect("TLS 1.3 client accepted");
}

#[test]
fn cipher_allowlist_is_exact_and_fails_closed() {
    let (cert, key, roots) = material();
    let policy = TlsPolicy {
        min_version: TlsMinVersion::Tls13,
        cipher_suites: vec!["TLS_AES_256_GCM_SHA384".to_owned()],
    };
    let server = server((cert.as_bytes(), key.as_bytes()), &policy);

    assert!(
        handshake(
            server.clone(),
            client(
                roots.clone(),
                &[&rustls::version::TLS13],
                Some(rustls::CipherSuite::TLS13_AES_128_GCM_SHA256),
            ),
        )
        .is_err(),
        "a suite outside the allowlist must not negotiate"
    );
    let negotiated = handshake(
        server,
        client(
            roots,
            &[&rustls::version::TLS13],
            Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384),
        ),
    )
    .expect("allowlisted suite negotiates");
    assert_eq!(
        negotiated.map(|suite| suite.suite()),
        Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384)
    );
}

#[test]
fn unknown_and_version_disabled_suites_are_rejected_when_loading() {
    let (cert, key, _) = material();
    for policy in [
        TlsPolicy {
            min_version: TlsMinVersion::Tls12,
            cipher_suites: vec!["TLS_NOT_A_REAL_SUITE".to_owned()],
        },
        TlsPolicy {
            min_version: TlsMinVersion::Tls13,
            cipher_suites: vec!["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".to_owned()],
        },
        TlsPolicy {
            min_version: TlsMinVersion::Tls12,
            cipher_suites: vec![
                "TLS_AES_256_GCM_SHA384".to_owned(),
                "TLS_AES_256_GCM_SHA384".to_owned(),
            ],
        },
    ] {
        assert!(matches!(
            validate_pem_with_policy(
                cert.as_bytes().to_vec(),
                key.as_bytes().to_vec(),
                None,
                &policy
            ),
            Err(TlsError::InvalidPolicy)
        ));
    }
}

#[test]
fn empty_policy_keeps_provider_defaults() {
    let (cert, key, _) = material();
    let policy = TlsPolicy {
        min_version: TlsMinVersion::Tls13,
        cipher_suites: Vec::new(),
    };
    let loaded = validate_pem_with_policy(
        cert.as_bytes().to_vec(),
        key.as_bytes().to_vec(),
        None,
        &policy,
    )
    .expect("empty allowlist uses defaults");
    assert_eq!(loaded.fingerprint().len(), 32);
}
