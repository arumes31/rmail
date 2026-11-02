//! Real public core listener wire contract; no FakeAuth/grant or accepted-state seeding.
//! Core MAIL/RCPT admission does not execute the full vendor hook or queue chain.
#![cfg(target_os = "linux")]

#[path = "../../tests/support/projection_fixture.rs"]
pub(super) mod fixture;

use super::{
    MailRcptCoreConfig, MailRcptCoreServices, SenderInputSettings, SubmissionMode,
    serve_mail_rcpt_core,
};
use crate::{
    data_headers::{DataCollectionProfile, DataCollectorLimits},
    header_decode::{HeaderDecodeFactory, HeaderDecodeLimits},
    identity_import::{ImportLimits, capture_identity_snapshot},
    identity_projection::{
        ActivationPolicy, StageLimits, activate_initial_identity_generation,
        stage_identity_projection,
    },
    message_stream::{MessageStreamProfile, SpoolService, StreamLimits},
    mime_body::{BodyFactory, BodyLimits, BodyProfile},
    smtp_auth::{RecipientLimits, SmtpAuthPolicy, SmtpAuthenticator},
    smtp_input::BufferEncoding,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use mailtron_config::{SmtpAddressProfile, SmtpInputProfile};
use mailtron_legacy::{
    descriptor::{DescriptorLimits, validate_descriptor},
    identity_projection::{ProjectionLimits, prepare_identity_projection},
};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName},
};
use sqlx::{ConnectOptions, Connection, PgConnection, postgres::PgConnectOptions};
use std::{num::NonZeroU64, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    time::timeout,
};
use tokio_rustls::TlsConnector;

const WAIT: Duration = Duration::from_secs(10);
pub(super) const USER: &str = "a@example.invalid";
pub(super) const PASSWORD: &[u8] = b"Mailtron-synthetic-login-42";
const HASH: &str = "$6$MailtronTest$CDf1EsS1JQHCMCbqPlUbCYMDvVHvCbIo02hJ7CCAeX10fLrxtIekp8Q65jIo2hNeOYHzMcjUDELXa1.Dwn8s60";

fn required(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("isolated envelope-core fixture missing {name}"))
}

pub(super) async fn prepare_database() -> SmtpAuthenticator {
    let url = required("MAILTRON_TEST_MIGRATOR_URL");
    crate::migration::run(&url)
        .await
        .expect("isolated core migrations");
    let snapshot = fixture::candidate();
    let descriptor = fixture::expected();
    let validated =
        validate_descriptor(&snapshot, &descriptor, DescriptorLimits::default()).unwrap();
    let mapping = fixture::mapping(&descriptor);
    let projection =
        prepare_identity_projection(&validated, &mapping, ProjectionLimits::default()).unwrap();
    const SOURCE: &str = "envelope-core-wire-fixture";
    capture_identity_snapshot(&url, SOURCE, &validated, ImportLimits::default())
        .await
        .unwrap();
    stage_identity_projection(&url, SOURCE, &projection, StageLimits::default())
        .await
        .unwrap();
    activate_initial_identity_generation(
        &url,
        SOURCE,
        &projection,
        1,
        ActivationPolicy {
            min_uid: 8,
            max_uid: 1004,
            min_gid: 8,
            max_gid: 1004,
            home_root: "/data/domains",
            allow_empty: false,
        },
        StageLimits::default(),
    )
    .await
    .expect("actual initial fixture activation");
    let options = url
        .parse::<PgConnectOptions>()
        .unwrap_or_else(|_| panic!("invalid isolated maintenance configuration"))
        .options([("statement_timeout", "5000"), ("lock_timeout", "3000")])
        .disable_statement_logging();
    let mut owner = timeout(WAIT, PgConnection::connect_with(&options))
        .await
        .expect("fixture maintenance connection timeout")
        .unwrap_or_else(|_| panic!("fixture maintenance connection failed"));
    // These are real operational row changes in a fresh isolated fixture,
    // preceding all AUTH/resolver work; no source/grant proof is fabricated.
    sqlx::query(
        "UPDATE mailtron.identity_users SET password=$1,disabled=false,
        redirect_only=false,redirect_to_legacy=NULL,discard=false,internal_only=false
        WHERE address=$2",
    )
    .bind(HASH)
    .bind(USER)
    .execute(&mut owner)
    .await
    .unwrap();
    sqlx::raw_sql(
        "UPDATE mailtron.identity_domains SET name='example.invalid',disabled=false,
        forward=false,domain_bin=false,force_route=false WHERE lower(name)='example.invalid';
        INSERT INTO mailtron.smtp_recipient_policy
        (singleton,enabled,profile,source_key,authenticated_relay,policy_version)
        VALUES(true,true,'LegacyRecipientV1','envelope-core-wire',false,1)",
    )
    .execute(&mut owner)
    .await
    .expect("actual local-recipient policy setup");
    owner.close().await.unwrap();
    SmtpAuthenticator::new(
        &required("MAILTRON_TEST_APP_URL"),
        SmtpAuthPolicy::default(),
    )
    .expect("actual application authenticator")
}

pub(super) fn core_config() -> MailRcptCoreConfig {
    MailRcptCoreConfig {
        input: SenderInputSettings {
            mail: SmtpInputProfile {
                rfc1869_strict: true,
                address_profile: SmtpAddressProfile::Strict,
                max_message_bytes: 1024,
                max_command_bytes: 65_536,
            },
            data: DataCollectionProfile {
                transaction_encoding: BufferEncoding::Utf8,
                source_max_header_lines: Some(1000),
                max_message_bytes: NonZeroU64::new(1024),
                max_mime_parts: 1000,
            },
            collection: DataCollectorLimits::default(),
            decoding: HeaderDecodeLimits::default(),
        },
        stream_profile: MessageStreamProfile {
            spool_after: Some(0),
        },
        stream_limits: StreamLimits::default(),
        recipient_limits: RecipientLimits::default(),
        max_recipients: 16,
        max_recipient_bytes: 65_536,
    }
}

pub(super) fn certificate() -> (Arc<rustls::ServerConfig>, CertificateDer<'static>) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let certificate = certified.cert.der().clone();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![certificate.clone()],
        PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()).into(),
    )
    .unwrap();
    (Arc::new(config), certificate)
}

pub(super) fn connector(certificate: CertificateDer<'static>) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.add(certificate).unwrap();
    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    TlsConnector::from(Arc::new(config))
}

async fn response<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
    timeout(WAIT, async {
        let mut all = Vec::new();
        loop {
            let start = all.len();
            loop {
                assert!(all.len() < 65_536, "bounded core SMTP reply exceeded limit");
                let byte = stream
                    .read_u8()
                    .await
                    .expect("actual core reply read failed");
                all.push(byte);
                if byte == b'\n' {
                    break;
                }
            }
            assert!(all.len() - start >= 5, "invalid core reply framing");
            assert!(all.ends_with(b"\r\n"), "invalid core reply line ending");
            if all[start + 3] == b' ' {
                return all;
            }
            assert_eq!(all[start + 3], b'-', "invalid multiline core reply");
        }
    })
    .await
    .expect("actual core reply timeout")
}

pub(super) async fn expect<S: AsyncRead + Unpin>(stream: &mut S, code: &[u8; 3]) {
    let reply = response(stream).await;
    assert_eq!(&reply[..3], code, "unexpected actual core SMTP status");
    assert!(
        !reply.windows(4).any(|bytes| bytes == b"354 "),
        "core must never enter DATA"
    );
}

pub(super) async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    bytes: &[u8],
    code: &[u8; 3],
) {
    timeout(WAIT, stream.write_all(bytes))
        .await
        .expect("core command write timeout")
        .expect("actual core command write failed");
    expect(stream, code).await;
}

pub(super) async fn authenticate<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) {
    let mut credentials = Vec::new();
    credentials.push(0);
    credentials.extend_from_slice(USER.as_bytes());
    credentials.push(0);
    credentials.extend_from_slice(PASSWORD);
    let command = format!("AUTH PLAIN {}\r\n", STANDARD.encode(&credentials));
    exchange(stream, command.as_bytes(), b"235").await;
}

pub(super) async fn set_fixture_disabled(disabled: bool) {
    let options = required("MAILTRON_TEST_MIGRATOR_URL")
        .parse::<PgConnectOptions>()
        .unwrap_or_else(|_| panic!("invalid isolated revocation configuration"))
        .options([("statement_timeout", "5000"), ("lock_timeout", "3000")])
        .disable_statement_logging();
    timeout(WAIT, async {
        let mut maintenance = PgConnection::connect_with(&options)
            .await
            .unwrap_or_else(|_| panic!("isolated revocation connection failed"));
        let changed =
            sqlx::query("UPDATE mailtron.identity_users SET disabled=$1 WHERE address=$2")
                .bind(disabled)
                .bind(USER)
                .execute(&mut maintenance)
                .await
                .expect("actual isolated credential revocation failed");
        assert_eq!(changed.rows_affected(), 1);
        maintenance
            .close()
            .await
            .expect("close revocation connection");
    })
    .await
    .expect("isolated revocation operation timeout");
}

async fn exercise_authenticated<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) {
    exchange(stream, b"MAIL FROM:<a@example.invalid>\r\n", b"250").await;
    exchange(stream, b"MAIL WRONG\r\n", b"501").await;
    exchange(stream, b"RCPT TO:<a@example.invalid>\r\n", b"250").await;
    exchange(
        stream,
        b"MAIL FROM:<a@example.invalid> SIZE=1025\r\n",
        b"550",
    )
    .await;
    exchange(stream, b"RCPT TO:<a@example.invalid>\r\n", b"250").await;
    exchange(stream, b"RCPT TO:<missing@example.invalid>\r\n", b"550").await;
    exchange(stream, b"RCPT TO:<a@example.invalid>\r\n", b"250").await;
    // Actual selected Source AUTH origin admits a remote observation, while
    // the declared resolver-only fixture flag remains false.
    exchange(stream, b"RCPT TO:<outside@external.invalid>\r\n", b"250").await;
    exchange(stream, b"DATA\r\n", b"451").await;
    // A new valid MAIL resets the actual old accepted-recipient set.
    exchange(stream, b"MAIL FROM:<next@example.invalid>\r\n", b"250").await;
    exchange(stream, b"DATA\r\n", b"503").await;
    exchange(stream, b"RCPT TO:<a@example.invalid>\r\n", b"250").await;
    exchange(stream, b"RSET unexpected\r\n", b"501").await;
    exchange(stream, b"DATA\r\n", b"451").await;
    exchange(stream, b"RSET\r\n", b"250").await;
    exchange(stream, b"RCPT TO:<a@example.invalid>\r\n", b"503").await;
    exchange(stream, b"DATA\r\n", b"503").await;
    // Both greetings clear the envelope while retaining the real AUTH grant.
    for greeting in [b"EHLO localhost\r\n".as_slice(), b"HELO localhost\r\n"] {
        exchange(stream, b"MAIL FROM:<a@example.invalid>\r\n", b"250").await;
        exchange(stream, b"RCPT TO:<a@example.invalid>\r\n", b"250").await;
        exchange(stream, greeting, b"250").await;
        exchange(stream, b"RCPT TO:<a@example.invalid>\r\n", b"503").await;
        exchange(stream, b"DATA\r\n", b"503").await;
    }
    exchange(stream, b"MAIL FROM:<a@example.invalid>\r\n", b"250").await;
    exchange(stream, b"RCPT TO:<a@example.invalid>\r\n", b"250").await;
    set_fixture_disabled(true).await;
    exchange(stream, b"DATA\r\n", b"530").await;
    set_fixture_disabled(false).await;
    // Re-enabling the actual account cannot resurrect the selected old grant
    // or its old envelope. Only a fresh, real AUTH may establish a new grant.
    exchange(stream, b"MAIL FROM:<a@example.invalid>\r\n", b"530").await;
    exchange(stream, b"EHLO localhost\r\n", b"250").await;
    authenticate(stream).await;
    exchange(stream, b"RCPT TO:<a@example.invalid>\r\n", b"503").await;
    exchange(stream, b"QUIT\r\n", b"221").await;
}

#[tokio::test]
#[ignore = "requires fresh real isolated PostgreSQL and actual Linux codec"]
async fn mail_rcpt_core_postgres_wire_contract() {
    let auth = prepare_database().await;
    let factory = Arc::new(
        HeaderDecodeFactory::new()
            .await
            .expect("actual pinned codec factory"),
    );
    let body = BodyFactory::new(
        Arc::clone(&factory),
        BodyProfile::default(),
        BodyLimits::default(),
    )
    .unwrap();
    let directory = tempfile::tempdir().unwrap();
    let spool = SpoolService::new(directory.path().to_path_buf(), 4).unwrap();
    let services = Arc::new(MailRcptCoreServices::new(body, spool, core_config()).unwrap());
    let (tls, certificate) = certificate();
    let client = connector(certificate);
    for mode in [SubmissionMode::ImplicitTls, SubmissionMode::StartTls] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (tls_sender, tls_receiver) = watch::channel(Arc::clone(&tls));
        let (stop_sender, stop_receiver) = watch::channel(false);
        let server_auth = auth.clone();
        let server_services = Arc::clone(&services);
        let server = tokio::spawn(async move {
            serve_mail_rcpt_core(
                listener,
                mode,
                tls_receiver,
                server_auth,
                server_services,
                stop_receiver,
            )
            .await
        });
        let mut tcp = timeout(WAIT, TcpStream::connect(address))
            .await
            .unwrap()
            .unwrap();
        if matches!(mode, SubmissionMode::StartTls) {
            expect(&mut tcp, b"220").await;
            exchange(&mut tcp, b"EHLO localhost\r\n", b"250").await;
            exchange(&mut tcp, b"AUTH PLAIN\r\n", b"530").await;
            exchange(&mut tcp, b"STARTTLS\r\n", b"220").await;
        }
        let mut secure = timeout(
            WAIT,
            client.connect(ServerName::try_from("localhost").unwrap(), tcp),
        )
        .await
        .expect("actual client TLS handshake timeout")
        .expect("actual client TLS handshake failed");
        if matches!(mode, SubmissionMode::ImplicitTls) {
            expect(&mut secure, b"220").await;
        }
        // The post-TLS transport requires a fresh greeting and actual AUTH.
        exchange(&mut secure, b"EHLO localhost\r\n", b"250").await;
        exchange(&mut secure, b"MAIL FROM:<a@example.invalid>\r\n", b"530").await;
        authenticate(&mut secure).await;
        exchange(&mut secure, b"RCPT TO:<a@example.invalid>\r\n", b"503").await;
        exercise_authenticated(&mut secure).await;
        drop(secure);
        stop_sender.send(true).unwrap();
        timeout(WAIT, server)
            .await
            .expect("actual core listener shutdown timeout")
            .expect("actual core listener task failed")
            .expect("actual core listener failed");
        drop(tls_sender);
    }
    let mut services = Arc::try_unwrap(services).unwrap_or_else(|_| {
        panic!("listener retained concrete core services after joined shutdown")
    });
    services
        .shutdown()
        .await
        .expect("actual core resource shutdown");
    drop(services);
    factory.close().await.unwrap();
    assert!(
        std::fs::read_dir(directory.path())
            .unwrap()
            .next()
            .is_none()
    );
}
