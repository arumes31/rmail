//! Real AUTH-origin relay admission in the existing Core listener, not DATA readiness.
//! The resolver observation fixture deliberately keeps authenticated_relay=false;
//! that flag is not the Source auth_base origin that follows actual235.
#![cfg(target_os = "linux")]

use super::{
    MailRcptCoreServices, SubmissionMode,
    envelope_core_tests::{
        USER, authenticate, certificate, connector, core_config, exchange, expect,
        prepare_database, set_fixture_disabled,
    },
    serve_mail_rcpt_core,
};
use crate::{
    header_decode::HeaderDecodeFactory,
    message_stream::SpoolService,
    mime_body::{BodyFactory, BodyLimits, BodyProfile},
};
use rustls::pki_types::ServerName;
use sqlx::{ConnectOptions, Connection, PgConnection, postgres::PgConnectOptions};
use std::{sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
    time::timeout,
};

const WAIT: Duration = Duration::from_secs(10);

#[tokio::test]
#[ignore = "requires fresh real isolated PostgreSQL, actual AUTH and Linux codec/TLS"]
async fn authenticated_origin_postgres_wire_contract() {
    let auth = prepare_database().await;
    let options = std::env::var("MAILTRON_TEST_APP_URL")
        .expect("isolated application database URL")
        .parse::<PgConnectOptions>()
        .expect("isolated application URL syntax")
        .disable_statement_logging();
    let mut observer = timeout(WAIT, PgConnection::connect_with(&options))
        .await
        .expect("isolated profile observation connection timeout")
        .expect("isolated profile observation connection");
    let observation_only_relay: bool = sqlx::query_scalar(
        "SELECT authenticated_relay FROM mailtron.smtp_recipient_policy_settings WHERE enabled",
    )
    .fetch_one(&mut observer)
    .await
    .expect("actual resolver observation profile");
    assert!(
        !observation_only_relay,
        "fixture must not manufacture Source AUTH-origin permission using its resolver flag"
    );
    observer.close().await.unwrap();
    let factory = Arc::new(
        HeaderDecodeFactory::new()
            .await
            .expect("actual pinned Linux codec factory"),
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
    let mail = format!("MAIL FROM:<{USER}>\r\n");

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
            exchange(&mut tcp, mail.as_bytes(), b"530").await;
            exchange(&mut tcp, b"AUTH PLAIN\r\n", b"530").await;
            exchange(&mut tcp, b"STARTTLS\r\n", b"220").await;
        }
        let mut secure = timeout(
            WAIT,
            client.connect(ServerName::try_from("localhost").unwrap(), tcp),
        )
        .await
        .expect("actual AUTH-origin TLS handshake timeout")
        .expect("actual AUTH-origin TLS handshake");
        if matches!(mode, SubmissionMode::ImplicitTls) {
            expect(&mut secure, b"220").await;
        }
        exchange(&mut secure, b"EHLO localhost\r\n", b"250").await;
        exchange(&mut secure, mail.as_bytes(), b"530").await;
        authenticate(&mut secure).await; // Actual235 from actual PostgreSQL credential.
        exchange(&mut secure, mail.as_bytes(), b"250").await;
        // Genuine semantic RED: the old core answers451 NotLocal here, although
        // Source auth_base has already established authenticated relay origin.
        exchange(
            &mut secure,
            b"RCPT TO:<outside@external.invalid>\r\n",
            b"250",
        )
        .await;
        exchange(&mut secure, b"DATA\r\n", b"451").await;
        // Configured RFC1869 strict=true is resolved by the real AUTH origin.
        // Address strict/Postel remains independent and this same parsed MAIL
        // profile must reach the real message-input constructor unchanged.
        exchange(
            &mut secure,
            format!("MAIL FROM:{USER}\r\n").as_bytes(),
            b"250",
        )
        .await;
        exchange(&mut secure, b"RCPT TO:bare@external.invalid\r\n", b"250").await;
        exchange(&mut secure, b"DATA\r\n", b"451").await;

        exchange(&mut secure, b"MAIL WRONG\r\n", b"501").await;
        exchange(
            &mut secure,
            b"RCPT TO:<another@external.invalid>\r\n",
            b"250",
        )
        .await;
        exchange(&mut secure, b"DATA\r\n", b"451").await;

        // Transaction/greeting resets retain the actual connection AUTH origin.
        exchange(&mut secure, b"RSET\r\n", b"250").await;
        exchange(
            &mut secure,
            b"RCPT TO:<outside@external.invalid>\r\n",
            b"503",
        )
        .await;
        exchange(&mut secure, mail.as_bytes(), b"250").await;
        exchange(
            &mut secure,
            b"RCPT TO:<outside@external.invalid>\r\n",
            b"250",
        )
        .await;
        exchange(&mut secure, b"EHLO localhost\r\n", b"250").await;
        exchange(
            &mut secure,
            b"RCPT TO:<outside@external.invalid>\r\n",
            b"503",
        )
        .await;
        exchange(&mut secure, mail.as_bytes(), b"250").await;
        exchange(
            &mut secure,
            b"RCPT TO:<outside@external.invalid>\r\n",
            b"250",
        )
        .await;

        // Real credential invalidation removes both owner and AUTH origin.
        set_fixture_disabled(true).await;
        exchange(&mut secure, b"DATA\r\n", b"530").await;
        set_fixture_disabled(false).await;
        exchange(&mut secure, mail.as_bytes(), b"530").await;
        exchange(&mut secure, b"EHLO localhost\r\n", b"250").await;
        authenticate(&mut secure).await;
        exchange(
            &mut secure,
            b"RCPT TO:<outside@external.invalid>\r\n",
            b"503",
        )
        .await;
        exchange(&mut secure, mail.as_bytes(), b"250").await;
        exchange(
            &mut secure,
            b"RCPT TO:<outside@external.invalid>\r\n",
            b"250",
        )
        .await;
        exchange(&mut secure, b"DATA\r\n", b"451").await;
        exchange(&mut secure, b"QUIT\r\n", b"221").await;
        drop(secure);
        stop_sender.send(true).unwrap();
        timeout(WAIT, server)
            .await
            .expect("AUTH-origin listener shutdown timeout")
            .expect("AUTH-origin listener task")
            .expect("actual Core listener shutdown");
        drop(tls_sender);
    }
    // This test never enables the default Main/serve path or DATA readiness.
    let mut services = Arc::try_unwrap(services)
        .unwrap_or_else(|_| panic!("AUTH-origin listener retained concrete services"));
    services
        .shutdown()
        .await
        .expect("actual Core spool-service shutdown");
    drop(services);
    factory.close().await.expect("actual codec factory close");
    assert!(
        std::fs::read_dir(directory.path())
            .unwrap()
            .next()
            .is_none()
    );
}
