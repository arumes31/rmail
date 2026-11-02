//! Actual PostgreSQL box limits in the existing authenticated Core wire path.
//! A passed limits stage still cannot authorize DATA354 or complete P1.
#![cfg(target_os = "linux")]

use super::{
    MailRcptCoreServices, SubmissionMode,
    envelope_core_tests::{
        USER, authenticate, certificate, connector, core_config, exchange, expect, prepare_database,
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
use std::{io, sync::Arc, time::Duration};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpStream},
    sync::watch,
    time::timeout,
};

const WAIT: Duration = Duration::from_secs(10);

#[tokio::test]
#[ignore = "requires fresh isolated PostgreSQL, actual AUTH, Linux codecs and TLS"]
async fn submission_limits_postgres_wire_contract() {
    let auth = prepare_database().await;
    let options = std::env::var("MAILTRON_TEST_MIGRATOR_URL")
        .expect("isolated limits maintenance URL")
        .parse::<PgConnectOptions>()
        .expect("isolated maintenance URL syntax")
        .options([("statement_timeout", "5000"), ("lock_timeout", "3000")])
        .disable_statement_logging();
    let mut maintenance = timeout(WAIT, PgConnection::connect_with(&options))
        .await
        .expect("actual limits configuration connection timeout")
        .expect("actual limits configuration connection");
    // No future table is created by this fixture. On the pre-M13 baseline this
    // actual INSERT fails42P01; that is a schema prerequisite RED, not the later
    // semantic451-vs554 behavior RED after Root installs the real foundation.
    sqlx::query(
        "INSERT INTO mailtron.smtp_submission_limits_profile
         (singleton,enabled,profile,source_key,timezone,policy_version)
         VALUES(true,true,'LegacySubmissionLimitsV1','limits-wire','UTC',1)",
    )
    .execute(&mut maintenance)
    .await
    .expect("actual migration13 Submission limits profile is required");
    sqlx::query(
        "INSERT INTO mailtron.smtp_submission_box_limits
         (identifier,day_limit,block,notify_admin,notify_domain_admin,notify_box)
         VALUES($1,1,false,false,false,false)",
    )
    .bind(USER)
    .execute(&mut maintenance)
    .await
    .expect("actual box limit configuration");
    // Fresh real store has no counter entry, meaning0. No fixture counter row,
    // grant, source relay flag or successful decision is fabricated here.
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
    let recipient = format!("RCPT TO:<{USER}>\r\n");

    for (day_limit, denied) in [(1_i64, true), (2_i64, false)] {
        assert_eq!(
            sqlx::query(
                "UPDATE mailtron.smtp_submission_box_limits SET day_limit=$1 WHERE identifier=$2"
            )
            .bind(day_limit)
            .bind(USER)
            .execute(&mut maintenance)
            .await
            .expect("actual next-session box limit change")
            .rows_affected(),
            1
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (tls_sender, tls_receiver) = watch::channel(Arc::clone(&tls));
        let (stop_sender, stop_receiver) = watch::channel(false);
        let server_auth = auth.clone();
        let server_services = Arc::clone(&services);
        let server = tokio::spawn(async move {
            serve_mail_rcpt_core(
                listener,
                SubmissionMode::ImplicitTls,
                tls_receiver,
                server_auth,
                server_services,
                stop_receiver,
            )
            .await
        });
        let tcp = timeout(WAIT, TcpStream::connect(address))
            .await
            .unwrap()
            .unwrap();
        let mut secure = timeout(
            WAIT,
            client.connect(ServerName::try_from("localhost").unwrap(), tcp),
        )
        .await
        .expect("actual limits TLS handshake timeout")
        .expect("actual limits TLS handshake");
        expect(&mut secure, b"220").await;
        exchange(&mut secure, b"EHLO localhost\r\n", b"250").await;
        authenticate(&mut secure).await; // Actual selected235; no synthetic grant.
        exchange(&mut secure, mail.as_bytes(), b"250").await;
        exchange(&mut secure, recipient.as_bytes(), b"250").await;
        exchange(&mut secure, recipient.as_bytes(), b"250").await;
        if denied {
            // Prospective count0+2 exceeds1 even though the two addresses are
            // identical. Before the limits stage the current Core answers451.
            exchange(&mut secure, b"DATA\r\n", b"554").await;
            let mut next = [0_u8; 1];
            match timeout(WAIT, secure.read(&mut next))
                .await
                .expect("limits denial did not disconnect the actual TLS peer")
            {
                Ok(0) => {}
                // A TLS stream dropped without close_notify reports actual
                // transport EOF/reset through these errors, not a reply byte.
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::UnexpectedEof
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::BrokenPipe
                    ) => {}
                _ => panic!("actual limits554 did not terminate the TLS connection"),
            }
        } else {
            // Equality0+2==2 passes ONLY this actual limits stage. Attachment
            // and other P1 providers are not inferred: DATA stays451/no354.
            exchange(&mut secure, b"DATA\r\n", b"451").await;
            exchange(&mut secure, b"NOOP\r\n", b"250").await;
            exchange(&mut secure, b"QUIT\r\n", b"221").await;
        }
        drop(secure);
        stop_sender.send(true).unwrap();
        timeout(WAIT, server)
            .await
            .expect("limits listener shutdown timeout")
            .expect("limits listener task")
            .expect("actual Core listener shutdown");
        drop(tls_sender);
    }
    maintenance.close().await.unwrap();
    let mut services = Arc::try_unwrap(services)
        .unwrap_or_else(|_| panic!("limits listener retained actual Core resources"));
    services
        .shutdown()
        .await
        .expect("actual spool-service shutdown");
    drop(services);
    factory.close().await.expect("actual codec factory close");
    assert!(
        std::fs::read_dir(directory.path())
            .unwrap()
            .next()
            .is_none()
    );
}
