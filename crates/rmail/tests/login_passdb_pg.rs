//! Fresh-PostgreSQL contract for the Dovecot-style login passdb.
//!
//! Runs only with the isolated lab roles:
//! `RMAIL_TEST_MIGRATOR_URL`, `RMAIL_TEST_APP_URL`,
//! `RMAIL_TEST_DOVECOT_URL`.

use std::time::Duration;

use rmail::login_passdb::{LoginCheck, PassdbError, PassdbPolicy, authenticate};
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, PgConnection};
use tokio::time::timeout;

// Public synthetic fixture, also exercised against Dovecot.
const PASSWORD: &[u8] = b"Rmail-synthetic-login-42";
const HASH: &str = "$6$RmailTest$A0HFsx5HTY7xieXJ0p3aMY31hsWNK5ERSne/qOtV49iqc6XNG/omJ1r85z8gh/S5wltC15YoffoBdMMv3Ne5N.";

async fn connect(name: &str) -> PgConnection {
    let url = std::env::var(name).unwrap_or_else(|_| panic!("missing {name}"));
    let options = url
        .parse::<sqlx::postgres::PgConnectOptions>()
        .expect("isolated fixture URL syntax")
        .options([("statement_timeout", "5000"), ("lock_timeout", "3000")]);
    timeout(Duration::from_secs(5), PgConnection::connect_with(&options))
        .await
        .expect("isolated connection timeout")
        .expect("isolated connection failed")
}

async fn pool(name: &str) -> sqlx::PgPool {
    let url = std::env::var(name).unwrap_or_else(|_| panic!("missing {name}"));
    PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&url)
        .await
        .expect("isolated pool")
}

fn policy(default_domain: Option<&str>, require_tls: bool) -> PassdbPolicy {
    PassdbPolicy {
        default_domain: default_domain.map(str::to_owned),
        require_tls,
        ..PassdbPolicy::default()
    }
}

fn test_tls() -> std::sync::Arc<rustls::ServerConfig> {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    std::sync::Arc::new(
        rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap(),
    )
}

async fn read_until<S>(stream: &mut S, needle: &str) -> String
where
    S: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    for _ in 0..8192 {
        match stream.read(&mut byte).await {
            Ok(0) | Err(_) => break,
            Ok(_) => buf.push(byte[0]),
        }
        if buf
            .windows(needle.len())
            .any(|window| window == needle.as_bytes())
        {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
#[ignore = "requires fresh isolated PostgreSQL and passdb service-role env"]
async fn login_passdb_postgres_contract() {
    let migrator_url = std::env::var("RMAIL_TEST_MIGRATOR_URL").expect("migrator URL");
    rmail::migration::run(&migrator_url)
        .await
        .expect("migrations");
    let mut owner = connect("RMAIL_TEST_MIGRATOR_URL").await;
    sqlx::query("SET statement_timeout='30000'")
        .execute(&mut owner)
        .await
        .expect("owner statement timeout");

    // One active generation with an enabled, a disabled and a NULL-disabled user.
    sqlx::query(
        "INSERT INTO rmail.identity_imports
            (source_key,codec_version,descriptor,fingerprint,table_count,row_count)
         VALUES('passdb-contract',1,decode('00','hex'),decode(repeat('00',32),'hex'),1,3)",
    )
    .execute(&mut owner)
    .await
    .expect("identity import");
    sqlx::query(
        "INSERT INTO rmail.identity_import_rows(import_id,table_ordinal,ordinal,payload)
         SELECT i.id,0,n,decode('00','hex')
            FROM rmail.identity_imports i CROSS JOIN generate_series(0,10) n
            WHERE i.source_key='passdb-contract'",
    )
    .execute(&mut owner)
    .await
    .expect("identity import rows");
    sqlx::query(
        "INSERT INTO rmail.identity_generations
            (import_id,mapping,projection_version,domain_count,user_count,status)
         SELECT id,decode('00','hex'),1,1,3,'active'
            FROM rmail.identity_imports WHERE source_key='passdb-contract'",
    )
    .execute(&mut owner)
    .await
    .expect("identity generation");
    sqlx::query(
        "INSERT INTO rmail.identity_users
            (generation_id,import_id,source_table_ordinal,source_row_ordinal,address,
             username,password,home,uid,domain_name,disabled)
         SELECT g.id,g.import_id,0,n,address,username,$1,'/synthetic',10001,
                'example.test',disabled
            FROM rmail.identity_generations g
            CROSS JOIN (VALUES
                (0,'alice@example.test','alice',false),
                (1,'disabled@example.test','disabled',true),
                (2,'nulluser@example.test','nulluser',NULL::boolean)
            ) u(n,address,username,disabled)",
    )
    .bind(HASH)
    .execute(&mut owner)
    .await
    .expect("identity users");
    sqlx::query(
        "UPDATE rmail.identity_activation
            SET generation_id=(SELECT id FROM rmail.identity_generations
                WHERE import_id=(SELECT id FROM rmail.identity_imports
                    WHERE source_key='passdb-contract'))",
    )
    .execute(&mut owner)
    .await
    .expect("identity activation");

    // Only dovecot may read the view; app and public may not.
    for (role, expected) in [("rmail_dovecot", true), ("rmail_app", false)] {
        let allowed: bool = sqlx::query_scalar(
            "SELECT has_table_privilege($1,'rmail.identity_passdb_main','SELECT')",
        )
        .bind(role)
        .fetch_one(&mut owner)
        .await
        .unwrap();
        assert_eq!(allowed, expected, "{role}");
    }
    let public_allowed: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM aclexplode(coalesce(
            (SELECT relacl FROM pg_class WHERE oid='rmail.identity_passdb_main'::regclass),
            acldefault('r',(SELECT relowner FROM pg_class
                WHERE oid='rmail.identity_passdb_main'::regclass))))
            WHERE grantee=0)",
    )
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert!(!public_allowed);

    let dovecot = pool("RMAIL_TEST_DOVECOT_URL").await;
    let app = pool("RMAIL_TEST_APP_URL").await;
    let default = policy(Some("example.test"), true);

    // Exact address and bare login with the default domain.
    for login in ["alice@example.test", "alice"] {
        let outcome = authenticate(&dovecot, &default, login, PASSWORD, true)
            .await
            .unwrap();
        assert_eq!(
            outcome,
            LoginCheck::Verified {
                username: "alice".into(),
                domain: Some("example.test".into())
            },
            "{login}"
        );
    }

    // Domain case is normalized; the stored domain is lowercase.
    assert_eq!(
        authenticate(&dovecot, &default, "alice@Example.TEST", PASSWORD, true)
            .await
            .unwrap(),
        LoginCheck::Verified {
            username: "alice".into(),
            domain: Some("example.test".into())
        }
    );

    // Wrong password, wrong domain, disabled and NULL-disabled all reject.
    for (login, password) in [
        ("alice@example.test", b"wrong".as_slice()),
        ("alice@other.test", PASSWORD),
        ("disabled@example.test", PASSWORD),
        ("nulluser@example.test", PASSWORD),
    ] {
        assert_eq!(
            authenticate(&dovecot, &default, login, password, true)
                .await
                .unwrap(),
            LoginCheck::Rejected,
            "{login}"
        );
    }

    // Cleartext policy is enforced before any lookup; the explicit lab opt-out
    // keeps working.
    assert_eq!(
        authenticate(&dovecot, &default, "alice@example.test", PASSWORD, false).await,
        Err(PassdbError::TlsRequired)
    );
    assert_eq!(
        authenticate(
            &dovecot,
            &policy(Some("example.test"), false),
            "alice@example.test",
            PASSWORD,
            false
        )
        .await
        .unwrap(),
        LoginCheck::Verified {
            username: "alice".into(),
            domain: Some("example.test".into())
        }
    );

    // A login without @ and without a default domain looks up a NULL domain.
    assert_eq!(
        authenticate(
            &dovecot,
            &policy(None, true),
            "alice@example.test",
            PASSWORD,
            true
        )
        .await
        .unwrap(),
        LoginCheck::Verified {
            username: "alice".into(),
            domain: Some("example.test".into())
        }
    );

    // An unsupported scheme is a rejection, not a guess.
    sqlx::query(
        "INSERT INTO rmail.identity_users
            (generation_id,import_id,source_table_ordinal,source_row_ordinal,address,
             username,password,home,uid,domain_name,disabled)
         SELECT generation_id,import_id,0,10,'schemer@example.test','schemer',
                '{MD5}not-supported','/synthetic',10001,'example.test',false
            FROM rmail.identity_users WHERE username='alice' LIMIT 1",
    )
    .execute(&mut owner)
    .await
    .expect("unsupported scheme user");
    assert_eq!(
        authenticate(&dovecot, &default, "schemer@example.test", PASSWORD, true)
            .await
            .unwrap(),
        LoginCheck::Rejected
    );

    // The app role cannot read the passdb view at all.
    assert_eq!(
        authenticate(&app, &default, "alice@example.test", PASSWORD, true).await,
        Err(PassdbError::Unavailable)
    );

    // A live IMAP listener authenticates through the SQL passdb.
    let auth =
        rmail::login_passdb::PassdbAuth::new(dovecot.clone(), policy(Some("example.test"), false))
            .expect("passdb handle");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let (_tls_tx, tls_rx) = tokio::sync::watch::channel(test_tls());
    let data = tempfile::tempdir().unwrap();
    let mail_root = data.path().join("mail");
    std::fs::create_dir(&mail_root).unwrap();
    let auditor = std::sync::Arc::new(rmail::login_audit::LoginAuditor::default());
    let stats = std::sync::Arc::new(rmail::dovecot_stats::DovecotStats::new());
    let server = tokio::spawn(rmail::imap::serve(
        listener,
        false,
        false,
        Some(auth),
        Some(mail_root.clone()),
        Some(auditor.clone()),
        None,
        Some(stats.clone()),
        None,
        tls_rx,
        None,
        None,
        None,
        stop_rx,
    ));
    let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
    let greeting = read_until(&mut client, "\r\n").await;
    assert!(greeting.starts_with("* OK"), "{greeting}");
    {
        use tokio::io::AsyncWriteExt;
        client
            .write_all(b"a1 LOGIN alice Rmail-synthetic-login-42\r\n")
            .await
            .unwrap();
    }
    let response = read_until(&mut client, "a1 OK LOGIN completed").await;
    assert!(response.contains("a1 OK LOGIN completed"), "{response}");
    assert!(
        auditor
            .snapshot()
            .iter()
            .any(|line| line.contains("imap login success user=alice ")),
        "{:?}",
        auditor.snapshot()
    );
    {
        use tokio::io::AsyncWriteExt;
        client.write_all(b"a3 SELECT INBOX\r\n").await.unwrap();
    }
    let response = read_until(&mut client, "a3 OK").await;
    assert!(response.contains("* 0 EXISTS"), "{response}");
    assert!(response.contains("a3 OK"), "{response}");
    assert!(
        mail_root
            .join("example.test")
            .join("alice")
            .join("Maildir")
            .join("cur")
            .is_dir()
    );
    drop(client);

    let mut failed = tokio::net::TcpStream::connect(address).await.unwrap();
    let greeting = read_until(&mut failed, "\r\n").await;
    assert!(greeting.starts_with("* OK"), "{greeting}");
    {
        use tokio::io::AsyncWriteExt;
        failed
            .write_all(b"a2 LOGIN alice wrong-password\r\n")
            .await
            .unwrap();
    }
    let response = read_until(&mut failed, "\r\n").await;
    assert!(
        response.contains("a2 NO [AUTHENTICATIONFAILED]"),
        "{response}"
    );
    drop(failed);
    stop_tx.send_replace(true);
    let _ = server.await;
    assert_eq!(
        stats.get(
            rmail::dovecot_stats::Service::Imap,
            rmail::dovecot_stats::Counter::Connections
        ),
        2
    );
    assert_eq!(
        stats.get(
            rmail::dovecot_stats::Service::Imap,
            rmail::dovecot_stats::Counter::Logins
        ),
        2
    );
    assert_eq!(
        stats.get(
            rmail::dovecot_stats::Service::Imap,
            rmail::dovecot_stats::Counter::AuthSuccess
        ),
        1
    );
    assert_eq!(
        stats.get(
            rmail::dovecot_stats::Service::Imap,
            rmail::dovecot_stats::Counter::AuthFailure
        ),
        1
    );
    assert_eq!(
        stats.open_connections(rmail::dovecot_stats::Service::Imap),
        0
    );

    // The same SQL passdb and Maildir root drive the POP3 listener.
    let pop_auth =
        rmail::login_passdb::PassdbAuth::new(dovecot.clone(), policy(Some("example.test"), false))
            .expect("pop3 passdb handle");
    let pop_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pop_address = pop_listener.local_addr().unwrap();
    let (pop_stop_tx, pop_stop_rx) = tokio::sync::watch::channel(false);
    let (_pop_tls_tx, pop_tls_rx) = tokio::sync::watch::channel(test_tls());
    let pop_server = tokio::spawn(rmail::pop3::serve(
        pop_listener,
        false,
        false,
        Some(pop_auth),
        Some(mail_root.clone()),
        None,
        None,
        Some(stats.clone()),
        None,
        pop_tls_rx,
        None,
        pop_stop_rx,
    ));
    let mut pop = tokio::net::TcpStream::connect(pop_address).await.unwrap();
    let greeting = read_until(&mut pop, "\r\n").await;
    assert!(greeting.starts_with("+OK"), "{greeting}");
    {
        use tokio::io::AsyncWriteExt;
        pop.write_all(b"USER alice\r\n").await.unwrap();
    }
    let response = read_until(&mut pop, "\r\n").await;
    assert_eq!(response, "+OK user accepted\r\n");
    {
        use tokio::io::AsyncWriteExt;
        pop.write_all(b"PASS Rmail-synthetic-login-42\r\n")
            .await
            .unwrap();
    }
    let response = read_until(&mut pop, "\r\n").await;
    assert!(
        response.starts_with("+OK maildrop has 0 messages"),
        "{response}"
    );
    {
        use tokio::io::AsyncWriteExt;
        pop.write_all(b"QUIT\r\n").await.unwrap();
    }
    let response = read_until(&mut pop, "\r\n").await;
    assert!(response.starts_with("+OK"), "{response}");
    drop(pop);
    pop_stop_tx.send_replace(true);
    let _ = pop_server.await;
    assert_eq!(
        stats.get(
            rmail::dovecot_stats::Service::Pop3,
            rmail::dovecot_stats::Counter::Connections
        ),
        1
    );
    assert_eq!(
        stats.get(
            rmail::dovecot_stats::Service::Pop3,
            rmail::dovecot_stats::Counter::Logins
        ),
        1
    );
    assert_eq!(
        stats.get(
            rmail::dovecot_stats::Service::Pop3,
            rmail::dovecot_stats::Counter::AuthSuccess
        ),
        1
    );
    assert_eq!(
        stats.open_connections(rmail::dovecot_stats::Service::Pop3),
        0
    );

    // Deactivating the generation removes every login.
    sqlx::query("UPDATE rmail.identity_activation SET generation_id=NULL")
        .execute(&mut owner)
        .await
        .unwrap();
    assert_eq!(
        authenticate(&dovecot, &default, "alice@example.test", PASSWORD, true)
            .await
            .unwrap(),
        LoginCheck::Rejected
    );
}
