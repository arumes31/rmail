//! Fresh-PostgreSQL contract for the MX recipient directory (`rmail_app`).
//!
//! Runs only with the isolated lab roles `RMAIL_TEST_MIGRATOR_URL` and
//! `RMAIL_TEST_APP_URL`.

use std::sync::Arc;
use std::time::Duration;

use rmail::alias_forward::{AliasForwarder, ForwardError};
use rmail::lmtp::{Config, Session};
use rmail::mx::{PgDirectory, RecipientDirectory, Route};
use rmail::smtp_auth::{SmtpAuthPolicy, SmtpAuthenticator};
use rmail::submit::SubmitServices;
use std::sync::Mutex;

// Public synthetic fixture (password "Rmail-synthetic-login-42").
const HASH: &str = "$6$RmailTest$A0HFsx5HTY7xieXJ0p3aMY31hsWNK5ERSne/qOtV49iqc6XNG/omJ1r85z8gh/S5wltC15YoffoBdMMv3Ne5N.";

/// The production default allows 5 s per authentication; a busy CI host can
/// exceed that and turn a correct rejection into a timeout. Tests allow 30 s.
fn test_policy() -> SmtpAuthPolicy {
    SmtpAuthPolicy {
        total_timeout: std::time::Duration::from_secs(30),
        ..SmtpAuthPolicy::default()
    }
}

#[derive(Default)]
struct Queue(Mutex<Vec<(Option<String>, Vec<String>)>>);
impl AliasForwarder for Queue {
    fn publish(
        &self,
        sender: Option<&str>,
        recipients: &[String],
        _message: &[u8],
    ) -> Result<(), ForwardError> {
        self.0
            .lock()
            .unwrap()
            .push((sender.map(str::to_owned), recipients.to_vec()));
        Ok(())
    }
}
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, PgConnection};

async fn exec(db: &mut PgConnection, sql: &'static str) {
    sqlx::query(sql)
        .execute(&mut *db)
        .await
        .unwrap_or_else(|error| panic!("{error}: {sql}"));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires fresh isolated PostgreSQL and app role env"]
async fn mx_directory_postgres_contract() {
    let migrator = std::env::var("RMAIL_TEST_MIGRATOR_URL").expect("migrator URL");
    rmail::migration::run(&migrator).await.expect("migrations");
    let mut owner = PgConnection::connect(&migrator).await.expect("owner");
    // This contract configures its own limits instead of the seeded defaults.
    exec(&mut owner, "DELETE FROM rmail.smtp_submission_box_limits").await;
    exec(
        &mut owner,
        "DELETE FROM rmail.smtp_submission_domain_limits",
    )
    .await;
    exec(
        &mut owner,
        "DELETE FROM rmail.smtp_submission_limits_profile",
    )
    .await;
    exec(
        &mut owner,
        "INSERT INTO rmail.identity_imports
            (source_key,codec_version,descriptor,fingerprint,table_count,row_count)
         VALUES('mx-contract',1,decode('00','hex'),decode(repeat('00',32),'hex'),2,10)",
    )
    .await;
    exec(
        &mut owner,
        "INSERT INTO rmail.identity_import_rows(import_id,table_ordinal,ordinal,payload)
         SELECT i.id,t,n,decode('00','hex')
            FROM rmail.identity_imports i, generate_series(0,1) t, generate_series(0,10) n
            WHERE i.source_key='mx-contract'",
    )
    .await;
    exec(
        &mut owner,
        "INSERT INTO rmail.identity_generations
            (import_id,mapping,projection_version,domain_count,user_count,status)
         SELECT id,decode('00','hex'),1,5,5,'active'
            FROM rmail.identity_imports WHERE source_key='mx-contract'",
    )
    .await;
    exec(
        &mut owner,
        "INSERT INTO rmail.identity_domains
            (generation_id,import_id,source_table_ordinal,source_row_ordinal,name,
             disabled,domain_bin,domain_bin_address,forward,forward_domain)
         SELECT g.id,g.import_id,0,n,name,disabled,bin,bin_address,fwd,fwd_domain
            FROM rmail.identity_generations g
            JOIN rmail.identity_imports i ON i.id=g.import_id AND i.source_key='mx-contract'
            CROSS JOIN (VALUES
                (0,'example.test',false,false,NULL,false,NULL),
                (1,'bin.test',NULL::boolean,true,'catch@example.test',NULL::boolean,NULL),
                (2,'old.test',false,false,NULL,true,'new.example'),
                (3,'off.test',true,false,NULL,false,NULL),
                (4,'alias.test',false,false,NULL,true,'example.test')
            ) d(n,name,disabled,bin,bin_address,fwd,fwd_domain)",
    )
    .await;
    exec(
        &mut owner,
        "INSERT INTO rmail.identity_users
            (generation_id,import_id,source_table_ordinal,source_row_ordinal,address,
             username,password,home,uid,domain_name,disabled,redirect_only,
             redirect_to_legacy,discard)
         SELECT g.id,g.import_id,1,n,address,split_part(address,'@',1),'x','/synthetic',
                10001,'example.test',disabled,redirect_only,redirect,discard
            FROM rmail.identity_generations g
            JOIN rmail.identity_imports i ON i.id=g.import_id AND i.source_key='mx-contract'
            CROSS JOIN (VALUES
                (0,'alice@example.test',false,false,'copy@remote.example',false),
                (1,'redir@example.test',NULL::boolean,true,'a@remote.example,b@remote.example',NULL::boolean),
                (2,'gone@example.test',true,false,NULL,false),
                (3,'void@example.test',false,false,NULL,true),
                (4,'sales@example.test',false,true,'bob@example.test, alice@example.test',false)
            ) u(n,address,disabled,redirect_only,redirect,discard)",
    )
    .await;
    exec(
        &mut owner,
        "UPDATE rmail.identity_activation SET generation_id=(SELECT g.id
            FROM rmail.identity_generations g JOIN rmail.identity_imports i
            ON i.id=g.import_id WHERE i.source_key='mx-contract')",
    )
    .await;

    sqlx::query("UPDATE rmail.identity_users SET password=$1 WHERE address='alice@example.test'")
        .bind(HASH)
        .execute(&mut owner)
        .await
        .expect("alice password");

    let app_url = std::env::var("RMAIL_TEST_APP_URL").expect("app URL");
    let app = PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&app_url)
        .await
        .expect("app pool");
    let directory = Arc::new(PgDirectory::new(app));
    let route = |address: &'static str| {
        let directory = directory.clone();
        async move {
            tokio::task::spawn_blocking(move || directory.route(address))
                .await
                .unwrap()
                .expect("directory answers")
        }
    };
    let rejected = |route: Route| match route {
        Route::Rejected(failure) => failure.status,
        other => panic!("expected rejection, got {other:?}"),
    };

    assert_eq!(
        route("Alice@Example.TEST").await,
        Route::Deliver(vec![
            "alice@example.test".into(),
            "copy@remote.example".into()
        ])
    );
    // A trailing root dot on the domain still finds the user.
    assert_eq!(
        route("Alice@Example.TEST.").await,
        Route::Deliver(vec![
            "alice@example.test".into(),
            "copy@remote.example".into()
        ])
    );
    assert_eq!(
        route("redir@example.test").await,
        Route::Deliver(vec!["a@remote.example".into(), "b@remote.example".into()])
    );
    assert_eq!(route("void@example.test").await, Route::Discard);
    assert_eq!(rejected(route("gone@example.test").await), "5.2.1");
    assert_eq!(rejected(route("nobody@example.test").await), "5.1.1");
    assert_eq!(
        route("anyone@bin.test").await,
        Route::Deliver(vec!["catch@example.test".into()])
    );
    assert_eq!(
        route("who@old.test").await,
        Route::Deliver(vec!["who@new.example".into()])
    );
    assert_eq!(rejected(route("x@off.test").await), "5.1.2");
    // A domain alias onto a local domain resolves at RCPT: unknown users are refused.
    assert_eq!(
        route("Alice@alias.test").await,
        Route::Deliver(vec![
            "alice@example.test".into(),
            "copy@remote.example".into()
        ])
    );
    assert_eq!(rejected(route("nobody@alias.test").await), "5.1.1");
    assert_eq!(rejected(route("x@elsewhere.example").await), "5.7.1");
    // For internal mail only: refused from outside, forwarded from the queue,
    // also through a domain alias.
    exec(
        &mut owner,
        "UPDATE rmail.identity_users SET internal_only=true WHERE address='redir@example.test'",
    )
    .await;
    assert_eq!(rejected(route("redir@example.test").await), "5.7.1");
    let queued = directory.clone();
    let queued = tokio::task::spawn_blocking(move || queued.route_queued("redir@alias.test"));
    assert_eq!(
        queued.await.unwrap(),
        Ok(Route::Deliver(vec![
            "a@remote.example".into(),
            "b@remote.example".into()
        ]))
    );
    exec(
        &mut owner,
        "UPDATE rmail.identity_users SET internal_only=false WHERE address='redir@example.test'",
    )
    .await;

    let local = |domain: &'static str| {
        let directory = directory.clone();
        async move {
            tokio::task::spawn_blocking(move || directory.is_local_domain(domain))
                .await
                .unwrap()
                .unwrap()
        }
    };
    assert!(local("EXAMPLE.test").await);
    assert!(!local("off.test").await);
    assert!(!local("remote.example").await);

    // Authenticated submission end to end through the real authenticator.
    let queue = Arc::new(Queue::default());
    let make_sink = SubmitServices {
        auth: SmtpAuthenticator::new(&app_url, test_policy()).expect("authenticator"),
        directory: directory.clone(),
        queue: queue.clone(),
        wake: Arc::new(tokio::sync::Notify::new()),
        dkim: None,
        throttle: rmail::submit::default_throttle(),
        rules: None,
        quarantine: None,
        trace: None,
        mail_root: None,
        known: None,
        routes: None,
        scan: None,
        stats: None,
        notices: None,
        authserv_id: String::new(),
        dav_root: None,
    }
    .sink_factory();
    let transcript = tokio::task::spawn_blocking(move || {
        use base64::Engine as _;
        let b64 = |v: &[u8]| base64::engine::general_purpose::STANDARD.encode(v);
        let mut session = Session::new(Config::smtp("mx.test", true), make_sink()).unwrap();
        session.tls_started();
        let mut feed = |line: String| String::from_utf8(session.feed(line.as_bytes())).unwrap();
        let mut replies = vec![feed("EHLO client.example\r\n".into())];
        replies.push(feed(format!(
            "AUTH PLAIN {}\r\n",
            b64(b"\0alice@example.test\0wrong")
        )));
        replies.push(feed("MAIL FROM:<alice@example.test>\r\n".into()));
        replies.push(feed(format!(
            "AUTH PLAIN {}\r\n",
            b64(b"\0alice@example.test\0Rmail-synthetic-login-42")
        )));
        replies.push(feed("MAIL FROM:<bob@example.test>\r\n".into()));
        replies.push(feed("MAIL FROM:<sales@example.test>\r\n".into()));
        replies.push(feed("RCPT TO:<Someone@Remote.example>\r\n".into()));
        replies.push(feed("DATA\r\n".into()));
        replies.push(feed(
            "From: sales@example.test\r\nSubject: x\r\n\r\nbody\r\n.\r\n".into(),
        ));
        replies
    })
    .await
    .unwrap();
    let codes: Vec<&str> = transcript[1..].iter().map(|reply| &reply[..3]).collect();
    assert_eq!(
        codes,
        ["535", "530", "235", "553", "250", "250", "354", "250"],
        "{transcript:?}"
    );
    assert!(transcript[0].contains("250-AUTH PLAIN LOGIN"));
    {
        let jobs = queue.0.lock().unwrap();
        assert_eq!(
            *jobs,
            [(
                Some("sales@example.test".to_owned()),
                vec!["someone@remote.example".to_owned()]
            )]
        );
    }

    // Sending limits: one message per day for alice; the second is refused at
    // DATA, and the counter is charged only after the first was queued.
    exec(
        &mut owner,
        "INSERT INTO rmail.smtp_submission_limits_profile
            (singleton,enabled,profile,source_key,timezone,policy_version)
         VALUES(true,true,'RmailSubmissionLimitsV1','mx-contract','UTC',1)",
    )
    .await;
    exec(
        &mut owner,
        "INSERT INTO rmail.smtp_submission_box_limits
            (identifier,day_limit,block,notify_admin,notify_domain_admin,notify_box)
         VALUES('alice@example.test',1,false,true,true,true)",
    )
    .await;
    let limited_sink = SubmitServices {
        auth: SmtpAuthenticator::new(&app_url, test_policy()).expect("authenticator"),
        directory: directory.clone(),
        queue: queue.clone(),
        wake: Arc::new(tokio::sync::Notify::new()),
        dkim: None,
        throttle: rmail::submit::default_throttle(),
        rules: None,
        quarantine: None,
        trace: None,
        mail_root: None,
        known: None,
        routes: None,
        scan: None,
        stats: None,
        notices: Some(rmail::submit::LimitNotices {
            hostname: "mx.test".into(),
            admin: Some("admin@example.org".into()),
        }),
        authserv_id: String::new(),
        dav_root: None,
    }
    .sink_factory();
    let replies = tokio::task::spawn_blocking(move || {
        use base64::Engine as _;
        let b64 = |v: &[u8]| base64::engine::general_purpose::STANDARD.encode(v);
        let mut session = Session::new(Config::smtp("mx.test", true), limited_sink()).unwrap();
        session.tls_started();
        let mut feed = |line: String| String::from_utf8(session.feed(line.as_bytes())).unwrap();
        feed("EHLO client.example\r\n".into());
        feed(format!(
            "AUTH PLAIN {}\r\n",
            b64(b"\0alice@example.test\0Rmail-synthetic-login-42")
        ));
        let mut replies = Vec::new();
        for _ in 0..3 {
            feed("MAIL FROM:<alice@example.test>\r\n".into());
            feed("RCPT TO:<x@remote.example>\r\n".into());
            let data = feed("DATA\r\n".into());
            if data.starts_with("354") {
                replies.push(feed("From: alice@example.test\r\n\r\nx\r\n.\r\n".into()));
            } else {
                replies.push(data);
            }
        }
        replies
    })
    .await
    .unwrap();
    assert!(replies[0].starts_with("250 "), "{replies:?}");
    assert!(
        replies[1].starts_with("554 5.7.1 Please contact your system administrator. This email account sent too many emails."),
        "{replies:?}"
    );
    assert!(replies[2].starts_with("554 5.7.1"), "{replies:?}");
    // One notice per limit and day to each recipient the rule's notify flags
    // name (box, admin, domain admin as postmaster@), null sender.
    let notices: Vec<_> = queue
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|(sender, _)| sender.is_none())
        .cloned()
        .collect();
    assert_eq!(
        notices,
        [
            (None, vec!["alice@example.test".to_owned()]),
            (None, vec!["admin@example.org".to_owned()]),
            (None, vec!["postmaster@example.test".to_owned()])
        ]
    );
    let counter: i64 = sqlx::query_scalar(
        "SELECT convert_from(raw_value,'UTF8')::bigint FROM rmail.smtp_submission_counters
         WHERE counter_key LIKE 'limit|alice@example.test|%'",
    )
    .fetch_one(&mut owner)
    .await
    .expect("box counter");
    assert_eq!(counter, 1);

    // Strict-from: with the imported sender policy enabled, the From header
    // must belong to the account too (own address or redirecting alias).
    exec(&mut owner, "DELETE FROM rmail.smtp_submission_box_limits").await;
    exec(
        &mut owner,
        "INSERT INTO rmail.smtp_sender_policy
            (singleton,enabled,alias_profile,address_profile,source_key,policy_version)
         VALUES(true,true,'LiteralListV1','HarakaJavascriptV1','mx-contract',1)",
    )
    .await;
    let strict_sink = SubmitServices {
        auth: SmtpAuthenticator::new(&app_url, test_policy()).expect("authenticator"),
        directory: directory.clone(),
        queue: queue.clone(),
        wake: Arc::new(tokio::sync::Notify::new()),
        dkim: None,
        throttle: rmail::submit::default_throttle(),
        rules: None,
        quarantine: None,
        trace: None,
        mail_root: None,
        known: None,
        routes: None,
        scan: None,
        stats: None,
        notices: None,
        authserv_id: String::new(),
        dav_root: None,
    }
    .sink_factory();
    let replies = tokio::task::spawn_blocking(move || {
        use base64::Engine as _;
        let b64 = |v: &[u8]| base64::engine::general_purpose::STANDARD.encode(v);
        let mut session = Session::new(Config::smtp("mx.test", true), strict_sink()).unwrap();
        session.tls_started();
        let mut feed = |line: String| String::from_utf8(session.feed(line.as_bytes())).unwrap();
        feed("EHLO client.example\r\n".into());
        feed(format!(
            "AUTH PLAIN {}\r\n",
            b64(b"\0alice@example.test\0Rmail-synthetic-login-42")
        ));
        let mut replies = Vec::new();
        for from in [
            "Bob <bob@example.test>",
            "Sales <sales@example.test>",
            "",
            "Boss <bob@example.test>\r\nFrom: alice@example.test",
        ] {
            feed("MAIL FROM:<alice@example.test>\r\n".into());
            feed("RCPT TO:<x@remote.example>\r\n".into());
            feed("DATA\r\n".into());
            let header = if from.is_empty() {
                String::new()
            } else {
                format!("From: {from}\r\n")
            };
            replies.push(feed(format!("{header}Subject: s\r\n\r\nx\r\n.\r\n")));
        }
        replies
    })
    .await
    .unwrap();
    assert!(
        replies[0].starts_with("550 5.7.1 From header not owned"),
        "{replies:?}"
    );
    assert!(replies[1].starts_with("250 "), "{replies:?}");
    assert!(
        replies[2].starts_with("550 5.7.1 Missing From header"),
        "{replies:?}"
    );
    assert!(
        replies[3].starts_with("550 5.7.1 Multiple From headers"),
        "{replies:?}"
    );

    // Brute force across connections: ten failures for one account, then
    // even the right password is refused with 454 (no backend check).
    let throttled_sink = SubmitServices {
        auth: SmtpAuthenticator::new(&app_url, test_policy()).expect("authenticator"),
        directory: directory.clone(),
        queue: queue.clone(),
        wake: Arc::new(tokio::sync::Notify::new()),
        dkim: None,
        throttle: rmail::submit::default_throttle(),
        rules: None,
        quarantine: None,
        trace: None,
        mail_root: None,
        known: None,
        routes: None,
        scan: None,
        stats: None,
        notices: None,
        authserv_id: String::new(),
        dav_root: None,
    }
    .sink_factory();
    let codes = tokio::task::spawn_blocking(move || {
        use base64::Engine as _;
        let b64 = |v: &[u8]| base64::engine::general_purpose::STANDARD.encode(v);
        let mut codes = Vec::new();
        for password in [&b"wrong-one"[..]; 10]
            .iter()
            .chain([&b"Rmail-synthetic-login-42"[..]].iter())
        {
            // A fresh connection per attempt, as an attacker would reconnect.
            let mut session = Session::new(Config::smtp("mx.test", true), throttled_sink())
                .unwrap()
                .with_peer("198.51.100.7".parse().unwrap());
            session.tls_started();
            session.feed(b"EHLO attacker.example\r\n");
            let mut credentials = b"\0alice@example.test\0".to_vec();
            credentials.extend_from_slice(password);
            let reply = session.feed(format!("AUTH PLAIN {}\r\n", b64(&credentials)).as_bytes());
            codes.push(String::from_utf8(reply).unwrap()[..3].to_owned());
        }
        codes
    })
    .await
    .unwrap();
    assert_eq!(codes[..10], ["535"; 10], "{codes:?}");
    assert_eq!(codes[10], "454", "{codes:?}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires fresh isolated PostgreSQL and service-role env"]
async fn message_trace_postgres_contract() {
    let migrator = std::env::var("RMAIL_TEST_MIGRATOR_URL").expect("migrator URL");
    rmail::migration::run(&migrator).await.expect("migrations");
    let app_url = std::env::var("RMAIL_TEST_APP_URL").expect("app URL");
    let app = PgPoolOptions::new()
        .max_connections(2)
        .connect(&app_url)
        .await
        .expect("app pool");
    let (tracer, writer) = rmail::message_trace::channel(app.clone());
    let (stop_tx, stop) = tokio::sync::watch::channel(false);
    let running = tokio::spawn(writer.run(stop));
    for (event, recipient) in [
        ("received", "Bob@Example.TEST"),
        ("delivered", "carol@example.test"),
    ] {
        tracer.record(
            rmail::message_trace::Event::about(
                rmail::message_trace::Direction::Inbound,
                event,
                Some("trace-sender@example.org"),
                &[recipient.to_owned()],
                b"Subject: Traced\r\nMessage-ID: <t1@example.org>\r\n\r\nbody\r\n",
                "",
            )
            .with_client(Some("198.51.100.20".parse().unwrap())),
        );
    }
    // Stopping flushes everything already queued.
    stop_tx.send(true).unwrap();
    running.await.unwrap().unwrap();

    struct Allow;
    impl rmail::admin_auth::AdminAuthorizer for Allow {
        fn authorize(&self, _headers: &axum::http::HeaderMap) -> bool {
            true
        }
    }
    let router = Arc::new(rmail::message_trace::TraceAdminState::new(
        app.clone(),
        Arc::new(Allow),
    ))
    .router();
    let get = |uri: &'static str| {
        let router = router.clone();
        async move {
            use tower::ServiceExt;
            let response = router
                .oneshot(
                    axum::http::Request::get(uri)
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), 200);
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
        }
    };
    let by_sender = get("/api/v1/admin/trace?sender=Trace-Sender@example.org").await;
    assert_eq!(by_sender["events"].as_array().unwrap().len(), 2);
    let by_recipient = get("/api/v1/admin/trace?recipient=bob@example.test").await;
    let events = by_recipient["events"].as_array().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["event"], "received");
    assert_eq!(events[0]["subject"], "Traced");
    let by_id = get("/api/v1/admin/trace?message_id=%3Ct1@example.org%3E").await;
    assert_eq!(by_id["events"].as_array().unwrap().len(), 2);
    let top = get("/api/v1/admin/trace/top?days=1").await;
    assert_eq!(top["senders"][0]["address"], "trace-sender@example.org");
    assert_eq!(top["recipients"][0]["address"], "bob@example.test");
    assert_eq!(top["clients"][0]["address"], "198.51.100.20");
    assert_eq!(top["clients"][0]["messages"], 2);
    let day = get("/api/v1/admin/trace/top?hours=24").await;
    assert_eq!(day["hours"], 24);
    assert_eq!(day["senders"][0]["messages"], 1);
}
