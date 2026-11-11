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
    exec(
        &mut owner,
        "INSERT INTO rmail.identity_imports
            (source_key,codec_version,descriptor,fingerprint,table_count,row_count)
         VALUES('mx-contract',1,decode('00','hex'),decode(repeat('00',32),'hex'),2,9)",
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
         SELECT id,decode('00','hex'),1,4,5,'active'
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
                (3,'off.test',true,false,NULL,false,NULL)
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
    assert_eq!(rejected(route("x@elsewhere.example").await), "5.7.1");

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
        auth: SmtpAuthenticator::new(&app_url, SmtpAuthPolicy::default()).expect("authenticator"),
        directory: directory.clone(),
        queue: queue.clone(),
        wake: Arc::new(tokio::sync::Notify::new()),
        dkim: None,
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
        replies.push(feed("Subject: x\r\n\r\nbody\r\n.\r\n".into()));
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
    let jobs = queue.0.lock().unwrap();
    assert_eq!(
        *jobs,
        [(
            Some("sales@example.test".to_owned()),
            vec!["someone@remote.example".to_owned()]
        )]
    );
}
