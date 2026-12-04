//! Fresh-PostgreSQL contract for JMAP sending: Basic sign-in through the real
//! authenticator, a draft built by Email/set, EmailSubmission/set through the
//! webmail's submission services, and the implicit Email/set that files it.
//!
//! Runs only with the isolated lab roles `RMAIL_TEST_MIGRATOR_URL` and
//! `RMAIL_TEST_APP_URL`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use rmail::alias_forward::{AliasForwarder, ForwardError};
use rmail::mx::PgDirectory;
use rmail::smtp_auth::{SmtpAuthPolicy, SmtpAuthenticator};
use rmail::submit::SubmitServices;
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, PgConnection};
use tower::ServiceExt;

// Public synthetic fixture (password "Rmail-synthetic-login-42").
const HASH: &str = "$6$RmailTest$A0HFsx5HTY7xieXJ0p3aMY31hsWNK5ERSne/qOtV49iqc6XNG/omJ1r85z8gh/S5wltC15YoffoBdMMv3Ne5N.";

/// Queued messages: sender, recipients, bytes.
type Queued = Vec<(Option<String>, Vec<String>, Vec<u8>)>;

#[derive(Default)]
struct Queue(Mutex<Queued>);
impl AliasForwarder for Queue {
    fn publish(
        &self,
        sender: Option<&str>,
        recipients: &[String],
        message: &[u8],
    ) -> Result<(), ForwardError> {
        self.0.lock().unwrap().push((
            sender.map(str::to_owned),
            recipients.to_vec(),
            message.to_vec(),
        ));
        Ok(())
    }
}

async fn exec(db: &mut PgConnection, sql: &'static str) {
    sqlx::query(sql)
        .execute(&mut *db)
        .await
        .unwrap_or_else(|error| panic!("{error}: {sql}"));
}

fn policy() -> SmtpAuthPolicy {
    SmtpAuthPolicy {
        total_timeout: Duration::from_secs(30),
        ..SmtpAuthPolicy::default()
    }
}

fn mailbox_id(name: &str) -> String {
    format!(
        "F{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(name)
    )
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires fresh isolated PostgreSQL and app role env"]
async fn jmap_submission_postgres_contract() {
    let migrator = std::env::var("RMAIL_TEST_MIGRATOR_URL").expect("migrator URL");
    rmail::migration::run(&migrator).await.expect("migrations");
    let mut owner = PgConnection::connect(&migrator).await.expect("owner");
    exec(
        &mut owner,
        "INSERT INTO rmail.identity_imports
            (source_key,codec_version,descriptor,fingerprint,table_count,row_count)
         VALUES('jmap-contract',1,decode('00','hex'),decode(repeat('00',32),'hex'),2,2)",
    )
    .await;
    exec(
        &mut owner,
        "INSERT INTO rmail.identity_import_rows(import_id,table_ordinal,ordinal,payload)
         SELECT i.id,t,n,decode('00','hex')
            FROM rmail.identity_imports i, generate_series(0,1) t, generate_series(0,1) n
            WHERE i.source_key='jmap-contract'",
    )
    .await;
    exec(
        &mut owner,
        "INSERT INTO rmail.identity_generations
            (import_id,mapping,projection_version,domain_count,user_count,status)
         SELECT id,decode('00','hex'),1,1,1,'active'
            FROM rmail.identity_imports WHERE source_key='jmap-contract'",
    )
    .await;
    exec(
        &mut owner,
        "INSERT INTO rmail.identity_domains
            (generation_id,import_id,source_table_ordinal,source_row_ordinal,name,
             disabled,domain_bin,domain_bin_address,forward,forward_domain)
         SELECT g.id,g.import_id,0,0,'example.test',false,false,NULL,false,NULL
            FROM rmail.identity_generations g
            JOIN rmail.identity_imports i ON i.id=g.import_id AND i.source_key='jmap-contract'",
    )
    .await;
    exec(
        &mut owner,
        "INSERT INTO rmail.identity_users
            (generation_id,import_id,source_table_ordinal,source_row_ordinal,address,
             username,password,home,uid,domain_name,disabled,redirect_only,
             redirect_to_legacy,discard)
         SELECT g.id,g.import_id,1,0,'alice@example.test','alice','x','/synthetic',
                10001,'example.test',false,false,NULL,false
            FROM rmail.identity_generations g
            JOIN rmail.identity_imports i ON i.id=g.import_id AND i.source_key='jmap-contract'",
    )
    .await;
    exec(
        &mut owner,
        "UPDATE rmail.identity_activation SET generation_id=(SELECT g.id
            FROM rmail.identity_generations g JOIN rmail.identity_imports i
            ON i.id=g.import_id WHERE i.source_key='jmap-contract')",
    )
    .await;
    sqlx::query("UPDATE rmail.identity_users SET password=$1 WHERE address='alice@example.test'")
        .bind(HASH)
        .execute(&mut owner)
        .await
        .expect("alice password");

    let app_url = std::env::var("RMAIL_TEST_APP_URL").expect("app URL");
    let app = PgPoolOptions::new()
        .max_connections(4)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&app_url)
        .await
        .expect("app pool");

    let dir = tempfile::tempdir().unwrap();
    let mail_root = dir.path().join("mail");
    let maildir = mail_root.join("example.test").join("alice").join("Maildir");
    for folder in ["", ".Drafts", ".Sent"] {
        for sub in ["cur", "new", "tmp"] {
            std::fs::create_dir_all(maildir.join(folder).join(sub)).unwrap();
        }
    }
    let queue = Arc::new(Queue::default());
    let held = Arc::new(
        rmail::alias_forward::QueueForwarder::new(
            rmail::queue_spool::QueueSpool::create(dir.path().join("queue")).unwrap(),
            rmail::queue_spool::QueuePolicy::default(),
        )
        .unwrap(),
    );
    let users = Arc::new(rmail::user_quarantine::UserQuarantineState::new(
        Arc::new(
            rmail::quarantine_store::QuarantineStore::open(&dir.path().join("q"), held).unwrap(),
        ),
        SmtpAuthenticator::new(&app_url, policy()).expect("authenticator"),
        rmail::submit::default_throttle(),
    ));
    let webmail = rmail::webmail::WebmailState::new(users, mail_root, None).with_pool(app.clone());
    webmail.enable_sending(SubmitServices {
        auth: SmtpAuthenticator::new(&app_url, policy()).expect("authenticator"),
        directory: Arc::new(PgDirectory::new(app)),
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
    });
    let router = Arc::new(rmail::jmap::JmapState::new(
        Arc::new(webmail),
        "https://mail.example.test",
    ))
    .router();
    let basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD
            .encode("alice@example.test:Rmail-synthetic-login-42")
    );
    let send = |method: &'static str, uri: &'static str, body: Option<Value>| {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, basic.clone());
        if body.is_some() {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
        }
        let request = builder
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
            .unwrap();
        let router = router.clone();
        async move {
            let response = router.oneshot(request).await.unwrap();
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 22)
                .await
                .unwrap();
            assert_eq!(
                status,
                StatusCode::OK,
                "{}",
                String::from_utf8_lossy(&bytes)
            );
            serde_json::from_slice::<Value>(&bytes).unwrap()
        }
    };
    let api = |calls: Value| {
        send(
            "POST",
            "/jmap/api",
            Some(json!({
                "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"],
                "methodCalls": calls,
            })),
        )
    };

    let session = send("GET", "/.well-known/jmap", None).await;
    assert!(session["capabilities"]["urn:ietf:params:jmap:submission"].is_object());
    let account = session["primaryAccounts"]["urn:ietf:params:jmap:submission"]
        .as_str()
        .unwrap()
        .to_owned();
    let identities = api(json!([["Identity/get", {"accountId": account}, "i"]])).await;
    let identity = identities["methodResponses"][0][1]["list"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (drafts, sent) = (mailbox_id("Drafts"), mailbox_id("Sent"));
    let responses = api(json!([
        ["Email/set", {"accountId": account, "create": {"d": {
            "mailboxIds": {drafts.clone(): true},
            "keywords": {"$draft": true, "$seen": true},
            "from": [{"name": "Alice", "email": "alice@example.test"}],
            "to": [{"name": "Bob B", "email": "bob@remote.example"}, {"name": "Doe, Dave", "email": "dave@remote.example"}],
            "bcc": [{"name": "Carol C", "email": "carol@remote.example"}, {"name": "Erin \"E\"", "email": "erin@remote.example"}],
            "subject": "Hello from JMAP",
            "textBody": [{"partId": "t", "type": "text/plain"}],
            "bodyValues": {"t": {"value": "Hi Bob"}},
        }}}, "c"],
        ["EmailSubmission/set", {
            "accountId": account,
            "create": {"s": {"identityId": identity, "emailId": "#d"}},
            "onSuccessUpdateEmail": {"#s": {
                format!("mailboxIds/{drafts}"): null,
                format!("mailboxIds/{sent}"): true,
                "keywords/$draft": null,
            }},
        }, "s"],
        ["EmailSubmission/get", {"accountId": account, "ids": null}, "g"],
    ]))
    .await;
    let responses = responses["methodResponses"].as_array().unwrap().clone();
    let email_id = responses[0][1]["created"]["d"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(responses[1][0], "EmailSubmission/set", "{:?}", responses[1]);
    assert!(
        responses[1][1]["created"]["s"]["id"].is_string(),
        "{:?}",
        responses[1]
    );
    // The implicit Email/set of onSuccessUpdateEmail, under the same call id.
    assert_eq!(responses[2][0], "Email/set");
    assert_eq!(responses[2][2], "s");
    assert_eq!(
        responses[2][1]["updated"],
        json!({ email_id.clone(): null })
    );
    assert_eq!(responses[3][1]["list"][0]["emailId"], email_id);

    let queued = queue.0.lock().unwrap().clone();
    assert_eq!(queued.len(), 1);
    let (sender, recipients, message) = &queued[0];
    assert_eq!(sender.as_deref(), Some("alice@example.test"));
    assert_eq!(
        recipients,
        &vec![
            "bob@remote.example".to_owned(),
            "carol@remote.example".to_owned(),
            "dave@remote.example".to_owned(),
            "erin@remote.example".to_owned(),
        ]
    );
    let text = String::from_utf8_lossy(message);
    assert!(text.contains("Subject: Hello from JMAP"), "{text}");
    assert!(!text.to_ascii_lowercase().contains("bcc:"), "{text}");
    // The folded, named Bcc header is gone entirely, continuation included.
    assert!(!text.contains("carol") && !text.contains("erin"), "{text}");
    assert!(
        text.contains("\"Doe, Dave\" <dave@remote.example>"),
        "{text}"
    );
    // The draft moved to Sent.
    assert_eq!(
        std::fs::read_dir(maildir.join(".Drafts/cur"))
            .unwrap()
            .count(),
        0
    );
    assert_eq!(
        std::fs::read_dir(maildir.join(".Sent/cur"))
            .unwrap()
            .count(),
        1
    );

    // A message whose From is not the identity is never handed to submission.
    let raw = b"From: mallory@example.test\r\nTo: bob@remote.example\r\nSubject: x\r\n\r\nx\r\n";
    let blob = {
        let request = Request::builder()
            .method("POST")
            .uri(format!("/jmap/upload/{account}/"))
            .header(header::AUTHORIZATION, basic.clone())
            .header(header::CONTENT_TYPE, "message/rfc822")
            .body(Body::from(raw.to_vec()))
            .unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        serde_json::from_slice::<Value>(&bytes).unwrap()["blobId"].clone()
    };
    let responses = api(json!([
        ["Email/import", {"accountId": account, "emails": {"m": {"blobId": blob, "mailboxIds": {drafts.clone(): true}}}}, "i"],
        ["EmailSubmission/set", {"accountId": account, "create": {
            "spoof": {"identityId": identity, "emailId": "#m"},
            "nobody": {"identityId": "Inope", "emailId": "#m"},
            "badrcpt": {"identityId": identity, "emailId": "#m", "envelope": {
                "mailFrom": {"email": "alice@example.test"},
                "rcptTo": [{"email": "bob@remote.example"}, {"email": "not an address"}],
            }},
            "relay": {"identityId": identity, "emailId": "#m", "envelope": {
                "mailFrom": {"email": "mallory@example.test"},
                "rcptTo": [{"email": "bob@remote.example"}],
            }},
        }}, "s"],
    ]))
    .await;
    let not_created = &responses["methodResponses"][1][1]["notCreated"];
    assert_eq!(
        not_created["spoof"]["type"], "forbiddenFrom",
        "{not_created}"
    );
    assert_eq!(not_created["nobody"]["type"], "invalidProperties");
    assert_eq!(not_created["relay"]["type"], "forbiddenMailFrom");
    assert_eq!(not_created["badrcpt"]["type"], "invalidRecipients");
    assert_eq!(
        not_created["badrcpt"]["invalidRecipients"],
        json!(["not an address"])
    );
    assert_eq!(queue.0.lock().unwrap().len(), 1);
}
