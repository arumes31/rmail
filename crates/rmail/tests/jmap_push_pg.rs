//! Fresh-PostgreSQL contract for JMAP PushSubscription (RFC 8620 7.2):
//! create with a PushVerification POST, verification, get never showing the
//! url, keys or an unproven code, the background pass pushing StateChanges
//! (filtered by `types`, once per change), Web Push encryption, the per-user
//! cap, destroy and expiry. POSTs are captured, never sent.
//!
//! Runs only with the isolated lab roles `RMAIL_TEST_MIGRATOR_URL` and
//! `RMAIL_TEST_APP_URL`.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use rmail::smtp_auth::{SmtpAuthPolicy, SmtpAuthenticator};
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, PgConnection};
use tower::ServiceExt;

// Public synthetic fixture (password "Rmail-synthetic-login-42").
const HASH: &str = "$6$RmailTest$A0HFsx5HTY7xieXJ0p3aMY31hsWNK5ERSne/qOtV49iqc6XNG/omJ1r85z8gh/S5wltC15YoffoBdMMv3Ne5N.";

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

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires fresh isolated PostgreSQL and app role env"]
async fn jmap_push_postgres_contract() {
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
    // A mailbox stored in mixed case (sessions use the lower-case address).
    exec(
        &mut owner,
        "INSERT INTO rmail.identity_users
            (generation_id,import_id,source_table_ordinal,source_row_ordinal,address,
             username,password,home,uid,domain_name,disabled,redirect_only,
             redirect_to_legacy,discard)
         SELECT g.id,g.import_id,1,1,'Bob@example.test','bob','x','/synthetic',
                10002,'example.test',false,false,NULL,false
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
    for sub in ["cur", "new", "tmp"] {
        std::fs::create_dir_all(maildir.join(sub)).unwrap();
    }
    std::fs::write(
        maildir.join("new/1700000000.first.host"),
        "From: Bob <bob@example.org>\r\nSubject: one\r\n\r\nx\r\n",
    )
    .unwrap();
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
    let webmail = rmail::webmail::WebmailState::new(users.clone(), mail_root.clone(), None)
        .with_pool(app.clone());
    let (state, log) = rmail::jmap::JmapState::new(Arc::new(webmail), "https://mail.example.test")
        .capture_pushes();
    let state = Arc::new(state);
    let router = state.clone().router();
    let basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD
            .encode("alice@example.test:Rmail-synthetic-login-42")
    );
    let api_as = |auth: String, calls: Value| {
        let request = Request::builder()
            .method("POST")
            .uri("/jmap/api")
            .header(header::AUTHORIZATION, auth)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"using": ["urn:ietf:params:jmap:core"], "methodCalls": calls}).to_string(),
            ))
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
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            body["methodResponses"][0].clone()
        }
    };
    let api = |calls: Value| api_as(basic.clone(), calls);
    // Captured POSTs arrive from spawned tasks.
    let wait_for = |count: usize| {
        let log = log.clone();
        async move {
            for _ in 0..200 {
                if log.lock().unwrap().len() >= count {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            // Nothing beyond what was expected trickles in.
            tokio::time::sleep(Duration::from_millis(100)).await;
            let pushes = log.lock().unwrap().clone();
            assert_eq!(pushes.len(), count, "{pushes:?}");
            pushes
        }
    };
    let body_of = |push: &(String, String, Vec<u8>)| -> Value {
        serde_json::from_slice(&push.2).expect("JSON push")
    };

    // Create: the server sets the id and lowers `expires` to its maximum.
    let response = api(json!([["PushSubscription/set", {"create": {"a": {
        "deviceClientId": "phone-1",
        "url": "https://1.1.1.1/push/alice?token=t",
        "types": ["Email"],
        "expires": "2999-01-01T00:00:00Z",
    }}}, "s"]]))
    .await;
    assert_eq!(response[0], "PushSubscription/set", "{response}");
    let created = &response[1]["created"]["a"];
    let id = created["id"].as_str().unwrap().to_owned();
    let expires = created["expires"].as_str().unwrap();
    assert!(expires < "2999", "{expires}");
    assert!(created.get("verificationCode").is_none());
    let pushes = wait_for(1).await;
    assert_eq!(pushes[0].0, "https://1.1.1.1/push/alice?token=t");
    assert!(pushes[0].1.contains("Content-Type: application/json\r\n"));
    assert!(pushes[0].1.contains("TTL: "));

    // VAPID: every POST is signed with the key the Session advertises.
    let session = {
        let request = Request::builder()
            .uri("/.well-known/jmap")
            .header(header::AUTHORIZATION, basic.clone())
            .body(Body::empty())
            .unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        serde_json::from_slice::<Value>(&bytes).unwrap()
    };
    let server_key =
        session["capabilities"]["urn:ietf:params:jmap:webpush-vapid"]["applicationServerKey"]
            .as_str()
            .expect("applicationServerKey")
            .to_owned();
    let b64d = |text: &str| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(text)
            .unwrap()
    };
    let authorization = pushes[0]
        .1
        .lines()
        .find_map(|line| line.strip_prefix("Authorization: vapid t="))
        .expect("VAPID header")
        .to_owned();
    let (token, key) = authorization.split_once(", k=").unwrap();
    assert_eq!(key, server_key);
    let (input, signature) = token.rsplit_once('.').unwrap();
    ring::signature::UnparsedPublicKey::new(
        &ring::signature::ECDSA_P256_SHA256_FIXED,
        b64d(&server_key),
    )
    .verify(input.as_bytes(), &b64d(signature))
    .expect("ES256 signature");
    let claims: Value = serde_json::from_slice(&b64d(input.split_once('.').unwrap().1)).unwrap();
    assert_eq!(claims["aud"], "https://1.1.1.1");
    assert_eq!(claims["sub"], "mailto:postmaster@mail.example.test");
    // The key is stored once and kept: one row, sealed or not.
    let keys: i64 = sqlx::query_scalar("SELECT count(*) FROM rmail.jmap_vapid_key")
        .fetch_one(&app)
        .await
        .unwrap();
    assert_eq!(keys, 1);
    let verification = body_of(&pushes[0]);
    assert_eq!(verification["@type"], "PushVerification");
    assert_eq!(verification["pushSubscriptionId"], id.as_str());
    let code = verification["verificationCode"]
        .as_str()
        .unwrap()
        .to_owned();

    // Get never shows the url, keys, or a code the client has not proven.
    let response = api(json!([["PushSubscription/get", {"ids": null}, "g"]])).await;
    let list = response[1]["list"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["id"], id.as_str());
    assert_eq!(list[0]["deviceClientId"], "phone-1");
    assert_eq!(list[0]["verificationCode"], Value::Null);
    assert_eq!(list[0]["types"], json!(["Email"]));
    assert!(list[0].get("url").is_none() && list[0].get("keys").is_none());
    let response = api(json!([["PushSubscription/get", {"properties": ["url"]}, "g"]])).await;
    assert_eq!(response[0], "error");
    assert_eq!(response[1]["type"], "forbidden");

    // Unverified: the pass sends nothing.
    state.push_pass().await;
    wait_for(1).await;

    let response = api(json!([["PushSubscription/set", {"update": {
        id.clone(): {"verificationCode": "0".repeat(32)},
    }}, "s"]]))
    .await;
    assert_eq!(response[1]["notUpdated"][&id]["type"], "invalidProperties");
    let response = api(json!([["PushSubscription/set", {"update": {
        id.clone(): {"url": "https://1.1.1.1/other"},
    }}, "s"]]))
    .await;
    assert_eq!(response[1]["notUpdated"][&id]["type"], "invalidProperties");
    let response = api(json!([["PushSubscription/set", {"update": {
        id.clone(): {"verificationCode": code.clone()},
    }}, "s"]]))
    .await;
    assert!(response[1]["updated"][&id].is_null(), "{response}");
    let response = api(json!([["PushSubscription/get", {"ids": [id.clone()]}, "g"]])).await;
    assert_eq!(response[1]["list"][0]["verificationCode"], code.as_str());

    // Verified: the current state once, filtered to the requested types.
    state.push_pass().await;
    let pushes = wait_for(2).await;
    let change = body_of(&pushes[1]);
    assert_eq!(change["@type"], "StateChange");
    let changed = change["changed"].as_object().unwrap();
    assert_eq!(changed.len(), 1);
    let (account, types) = changed.iter().next().unwrap();
    assert!(account.starts_with('A'));
    assert_eq!(
        types.as_object().unwrap().keys().collect::<Vec<_>>(),
        ["Email"]
    );
    let first_state = types["Email"].clone();
    state.push_pass().await;
    wait_for(2).await;

    // New mail moves the Email state: one more StateChange.
    std::fs::write(
        maildir.join("new/1700000001.second.host"),
        "From: Carol <carol@example.org>\r\nSubject: two\r\n\r\ny\r\n",
    )
    .unwrap();
    state.push_pass().await;
    let pushes = wait_for(3).await;
    let change = body_of(&pushes[2]);
    assert_ne!(change["changed"][account]["Email"], first_state);

    // Private, local and plain-http targets are refused before any POST.
    let response = api(json!([["PushSubscription/set", {"create": {
        "private": {"deviceClientId": "x", "url": "https://10.0.0.1/push"},
        "loopback": {"deviceClientId": "x", "url": "https://[::1]/push"},
        "http": {"deviceClientId": "x", "url": "http://1.1.1.1/push"},
        "code": {"deviceClientId": "x", "url": "https://1.1.1.1/p", "verificationCode": "x"},
        "badkeys": {"deviceClientId": "x", "url": "https://1.1.1.1/p", "keys": {"p256dh": "AA", "auth": "AA"}},
    }}, "s"]]))
    .await;
    let not_created = response[1]["notCreated"].as_object().unwrap();
    assert_eq!(not_created.len(), 5, "{response}");
    for refusal in not_created.values() {
        assert_eq!(refusal["type"], "invalidProperties", "{refusal}");
    }
    wait_for(3).await;

    // With keys, every POST is RFC 8291 encrypted.
    let rng = ring::rand::SystemRandom::new();
    let ua =
        ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng).unwrap();
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let response = api(json!([["PushSubscription/set", {"create": {"k": {
        "deviceClientId": "browser-1",
        "url": "https://1.1.1.1/webpush",
        "keys": {"p256dh": b64(ua.compute_public_key().unwrap().as_ref()), "auth": b64(&[9; 16])},
    }}}, "s"]]))
    .await;
    assert!(response[1]["created"]["k"]["id"].is_string(), "{response}");
    let pushes = wait_for(4).await;
    assert!(pushes[3].1.contains("Content-Encoding: aes128gcm\r\n"));
    assert_eq!(&pushes[3].2[16..21], &[0, 0, 16, 0, 65]);
    assert!(serde_json::from_slice::<Value>(&pushes[3].2).is_err());

    // At most ten per user.
    let mut create = serde_json::Map::new();
    for n in 0..9 {
        create.insert(
            format!("c{n}"),
            json!({"deviceClientId": format!("d{n}"), "url": "https://1.1.1.1/many"}),
        );
    }
    let response = api(json!([["PushSubscription/set", {"create": create}, "s"]])).await;
    assert_eq!(response[1]["created"].as_object().unwrap().len(), 8);
    let refused = response[1]["notCreated"].as_object().unwrap();
    assert_eq!(refused.len(), 1);
    assert_eq!(refused.values().next().unwrap()["type"], "overQuota");
    let created_ids: Vec<String> = response[1]["created"]
        .as_object()
        .unwrap()
        .values()
        .map(|c| c["id"].as_str().unwrap().to_owned())
        .collect();
    wait_for(12).await;

    // Destroy.
    let response = api(json!([["PushSubscription/set", {
        "destroy": [created_ids[0].clone(), "Pnope"],
    }, "s"]]))
    .await;
    assert_eq!(response[1]["destroyed"], json!([created_ids[0].clone()]));
    assert_eq!(response[1]["notDestroyed"]["Pnope"]["type"], "notFound");

    // An expired subscription is gone at the next pass.
    sqlx::query(
        "UPDATE rmail.jmap_push_subscriptions SET expires_at = clock_timestamp() - interval '1 second'
         WHERE id = $1",
    )
    .bind(&id)
    .execute(&app)
    .await
    .unwrap();
    state.push_pass().await;
    let left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM rmail.jmap_push_subscriptions WHERE id = $1")
            .bind(&id)
            .fetch_one(&app)
            .await
            .unwrap();
    assert_eq!(left, 0);
    let response = api(json!([["PushSubscription/get", {"ids": [id.clone()]}, "g"]])).await;
    assert_eq!(response[1]["notFound"], json!([id]));
    wait_for(12).await;

    let count = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM rmail.jmap_push_subscriptions WHERE address = 'alice@example.test'",
        )
        .fetch_one(&app)
        .await
        .unwrap()
    };

    // The hourly create limit is shared through PostgreSQL.
    sqlx::query(
        "UPDATE rmail.jmap_push_creates SET creates = 20 WHERE address = 'alice@example.test'",
    )
    .execute(&app)
    .await
    .unwrap();
    let response = api(json!([["PushSubscription/set", {"create": {
        "r": {"deviceClientId": "r", "url": "https://1.1.1.1/rate"},
    }}, "s"]]))
    .await;
    assert_eq!(
        response[1]["notCreated"]["r"]["type"], "overQuota",
        "{response}"
    );
    sqlx::query("DELETE FROM rmail.jmap_push_creates")
        .execute(&app)
        .await
        .unwrap();
    wait_for(12).await;

    // An app password's subscriptions are its own, and end with it.
    let app_hash = rmail::admin_users::hash_password(b"App-synthetic-pass-77").unwrap();
    let app_password: i64 = sqlx::query_scalar(
        "SELECT rmail.mailbox_app_password_add('alice@example.test', 'phone', $1)",
    )
    .bind(&app_hash)
    .fetch_one(&app)
    .await
    .unwrap();
    let app_basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD
            .encode("alice@example.test:App-synthetic-pass-77")
    );
    let response = api_as(
        app_basic.clone(),
        json!([["PushSubscription/set", {"create": {
            "p": {"deviceClientId": "app", "url": "https://1.1.1.1/app"},
        }}, "s"]]),
    )
    .await;
    let app_sub = response[1]["created"]["p"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("{response}"))
        .to_owned();
    wait_for(13).await;
    let response = api_as(
        app_basic.clone(),
        json!([["PushSubscription/get", {"ids": null}, "g"]]),
    )
    .await;
    assert_eq!(
        response[1]["list"].as_array().unwrap().len(),
        1,
        "{response}"
    );
    assert_eq!(response[1]["list"][0]["id"], app_sub.as_str());
    let response = api(json!([["PushSubscription/get", {"ids": [app_sub.clone()]}, "g"]])).await;
    assert_eq!(
        response[1]["notFound"],
        json!([app_sub.clone()]),
        "{response}"
    );
    let response = api(json!([["PushSubscription/get", {"ids": null}, "g"]])).await;
    assert_eq!(
        response[1]["list"].as_array().unwrap().len(),
        8,
        "{response}"
    );
    let response =
        api(json!([["PushSubscription/set", {"destroy": [app_sub.clone()]}, "s"]])).await;
    assert_eq!(response[1]["notDestroyed"][&app_sub]["type"], "notFound");
    assert_eq!(count().await, 9);
    sqlx::query("DELETE FROM rmail.mailbox_app_passwords WHERE id = $1")
        .bind(app_password)
        .execute(&app)
        .await
        .unwrap();
    state.push_pass().await;
    assert_eq!(
        count().await,
        8,
        "only the revoked app password's subscription ends"
    );

    // A disabled mailbox loses its subscriptions at the next pass.
    sqlx::query("UPDATE rmail.jmap_push_subscriptions SET verified = true WHERE id = $1")
        .bind(&created_ids[1])
        .execute(&app)
        .await
        .unwrap();
    state.push_pass().await;
    assert_eq!(count().await, 8);
    wait_for(14).await;
    exec(
        &mut owner,
        "UPDATE rmail.identity_users SET disabled = true WHERE address = 'alice@example.test'",
    )
    .await;
    state.push_pass().await;
    assert_eq!(count().await, 0);

    // A password change ends the subscriptions the old password made.
    exec(
        &mut owner,
        "UPDATE rmail.identity_users SET disabled = false WHERE address = 'alice@example.test'",
    )
    .await;
    let response = api(json!([["PushSubscription/set", {"create": {
        "m": {"deviceClientId": "m", "url": "https://1.1.1.1/main"},
    }}, "s"]]))
    .await;
    assert!(response[1]["created"]["m"]["id"].is_string(), "{response}");
    wait_for(15).await;
    state.push_pass().await;
    assert_eq!(count().await, 1);
    let new_hash = rmail::admin_users::hash_password(b"Rmail-synthetic-login-43").unwrap();
    sqlx::query(
        "UPDATE rmail.identity_users SET password = $1 WHERE address = 'alice@example.test'",
    )
    .bind(&new_hash)
    .execute(&mut owner)
    .await
    .unwrap();
    state.push_pass().await;
    assert_eq!(count().await, 0);

    // A mixed-case mailbox signed in through the webmail (lower-case session
    // address) keeps its subscription; a paused one waits.
    let bob_maildir = mail_root.join("example.test").join("bob").join("Maildir");
    for sub in ["cur", "new", "tmp"] {
        std::fs::create_dir_all(bob_maildir.join(sub)).unwrap();
    }
    let (token, bob) = users
        .passkey_session("Bob@example.test")
        .await
        .expect("session")
        .expect("enabled mailbox");
    assert_eq!(bob, "bob@example.test");
    let bearer = format!("Bearer {token}");
    let response = api_as(
        bearer.clone(),
        json!([["PushSubscription/set", {"create": {
            "b": {"deviceClientId": "bob", "url": "https://1.1.1.1/bob"},
        }}, "s"]]),
    )
    .await;
    let bob_sub = response[1]["created"]["b"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("{response}"))
        .to_owned();
    let pushes = wait_for(16).await;
    let code = body_of(&pushes[15])["verificationCode"]
        .as_str()
        .unwrap()
        .to_owned();
    let response = api_as(
        bearer.clone(),
        json!([["PushSubscription/set", {"update": {bob_sub.clone(): {"verificationCode": code}}}, "s"]]),
    )
    .await;
    assert!(response[1]["updated"][&bob_sub].is_null(), "{response}");
    state.push_pass().await;
    let pushes = wait_for(17).await;
    assert_eq!(body_of(&pushes[16])["@type"], "StateChange");
    assert_eq!(pushes[16].0, "https://1.1.1.1/bob");
    let bob_count = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM rmail.jmap_push_subscriptions WHERE address = 'bob@example.test'",
        )
        .fetch_one(&app)
        .await
        .unwrap()
    };
    assert_eq!(bob_count().await, 1);
    // A failed push (here: unreadable stored keys) releases the claim and
    // pauses the subscription in PostgreSQL for five minutes.
    let set = |sql: &'static str| {
        let (app, bob_sub) = (app.clone(), bob_sub.clone());
        async move {
            sqlx::query(sql).bind(bob_sub).execute(&app).await.unwrap();
        }
    };
    set("UPDATE rmail.jmap_push_subscriptions SET keys = 'x' WHERE id = $1").await;
    std::fs::write(
        bob_maildir.join("new/1700000002.third.host"),
        "From: Dan <dan@example.org>\r\nSubject: three\r\n\r\nz\r\n",
    )
    .unwrap();
    state.push_pass().await;
    let mut paused = None;
    for _ in 0..200 {
        paused = sqlx::query_as::<_, (f64, Option<String>)>(
            "SELECT extract(epoch FROM paused_until - clock_timestamp())::float8, pushed
             FROM rmail.jmap_push_subscriptions
             WHERE id = $1 AND paused_until IS NOT NULL AND pushed IS NULL",
        )
        .bind(&bob_sub)
        .fetch_optional(&app)
        .await
        .unwrap();
        if paused.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let (left, pushed) = paused.expect("the failed push paused the subscription");
    assert!(left > 240.0 && left <= 300.0, "{left}");
    assert_eq!(pushed, None, "the claim is released");
    wait_for(17).await;
    set("UPDATE rmail.jmap_push_subscriptions SET keys = NULL WHERE id = $1").await;
    state.push_pass().await;
    wait_for(17).await;
    set("UPDATE rmail.jmap_push_subscriptions SET paused_until = NULL WHERE id = $1").await;
    state.push_pass().await;
    let pushes = wait_for(18).await;
    assert_eq!(bob_count().await, 1);
    // A delivered push clears its lease; a claim whose POST was never
    // confirmed (the instance stopped) waits for its lease, then goes again.
    let lease_left = || async {
        sqlx::query_scalar::<_, Option<f64>>(
            "SELECT extract(epoch FROM paused_until - clock_timestamp())::float8
             FROM rmail.jmap_push_subscriptions WHERE id = $1",
        )
        .bind(&bob_sub)
        .fetch_one(&app)
        .await
        .unwrap()
    };
    for _ in 0..200 {
        if lease_left().await.is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(lease_left().await, None, "the delivered push is confirmed");
    state.push_pass().await;
    wait_for(18).await;
    set("UPDATE rmail.jmap_push_subscriptions
         SET paused_until = clock_timestamp() + interval '10 minutes' WHERE id = $1")
    .await;
    state.push_pass().await;
    wait_for(18).await;
    set("UPDATE rmail.jmap_push_subscriptions
         SET paused_until = clock_timestamp() - interval '1 second' WHERE id = $1")
    .await;
    state.push_pass().await;
    let again = wait_for(19).await;
    assert_eq!(again[18].2, pushes[17].2, "the same StateChange again");
    for _ in 0..200 {
        if lease_left().await.is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    state.push_pass().await;
    wait_for(19).await;

    // A webmail session's subscription lives no longer than the session,
    // and another session of the same mailbox does not see it.
    let left: f64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM expires_at - clock_timestamp())::float8
         FROM rmail.jmap_push_subscriptions WHERE id = $1",
    )
    .bind(&bob_sub)
    .fetch_one(&app)
    .await
    .unwrap();
    assert!(left > 0.0 && left <= 3600.0, "{left}");
    let (other, _) = users
        .passkey_session("Bob@example.test")
        .await
        .expect("session")
        .expect("enabled mailbox");
    let other = format!("Bearer {other}");
    let response = api_as(
        other.clone(),
        json!([["PushSubscription/get", {"ids": null}, "g"]]),
    )
    .await;
    assert_eq!(response[1]["list"], json!([]), "{response}");
    // Signing out ends the session's subscriptions (in PostgreSQL, so on
    // every instance); the other session keeps its own.
    let response = api_as(
        other.clone(),
        json!([["PushSubscription/set", {"create": {
            "o": {"deviceClientId": "other", "url": "https://1.1.1.1/other"},
        }}, "s"]]),
    )
    .await;
    assert!(response[1]["created"]["o"]["id"].is_string(), "{response}");
    wait_for(20).await;
    assert_eq!(bob_count().await, 2);
    let response = users
        .clone()
        .router()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/v1/user/session")
                .header(header::AUTHORIZATION, bearer.clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let gone: i64 =
        sqlx::query_scalar("SELECT count(*) FROM rmail.jmap_push_subscriptions WHERE id = $1")
            .bind(&bob_sub)
            .fetch_one(&app)
            .await
            .unwrap();
    assert_eq!(gone, 0, "the signed-out session's subscription ended");
    assert_eq!(bob_count().await, 1);
    // An admin's "sign out everywhere" ends the rest.
    assert_eq!(users.sign_out_everywhere("bob@example.test").await, Some(1));
    for _ in 0..200 {
        if bob_count().await == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(bob_count().await, 0);
    state.push_pass().await;
    wait_for(20).await;
}
