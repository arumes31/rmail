//! Fresh-PostgreSQL contract for native domain/mailbox admin edits through the
//! HTTP API, including the native-generation bootstrap. Runs only with the
//! isolated lab roles `RMAIL_TEST_MIGRATOR_URL` and `RMAIL_TEST_APP_URL`.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use rmail::admin_auth::StaticToken;
use rmail::mailbox_admin::MailboxAdminState;
use rmail::mx::{PgDirectory, RecipientDirectory, Route};
use sqlx::Connection;
use tower::ServiceExt;

const TOKEN: &str = "rmail-admin-token-0123456789";

async fn call(
    router: &axum::Router,
    method: &str,
    uri: &str,
    body: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    call_as(router, TOKEN, method, uri, body).await
}

async fn call_as(
    router: &axum::Router,
    token: &str,
    method: &str,
    uri: &str,
    body: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_owned())))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

/// One admin account with this password hash and role (a domain admin is of
/// `own.test`): the lookup the session store signs in with.
struct DomainAdmin(String, rmail::admin_session::Role);

impl rmail::admin_session::AdminUserLookup for DomainAdmin {
    fn lookup(&self, _username: &str) -> rmail::admin_session::LookupFuture<'_> {
        let record = rmail::admin_session::AdminRecord {
            id: 77,
            password_hash: self.0.clone(),
            disabled: false,
            role: self.1,
            domains: vec!["own.test".into()],
        };
        Box::pin(async move { Ok(Some(record)) })
    }
    fn record_login(&self, _id: i64) -> rmail::admin_session::RecordFuture<'_> {
        Box::pin(async {})
    }
}

/// A domain admin of `own.test` manages its mailboxes and aliases through the
/// real handlers and database, and nothing of `other.test`.
async fn domain_admin_contract(
    token_router: &axum::Router,
    app: &sqlx::PgPool,
    mail_root: &std::path::Path,
) {
    use rmail::admin_session::{Role, SessionAuthorizer, SessionLimits, SessionStore};
    for domain in ["own.test", "other.test"] {
        let body = format!(r#"{{"name":"{domain}"}}"#);
        let (status, _) = call(token_router, "POST", "/api/v1/admin/domains", Some(&body)).await;
        assert_eq!(status, StatusCode::OK);
    }
    let (status, _) = call(
        token_router,
        "POST",
        "/api/v1/admin/mailboxes",
        Some(r#"{"address":"zed@other.test","password":"correct horse battery"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let sessions = Arc::new(SessionStore::new(SessionLimits::default()).unwrap());
    let password = rmail::util::random_hex(16).unwrap();
    let password = password.as_bytes();
    let lookup = DomainAdmin(
        rmail::admin_users::hash_password(password).unwrap(),
        Role::Domain,
    );
    let (token, role, _) = sessions
        .login_with_code(
            &lookup,
            "dom",
            password,
            None,
            rmail::failure_throttle::now_ms(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(role, Role::Domain);
    let gate: Arc<dyn rmail::admin_auth::AdminAuthorizer + Send + Sync> =
        Arc::new(SessionAuthorizer::new(sessions.clone(), Role::Admin));
    let scoped = rmail::admin_api::with_auth_scoped(
        Arc::new(MailboxAdminState::new(
            app.clone(),
            gate.clone(),
            mail_root.to_path_buf(),
            Vec::new(),
        ))
        .router(),
        gate,
        Some(sessions),
    );

    // Own domain: create a mailbox and an alias, list, update, delete.
    let (status, created) = call_as(
        &scoped,
        &token,
        "POST",
        "/api/v1/admin/mailboxes",
        Some(r#"{"address":"dee@own.test","password":"correct horse battery"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let (status, _) = call_as(
        &scoped,
        &token,
        "POST",
        "/api/v1/admin/mailboxes",
        Some(r#"{"address":"info@own.test","redirect_to":"dee@own.test","redirect_only":true}"#),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, boxes) = call_as(&scoped, &token, "GET", "/api/v1/admin/mailboxes", None).await;
    assert_eq!(status, StatusCode::OK);
    let mut listed: Vec<&str> = boxes["mailboxes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["address"].as_str().unwrap())
        .collect();
    listed.sort_unstable();
    assert_eq!(listed, ["dee@own.test", "info@own.test"]);
    let (_, domains) = call_as(&scoped, &token, "GET", "/api/v1/admin/domains", None).await;
    let names: Vec<&str> = domains["domains"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["own.test"]);
    let (status, _) = call_as(
        &scoped,
        &token,
        "PUT",
        "/api/v1/admin/domains/own.test",
        Some(r#"{"catch_all":"dee@own.test"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Another domain: refused, even with a forged scope header.
    for (method, uri, body) in [
        (
            "POST",
            "/api/v1/admin/mailboxes",
            Some(r#"{"address":"eve@other.test","password":"correct horse battery"}"#),
        ),
        (
            "POST",
            "/api/v1/admin/mailboxes",
            Some(r#"{"address":"zed@other.test","password":"another horse battery"}"#),
        ),
        (
            "POST",
            "/api/v1/admin/mailboxes",
            Some(r#"{"address":"dee@own.test","domain_admin":true}"#),
        ),
        ("GET", "/api/v1/admin/mailboxes?domain=other.test", None),
        ("DELETE", "/api/v1/admin/mailboxes/zed@other.test", None),
        (
            "PUT",
            "/api/v1/admin/domains/other.test",
            Some(r#"{"catch_all":""}"#),
        ),
        (
            "PUT",
            "/api/v1/admin/domains/own.test",
            Some(r#"{"catch_all":"zed@other.test"}"#),
        ),
        // Routes outside the allowlist.
        (
            "POST",
            "/api/v1/admin/domains",
            Some(r#"{"name":"new.test"}"#),
        ),
        ("DELETE", "/api/v1/admin/domains/own.test", None),
        (
            "POST",
            "/api/v1/admin/mailboxes/dee@own.test/empty",
            Some(r#"{"confirm":true}"#),
        ),
    ] {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header(rmail::admin_scope::DOMAIN_MARKER, "other.test,own.test")
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_owned())))
            .unwrap();
        let response = scoped.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {uri}");
    }
    let (_, boxes) = call(
        token_router,
        "GET",
        "/api/v1/admin/mailboxes?domain=other.test",
        None,
    )
    .await;
    assert_eq!(
        boxes["mailboxes"].as_array().unwrap().len(),
        1,
        "zed untouched"
    );

    // Shares across domains (made by a full admin): the domain admin's detail
    // page names only addresses of its own domains.
    for (mailbox, member) in [
        ("dee@own.test", "zed@other.test"),
        ("zed@other.test", "dee@own.test"),
    ] {
        let (status, _) = call(
            token_router,
            "POST",
            &format!("/api/v1/admin/mailboxes/{mailbox}/shares"),
            Some(&format!(r#"{{"member":"{member}"}}"#)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
    let detail = "/api/v1/admin/mailboxes/dee@own.test/detail";
    let (status, own) = call_as(&scoped, &token, "GET", detail, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(own["mailbox"]["shared"], true, "{own}");
    assert_eq!(own["shares"], serde_json::json!([]), "{own}");
    assert_eq!(own["can_open"], serde_json::json!([]), "{own}");
    let (_, full) = call(token_router, "GET", detail, None).await;
    assert_eq!(full["shares"], serde_json::json!(["zed@other.test"]));
    assert_eq!(full["can_open"], serde_json::json!(["zed@other.test"]));

    let (status, _) = call_as(
        &scoped,
        &token,
        "DELETE",
        "/api/v1/admin/mailboxes/info@own.test",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call_as(
        &scoped,
        &token,
        "DELETE",
        "/api/v1/admin/mailboxes/dee@own.test",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Leave the identity store as found.
    let (status, _) = call(
        token_router,
        "PUT",
        "/api/v1/admin/domains/own.test",
        Some(r#"{"catch_all":""}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    for uri in [
        "/api/v1/admin/mailboxes/zed@other.test",
        "/api/v1/admin/domains/own.test",
        "/api/v1/admin/domains/other.test",
    ] {
        let (status, _) = call(token_router, "DELETE", uri, None).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{uri}");
    }
}

async fn user_call(
    router: &axum::Router,
    token: &str,
    method: &str,
    uri: &str,
    mailbox: Option<&str>,
    body: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(mailbox) = mailbox {
        builder = builder.header(rmail::webmail::DELEGATE_HEADER, mailbox);
    }
    let request = builder
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_owned())))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}

/// Migration 50 app passwords: shown once, accepted by mail-client sign-ins
/// (SMTP/DAV/ActiveSync grants, IMAP passdb), never by the default
/// (webmail) sign-in, at most five, gone at once when revoked.
/// Expects `ann@native.test` with password `correct horse battery`.
async fn app_passwords_contract(
    router: &axum::Router,
    app: &sqlx::PgPool,
    auth: &rmail::smtp_auth::SmtpAuthenticator,
) {
    let uri = "/api/v1/admin/mailboxes/ann@native.test/app-passwords";
    let (status, created) = call(router, "POST", uri, Some(r#"{"name":"phone"}"#)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let password = created["password"].as_str().unwrap().to_owned();
    let id = created["id"].as_i64().unwrap();
    assert_eq!(password.len(), 24);
    let (status, _) = call(
        router,
        "POST",
        "/api/v1/admin/mailboxes/nobody@native.test/app-passwords",
        Some(r#"{"name":"x"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, list) = call(router, "GET", uri, None).await;
    assert_eq!(list["app_passwords"][0]["name"], "phone");
    assert!(list["app_passwords"][0]["last_used"].is_null());
    assert!(!list.to_string().contains("$6$"), "never the hash");
    // The app role cannot read the hashes.
    assert!(
        sqlx::query("SELECT password FROM rmail.mailbox_app_passwords")
            .fetch_all(app)
            .await
            .is_err()
    );

    let webmail = auth
        .authenticate_grant("ann@native.test", password.as_bytes())
        .await
        .unwrap();
    assert!(webmail.is_none(), "webmail sign-in refuses app passwords");
    let client = auth
        .authenticate_mail_client("ann@native.test", password.as_bytes())
        .await
        .unwrap()
        .expect("mail clients accept app passwords");
    assert!(auth.revalidate(&client).await.unwrap());
    assert!(
        auth.authenticate_mail_client("ann@native.test", b"correct horse battery")
            .await
            .unwrap()
            .is_some(),
        "the main password still works"
    );
    let passdb = std::env::var("RMAIL_TEST_DOVECOT_URL").ok().map(|url| {
        rmail::login_passdb::PassdbAuth::new(
            sqlx::postgres::PgPoolOptions::new()
                .connect_lazy(&url)
                .unwrap(),
            rmail::login_passdb::PassdbPolicy::default(),
        )
        .unwrap()
    });
    if let Some(passdb) = &passdb {
        assert!(matches!(
            passdb
                .authenticate("Ann@native.test", password.as_bytes(), true)
                .await
                .unwrap(),
            rmail::login_passdb::LoginCheck::Verified { .. }
        ));
    }
    // Last use is written in the background.
    let mut used = false;
    for _ in 0..50 {
        let (_, list) = call(router, "GET", uri, None).await;
        if list["app_passwords"][0]["last_used"].is_i64() {
            used = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(used, "last use recorded");

    for n in 2..=5 {
        let body = format!(r#"{{"name":"client {n}"}}"#);
        let (status, _) = call(router, "POST", uri, Some(&body)).await;
        assert_eq!(status, StatusCode::CREATED);
    }
    let (status, _) = call(router, "POST", uri, Some(r#"{"name":"six"}"#)).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // The id must belong to the address in the path.
    let foreign = format!("/api/v1/admin/mailboxes/other@native.test/app-passwords/{id}");
    let (status, _) = call(router, "DELETE", &foreign, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(router, "DELETE", &format!("{uri}/{id}"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(router, "DELETE", &format!("{uri}/{id}"), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(
        !auth.revalidate(&client).await.unwrap(),
        "revoked proof ends"
    );
    assert!(
        auth.authenticate_mail_client("ann@native.test", password.as_bytes())
            .await
            .unwrap()
            .is_none()
    );
    if let Some(passdb) = &passdb {
        assert_eq!(
            passdb
                .authenticate("ann@native.test", password.as_bytes(), true)
                .await
                .unwrap(),
            rmail::login_passdb::LoginCheck::Rejected
        );
    }
    // Leave none behind for the rest of the contract.
    sqlx::query("DELETE FROM rmail.mailbox_app_passwords")
        .execute(app)
        .await
        .unwrap();
}

/// The webmail's own app passwords and device setup with one: the account
/// password confirms creating, an app password neither signs in to the
/// webmail nor confirms another, the admin limit holds, a shared mailbox is
/// refused and the user is the audit actor.
/// Expects `ann@native.test` with password `correct horse battery` and no
/// app passwords.
async fn user_app_passwords_contract(
    app: &sqlx::PgPool,
    auth: &rmail::smtp_auth::SmtpAuthenticator,
    data: &std::path::Path,
    mail_root: &std::path::Path,
) {
    let queue = Arc::new(
        rmail::alias_forward::QueueForwarder::new(
            rmail::queue_spool::QueueSpool::create(data.join("queue-apps")).unwrap(),
            rmail::queue_spool::QueuePolicy::default(),
        )
        .unwrap(),
    );
    let users = Arc::new(rmail::user_quarantine::UserQuarantineState::new(
        Arc::new(
            rmail::quarantine_store::QuarantineStore::open(&data.join("q-apps"), queue).unwrap(),
        ),
        auth.clone(),
        rmail::submit::default_throttle(),
    ));
    let sessions = users.clone().router();
    let login = |password: &str| {
        let body = serde_json::json!({ "login": "ann@native.test", "password": password });
        let request = Request::post("/api/v1/user/session")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let sessions = sessions.clone();
        async move {
            let response = sessions.oneshot(request).await.unwrap();
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            (
                status,
                serde_json::from_slice::<serde_json::Value>(&bytes).unwrap_or_default(),
            )
        }
    };
    let (status, signed) = login("correct horse battery").await;
    assert_eq!(status, StatusCode::OK, "{signed}");
    let token = signed["token"].as_str().unwrap().to_owned();
    let webmail = Arc::new(
        rmail::webmail::WebmailState::new(users.clone(), mail_root.to_path_buf(), None)
            .with_pool(app.clone()),
    )
    .router();
    let uri = "/api/v1/user/app-passwords";

    let wrong = r#"{"name":"laptop","current":"wrong password!!"}"#;
    let (status, _) = user_call(&webmail, &token, "POST", uri, None, Some(wrong)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let good = r#"{"name":"laptop","current":"correct horse battery"}"#;
    let (status, created) = user_call(&webmail, &token, "POST", uri, None, Some(good)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let password = created["password"].as_str().unwrap().to_owned();
    let id = created["id"].as_i64().unwrap();
    assert!(
        auth.authenticate_mail_client("ann@native.test", password.as_bytes())
            .await
            .unwrap()
            .is_some()
    );
    // An app password never opens the webmail, nor confirms another one.
    let (status, _) = login(&password).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let confirm = serde_json::json!({ "name": "x", "current": password }).to_string();
    let (status, _) = user_call(&webmail, &token, "POST", uri, None, Some(&confirm)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Never a shared mailbox's (granted or not).
    let (status, _) = user_call(&webmail, &token, "GET", uri, Some("bob@native.test"), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, list) = user_call(&webmail, &token, "GET", uri, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["app_passwords"][0]["name"], "laptop");
    assert!(!list.to_string().contains("$6$") && !list.to_string().contains(&password));
    let actors: Vec<String> = sqlx::query_scalar(
        "SELECT actor FROM rmail.admin_audit_search('user:ann@native.test',
            'mailbox.app_password.add', NULL, NULL, NULL, NULL, 10)",
    )
    .fetch_all(app)
    .await
    .unwrap();
    assert_eq!(actors, vec!["user:ann@native.test".to_owned()]);

    // Device setup with an app password: only in the one-time profile.
    let setup = Arc::new(
        rmail::device_setup::DeviceSetup::new(
            rmail::HttpSettings {
                hostname: "mail.native.test".into(),
                imaps_bind: Some("0.0.0.0:993".parse().unwrap()),
                submission_bind: Some("0.0.0.0:587".parse().unwrap()),
                submission_enabled: true,
                imap_enabled: true,
                ..rmail::HttpSettings::default()
            },
            "https://mail.native.test",
        )
        .with_sessions(users.clone())
        .with_pool(app.clone()),
    )
    .router();
    let device = "/api/v1/user/device-setup";
    let (status, _) = user_call(
        &setup,
        &token,
        "POST",
        device,
        None,
        Some(r#"{"app_password":true}"#),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "the password is required");
    let with = r#"{"app_password":true,"current":"correct horse battery"}"#;
    let (status, value) = user_call(&setup, &token, "POST", device, None, Some(with)).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["app_password"]["name"], "iPhone/iPad profile");
    let profile = setup
        .clone()
        .oneshot(
            Request::get(value["path"].as_str().unwrap())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(profile.status(), StatusCode::OK);
    let profile = String::from_utf8(
        axum::body::to_bytes(profile.into_body(), 1 << 20)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    let embedded = profile
        .split("<key>IncomingPassword</key><string>")
        .nth(1)
        .and_then(|rest| rest.split("</string>").next())
        .unwrap()
        .to_owned();
    assert!(!value.to_string().contains(&embedded), "not in the reply");
    assert!(
        auth.authenticate_mail_client("ann@native.test", embedded.as_bytes())
            .await
            .unwrap()
            .is_some()
    );

    // The admin limit of five holds for both ways of creating one.
    for n in 3..=5 {
        let body = format!(r#"{{"name":"client {n}","current":"correct horse battery"}}"#);
        let (status, _) = user_call(&webmail, &token, "POST", uri, None, Some(&body)).await;
        assert_eq!(status, StatusCode::CREATED);
    }
    let six = r#"{"name":"six","current":"correct horse battery"}"#;
    let (status, _) = user_call(&webmail, &token, "POST", uri, None, Some(six)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = user_call(&setup, &token, "POST", device, None, Some(with)).await;
    assert_eq!(status, StatusCode::CONFLICT);

    let one = format!("{uri}/{id}");
    let (status, _) = user_call(&webmail, &token, "DELETE", &one, None, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = user_call(&webmail, &token, "DELETE", &one, None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(
        auth.authenticate_mail_client("ann@native.test", password.as_bytes())
            .await
            .unwrap()
            .is_none()
    );
    sqlx::query("DELETE FROM rmail.mailbox_app_passwords")
        .execute(app)
        .await
        .unwrap();
}

/// Migration 50 audit search, security alerts and token scope/last use as
/// the app role sees them.
async fn security_functions_contract(app: &sqlx::PgPool) {
    for (actor, action, ip) in [
        ("admin:ops", "session.login", "192.0.2.1"),
        ("admin:ops", "session.login", "192.0.2.1"),
        ("admin:ops", "session.login", "192.0.2.2"),
        ("admin:ops", "token.create", "192.0.2.2"),
        ("admin:ops", "security.mfa", "192.0.2.2"),
        ("admin:ops", "admin.update", "192.0.2.3"),
        ("admin:ops", "tls.upload", "192.0.2.3"),
    ] {
        sqlx::query("SELECT rmail.admin_audit_record($1,$2,'50%_off',$3::inet,'{}')")
            .bind(actor)
            .bind(action)
            .bind(ip)
            .execute(app)
            .await
            .unwrap();
    }
    let search = |actor: Option<&'static str>,
                  action: Option<&'static str>,
                  text: Option<&'static str>,
                  before: Option<i64>| async move {
        sqlx::query_as::<_, (i64, String)>(
            "SELECT id, action FROM rmail.admin_audit_search($1,$2,NULL,NULL,$3,$4,100)",
        )
        .bind(actor)
        .bind(action)
        .bind(text)
        .bind(before)
        .fetch_all(app)
        .await
        .unwrap()
    };
    assert_eq!(search(None, Some("token."), None, None).await.len(), 1);
    assert_eq!(search(Some("OPS"), None, None, None).await.len(), 7);
    assert_eq!(search(None, None, Some("%_o"), None).await.len(), 7);
    assert_eq!(search(None, None, Some("x%"), None).await.len(), 0);
    assert_eq!(search(None, None, Some("192.0.2.2"), None).await.len(), 3);
    let all = search(None, None, None, None).await;
    let page = search(None, None, None, Some(all[1].0)).await;
    assert_eq!(page.len(), all.len() - 2);
    let alerts: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT action, client_ip FROM rmail.admin_security_alerts(clock_timestamp() - interval '1 hour', 100)",
    )
    .fetch_all(app)
    .await
    .unwrap();
    // First sign-in from each address, the setting change and (migration 60)
    // the new API token, the changed admin and the new certificate.
    assert_eq!(
        alerts,
        vec![
            ("tls.upload".to_owned(), Some("192.0.2.3".to_owned())),
            ("admin.update".to_owned(), Some("192.0.2.3".to_owned())),
            ("security.mfa".to_owned(), Some("192.0.2.2".to_owned())),
            ("token.create".to_owned(), Some("192.0.2.2".to_owned())),
            ("session.login".to_owned(), Some("192.0.2.2".to_owned())),
            ("session.login".to_owned(), Some("192.0.2.1".to_owned())),
        ]
    );

    sqlx::query(
        "INSERT INTO rmail.admin_api_tokens(name, token_hash, scope) VALUES('ro', repeat('a', 64), 'read')",
    )
    .execute(app)
    .await
    .unwrap();
    let valid: Vec<(String, i64, String)> = sqlx::query_as(
        "SELECT token_hash, expires_unix, scope FROM rmail.admin_api_tokens_valid()",
    )
    .fetch_all(app)
    .await
    .unwrap();
    assert_eq!(valid[0].2, "read");
    sqlx::query("UPDATE rmail.admin_api_tokens SET last_used_at = clock_timestamp()")
        .execute(app)
        .await
        .unwrap();
    assert!(
        sqlx::query("UPDATE rmail.admin_api_tokens SET scope = 'full'")
            .execute(app)
            .await
            .is_err(),
        "only last_used_at is writable"
    );
    sqlx::query("DELETE FROM rmail.admin_api_tokens")
        .execute(app)
        .await
        .unwrap();
}

/// Migration 49 through the real handlers: alias expiry at RCPT and for
/// send-as, shared mailboxes (admin grants and the webmail read path), the
/// detail page, sign out everywhere, last activity and quota notices.
/// Expects `ann@native.test` (enabled, with a passkey row) to exist.
async fn extras_contract(
    router: &axum::Router,
    app: &sqlx::PgPool,
    owner: &mut sqlx::PgConnection,
    auth: &rmail::smtp_auth::SmtpAuthenticator,
    mail_root: &std::path::Path,
    data: &std::path::Path,
) {
    let mailboxes = "/api/v1/admin/mailboxes";
    for body in [
        r#"{"address":"bob@native.test","password":"correct horse battery"}"#,
        r#"{"address":"team@native.test","redirect_to":"ann@native.test","redirect_only":true,"expires_at":4102444800}"#,
    ] {
        let (status, created) = call(router, "POST", mailboxes, Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
    }
    let directory = Arc::new(PgDirectory::new(app.clone()));
    let team = || {
        let directory = directory.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                (
                    directory.route("team@native.test").unwrap(),
                    directory
                        .may_send_as("team@native.test", "ann@native.test")
                        .unwrap(),
                )
            })
            .await
            .unwrap()
        }
    };
    let delivering = (Route::Deliver(vec!["ann@native.test".into()]), true);
    assert_eq!(team().await, delivering);
    // Expired: refused like an unknown address, no send-as, shown as expired.
    let (status, _) = call(
        router,
        "POST",
        mailboxes,
        Some(r#"{"address":"team@native.test","expires_at":1}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (route, send_as) = team().await;
    assert!(matches!(route, Route::Rejected(f) if f.status == "5.1.1"));
    assert!(!send_as);
    let (_, list) = call(router, "GET", mailboxes, None).await;
    let row = |list: &serde_json::Value, address: &str| {
        list["mailboxes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["address"] == address)
            .cloned()
            .unwrap()
    };
    assert_eq!(row(&list, "team@native.test")["expired"], true);
    assert_eq!(row(&list, "team@native.test")["expires_at"], 1);
    let (status, _) = call(
        router,
        "POST",
        mailboxes,
        Some(r#"{"address":"team@native.test","expires_at":0}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(team().await, delivering);

    // Shares: only between mailboxes with storage.
    let shares = "/api/v1/admin/mailboxes/ann@native.test/shares";
    for (body, expected) in [
        (r#"{"member":"Bob@native.test"}"#, StatusCode::OK),
        (r#"{"member":"team@native.test"}"#, StatusCode::BAD_REQUEST),
        (r#"{"member":"nobody@native.test"}"#, StatusCode::NOT_FOUND),
    ] {
        let (status, _) = call(router, "POST", shares, Some(body)).await;
        assert_eq!(status, expected, "{body}");
    }
    let (_, members) = call(router, "GET", shares, None).await;
    assert_eq!(members["members"], serde_json::json!(["bob@native.test"]));
    let (status, detail) = call(
        router,
        "GET",
        "/api/v1/admin/mailboxes/ann@native.test/detail",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["mailbox"]["shared"], true);
    assert_eq!(detail["shares"], serde_json::json!(["bob@native.test"]));
    assert_eq!(detail["aliases"][0]["address"], "team@native.test");
    let (_, detail) = call(
        router,
        "GET",
        "/api/v1/admin/mailboxes/bob@native.test/detail",
        None,
    )
    .await;
    assert_eq!(detail["can_open"], serde_json::json!(["ann@native.test"]));
    let (status, _) = call(
        router,
        "GET",
        "/api/v1/admin/mailboxes/nobody@native.test/detail",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Bob opens Ann's mailbox read-only in the webmail.
    let queue = Arc::new(
        rmail::alias_forward::QueueForwarder::new(
            rmail::queue_spool::QueueSpool::create(data.join("queue")).unwrap(),
            rmail::queue_spool::QueuePolicy::default(),
        )
        .unwrap(),
    );
    let users = Arc::new(rmail::user_quarantine::UserQuarantineState::new(
        Arc::new(
            rmail::quarantine_store::QuarantineStore::open(&data.join("q"), queue.clone()).unwrap(),
        ),
        auth.clone(),
        rmail::submit::default_throttle(),
    ));
    let (bob, _) = users
        .passkey_session("bob@native.test")
        .await
        .unwrap()
        .unwrap();
    let webmail = Arc::new(
        rmail::webmail::WebmailState::new(users.clone(), mail_root.to_path_buf(), None)
            .with_pool(app.clone()),
    )
    .router();
    let (status, shared) = user_call(
        &webmail,
        &bob,
        "GET",
        "/api/v1/user/mail/shared",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(shared["mailboxes"], serde_json::json!(["ann@native.test"]));
    let messages = "/api/v1/user/mail/messages?folder=INBOX";
    let ann = Some("ann@native.test");
    let (status, _) = user_call(&webmail, &bob, "GET", messages, ann, None).await;
    assert_eq!(status, StatusCode::OK);
    let flags = r#"{"folder":"INBOX","uids":[1],"add":["\\Seen"]}"#;
    let (status, _) = user_call(
        &webmail,
        &bob,
        "POST",
        "/api/v1/user/mail/flags",
        ann,
        Some(flags),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = user_call(
        &webmail,
        &bob,
        "GET",
        messages,
        Some("team@native.test"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Sign out everywhere: Bob's webmail session and Ann's passkey session password.
    let admin = Arc::new(
        MailboxAdminState::new(
            app.clone(),
            Arc::new(StaticToken::new(TOKEN).unwrap()),
            mail_root.to_path_buf(),
            Vec::new(),
        )
        .with_sessions(users.clone()),
    )
    .router();
    let (status, ended) = call(
        &admin,
        "POST",
        "/api/v1/admin/mailboxes/bob@native.test/signout",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ended}");
    assert_eq!(ended["sessions"], 1);
    let (status, _) = user_call(
        &webmail,
        &bob,
        "GET",
        "/api/v1/user/mail/shared",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    use rmail::admin_session::{Role, SessionAuthorizer, SessionLimits, SessionStore};
    // Sign in as Bob: a full admin session (fresh step-up) gets a one-time
    // code, the webmail trades it for a session that can send, the audit log
    // has the start and the end.
    let sessions = Arc::new(SessionStore::new(SessionLimits::default()).unwrap());
    let password = rmail::util::random_hex(16).unwrap();
    let password = password.as_bytes();
    let (ops, _, _) = sessions
        .login_with_code(
            &DomainAdmin(
                rmail::admin_users::hash_password(password).unwrap(),
                Role::Admin,
            ),
            "ops",
            password,
            None,
            rmail::failure_throttle::now_ms(),
            None,
        )
        .await
        .unwrap();
    let gate: Arc<dyn rmail::admin_auth::AdminAuthorizer + Send + Sync> =
        Arc::new(SessionAuthorizer::new(sessions.clone(), Role::Admin));
    let impersonating = Arc::new(
        MailboxAdminState::new(app.clone(), gate, mail_root.to_path_buf(), Vec::new())
            .with_sessions(users.clone())
            .with_admin_sessions(sessions),
    )
    .router();
    let (status, code) = call_as(
        &impersonating,
        &ops,
        "POST",
        "/api/v1/admin/mailboxes/bob@native.test/impersonate",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{code}");
    let exchange = |code: String| {
        let router = users.clone().router();
        async move {
            let request = Request::post("/api/v1/user/session/impersonate")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::json!({ "code": code }).to_string()))
                .unwrap();
            let response = router.oneshot(request).await.unwrap();
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 16)
                .await
                .unwrap();
            (
                status,
                serde_json::from_slice::<serde_json::Value>(&bytes).unwrap_or_default(),
            )
        }
    };
    let code = code["code"].as_str().unwrap().to_owned();
    let (status, session) = exchange(code.clone()).await;
    assert_eq!(status, StatusCode::OK, "{session}");
    assert_eq!(session["address"], "bob@native.test");
    assert_eq!(session["impersonated_by"], "ops");
    assert_eq!(
        exchange(code).await.0,
        StatusCode::UNAUTHORIZED,
        "single use"
    );
    let bob = session["token"].as_str().unwrap().to_owned();
    // It has a grant: sending gets past the session check to the (here
    // unconfigured) submission, unlike a grantless session's 401.
    let (status, _) = user_call(
        &webmail,
        &bob,
        "POST",
        "/api/v1/user/mail/send",
        None,
        Some(r#"{"to":["ann@native.test"],"subject":"hi","text":"x"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let (_, prefs) = user_call(&webmail, &bob, "GET", "/api/v1/user/mail/prefs", None, None).await;
    assert_eq!(prefs["impersonated_by"], "ops");
    let ended = Request::delete("/api/v1/user/session")
        .header(header::AUTHORIZATION, format!("Bearer {bob}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        users
            .clone()
            .router()
            .oneshot(ended)
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );
    let started: Vec<serde_json::Value> = sqlx::query_scalar(
        "SELECT detail FROM rmail.admin_audit_search(NULL, 'mailbox.impersonate', NULL, NULL, 'bob@native.test', NULL, 10)",
    )
    .fetch_all(app)
    .await
    .unwrap();
    assert!(started.iter().any(|d| d["admin"] == "ops"), "{started:?}");

    sqlx::query("UPDATE rmail.identity_webauthn SET session_password='again' WHERE box_address='ann@native.test'")
        .execute(&mut *owner)
        .await
        .unwrap();
    let (_, ended) = call(
        &admin,
        "POST",
        "/api/v1/admin/mailboxes/ann@native.test/signout",
        None,
    )
    .await;
    assert_eq!(ended["session_passwords"], 1);
    let session: Option<String> = sqlx::query_scalar(
        "SELECT session_password FROM rmail.identity_webauthn WHERE box_address='ann@native.test'",
    )
    .fetch_one(&mut *owner)
    .await
    .unwrap();
    assert_eq!(session, None);

    // Revoke, then a deleted mailbox takes its grants and expiry with it.
    let revoke = "/api/v1/admin/mailboxes/ann@native.test/shares/bob@native.test";
    let (status, _) = call(router, "DELETE", revoke, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(router, "DELETE", revoke, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Last activity: written once by the flusher, shown in the list.
    rmail::last_seen::touch("Bob@native.test", "imap");
    rmail::last_seen::flush(app).await;
    let stored: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM rmail.mailbox_last_seen WHERE address = 'bob@native.test' AND via = 'imap'",
    )
    .fetch_one(app)
    .await
    .unwrap();
    assert_eq!(stored, 1);
    let (_, list) = call(router, "GET", mailboxes, None).await;
    assert_eq!(row(&list, "bob@native.test")["last_seen_via"], "imap");
    assert!(row(&list, "bob@native.test")["last_seen"].as_u64().unwrap() > 0);

    // Quota notices: off by default; levels are tracked meanwhile, so turning
    // them on mails only new crossings, each once.
    let (_, notify) = call(router, "GET", "/api/v1/admin/quota/notify", None).await;
    assert_eq!(notify["enabled"], false);
    let quota = rmail::quota_store::QuotaStore::create(data.join("quota")).unwrap();
    let usage = |used: u64| {
        quota
            .save_state(&rmail::quota_report::QuotaReport {
                users: vec![rmail::quota_report::UserUsage {
                    address: "ann@native.test".into(),
                    used_bytes: used,
                    limit_bytes: Some(100),
                    state: rmail::quota_report::QuotaState::Warning,
                    truncated: false,
                }],
                domains: Vec::new(),
                total_bytes: used,
            })
            .unwrap();
    };
    let pass =
        || rmail::quota_cli::quota_notice_pass(&quota, app, queue.as_ref(), "mx.native.test");
    usage(85);
    assert_eq!(pass().await, Ok(0));
    let (status, _) = call(
        router,
        "PUT",
        "/api/v1/admin/quota/notify",
        Some(r#"{"enabled":true}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        pass().await,
        Ok(0),
        "80 % was reached while notices were off"
    );
    usage(96);
    assert_eq!(pass().await, Ok(1));
    assert_eq!(pass().await, Ok(0), "not repeated");
    // A notice that cannot be queued is retried on the next pass.
    struct Refusing;
    impl rmail::alias_forward::AliasForwarder for Refusing {
        fn publish(
            &self,
            _sender: Option<&str>,
            _recipients: &[String],
            _message: &[u8],
        ) -> Result<(), rmail::alias_forward::ForwardError> {
            Err(rmail::alias_forward::ForwardError)
        }
    }
    usage(85);
    assert_eq!(pass().await, Ok(0), "dropping below 95 % mails nothing");
    usage(96);
    assert_eq!(
        rmail::quota_cli::quota_notice_pass(&quota, app, &Refusing, "mx.native.test").await,
        Ok(0)
    );
    assert_eq!(pass().await, Ok(1), "retried after the failed publish");
    let (status, _) = call(
        router,
        "PUT",
        "/api/v1/admin/quota/notify",
        Some(r#"{"enabled":false}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = call(
        router,
        "POST",
        shares,
        Some(r#"{"member":"bob@native.test"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        router,
        "POST",
        mailboxes,
        Some(r#"{"address":"team@native.test","expires_at":4102444800}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // A resource flag (migration 0059): set, listed, seen by the directory.
    let (status, _) = call(
        router,
        "POST",
        mailboxes,
        Some(r#"{"address":"bob@native.test","resource":"room","capacity":8}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, list) = call(router, "GET", mailboxes, None).await;
    let bob = list["mailboxes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["address"] == "bob@native.test")
        .unwrap()
        .clone();
    assert_eq!(
        (bob["resource"].clone(), bob["capacity"].clone()),
        ("room".into(), 8.into())
    );
    let resource_directory = Arc::new(PgDirectory::new(app.clone()));
    let flags = tokio::task::spawn_blocking(move || {
        (
            resource_directory.is_resource("BOB@native.test").unwrap(),
            resource_directory.is_resource("team@native.test").unwrap(),
        )
    })
    .await
    .unwrap();
    assert_eq!(flags, (true, false));
    let (status, _) = call(
        router,
        "POST",
        mailboxes,
        Some(r#"{"address":"bob@native.test","resource":"bus"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Deleting a mailbox ends its webmail sessions, so a poll cannot recreate
    // the Maildir that the address's next owner would inherit.
    let (bob, _) = users
        .passkey_session("bob@native.test")
        .await
        .unwrap()
        .unwrap();
    let folders = "/api/v1/user/mail/folders";
    let (status, _) = user_call(&webmail, &bob, "GET", folders, None, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &admin,
        "DELETE",
        &format!("{mailboxes}/bob@native.test"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = user_call(&webmail, &bob, "GET", folders, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(!mail_root.join("native.test/bob").exists());
    let (status, _) = call(
        router,
        "DELETE",
        &format!("{mailboxes}/team@native.test"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    for sql in [
        "SELECT count(*) FROM rmail.mailbox_shares",
        "SELECT count(*) FROM rmail.alias_expiry",
        "SELECT count(*) FROM rmail.mailbox_resources",
        "SELECT count(*) FROM rmail.mailbox_last_seen WHERE address = 'bob@native.test'",
    ] {
        let left: i64 = sqlx::query_scalar(sql).fetch_one(app).await.unwrap();
        assert_eq!(left, 0, "{sql}");
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires fresh isolated PostgreSQL and app role env"]
async fn mailbox_admin_postgres_contract() {
    let migrator = std::env::var("RMAIL_TEST_MIGRATOR_URL").expect("migrator URL");
    rmail::migration::run(&migrator).await.expect("migrations");
    let mut owner = sqlx::PgConnection::connect(&migrator).await.expect("owner");
    // Start like a fresh install: no active generation.
    sqlx::query("UPDATE rmail.identity_activation SET generation_id=NULL")
        .execute(&mut owner)
        .await
        .unwrap();
    let app_url = std::env::var("RMAIL_TEST_APP_URL").expect("app URL");
    let app = sqlx::PgPool::connect(&app_url).await.expect("app pool");
    // The app role still cannot write identity tables directly.
    assert!(
        sqlx::query("DELETE FROM rmail.identity_users")
            .execute(&app)
            .await
            .is_err()
    );

    let data = tempfile::tempdir().unwrap();
    let mail_root = data.path().join("mail");
    std::fs::create_dir_all(mail_root.join("native.test/ann/Maildir/cur")).unwrap();
    let router = Arc::new(MailboxAdminState::new(
        app.clone(),
        Arc::new(StaticToken::new(TOKEN).unwrap()),
        mail_root.clone(),
        Vec::new(),
    ))
    .router();

    let unauthorized = router
        .clone()
        .oneshot(
            Request::get("/api/v1/admin/domains")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

    let (status, _) = call(
        &router,
        "POST",
        "/api/v1/admin/domains",
        Some(r#"{"name":"Native.TEST"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &router,
        "POST",
        "/api/v1/admin/domains",
        Some(r#"{"name":"bad..domain"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, domains) = call(&router, "GET", "/api/v1/admin/domains", None).await;
    assert_eq!(domains["domains"][0]["name"], "native.test");

    // Mailbox without password is refused; with one it is created.
    let (status, _) = call(
        &router,
        "POST",
        "/api/v1/admin/mailboxes",
        Some(r#"{"address":"ann@native.test"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(
        &router,
        "POST",
        "/api/v1/admin/mailboxes",
        Some(r#"{"address":"ann@native.test","password":"short"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, created) = call(
        &router,
        "POST",
        "/api/v1/admin/mailboxes",
        Some(r#"{"address":"Ann@native.test","name":"Ann","password":"correct horse battery","redirect_to":"copy@remote.example"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    // An IMAP migration copies only into a mailbox that exists.
    let migration = rmail::imap_migration::MigrationState::open_with(
        data.path().join("migration"),
        mail_root.clone(),
        Arc::new(StaticToken::new(TOKEN).unwrap()),
        false,
        Some(app.clone()),
    )
    .unwrap()
    .router();
    for (mailbox, expected) in [
        ("nobody@native.test", StatusCode::NOT_FOUND),
        ("ann@native.test", StatusCode::CREATED),
    ] {
        let body = format!(
            r#"{{"mailbox":"{mailbox}","host":"imap.remote.example","security":"tls","username":"old","password":"secret"}}"#
        );
        let (status, _) = call(&migration, "POST", "/api/v1/admin/migration", Some(&body)).await;
        assert_eq!(status, expected, "{mailbox}");
        assert!(!mail_root.join("native.test/nobody").exists());
    }
    // A job of a mailbox deleted since (queued again by a restart) fails
    // without creating its Maildir.
    let ghost_dir = data.path().join("ghost-migration");
    std::fs::create_dir_all(&ghost_dir).unwrap();
    std::fs::write(
        ghost_dir.join("jobs.json"),
        r#"[{"id":"ghost","mailbox":"ghost@native.test","host":"imap.remote.example","port":993,
            "security":"tls","username":"old","password":"secret","state":"queued","created_at":0}]"#,
    )
    .unwrap();
    let ghost = rmail::imap_migration::MigrationState::open_with(
        ghost_dir,
        mail_root.clone(),
        Arc::new(StaticToken::new(TOKEN).unwrap()),
        false,
        Some(app.clone()),
    )
    .unwrap();
    let (_stop, stopped) = tokio::sync::watch::channel(false);
    let runner = tokio::spawn(ghost.clone().run_loop(stopped));
    let ghost = ghost.router();
    let mut job = serde_json::Value::Null;
    for _ in 0..200 {
        job = call(&ghost, "GET", "/api/v1/admin/migration", None).await.1["jobs"][0].clone();
        if job["state"] == "failed" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    runner.abort();
    assert_eq!(job["error"], "no such mailbox", "{job}");
    assert!(!mail_root.join("native.test/ghost").exists());
    // The names of a domain's DKIM key files are not mailboxes (migration 61).
    for local in [
        "private",
        "selector",
        "public",
        "private.next",
        "selector.next",
    ] {
        let body =
            format!(r#"{{"address":"{local}@native.test","password":"correct horse battery"}}"#);
        let (status, _) = call(&router, "POST", "/api/v1/admin/mailboxes", Some(&body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{local}");
    }
    // An older redirect-only alias of such a name stays an alias: it can be
    // edited, but not turned into a mailbox with storage.
    let mailboxes = "/api/v1/admin/mailboxes";
    let (status, _) = call(
        &router,
        "POST",
        mailboxes,
        Some(
            r#"{"address":"fwd@native.test","redirect_to":"ann@native.test","redirect_only":true}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    sqlx::query(
        "UPDATE rmail.identity_users SET address='public@native.test', username='public', \
         home='/data/domains/native.test/public' WHERE address='fwd@native.test'",
    )
    .execute(&mut owner)
    .await
    .unwrap();
    let (status, _) = call(
        &router,
        "POST",
        mailboxes,
        Some(r#"{"address":"public@native.test","redirect_to":"copy@remote.example"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &router,
        "POST",
        mailboxes,
        Some(r#"{"address":"public@native.test","password":"correct horse battery","redirect_only":false}"#),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    sqlx::query("DELETE FROM rmail.identity_users WHERE address='public@native.test'")
        .execute(&mut owner)
        .await
        .unwrap();
    let (status, _) = call(
        &router,
        "POST",
        "/api/v1/admin/mailboxes",
        Some(r#"{"address":"x@unknown.test","password":"correct horse battery"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (_, boxes) = call(
        &router,
        "GET",
        "/api/v1/admin/mailboxes?domain=native.test",
        None,
    )
    .await;
    let ann = &boxes["mailboxes"][0];
    assert_eq!(ann["address"], "ann@native.test");
    assert_eq!(ann["has_password"], true);
    assert!(ann.get("password").is_none());

    // The new mailbox receives mail (MX directory) and can log in (SMTP AUTH).
    let directory = Arc::new(PgDirectory::new(app.clone()));
    let route = tokio::task::spawn_blocking({
        let directory = directory.clone();
        move || directory.route("ann@native.test").unwrap()
    })
    .await
    .unwrap();
    assert_eq!(
        route,
        Route::Deliver(vec!["ann@native.test".into(), "copy@remote.example".into()])
    );
    // Plus-addressing delivers to the base mailbox; copyToSent defaults off.
    let (plus, copy) = tokio::task::spawn_blocking({
        let directory = directory.clone();
        move || {
            (
                directory.route("Ann+news@native.test").unwrap(),
                directory.copy_to_sent("ann@native.test").unwrap(),
            )
        }
    })
    .await
    .unwrap();
    assert_eq!(plus, route);
    assert!(!copy);
    // Busy CI hosts can exceed the 5 s production default; tests allow 30 s.
    let policy = rmail::smtp_auth::SmtpAuthPolicy {
        total_timeout: std::time::Duration::from_secs(30),
        ..Default::default()
    };
    let auth = rmail::smtp_auth::SmtpAuthenticator::new(&app_url, policy).unwrap();
    assert!(
        auth.authenticate_grant("ann@native.test", b"correct horse battery")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        auth.authenticate_grant("ann@native.test", b"wrong password!!")
            .await
            .unwrap()
            .is_none()
    );
    app_passwords_contract(&router, &app, &auth).await;
    user_app_passwords_contract(&app, &auth, data.path(), &mail_root).await;
    security_functions_contract(&app).await;

    // ActiveSync over HTTP with the real mailbox sign-in.
    {
        use base64::Engine as _;
        use rmail::wbxml::{Element, decode, encode};
        let (_stop_tx, stop) = tokio::sync::watch::channel(false);
        let eas = Arc::new(
            rmail::activesync::ActiveSync::new(
                mail_root.clone(),
                data.path().join("activesync"),
                auth.clone(),
                rmail::submit::default_throttle(),
                stop,
            )
            .with_dav_root(data.path().join("dav")),
        )
        .router();
        let basic = |password: &str| {
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD
                    .encode(format!("ann@native.test:{password}"))
            )
        };
        let options = eas
            .clone()
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/Microsoft-Server-ActiveSync")
                    .header(header::AUTHORIZATION, basic("correct horse battery"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(options.status(), StatusCode::OK);
        assert!(
            options.headers()["MS-ASProtocolVersions"]
                .to_str()
                .unwrap()
                .contains("14.1")
        );
        let refused = eas
            .clone()
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/Microsoft-Server-ActiveSync")
                    .header(header::AUTHORIZATION, basic("wrong password!!"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
        // ActiveSync accepts an app password until it is revoked.
        let apps = "/api/v1/admin/mailboxes/ann@native.test/app-passwords";
        let (status, created) = call(&router, "POST", apps, Some(r#"{"name":"eas"}"#)).await;
        assert_eq!(status, StatusCode::CREATED);
        let app_password = created["password"].as_str().unwrap().to_owned();
        let eas_options = |password: String| {
            let eas = eas.clone();
            async move {
                eas.oneshot(
                    Request::builder()
                        .method("OPTIONS")
                        .uri("/Microsoft-Server-ActiveSync")
                        .header(header::AUTHORIZATION, basic(&password))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
            }
        };
        assert_eq!(eas_options(app_password.clone()).await, StatusCode::OK);
        let uri = format!("{apps}/{}", created["id"]);
        let (status, _) = call(&router, "DELETE", &uri, None).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(eas_options(app_password).await, StatusCode::UNAUTHORIZED);
        let folder_sync = encode(
            &Element::new("FolderHierarchy:FolderSync")
                .with(Element::text("FolderHierarchy:SyncKey", "0")),
        );
        let synced = eas
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/Microsoft-Server-ActiveSync?Cmd=FolderSync&User=ann&DeviceId=Test1&DeviceType=iPhone")
                    .header(header::AUTHORIZATION, basic("correct horse battery"))
                    .header(header::CONTENT_TYPE, "application/vnd.ms-sync.wbxml")
                    .body(Body::from(folder_sync))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(synced.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(synced.into_body(), 1 << 20)
            .await
            .unwrap();
        let doc = decode(&bytes).unwrap();
        assert_eq!(doc.child_text("FolderHierarchy:Status"), Some("1"));
        let ids: Vec<&str> = doc
            .child("FolderHierarchy:Changes")
            .unwrap()
            .children_named("FolderHierarchy:Add")
            .filter_map(|a| a.child_text("FolderHierarchy:ServerId"))
            .collect();
        assert!(
            ids.contains(&"INBOX") && ids.contains(&"@contacts") && ids.contains(&"@calendar"),
            "{ids:?}"
        );
    }

    // CSV import: one good row, one short password, one unknown domain.
    let import = router
        .clone()
        .oneshot(
            Request::post("/api/v1/admin/mailboxes/import")
                .header("authorization", format!("Bearer {TOKEN}"))
                .header("content-type", "text/csv")
                .body(Body::from(
                    "address,name,password,forward
bea@native.test,Bea,correct horse battery,
cid@native.test,Cid,short,
x@unknown.test,X,correct horse battery,
",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(import.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(import.into_body(), 1 << 16)
        .await
        .unwrap();
    let results: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let oks: Vec<bool> = results["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["ok"].as_bool().unwrap())
        .collect();
    assert_eq!(oks, vec![true, false, false], "{results}");
    let (status, _) = call(
        &router,
        "DELETE",
        "/api/v1/admin/mailboxes/bea@native.test",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Catch-all: unknown recipients of the domain go to one address.
    let (status, _) = call(
        &router,
        "PUT",
        "/api/v1/admin/domains/native.test",
        Some(r#"{"catch_all":"Ann@native.test"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, domains) = call(&router, "GET", "/api/v1/admin/domains", None).await;
    assert_eq!(domains["domains"][0]["catch_all"], "ann@native.test");
    let caught = tokio::task::spawn_blocking({
        let directory = directory.clone();
        move || directory.route("nobody@native.test").unwrap()
    })
    .await
    .unwrap();
    assert_eq!(caught, Route::Deliver(vec!["ann@native.test".into()]));
    let (status, _) = call(
        &router,
        "PUT",
        "/api/v1/admin/domains/native.test",
        Some(r#"{"catch_all":"not an address"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(
        &router,
        "PUT",
        "/api/v1/admin/domains/native.test",
        Some(r#"{"catch_all":""}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // A password change ends imported WebAuthn session passwords (0029).
    sqlx::query(
        "INSERT INTO rmail.identity_webauthn_projections(generation_id,mapping,credential_count)
         SELECT generation_id,decode('00','hex'),1 FROM rmail.identity_users
         WHERE address='ann@native.test' ON CONFLICT DO NOTHING",
    )
    .execute(&mut owner)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO rmail.identity_webauthn(generation_id,import_id,source_table_ordinal,
            source_row_ordinal,id,box_address,credential_id,public_key,sign_count,
            session_password,session_password_expires_legacy,created_legacy)
         SELECT generation_id,import_id,1000002,rmail.admin_identity_row(import_id,1000002),1,
            address,'cred','pk',0,
            'session-secret','2999-01-01 00:00:00','2020-01-01 00:00:00'
         FROM rmail.identity_users WHERE address='ann@native.test'",
    )
    .execute(&mut owner)
    .await
    .unwrap();
    let (status, _) = call(
        &router,
        "POST",
        "/api/v1/admin/mailboxes",
        Some(r#"{"address":"ann@native.test","password":"another horse battery"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let session: Option<String> = sqlx::query_scalar(
        "SELECT session_password FROM rmail.identity_webauthn WHERE box_address='ann@native.test'",
    )
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert_eq!(session, None);

    extras_contract(&router, &app, &mut owner, &auth, &mail_root, data.path()).await;

    // Disable, then the domain cannot be removed while mailboxes exist.
    let (status, _) = call(
        &router,
        "POST",
        "/api/v1/admin/mailboxes",
        Some(r#"{"address":"ann@native.test","disabled":true}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // The partial update kept Ann's name and forwarding.
    let (_, boxes) = call(
        &router,
        "GET",
        "/api/v1/admin/mailboxes?domain=native.test",
        None,
    )
    .await;
    assert_eq!(boxes["mailboxes"][0]["name"], "Ann");
    assert_eq!(boxes["mailboxes"][0]["redirect_to"], "copy@remote.example");
    assert_eq!(boxes["mailboxes"][0]["disabled"], true);
    let disabled = tokio::task::spawn_blocking({
        let directory = directory.clone();
        move || directory.route("ann@native.test").unwrap()
    })
    .await
    .unwrap();
    assert!(matches!(disabled, Route::Rejected(f) if f.status == "5.2.1"));
    let (status, _) = call(&router, "DELETE", "/api/v1/admin/domains/native.test", None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    // Emptying keeps the mailbox and its folders, moves the messages away.
    std::fs::write(mail_root.join("native.test/ann/Maildir/cur/1"), b"x").unwrap();
    let empty = "/api/v1/admin/mailboxes/ann@native.test/empty";
    let (status, _) = call(&router, "POST", empty, Some(r#"{"confirm":false}"#)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, emptied) = call(&router, "POST", empty, Some(r#"{"confirm":true}"#)).await;
    assert_eq!(status, StatusCode::OK, "{emptied}");
    assert_eq!(emptied["moved"], 1);
    assert!(mail_root.join("native.test/ann/Maildir/cur").is_dir());
    assert!(!mail_root.join("native.test/ann/Maildir/cur/1").exists());
    let (status, _) = call(
        &router,
        "POST",
        "/api/v1/admin/mailboxes/nobody@native.test/empty",
        Some(r#"{"confirm":true}"#),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(
        &router,
        "DELETE",
        "/api/v1/admin/mailboxes/ann@native.test",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(
        !mail_root.join("native.test/ann").exists(),
        "stored mail archived"
    );
    assert!(data.path().join("deleted-mail/native.test").is_dir());
    let (status, _) = call(
        &router,
        "DELETE",
        "/api/v1/admin/mailboxes/ann@native.test",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(&router, "DELETE", "/api/v1/admin/domains/native.test", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    domain_admin_contract(&router, &app, &mail_root).await;

    // Version and database status as the app role sees them.
    let org = Arc::new(rmail::org_settings::OrgState::new(
        app.clone(),
        Arc::new(StaticToken::new(TOKEN).unwrap()),
    ))
    .admin_router();
    let (status, system) = call(&org, "GET", "/api/v1/admin/system", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(system["database"]["reachable"], true, "{system}");
    assert!(system["database"]["schema_version"].as_i64().unwrap() >= 1);

    // Spam score tiers: defaults, ordered updates only, app cannot insert rows.
    let spam = Arc::new(rmail::spam_admin::SpamAdminState::new(
        rmail::spam_policy::SpamSettings::new(app.clone()),
        Arc::new(StaticToken::new(TOKEN).unwrap()),
    ))
    .router();
    let (status, tiers) = call(&spam, "GET", "/api/v1/admin/antispam", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(tiers["junk_score"], 6.0);
    let (status, _) = call(
        &spam,
        "PUT",
        "/api/v1/admin/antispam",
        Some(r#"{"tag_score":9,"junk_score":6,"reject_score":15}"#),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(
        &spam,
        "PUT",
        "/api/v1/admin/antispam",
        Some(r#"{"tag_score":3,"junk_score":5.5,"reject_score":12}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, tiers) = call(&spam, "GET", "/api/v1/admin/antispam", None).await;
    assert_eq!(tiers["reject_score"], 12.0);
    assert!(
        sqlx::query("UPDATE rmail.antispam_settings SET singleton=true")
            .execute(&app)
            .await
            .is_err(),
        "the app role may only update the score columns"
    );

    // Allow/block lists through the API, then the lookups MX and delivery use.
    let lists = rmail::sender_lists::SenderLists::new(app.clone());
    let lists_router = Arc::new(rmail::sender_lists::ListsAdminState::new(
        lists.clone(),
        Arc::new(StaticToken::new(TOKEN).unwrap()),
    ))
    .router();
    for (body, expected) in [
        (
            r#"{"kind":"block","pattern":"192.0.2.0/24"}"#,
            StatusCode::CREATED,
        ),
        (
            r#"{"kind":"allow","pattern":"@partner.example"}"#,
            StatusCode::CREATED,
        ),
        (
            r#"{"owner":"Ann@native.test","kind":"allow","pattern":"friend@x.example"}"#,
            StatusCode::CREATED,
        ),
        (
            r#"{"owner":"ann@native.test","kind":"block","pattern":"192.0.2.1"}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            r#"{"kind":"block","pattern":"not a pattern"}"#,
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (status, reply) = call(&lists_router, "POST", "/api/v1/admin/lists", Some(body)).await;
        assert_eq!(status, expected, "{body}: {reply}");
    }
    let (_, listed) = call(
        &lists_router,
        "GET",
        "/api/v1/admin/lists?owner=ann@native.test",
        None,
    )
    .await;
    assert_eq!(listed["entries"].as_array().unwrap().len(), 1);
    let verdicts = tokio::task::spawn_blocking({
        let lists = lists.clone();
        move || {
            use rmail::sender_lists::ListKind;
            let s = |v: &str| vec![v.to_owned()];
            assert_eq!(
                lists.global(Some("192.0.2.9".parse().unwrap()), &[]),
                Some(ListKind::Block)
            );
            assert_eq!(
                lists.global(None, &s("a@mail.partner.example")),
                Some(ListKind::Allow)
            );
            assert_eq!(lists.global(None, &s("a@other.example")), None);
            assert_eq!(
                lists.for_mailbox("ANN@native.test", &s("friend@x.example"), &[]),
                Some(ListKind::Allow)
            );
            assert_eq!(
                lists.for_mailbox("bob@native.test", &s("friend@x.example"), &[]),
                None
            );
        }
    })
    .await;
    assert!(verdicts.is_ok());
    let id = listed["entries"][0]["id"].as_i64().unwrap();
    let (status, _) = call(
        &lists_router,
        "DELETE",
        &format!("/api/v1/admin/lists/{id}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Mail flow rules: CRUD through the API and the cached read the SMTP
    // paths use.
    let rules = rmail::mail_rules::MailRules::new(app.clone());
    let rules_router = Arc::new(rmail::mail_rules::RulesAdminState::new(
        rules.clone(),
        Arc::new(StaticToken::new(TOKEN).unwrap()),
    ))
    .router();
    let rule = r#"{"name":"block exe","priority":1,"conditions":[{"type":"attachment_extension","extensions":["exe"]}],"actions":[{"type":"reject","message":"No executables"}]}"#;
    let (status, created) = call(&rules_router, "POST", "/api/v1/admin/rules", Some(rule)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_i64().unwrap();
    let (status, _) = call(
        &rules_router,
        "POST",
        "/api/v1/admin/rules",
        Some(r#"{"name":"bad","conditions":[],"actions":[{"type":"junk"}]}"#),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let outbound = r#"{"name":"block exe","priority":1,"applies_to":"outbound","conditions":[{"type":"attachment_extension","extensions":["exe"]}],"actions":[{"type":"reject","message":"No executables"}]}"#;
    let (status, _) = call(
        &rules_router,
        "PUT",
        &format!("/api/v1/admin/rules/{id}"),
        Some(outbound),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (inbound, outbound) = tokio::task::spawn_blocking({
        let rules = rules.clone();
        move || {
            (
                rules.for_direction(true).map(|r| r.len()),
                rules.for_direction(false).map(|r| r.len()),
            )
        }
    })
    .await
    .unwrap();
    // Inbound: the two attachment rules migration 48 seeds.
    assert_eq!((inbound, outbound), (Some(2), Some(1)));
    let (status, _) = call(
        &rules_router,
        "DELETE",
        &format!("/api/v1/admin/rules/{id}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

/// Audit entries of `action` for `target` (read as the schema owner).
async fn audited(owner: &mut sqlx::PgConnection, action: &str, target: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM rmail.admin_audit WHERE action = $1 AND target = $2")
        .bind(action)
        .bind(target)
        .fetch_one(owner)
        .await
        .unwrap()
}

/// Migration 62 through the HTTP API: a delete whose cleanup fails keeps the
/// address reserved until a retry finishes it; the next mailbox of the
/// address inherits nothing; a mailbox change and its audit entry commit
/// together; a failed preference read never rewrites the trusted senders.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires fresh isolated PostgreSQL and app role env"]
async fn mailbox_lifecycle_postgres_contract() {
    let migrator = std::env::var("RMAIL_TEST_MIGRATOR_URL").expect("migrator URL");
    rmail::migration::run(&migrator).await.expect("migrations");
    let mut owner = sqlx::PgConnection::connect(&migrator).await.expect("owner");
    let app_url = std::env::var("RMAIL_TEST_APP_URL").expect("app URL");
    let app = sqlx::PgPool::connect(&app_url).await.expect("app pool");
    let data = tempfile::tempdir().unwrap();
    let mail_root = data.path().join("mail");
    let dav = data.path().join("dav");
    let eas = data.path().join("activesync");
    let state = Arc::new(
        MailboxAdminState::new(
            app.clone(),
            Arc::new(StaticToken::new(TOKEN).unwrap()),
            mail_root.clone(),
            Vec::new(),
        )
        .with_cleanup(Some(dav.clone()), None, None)
        .with_activesync_state(eas.clone()),
    );
    let router = state.clone().router();
    let mailboxes = "/api/v1/admin/mailboxes";
    let old = r#"{"address":"old@life.test","name":"Old","password":"correct horse battery"}"#;
    let (status, _) = call(
        &router,
        "POST",
        "/api/v1/admin/domains",
        Some(r#"{"name":"life.test"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // Stored ahead of the mailbox (an import): its creation keeps it.
    let kept_prefs = "SELECT value ->> 'signature' FROM rmail.server_settings WHERE key = $1";
    sqlx::query("INSERT INTO rmail.server_settings(key, value) VALUES($1, $2)")
        .bind("user-prefs:peer@life.test")
        .bind(serde_json::json!({ "signature": "Kept" }))
        .execute(&app)
        .await
        .unwrap();
    for body in [
        old,
        r#"{"address":"peer@life.test","password":"correct horse battery"}"#,
    ] {
        let (status, created) = call(&router, "POST", mailboxes, Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
    }
    let kept: Option<String> = sqlx::query_scalar(kept_prefs)
        .bind("user-prefs:peer@life.test")
        .fetch_optional(&app)
        .await
        .unwrap();
    assert_eq!(kept.as_deref(), Some("Kept"));

    // What the first owner of old@life.test leaves behind.
    let message = mail_root.join("life.test/old/Maildir/cur/1:2,S");
    std::fs::create_dir_all(message.parent().unwrap()).unwrap();
    std::fs::write(&message, b"Subject: private\r\n\r\nold mail\r\n").unwrap();
    std::fs::create_dir_all(dav.join("old@life.test/calendars/default")).unwrap();
    std::fs::create_dir_all(eas.join("old@life.test/Phone1")).unwrap();
    sqlx::query("INSERT INTO rmail.server_settings(key, value) VALUES($1, $2)")
        .bind("user-prefs:old@life.test")
        .bind(serde_json::json!({ "signature": "Old", "trusted_senders": ["@shop.example"] }))
        .execute(&app)
        .await
        .unwrap();
    let browser = "https://push.example.net/send/old";
    assert!(
        rmail::webmail::push::subscribe(&app, "old@life.test", browser)
            .await
            .unwrap()
    );
    let shares = "/api/v1/admin/mailboxes/peer@life.test/shares";
    let member = r#"{"member":"old@life.test"}"#;
    let (status, _) = call(&router, "POST", shares, Some(member)).await;
    assert_eq!(status, StatusCode::OK);

    // The archive directory cannot be made: the delete stands, the cleanup fails.
    let archive = data.path().join("deleted-mail");
    std::fs::write(&archive, b"").unwrap();
    let one = "/api/v1/admin/mailboxes/old@life.test";
    let (status, failed) = call(&router, "DELETE", one, None).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        failed["error"].as_str().unwrap().contains("reserved"),
        "{failed}"
    );
    assert_eq!(
        audited(&mut owner, "mailbox.delete", "old@life.test").await,
        1
    );
    assert!(message.is_file(), "the old mail is still in place");
    let unclaimed: bool = sqlx::query_scalar(
        "SELECT bool_and(claimed_until IS NULL) FROM rmail.mailbox_pending_cleanup \
         WHERE address = 'old@life.test'",
    )
    .fetch_one(&app)
    .await
    .unwrap();
    assert!(unclaimed, "the failed cleanup gave its lease back");
    // What a session of the deleted mailbox still wrote afterwards.
    sqlx::query("INSERT INTO rmail.server_settings(key, value) VALUES($1, $2)")
        .bind("user-prefs:old@life.test")
        .bind(serde_json::json!({ "signature": "Late" }))
        .execute(&app)
        .await
        .unwrap();
    // No mailbox, alias or imported row takes the address meanwhile.
    for body in [
        old,
        r#"{"address":"old@life.test","redirect_to":"peer@life.test","redirect_only":true}"#,
    ] {
        let (status, refused) = call(&router, "POST", mailboxes, Some(body)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{refused}");
        assert!(
            refused["error"].as_str().unwrap().contains("reserved"),
            "{refused}"
        );
    }
    let import = router
        .clone()
        .oneshot(
            Request::post("/api/v1/admin/mailboxes/import")
                .header("authorization", format!("Bearer {TOKEN}"))
                .header("content-type", "text/csv")
                .body(Body::from("old@life.test,Old,correct horse battery,\n"))
                .unwrap(),
        )
        .await
        .unwrap();
    let bytes = axum::body::to_bytes(import.into_body(), 1 << 16)
        .await
        .unwrap();
    let imported: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(imported["results"][0]["ok"], false, "{imported}");
    assert_eq!(state.retry_cleanups().await.unwrap(), 1);
    assert!(message.is_file());

    // The retry finishes the cleanup and frees the address, unless another
    // instance holds it; a lease that ran out (a crashed instance) is taken over.
    std::fs::remove_file(&archive).unwrap();
    let claim = |until: &'static str| {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE rmail.mailbox_pending_cleanup SET claimed_until = {until}"
        )))
        .execute(&app)
    };
    claim("clock_timestamp() + interval '1 hour'")
        .await
        .unwrap();
    assert_eq!(state.retry_cleanups().await.unwrap(), 1);
    assert!(message.is_file());
    claim("clock_timestamp() - interval '1 minute'")
        .await
        .unwrap();
    assert_eq!(state.retry_cleanups().await.unwrap(), 0);
    assert!(!mail_root.join("life.test/old").exists());
    assert_eq!(
        std::fs::read_dir(archive.join("life.test"))
            .unwrap()
            .count(),
        1
    );
    assert!(!dav.join("old@life.test").exists());
    assert!(!eas.join("old@life.test").exists());
    let (status, created) = call(&router, "POST", mailboxes, Some(old)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");

    // The new mailbox of the address starts with nothing of the old one.
    let prefs: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM rmail.server_settings WHERE key = 'user-prefs:old@life.test'",
    )
    .fetch_one(&app)
    .await
    .unwrap();
    assert_eq!(prefs, 0);
    assert!(
        !rmail::webmail::push::registered(&app, "old@life.test", browser)
            .await
            .unwrap()
    );
    let (_, detail) = call(&router, "GET", &format!("{one}/detail"), None).await;
    assert_eq!(detail["can_open"], serde_json::json!([]), "{detail}");
    assert!(!mail_root.join("life.test/old").exists());

    // Without its audit entry a mailbox change does not happen.
    let (status, _) = call(&router, "POST", shares, Some(member)).await;
    assert_eq!(status, StatusCode::OK);
    let audit = "FUNCTION rmail.admin_audit_record(text,text,text,inet,jsonb)";
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "REVOKE EXECUTE ON {audit} FROM rmail_app"
    )))
    .execute(&mut owner)
    .await
    .unwrap();
    for (method, uri, body) in [
        (
            "POST",
            mailboxes,
            Some(
                r#"{"address":"old@life.test","name":"Renamed","password":"another horse battery"}"#,
            ),
        ),
        (
            "POST",
            mailboxes,
            Some(r#"{"address":"new@life.test","password":"correct horse battery"}"#),
        ),
        ("DELETE", &format!("{shares}/old@life.test"), None),
        ("DELETE", one, None),
    ] {
        let (status, _) = call(&router, method, uri, body).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{method} {uri}");
    }
    let share_other = "/api/v1/admin/mailboxes/old@life.test/shares";
    let (status, _) = call(
        &router,
        "POST",
        share_other,
        Some(r#"{"member":"peer@life.test"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let (_, listed) = call(
        &router,
        "GET",
        "/api/v1/admin/mailboxes?domain=life.test",
        None,
    )
    .await;
    let listed: Vec<(&str, &str)> = listed["mailboxes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            (
                m["address"].as_str().unwrap(),
                m["name"].as_str().unwrap_or_default(),
            )
        })
        .collect();
    assert_eq!(listed, [("old@life.test", "Old"), ("peer@life.test", "")]);
    let granted: Vec<(String, String)> =
        sqlx::query_as("SELECT mailbox, member FROM rmail.mailbox_shares")
            .fetch_all(&app)
            .await
            .unwrap();
    assert_eq!(
        granted,
        [("peer@life.test".to_owned(), "old@life.test".to_owned())]
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "GRANT EXECUTE ON {audit} TO rmail_app"
    )))
    .execute(&mut owner)
    .await
    .unwrap();
    assert_eq!(
        audited(&mut owner, "mailbox.update", "old@life.test").await,
        0
    );
    let rename = r#"{"address":"old@life.test","name":"Renamed"}"#;
    let (status, _) = call(&router, "POST", mailboxes, Some(rename)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        audited(&mut owner, "mailbox.update", "old@life.test").await,
        1
    );

    // "Always trust" with unreadable preferences changes nothing.
    let policy = rmail::smtp_auth::SmtpAuthPolicy {
        total_timeout: std::time::Duration::from_secs(30),
        ..Default::default()
    };
    let auth = rmail::smtp_auth::SmtpAuthenticator::new(&app_url, policy).unwrap();
    let queue = Arc::new(
        rmail::alias_forward::QueueForwarder::new(
            rmail::queue_spool::QueueSpool::create(data.path().join("queue")).unwrap(),
            rmail::queue_spool::QueuePolicy::default(),
        )
        .unwrap(),
    );
    let users = Arc::new(rmail::user_quarantine::UserQuarantineState::new(
        Arc::new(
            rmail::quarantine_store::QuarantineStore::open(&data.path().join("q"), queue).unwrap(),
        ),
        auth,
        rmail::submit::default_throttle(),
    ));
    let login = Request::post("/api/v1/user/session")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"login":"peer@life.test","password":"correct horse battery"}"#,
        ))
        .unwrap();
    let response = users.clone().router().oneshot(login).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 16)
        .await
        .unwrap();
    let signed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let token = signed["token"].as_str().unwrap();
    let webmail = Arc::new(
        rmail::webmail::WebmailState::new(users, mail_root.clone(), None).with_pool(app.clone()),
    )
    .router();
    let trusted = "/api/v1/user/mail/trusted";
    let trust = |sender: &str| format!(r#"{{"sender":"{sender}","trusted":true}}"#);
    let (status, _) = user_call(
        &webmail,
        token,
        "POST",
        trusted,
        None,
        Some(&trust("@shop.example")),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let stored = || {
        sqlx::query_scalar::<_, serde_json::Value>(
            "SELECT value -> 'trusted_senders' FROM rmail.server_settings \
             WHERE key = 'user-prefs:peer@life.test'",
        )
        .fetch_one(&app)
    };
    assert_eq!(
        stored().await.unwrap(),
        serde_json::json!(["@shop.example"])
    );
    // A field the service cannot read back (as a failed read would be).
    sqlx::query(
        "UPDATE rmail.server_settings SET value = value || '{\"canned\": 5}' \
         WHERE key = 'user-prefs:peer@life.test'",
    )
    .execute(&app)
    .await
    .unwrap();
    let (status, _) = user_call(
        &webmail,
        token,
        "POST",
        trusted,
        None,
        Some(&trust("news@other.example")),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        stored().await.unwrap(),
        serde_json::json!(["@shop.example"])
    );

    // An imported mailbox stored in mixed case, whose address was deleted
    // once: editing by its lower-case address updates it in place (200 OK)
    // without creating a second row or forgetting its records.
    sqlx::raw_sql(
        "UPDATE rmail.identity_users SET address='Old@life.test' WHERE address='old@life.test';
         INSERT INTO rmail.mailbox_deleted(address) VALUES('old@life.test')",
    )
    .execute(&mut owner)
    .await
    .unwrap();
    sqlx::query("INSERT INTO rmail.server_settings(key, value) VALUES($1, $2)")
        .bind("user-prefs:old@life.test")
        .bind(serde_json::json!({ "signature": "Kept" }))
        .execute(&app)
        .await
        .unwrap();
    let reset = r#"{"address":"old@life.test","password":"another horse battery"}"#;
    let (status, updated) = call(&router, "POST", mailboxes, Some(reset)).await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["created"], false, "{updated}");
    let row_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM rmail.identity_users WHERE lower(address) = 'old@life.test'",
    )
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert_eq!(row_count, 1);
    let kept: Option<String> = sqlx::query_scalar(kept_prefs)
        .bind("user-prefs:old@life.test")
        .fetch_optional(&app)
        .await
        .unwrap();
    assert_eq!(kept.as_deref(), Some("Kept"));
    // A cleanup still pending for that address finds the mailbox in any
    // case and leaves its mail in place.
    sqlx::query("INSERT INTO rmail.mailbox_pending_cleanup(address, home) VALUES($1, '')")
        .bind("old@life.test")
        .execute(&mut owner)
        .await
        .unwrap();
    std::fs::create_dir_all(message.parent().unwrap()).unwrap();
    std::fs::write(&message, b"Subject: live\r\n\r\nmail\r\n").unwrap();
    assert_eq!(state.retry_cleanups().await.unwrap(), 0);
    assert!(message.is_file());
    // Deleting by its lower-case address removes the mixed-case mailbox too.
    sqlx::query("DELETE FROM rmail.mailbox_pending_cleanup WHERE address = 'old@life.test'")
        .execute(&mut owner)
        .await
        .unwrap();
    let (status, deleted) = call(
        &router,
        "DELETE",
        "/api/v1/admin/mailboxes/old@life.test",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{deleted}");
    let remaining: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM rmail.identity_users WHERE lower(address) = 'old@life.test'",
    )
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert_eq!(remaining, 0);
}
