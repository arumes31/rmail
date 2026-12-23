use super::*;
use crate::maildir::{Maildir, MaildirLimits};
use axum::body::Body;
use axum::http::Request as HttpRequest;
use std::path::PathBuf;
use tower::ServiceExt;

#[tokio::test]
async fn cross_site_and_non_json_posts_are_refused() {
    let (_dir, router, token, _, _, _) = setup();
    let body = json!({"using": [CORE], "methodCalls": [["Core/echo", {}, "e"]]}).to_string();
    let post = |extra: &[(&str, &str)]| {
        let mut builder = HttpRequest::builder()
            .method("POST")
            .uri("/jmap/api")
            .header(header::AUTHORIZATION, format!("Bearer {token}"));
        for (name, value) in extra {
            builder = builder.header(*name, *value);
        }
        let request = builder.body(Body::from(body.clone())).unwrap();
        let router = router.clone();
        async move { router.oneshot(request).await.unwrap().status() }
    };
    // A cross-site form can only send text/plain or form encodings.
    assert_eq!(
        post(&[("content-type", "text/plain")]).await,
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );
    assert_eq!(post(&[]).await, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let json = ("content-type", "Application/JSON; charset=utf-8");
    assert_eq!(
        post(&[json, ("origin", "https://evil.example")]).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(&[json, ("sec-fetch-site", "cross-site")]).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(&[json, ("origin", "https://mail.example.test")]).await,
        StatusCode::OK
    );
    assert_eq!(
        post(&[json, ("sec-fetch-site", "same-origin")]).await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn requests_and_downloads_share_the_per_account_slots() {
    let (_dir, router, _, _, carol, slots) = setup();
    let auth = format!("Bearer {carol}");
    let body = json!({"using": [CORE], "methodCalls": [["Core/echo", {}, "e"]]}).to_string();
    let held: Vec<_> = (0..MAX_CONCURRENT)
        .map(|_| slots.try_acquire("carol@example.test").unwrap())
        .collect();
    let (status, bytes, _) = call(
        &router,
        "POST",
        "/jmap/api",
        Some(&auth),
        Some(body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap()["limit"],
        "maxConcurrentRequests"
    );
    let account = account_id("carol@example.test");
    let uri = format!("/jmap/download/{account}/Bx/x");
    let (status, _, _) = call(&router, "GET", &uri, Some(&auth), None).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    drop(held);
    let (status, _, _) = call(&router, "POST", "/jmap/api", Some(&auth), Some(body)).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn overlapping_patches_and_failed_moves_leave_the_email_unchanged() {
    let (_dir, router, token, maildir_path, _, _) = setup();
    let account = account_id("alice@example.test");
    let junk = mail::mailbox_id("Junk");
    // Junk's keyword table is full, so moving mail with a new keyword fails.
    let table: String = (0..26).map(|i| format!("{i} k{i}\n")).collect();
    std::fs::write(maildir_path.join(".Junk/dovecot-keywords"), table).unwrap();
    let found = jmap(
        &router,
        &token,
        json!([["Email/query", {"accountId": account, "filter": {"subject": "first"}}, "q"]]),
    )
    .await;
    let id = found[0][1]["ids"][0].as_str().unwrap().to_owned();
    let responses = jmap(
        &router,
        &token,
        json!([
            ["Email/set", {"accountId": account, "update": {
                id.clone(): {"keywords": {"$seen": true}, "keywords/$flagged": true},
            }}, "overlap"],
            ["Email/set", {"accountId": account, "update": {
                id.clone(): {"keywords/fresh": true, "keywords/$seen": true, "mailboxIds": { junk: true }},
            }}, "move"],
            ["Email/get", {"accountId": account, "ids": [id.clone()], "properties": ["keywords", "mailboxIds"]}, "g"],
        ]),
    )
    .await;
    assert_eq!(responses[0][1]["notUpdated"][&id]["type"], "invalidPatch");
    assert_eq!(
        responses[1][1]["notUpdated"][&id]["type"],
        "tooManyKeywords"
    );
    let email = &responses[2][1]["list"][0];
    assert_eq!(email["keywords"], json!({}));
    assert_eq!(
        email["mailboxIds"],
        json!({ mail::mailbox_id("INBOX"): true })
    );
}

#[test]
fn pointers_follow_jmap_wildcards() {
    let value = json!({"list": [{"id": "a", "x": [1, 2]}, {"id": "b", "x": [3]}], "ids": ["m1"]});
    let pointer = |value: &Value, path: &str| {
        let mut budget = usize::MAX;
        pointer_budget(value, path, &mut budget).ok()
    };
    assert_eq!(pointer(&value, "/ids"), Some(json!(["m1"])));
    assert_eq!(pointer(&value, "/list/*/id"), Some(json!(["a", "b"])));
    // Array results flatten into one list.
    assert_eq!(pointer(&value, "/list/*/x"), Some(json!([1, 2, 3])));
    assert_eq!(pointer(&value, "/list/1/id"), Some(json!("b")));
    assert_eq!(pointer(&value, "/missing"), None);
    assert_eq!(pointer(&value, "ids"), None);
}

#[test]
fn back_references_resolve_or_fail_per_rfc() {
    let responses = vec![
        json!(["Email/query", {"ids": ["m1", "m2"]}, "c0"]),
        json!(["EmailSubmission/set", {"created": {"s1": {"id": "S1"}}}, "c1"]),
        json!(["Email/set", {"updated": {"m1": null}}, "c1"]),
    ];
    let args = |value: Value| value.as_object().unwrap().clone();
    let resolved = resolve_references(
        args(json!({"accountId": "A", "#ids": {"resultOf": "c0", "name": "Email/query", "path": "/ids"}})),
        &responses,
    )
    .unwrap();
    assert_eq!(resolved["ids"], json!(["m1", "m2"]));
    assert!(!resolved.contains_key("#ids"));
    // Multi-response call (EmailSubmission/set + implicit Email/set sharing "c1").
    let chained = resolve_references(
        args(json!({"#updated": {"resultOf": "c1", "name": "Email/set", "path": "/updated"}})),
        &responses,
    )
    .unwrap();
    assert_eq!(chained["updated"], json!({"m1": null}));
    // Amplification across references is capped by MAX_SIZE_RESPONSE before cloning.
    let big = "a".repeat(1024 * 1024);
    let big_responses = vec![json!(["Core/echo", {"d": big}, "c0"])];
    let mut bomb = Map::new();
    for i in 0..20 {
        bomb.insert(
            format!("#k{i}"),
            json!({"resultOf": "c0", "name": "Core/echo", "path": "/d"}),
        );
    }
    assert_eq!(
        resolve_references(bomb, &big_responses).unwrap_err()["type"],
        "requestTooLarge"
    );
    for (bad, kind) in [
        (
            json!({"#ids": {"resultOf": "c9", "name": "Email/query", "path": "/ids"}}),
            "invalidResultReference",
        ),
        (
            json!({"#ids": {"resultOf": "c0", "name": "Email/get", "path": "/ids"}}),
            "invalidResultReference",
        ),
        (
            json!({"#ids": {"resultOf": "c0", "name": "Email/query", "path": "/nope"}}),
            "invalidResultReference",
        ),
        (json!({"#ids": "c0"}), "invalidResultReference"),
        (
            json!({"ids": [], "#ids": {"resultOf": "c0", "name": "Email/query", "path": "/ids"}}),
            "invalidArguments",
        ),
    ] {
        assert_eq!(
            resolve_references(args(bad), &responses).unwrap_err()["type"],
            kind
        );
    }
}

async fn problem_type(response: Response) -> (StatusCode, Value) {
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn malformed_requests_get_problem_details() {
    let calls: Vec<Value> = (0..=MAX_CALLS)
        .map(|i| json!(["Core/echo", {}, format!("c{i}")]))
        .collect();
    let too_many = json!({"using": [CORE], "methodCalls": calls}).to_string();
    for (body, kind) in [
        ("{", "notJSON"),
        ("[]", "notRequest"),
        (
            r#"{"using":[],"methodCalls":[["Core/echo",{}]]}"#,
            "notRequest",
        ),
        (
            r#"{"using":["urn:x"],"methodCalls":[]}"#,
            "unknownCapability",
        ),
        (too_many.as_str(), "limit"),
    ] {
        let (status, problem) = problem_type(parse_request(body.as_bytes()).unwrap_err()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            problem["type"],
            format!("urn:ietf:params:jmap:error:{kind}"),
            "{body}"
        );
    }
}

#[test]
fn keywords_dates_and_ids() {
    use mail::{flag_of, keyword_of, mailbox_id, sent_at};
    assert_eq!(keyword_of("\\Seen").as_deref(), Some("$seen"));
    assert_eq!(keyword_of("$Pinned").as_deref(), Some("$pinned"));
    assert_eq!(keyword_of("\\Deleted"), None);
    assert_eq!(flag_of("$flagged").as_deref(), Some("\\Flagged"));
    assert_eq!(flag_of("bad(word"), None);
    assert_eq!(
        sent_at("Mon, 9 Nov 2026 10:00:00 +0100").as_deref(),
        Some("2026-11-09T09:00:00Z")
    );
    assert_eq!(
        sent_at("9 Nov 2026 10:00 GMT").as_deref(),
        Some("2026-11-09T10:00:00Z")
    );
    assert_eq!(sent_at("yesterday"), None);
    let id = mailbox_id("Archive.2026");
    assert!(
        id.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    );
}

#[tokio::test]
async fn push_subscriptions_take_no_account_and_need_the_database() {
    let (_dir, router, token, _, _, _) = setup();
    let responses = jmap(
        &router,
        &token,
        json!([
            ["PushSubscription/get", {}, "g"],
            ["PushSubscription/set", {"create": {}}, "s"],
        ]),
    )
    .await;
    for response in &responses {
        assert_eq!(response[0], "error", "{response}");
        assert_eq!(response[1]["type"], "unknownMethod", "{response}");
        assert!(
            response[1]["description"]
                .as_str()
                .unwrap()
                .contains("database")
        );
    }
}

#[test]
fn address_names_and_message_ids_come_from_the_header() {
    use mail::{addresses, message_id_list};
    assert_eq!(
        addresses(Some(
            "\"Doe, John\" <john@example.org>, =?UTF-8?Q?J=C3=BCrgen?= <j@example.org>, \
             \"Say \\\"hi\\\"\" <hi@example.org>, bare@example.org"
        )),
        json!([
            {"name": "Doe, John", "email": "john@example.org"},
            {"name": "Jürgen", "email": "j@example.org"},
            {"name": "Say \"hi\"", "email": "hi@example.org"},
            {"name": null, "email": "bare@example.org"},
        ])
    );
    assert_eq!(addresses(None), Value::Null);
    assert_eq!(
        message_id_list(Some(" <a@x.example>\r\n <b@y.example> ")),
        json!(["a@x.example", "b@y.example"])
    );
    assert_eq!(message_id_list(Some("garbage")), Value::Null);
    assert_eq!(message_id_list(None), Value::Null);
}

type Fixture<T> = (
    tempfile::TempDir,
    T,
    String,
    PathBuf,
    String,
    &'static crate::webmail::BodySlots,
);

fn setup() -> Fixture<Router> {
    let (dir, state, token, maildir_path, other, slots) = setup_state();
    (dir, state.router(), token, maildir_path, other, slots)
}

/// Alice's Maildir with two messages, sessions for alice and carol, and the
/// JMAP state with its own request slots.
fn setup_state() -> Fixture<Arc<JmapState>> {
    let dir = tempfile::tempdir().unwrap();
    let mail_root = dir.path().join("mail");
    let maildir_path = mail_root.join("example.test").join("alice").join("Maildir");
    let inbox = Maildir::create(&maildir_path).unwrap();
    Maildir::create(maildir_path.join(".Junk")).unwrap();
    Maildir::create(maildir_path.join(".Trash")).unwrap();
    inbox
        .deliver(
            b"From: Bob <bob@example.org>\r\nTo: alice@example.test\r\nSubject: First\r\n\
Message-ID: <one@example.org>\r\nDate: Mon, 9 Nov 2026 10:00:00 +0000\r\n\r\nHello Alice\r\n",
            MaildirLimits::default(),
        )
        .unwrap();
    inbox
        .deliver(
            b"From: =?UTF-8?Q?J=C3=BCrgen?= <j@example.org>\r\nSubject: Invoice\r\n\
Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
--b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nSee attached.\r\n\
--b\r\nContent-Type: application/pdf; name=\"inv.pdf\"\r\n\
Content-Disposition: attachment; filename=\"inv.pdf\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\naGVsbG8=\r\n--b--\r\n",
            MaildirLimits::default(),
        )
        .unwrap();
    let queue = Arc::new(
        crate::alias_forward::QueueForwarder::new(
            crate::queue_spool::QueueSpool::create(dir.path().join("queue")).unwrap(),
            crate::queue_spool::QueuePolicy::default(),
        )
        .unwrap(),
    );
    let users = Arc::new(crate::user_quarantine::UserQuarantineState::new(
        Arc::new(
            crate::quarantine_store::QuarantineStore::open(&dir.path().join("q"), queue).unwrap(),
        ),
        crate::smtp_auth::SmtpAuthenticator::new(
            "postgres://u:p@127.0.0.1:1/x",
            crate::smtp_auth::SmtpAuthPolicy::default(),
        )
        .unwrap(),
        crate::submit::default_throttle(),
    ));
    let token = users.session_for_test("alice@example.test");
    let other = users.session_for_test("carol@example.test");
    let webmail = Arc::new(WebmailState::new(users, mail_root, None));
    // Own slots: the tests run in parallel as the same account.
    let slots: &'static crate::webmail::BodySlots =
        Box::leak(Box::new(crate::webmail::BodySlots::new(64, MAX_CONCURRENT)));
    let mut state = JmapState::new(webmail, "https://mail.example.test/");
    state.requests = slots;
    (dir, Arc::new(state), token, maildir_path, other, slots)
}

/// A method context for alice, as `api` builds it.
fn context_for(state: &Arc<JmapState>) -> Context {
    Context {
        state: state.clone(),
        mailbox: state.webmail.open_address("alice@example.test").unwrap(),
        learner: None,
        account: account_id("alice@example.test"),
        address: "alice@example.test".into(),
        grant: None,
        webmail_session: None,
        identities: vec!["alice@example.test".into()],
        index: None,
        read_budget: crate::webmail::SEARCH_TOTAL_BYTES,
        created: Map::new(),
        extra: Vec::new(),
    }
}

async fn call(
    router: &Router,
    method: &str,
    uri: &str,
    auth: Option<&str>,
    body: Option<String>,
) -> (StatusCode, Vec<u8>, HeaderMap) {
    let mut builder = HttpRequest::builder().method(method).uri(uri);
    if let Some(auth) = auth {
        builder = builder.header(header::AUTHORIZATION, auth);
    }
    if body.is_some() {
        builder = builder.header(header::CONTENT_TYPE, "application/json; charset=utf-8");
    }
    let request = builder
        .body(body.map_or_else(Body::empty, Body::from))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 22)
        .await
        .unwrap()
        .to_vec();
    (status, bytes, headers)
}

/// POST method calls; returns the methodResponses.
async fn jmap(router: &Router, token: &str, calls: Value) -> Vec<Value> {
    let body = json!({"using": [CORE, MAIL], "methodCalls": calls}).to_string();
    let (status, bytes, _) = call(
        router,
        "POST",
        "/jmap/api",
        Some(&format!("Bearer {token}")),
        Some(body),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    value["methodResponses"].as_array().unwrap().clone()
}

#[tokio::test]
async fn session_needs_sign_in_and_describes_the_account() {
    let (_dir, router, token, _, _, _) = setup();
    let (status, _, headers) = call(&router, "GET", "/.well-known/jmap", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        headers[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .starts_with("Basic")
    );
    // Basic credentials the (unreachable) auth store cannot confirm: no
    // verdict is 503 with Retry-After, never a "wrong password" 401.
    let (status, _, headers) = call(
        &router,
        "GET",
        "/.well-known/jmap",
        Some("Basic YWxpY2VAZXhhbXBsZS50ZXN0Ong="),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(headers.contains_key(header::RETRY_AFTER));
    assert!(!headers.contains_key(header::WWW_AUTHENTICATE));
    let (status, _, _) = call(&router, "POST", "/jmap/api", None, Some("{}".into())).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, bytes, _) = call(
        &router,
        "GET",
        "/.well-known/jmap",
        Some(&format!("Bearer {token}")),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let session: Value = serde_json::from_slice(&bytes).unwrap();
    let account = account_id("alice@example.test");
    assert_eq!(session["primaryAccounts"][MAIL], account);
    assert_eq!(session["accounts"][&account]["name"], "alice@example.test");
    assert_eq!(session["apiUrl"], "https://mail.example.test/jmap/api");
    assert_eq!(
        session["capabilities"][CORE]["maxCallsInRequest"],
        MAX_CALLS
    );
    assert_eq!(
        session["uploadUrl"],
        "https://mail.example.test/jmap/upload/{accountId}/"
    );
    assert!(
        session["eventSourceUrl"]
            .as_str()
            .unwrap()
            .ends_with("/jmap/eventsource/?types={types}&closeafter={closeafter}&ping={ping}")
    );
    // Sending is not configured here: no submission capability.
    assert!(session["capabilities"].get(SUBMISSION).is_none());
}

#[tokio::test]
async fn query_get_with_back_references_and_errors() {
    let (_dir, router, token, _, _, _) = setup();
    let account = account_id("alice@example.test");
    let responses = jmap(
        &router,
        &token,
        json!([
            ["Core/echo", {"hello": true}, "e"],
            ["Mailbox/get", {"accountId": account, "ids": null}, "m"],
            ["Email/query", {"accountId": account, "filter": {"subject": "first"}, "calculateTotal": true}, "q"],
            ["Email/get", {
                "accountId": account,
                "#ids": {"resultOf": "q", "name": "Email/query", "path": "/ids"},
                "properties": ["subject", "from", "keywords", "mailboxIds", "bodyValues", "textBody", "messageId", "sentAt", "threadId"],
                "fetchTextBodyValues": true,
            }, "g"],
            ["Thread/get", {"accountId": account, "#ids": {"resultOf": "g", "name": "Email/get", "path": "/list/*/threadId"}}, "t"],
            ["Email/nope", {"accountId": account}, "x"],
            ["Mailbox/get", {"accountId": "Aother"}, "y"],
            ["Email/get", {"accountId": account, "ids": [], "properties": ["headers"]}, "z"],
            ["Email/query", {"accountId": account, "filter": {"hasKeyword": "$seen"}}, "f"],
            ["Email/query", {"accountId": account, "sort": [{"property": "size"}]}, "s"],
        ]),
    )
    .await;
    assert_eq!(responses[0], json!(["Core/echo", {"hello": true}, "e"]));
    let mailboxes = responses[1][1]["list"].as_array().unwrap();
    let inbox = mailboxes.iter().find(|m| m["role"] == "inbox").unwrap();
    assert_eq!(inbox["totalEmails"], 2);
    assert!(
        mailboxes
            .iter()
            .any(|m| m["role"] == "junk" && m["name"] == "Junk")
    );
    assert_eq!(responses[2][1]["total"], 1);
    let email = &responses[3][1]["list"][0];
    assert_eq!(email["subject"], "First");
    assert_eq!(
        email["from"],
        json!([{"name": "Bob", "email": "bob@example.org"}])
    );
    assert_eq!(email["messageId"], json!(["one@example.org"]));
    assert_eq!(email["sentAt"], "2026-11-09T10:00:00Z");
    assert_eq!(
        email["mailboxIds"],
        json!({ inbox["id"].as_str().unwrap(): true })
    );
    let part = email["textBody"][0]["partId"].as_str().unwrap();
    assert!(
        email["bodyValues"][part]["value"]
            .as_str()
            .unwrap()
            .starts_with("Hello Alice")
    );
    assert_eq!(responses[4][1]["list"][0]["emailIds"], json!([email["id"]]));
    assert_eq!(responses[5][1]["type"], "unknownMethod");
    assert_eq!(responses[6][1]["type"], "accountNotFound");
    assert_eq!(responses[7][1]["type"], "invalidArguments");
    assert_eq!(responses[8][1]["type"], "unsupportedFilter");
    assert_eq!(responses[9][1]["type"], "unsupportedSort");

    // Mail methods need the mail capability in `using`.
    let body =
        json!({"using": [CORE], "methodCalls": [["Mailbox/get", {"accountId": account}, "a"]]});
    let (_, bytes, _) = call(
        &router,
        "POST",
        "/jmap/api",
        Some(&format!("Bearer {token}")),
        Some(body.to_string()),
    )
    .await;
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["methodResponses"][0][1]["type"], "unknownMethod");
}

#[tokio::test]
async fn advertised_limits_are_enforced() {
    let (_dir, router, token, _, _, _) = setup();
    let account = account_id("alice@example.test");
    let ids: Vec<String> = (0..=MAX_OBJECTS_IN_GET).map(|i| format!("M{i}")).collect();
    let destroy: Vec<String> = (0..=MAX_OBJECTS_IN_SET).map(|i| format!("M{i}")).collect();
    let responses = jmap(
        &router,
        &token,
        json!([
            ["Email/get", {"accountId": account, "ids": ids}, "g"],
            ["Email/set", {"accountId": account, "destroy": destroy}, "s"],
            ["Email/query", {"accountId": account, "filter": {"to": "alice"}, "calculateTotal": true}, "to"],
            ["Email/query", {"accountId": account, "filter": {"operator": "NOT", "conditions": [{"to": "alice"}]}, "calculateTotal": true}, "not"],
        ]),
    )
    .await;
    assert_eq!(responses[0][1]["type"], "requestTooLarge");
    assert_eq!(responses[1][1]["type"], "requestTooLarge");
    assert_eq!(responses[2][1]["total"], 1);
    assert_eq!(responses[3][1]["total"], 1);

    let big = format!(
        r#"{{"using":["{CORE}"],"methodCalls":[["Core/echo",{{"pad":"{}"}},"e"]]}}"#,
        "x".repeat(MAX_SIZE_REQUEST)
    );
    let (status, bytes, _) = call(
        &router,
        "POST",
        "/jmap/api",
        Some(&format!("Bearer {token}")),
        Some(big),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let problem: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(problem["limit"], "maxSizeRequest");
}

#[tokio::test]
async fn set_moves_flags_destroys_and_keeps_the_id() {
    let (_dir, router, token, maildir_path, _, _) = setup();
    let account = account_id("alice@example.test");
    let junk = mail::mailbox_id("Junk");
    let found = jmap(
        &router,
        &token,
        json!([
            ["Email/query", {"accountId": account, "filter": {"text": "attached"}}, "q"],
            ["Email/get", {"accountId": account, "ids": [], "properties": ["id"]}, "g"],
        ]),
    )
    .await;
    let id = found[0][1]["ids"][0].as_str().unwrap().to_owned();
    let state = found[1][1]["state"].as_str().unwrap().to_owned();

    let responses = jmap(
        &router,
        &token,
        json!([
            ["Email/set", {"accountId": account, "ifInState": "stale", "update": {}}, "s0"],
            ["Email/set", {
                "accountId": account,
                "ifInState": state,
                "update": {
                    id.clone(): {"keywords/$seen": true, "keywords/work": true, "mailboxIds": { junk.clone(): true }},
                    "Mnope": {"keywords/$seen": true},
                },
                "create": {"k1": {}},
            }, "s1"],
            ["Email/get", {"accountId": account, "ids": [id.clone()], "properties": ["keywords", "mailboxIds", "attachments"]}, "g"],
            ["Email/changes", {"accountId": account, "sinceState": state}, "c"],
        ]),
    )
    .await;
    assert_eq!(responses[0][1]["type"], "stateMismatch");
    let set = &responses[1][1];
    assert_eq!(set["updated"], json!({ id.clone(): null }));
    assert_eq!(set["notUpdated"]["Mnope"]["type"], "notFound");
    assert_eq!(set["notCreated"]["k1"]["type"], "invalidProperties");
    assert_ne!(set["newState"], set["oldState"]);
    // The move keeps the Maildir unique name, and so the Email id.
    let email = &responses[2][1]["list"][0];
    assert_eq!(email["mailboxIds"], json!({ junk.clone(): true }));
    assert_eq!(email["keywords"], json!({"$seen": true, "work": true}));
    assert_eq!(
        std::fs::read_dir(maildir_path.join(".Junk/cur"))
            .unwrap()
            .count(),
        1
    );
    assert_eq!(responses[3][1]["type"], "cannotCalculateChanges");

    let blob = email["attachments"][0]["blobId"].as_str().unwrap();
    let (status, bytes, headers) = call(
        &router,
        "GET",
        &format!("/jmap/download/{account}/{blob}/inv.pdf?accept=application/pdf"),
        Some(&format!("Bearer {token}")),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, b"hello");
    assert_eq!(headers[header::CONTENT_TYPE], "application/octet-stream");
    let (status, _, _) = call(
        &router,
        "GET",
        &format!("/jmap/download/Aother/{blob}/inv.pdf"),
        Some(&format!("Bearer {token}")),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let responses = jmap(
        &router,
        &token,
        json!([
            ["Email/set", {"accountId": account, "update": {id.clone(): {"mailboxIds": {}}}}, "bad"],
            ["Email/set", {"accountId": account, "destroy": [id.clone()]}, "d"],
            ["Email/get", {"accountId": account, "ids": [id.clone()]}, "g"],
        ]),
    )
    .await;
    assert_eq!(
        responses[0][1]["notUpdated"][&id]["type"],
        "tooManyMailboxes"
    );
    assert_eq!(responses[1][1]["destroyed"], json!([id.clone()]));
    assert_eq!(responses[2][1]["notFound"], json!([id]));
    assert_eq!(
        std::fs::read_dir(maildir_path.join(".Junk/cur"))
            .unwrap()
            .count(),
        0
    );
}

/// POST `bytes` to the upload URL; status and JSON (or Null) back.
async fn upload_blob(
    router: &Router,
    token: &str,
    account: &str,
    bytes: &[u8],
    extra: &[(&str, &str)],
) -> (StatusCode, Value) {
    let mut builder = HttpRequest::builder()
        .method("POST")
        .uri(format!("/jmap/upload/{account}/"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    for (name, value) in extra {
        builder = builder.header(*name, *value);
    }
    let response = router
        .clone()
        .oneshot(builder.body(Body::from(bytes.to_vec())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn uploads_are_private_bounded_and_downloadable() {
    let (_dir, router, token, _, carol, _) = setup();
    let account = account_id("alice@example.test");
    let (status, blob) = upload_blob(
        &router,
        &token,
        &account,
        b"%PDF-1",
        &[("content-type", "application/pdf; x=1")],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(blob["accountId"], account);
    assert_eq!(blob["type"], "application/pdf");
    assert_eq!(blob["size"], 6);
    let id = blob["blobId"].as_str().unwrap();
    assert!(id.starts_with('U'));
    let (status, bytes, headers) = call(
        &router,
        "GET",
        &format!("/jmap/download/{account}/{id}/a.pdf"),
        Some(&format!("Bearer {token}")),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, b"%PDF-1");
    assert_eq!(headers[header::CONTENT_TYPE], "application/octet-stream");
    assert!(
        headers[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .starts_with("attachment")
    );
    // Another account sees neither the upload nor the upload URL.
    let carol_account = account_id("carol@example.test");
    let (status, _, _) = call(
        &router,
        "GET",
        &format!("/jmap/download/{carol_account}/{id}/a.pdf"),
        Some(&format!("Bearer {carol}")),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = upload_blob(&router, &carol, &account, b"x", &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Anonymous, cross-site and declared-too-large uploads are refused
    // before a body is read.
    let response = router
        .clone()
        .oneshot(
            HttpRequest::post(format!("/jmap/upload/{account}/"))
                .body(Body::from("x"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let (status, _) = upload_blob(
        &router,
        &token,
        &account,
        b"x",
        &[("origin", "https://evil.example")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let too_big = (upload::MAX_SIZE_UPLOAD + 1).to_string();
    let (status, problem) = upload_blob(
        &router,
        &token,
        &account,
        b"x",
        &[("content-length", too_big.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(problem["limit"], "maxSizeUpload");
}

#[test]
fn blob_store_enforces_account_limits() {
    let blobs = upload::Blobs::default();
    let big = axum::body::Bytes::from(vec![0u8; upload::MAX_SIZE_UPLOAD]);
    blobs.put("A1", "text/plain", big.clone()).unwrap();
    // A second full-size upload is past the account's share, also when
    // only declared.
    assert!(blobs.put("A1", "text/plain", big.clone()).is_err());
    assert!(blobs.room("A1", upload::MAX_SIZE_UPLOAD).is_err());
    assert!(blobs.room("A1", 1024).is_ok());
    // The server holds a full upload for each of ten accounts.
    for account in ["A2", "A3", "A4", "A5", "A6", "A7", "A8", "A9", "A10"] {
        assert!(blobs.room(account, upload::MAX_SIZE_UPLOAD).is_ok());
        blobs.put(account, "text/plain", big.clone()).unwrap();
    }
    let other = blobs
        .put("B1", "text/plain", axum::body::Bytes::from_static(b"hi"))
        .unwrap();
    assert!(blobs.get("A1", &other).is_none());
    assert_eq!(&blobs.get("B1", &other).unwrap().1[..], b"hi");
}

#[tokio::test]
async fn declared_uploads_that_cannot_fit_are_refused_before_reading() {
    let (_dir, state, token, _, _, _) = setup_state();
    let router = state.clone().router();
    let account = account_id("alice@example.test");
    let big = axum::body::Bytes::from(vec![0u8; upload::MAX_SIZE_UPLOAD]);
    state.blobs.put(&account, "text/plain", big).unwrap();
    let declared = (upload::ACCOUNT_BYTES - upload::MAX_SIZE_UPLOAD + 1).to_string();
    let (status, _) = upload_blob(
        &router,
        &token,
        &account,
        b"x",
        &[("content-length", declared.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn blobs_from_mail_use_the_cached_index_and_the_read_budget() {
    let (_dir, state, _, _, _, _) = setup_state();
    let mut context = context_for(&state);
    let index = mail::build_index(&context.mailbox).unwrap();
    let id = index.emails.keys().next().unwrap().clone();
    let blob = format!("B{}", &id[1..]);
    let item = |parts: Vec<Value>| {
        json!({"mailboxIds": {mail::mailbox_id("Trash"): true}, "attachments": parts})
            .as_object()
            .unwrap()
            .clone()
    };
    // One part too many is refused before any blob is read.
    let many: Vec<Value> = (0..=write::MAX_PARTS)
        .map(|_| json!({"blobId": blob}))
        .collect();
    let refused = write::create_email(&mut context, &item(many)).unwrap_err();
    assert_eq!(refused["type"], "invalidProperties");
    assert!(context.index.is_none());
    // Reading mail for attachments is charged like search reads.
    context.read_budget = 3;
    let refused =
        write::create_email(&mut context, &item(vec![json!({"blobId": blob})])).unwrap_err();
    assert_eq!(refused["type"], "tooLarge");
    assert!(context.index.is_some(), "the request's index is reused");
    context.read_budget = 1 << 20;
    write::create_email(&mut context, &item(vec![json!({"blobId": blob})])).unwrap();
    assert!(context.read_budget < 1 << 20);
}

#[tokio::test]
async fn import_and_create_emails_from_uploads() {
    let (_dir, router, token, maildir_path, _, _) = setup();
    let account = account_id("alice@example.test");
    let (_, raw) = upload_blob(
        &router,
        &token,
        &account,
        b"From: dave@example.org\nSubject: Imported\n\nold mail\n",
        &[("content-type", "message/rfc822")],
    )
    .await;
    let (_, file) = upload_blob(
        &router,
        &token,
        &account,
        b"report body",
        &[("content-type", "text/csv")],
    )
    .await;
    let (_, not_mail) = upload_blob(&router, &token, &account, b"no header here", &[]).await;
    let responses = jmap(
        &router,
        &token,
        json!([
            ["Email/import", {"accountId": account, "emails": {
                "i1": {"blobId": raw["blobId"], "mailboxIds": {mail::mailbox_id("INBOX"): true}, "keywords": {"$seen": true, "work": true}},
                "i2": {"blobId": "Unope", "mailboxIds": {mail::mailbox_id("INBOX"): true}},
                "i3": {"blobId": not_mail["blobId"], "mailboxIds": {mail::mailbox_id("INBOX"): true}},
            }}, "imp"],
            ["Mailbox/set", {"accountId": account, "create": {"d": {"name": "Drafts"}}}, "mb"],
            ["Email/set", {"accountId": account, "create": {
                "k": {
                    "mailboxIds": {"#d": true},
                    "keywords": {"$draft": true, "$seen": true},
                    "from": [{"name": "Alice A", "email": "Alice@example.test"}],
                    "to": [{"name": "Bob", "email": "bob@example.org"}, {"email": "dan@example.org"}],
                    "cc": [{"name": "Doe, Jürgen", "email": "j@example.org"}],
                    "bcc": [{"name": "Secret \"Agent\"", "email": "secret@example.org"}],
                    "subject": "Report",
                    // Accepted and ignored: the composer dates the message.
                    "sentAt": "2026-01-01T00:00:00Z",
                    "inReplyTo": ["one@example.org"],
                    "htmlBody": [{"partId": "h", "type": "text/html"}],
                    "bodyValues": {"h": {"value": "<p>See <b>this</b></p><script>x()</script>"}},
                    "attachments": [{"blobId": file["blobId"], "type": "text/csv", "name": "r.csv"}],
                },
                "spoof": {"mailboxIds": {"#d": true}, "from": [{"email": "boss@example.test"}]},
                "missing": {"mailboxIds": {"#d": true}, "attachments": [{"blobId": "Ugone"}]},
                "nobox": {"mailboxIds": {"Fnope": true}},
                "header": {"mailboxIds": {"#d": true}, "header:X-Foo": "bar"},
            }}, "set"],
            ["Email/get", {
                "accountId": account,
                "ids": ["#k"],
                "properties": ["subject", "from", "to", "cc", "bcc", "keywords", "mailboxIds", "attachments", "textBody", "htmlBody", "inReplyTo", "bodyValues"],
                "fetchTextBodyValues": true,
                "fetchHTMLBodyValues": true,
            }, "get"],
            ["Email/get", {
                "accountId": account,
                "ids": ["#i1"],
                "properties": ["subject", "keywords", "mailboxIds"],
            }, "get2"],
        ]),
    )
    .await;
    let import = &responses[0][1];
    assert_eq!(import["notCreated"]["i2"]["type"], "blobNotFound");
    assert_eq!(import["notCreated"]["i3"]["type"], "invalidEmail");
    assert_ne!(import["oldState"], import["newState"]);
    // Uploaded blobs remain available for their lifetime after import (RFC 8620 §6).
    for (blob, status) in [
        (&raw["blobId"], StatusCode::OK),
        (&not_mail["blobId"], StatusCode::OK),
    ] {
        let uri = format!("/jmap/download/{account}/{}/x", blob.as_str().unwrap());
        let (got, _, _) = call(&router, "GET", &uri, Some(&format!("Bearer {token}")), None).await;
        assert_eq!(got, status);
    }
    let drafts = responses[1][1]["created"]["d"]["id"].as_str().unwrap();
    assert_eq!(drafts, mail::mailbox_id("Drafts"));
    let set = &responses[2][1];
    assert_eq!(set["notCreated"]["spoof"]["properties"], json!(["from"]));
    assert_eq!(set["notCreated"]["missing"]["type"], "blobNotFound");
    assert_eq!(set["notCreated"]["nobox"]["type"], "invalidProperties");
    assert_eq!(
        set["notCreated"]["header"]["properties"],
        json!(["header:X-Foo"])
    );
    let created = &set["created"]["k"];
    let email = &responses[3][1]["list"][0];
    assert_eq!(email["id"], created["id"]);
    assert_eq!(email["subject"], "Report");
    assert_eq!(
        email["from"],
        json!([{"name": "Alice A", "email": "alice@example.test"}])
    );
    assert_eq!(
        email["to"],
        json!([{"name": "Bob", "email": "bob@example.org"}, {"name": null, "email": "dan@example.org"}])
    );
    assert_eq!(
        email["cc"],
        json!([{"name": "Doe, Jürgen", "email": "j@example.org"}])
    );
    assert_eq!(
        email["bcc"],
        json!([{"name": "Secret \"Agent\"", "email": "secret@example.org"}])
    );
    assert_eq!(email["keywords"], json!({"$draft": true, "$seen": true}));
    assert_eq!(email["mailboxIds"], json!({ drafts: true }));
    assert_eq!(email["inReplyTo"], json!(["one@example.org"]));
    assert_eq!(email["attachments"][0]["name"], "r.csv");
    // The plain alternative is derived from the HTML; the script is gone.
    let value = |list: &str| {
        let part = email[list][0]["partId"].as_str().unwrap();
        email["bodyValues"][part]["value"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let (text, html) = (value("textBody"), value("htmlBody"));
    assert!(text.contains("See") && text.contains("this"), "{text}");
    assert!(
        html.contains("<b>this</b>") && !html.contains("<script"),
        "{html}"
    );
    assert!(maildir_path.join(".Drafts").is_dir());
    let imported = &responses[4][1]["list"][0];
    assert_eq!(imported["subject"], "Imported");
    assert_eq!(imported["keywords"], json!({"$seen": true, "work": true}));
}

#[tokio::test]
async fn created_ids_come_back_with_the_response() {
    let (_dir, router, token, _, _, _) = setup();
    let account = account_id("alice@example.test");
    let body = json!({
        "using": [CORE, MAIL],
        "methodCalls": [["Mailbox/set", {"accountId": account, "create": {"w": {"name": "Work"}}}, "m"]],
        "createdIds": {"old": "Fx"},
    });
    let (_, bytes, _) = call(
        &router,
        "POST",
        "/jmap/api",
        Some(&format!("Bearer {token}")),
        Some(body.to_string()),
    )
    .await;
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        value["createdIds"],
        json!({"old": "Fx", "w": mail::mailbox_id("Work")})
    );
}

#[tokio::test]
async fn mailbox_set_creates_subscribes_and_destroys_folders() {
    let (_dir, router, token, maildir_path, _, _) = setup();
    let account = account_id("alice@example.test");
    let (projects, child) = (
        mail::mailbox_id("Projects"),
        mail::mailbox_id("Projects.Rmail"),
    );
    let responses = jmap(
        &router,
        &token,
        json!([
            ["Mailbox/set", {"accountId": account, "create": {
                "p": {"name": "Projects", "isSubscribed": false},
                "c": {"name": "Rmail", "parentId": "#p"},
                "dot": {"name": "a.b"},
                "role": {"name": "Odd", "role": "inbox"},
                "dup": {"name": "Junk"},
            }}, "c"],
            ["Mailbox/get", {"accountId": account, "ids": [child.clone(), projects.clone()]}, "g"],
            // Ids derive from names: renames and moves are refused, an
            // unchanged name or parent with a subscription change is not.
            ["Mailbox/set", {"accountId": account, "update": {
                child.clone(): {"name": "Mail", "parentId": null},
                projects.clone(): {"name": "Projects", "parentId": null, "isSubscribed": true},
            }}, "u"],
            ["Mailbox/get", {"accountId": account, "ids": [projects.clone()]}, "g2"],
            ["Mailbox/set", {"accountId": account, "destroy": [projects.clone(), mail::mailbox_id("INBOX")]}, "d0"],
            ["Mailbox/set", {"accountId": account, "destroy": [child.clone(), projects.clone()]}, "d"],
        ]),
    )
    .await;
    let create = &responses[0][1];
    assert_eq!(
        create["created"]["c"]["id"],
        mail::mailbox_id("Projects.Rmail")
    );
    for key in ["dot", "role", "dup"] {
        assert_eq!(
            create["notCreated"][key]["type"], "invalidProperties",
            "{key}"
        );
    }
    let list = responses[1][1]["list"].as_array().unwrap();
    let rmail = list.iter().find(|m| m["name"] == "Rmail").unwrap();
    assert_eq!(rmail["parentId"], projects);
    let parent = list.iter().find(|m| m["name"] == "Projects").unwrap();
    assert_eq!(parent["isSubscribed"], false);
    assert_eq!(parent["myRights"]["mayDelete"], true);
    assert_eq!(parent["myRights"]["mayRename"], false);
    let update = &responses[2][1];
    assert_eq!(update["notUpdated"][&child]["type"], "forbidden");
    assert_eq!(update["updated"], json!({ projects.clone(): null }));
    assert_eq!(responses[3][1]["list"][0]["isSubscribed"], true);
    // A parent with a child stays, and the Inbox always does.
    let refused = &responses[4][1]["notDestroyed"];
    assert_eq!(refused[&projects]["type"], "mailboxHasChild");
    assert_eq!(refused[mail::mailbox_id("INBOX")]["type"], "forbidden");
    // Child first, then its parent, in one call.
    assert_eq!(responses[5][1]["destroyed"], json!([child, projects]));

    // A folder with mail or children is kept unless asked.
    let responses = jmap(
        &router,
        &token,
        json!([
            ["Mailbox/set", {"accountId": account, "create": {"k": {"name": "Kid", "parentId": mail::mailbox_id("Junk")}}}, "k"],
            ["Mailbox/set", {"accountId": account, "destroy": [mail::mailbox_id("Junk"), mail::mailbox_id("INBOX")]}, "d"],
        ]),
    )
    .await;
    assert_eq!(
        responses[0][1]["created"]["k"]["id"],
        mail::mailbox_id("Junk.Kid")
    );
    assert_eq!(
        responses[1][1]["notDestroyed"][mail::mailbox_id("Junk")]["type"],
        "mailboxHasChild"
    );
    let responses = jmap(
        &router,
        &token,
        json!([
            ["Mailbox/set", {"accountId": account, "destroy": [mail::mailbox_id("Junk.Kid")]}, "d0"],
            ["Email/query", {"accountId": account}, "q"],
        ]),
    )
    .await;
    assert_eq!(
        responses[0][1]["destroyed"],
        json!([mail::mailbox_id("Junk.Kid")])
    );
    let id = responses[1][1]["ids"][0].clone();
    let responses = jmap(
        &router,
        &token,
        json!([
            ["Email/set", {"accountId": account, "update": {id.as_str().unwrap(): {"mailboxIds": {mail::mailbox_id("Trash"): true}}}}, "mv"],
            ["Mailbox/set", {"accountId": account, "destroy": [mail::mailbox_id("Trash")]}, "d1"],
            ["Mailbox/set", {"accountId": account, "destroy": [mail::mailbox_id("Trash")], "onDestroyRemoveEmails": true}, "d2"],
        ]),
    )
    .await;
    assert_eq!(
        responses[1][1]["notDestroyed"][mail::mailbox_id("Trash")]["type"],
        "mailboxHasEmail"
    );
    assert_eq!(
        responses[2][1]["destroyed"],
        json!([mail::mailbox_id("Trash")])
    );
    assert!(!maildir_path.join(".Trash").exists());
}

#[tokio::test]
async fn an_unreadable_mailbox_is_never_destroyed_as_empty() {
    let (_dir, state, _, maildir_path, _, _) = setup_state();
    let junk = Maildir::open(maildir_path.join(".Junk")).unwrap();
    for _ in 0..2 {
        junk.deliver(b"Subject: keep\r\n\r\nx\r\n", MaildirLimits::default())
            .unwrap();
    }
    // A folder past the message limit cannot be counted (Err, not empty).
    use crate::imap::Mailbox as _;
    let mut context = context_for(&state);
    let limits = crate::maildir_mailbox::MaildirMailboxLimits {
        max_messages: 1,
        ..Default::default()
    };
    context.mailbox = UserMailbox::new(&state.webmail.mail_root, limits).unwrap();
    context
        .mailbox
        .activate(&crate::imap::AuthenticatedUser {
            username: "alice".into(),
            domain: Some("example.test".into()),
        })
        .unwrap();
    let refused =
        write::destroy_mailbox(&mut context, &mail::mailbox_id("Junk"), true).unwrap_err();
    assert_eq!(refused["type"], "forbidden");
    assert_eq!(
        std::fs::read_dir(maildir_path.join(".Junk/new"))
            .unwrap()
            .count(),
        2
    );
}

#[tokio::test]
async fn submission_needs_its_capability_configured_sending_and_a_grant() {
    let (_dir, router, token, _, _, _) = setup();
    let account = account_id("alice@example.test");
    let create = json!(["EmailSubmission/set", {"accountId": account, "create": {
        "s": {"identityId": format!("I{}", short_hash("alice@example.test", 12)), "emailId": "Mnope"},
    }}, "s"]);
    // Without the submission capability in `using`.
    let responses = jmap(&router, &token, json!([create.clone()])).await;
    assert_eq!(responses[0][1]["type"], "unknownMethod");
    let body = json!({
        "using": [CORE, MAIL, SUBMISSION],
        "methodCalls": [
            create,
            ["EmailSubmission/get", {"accountId": account, "ids": null}, "g"],
            ["EmailSubmission/query", {"accountId": account}, "q"],
            ["EmailSubmission/set", {"accountId": account, "update": {"Sx": {"undoStatus": "canceled"}}}, "u"],
            ["Identity/get", {"accountId": account}, "i"],
        ],
    });
    let (_, bytes, _) = call(
        &router,
        "POST",
        "/jmap/api",
        Some(&format!("Bearer {token}")),
        Some(body.to_string()),
    )
    .await;
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    let responses = value["methodResponses"].as_array().unwrap();
    assert_eq!(
        responses[0][1]["notCreated"]["s"]["type"],
        "forbiddenToSend"
    );
    assert_eq!(responses[1][1]["list"], json!([]));
    assert_eq!(responses[2][1]["ids"], json!([]));
    assert_eq!(responses[3][1]["notUpdated"]["Sx"]["type"], "cannotUnsend");
    assert_eq!(responses[4][1]["list"][0]["email"], "alice@example.test");
}

#[tokio::test]
async fn event_source_pushes_state_changes() {
    use http_body_util::BodyExt as _;
    let (_dir, router, token, maildir_path, _, _) = setup();
    let account = account_id("alice@example.test");
    let open = |query: &str, extra: Option<(&str, &str)>| {
        let mut builder = HttpRequest::get(format!("/jmap/eventsource/?{query}"))
            .header(header::AUTHORIZATION, format!("Bearer {token}"));
        if let Some((name, value)) = extra {
            builder = builder.header(name, value);
        }
        router.clone().oneshot(builder.body(Body::empty()).unwrap())
    };
    async fn next(body: &mut Body) -> Option<String> {
        let frame = tokio::time::timeout(std::time::Duration::from_secs(10), body.frame())
            .await
            .expect("an event in time")?
            .unwrap();
        Some(String::from_utf8(frame.into_data().unwrap().to_vec()).unwrap())
    }
    let event = |chunk: &str| -> Value {
        let data = chunk.split("data: ").nth(1).unwrap().trim();
        serde_json::from_str(data).unwrap()
    };
    assert_eq!(
        open("types=*", Some(("sec-fetch-site", "cross-site")))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        open("closeafter=maybe", None).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    let states = jmap(
        &router,
        &token,
        json!([
            ["Mailbox/get", {"accountId": account, "ids": []}, "m"],
            ["Email/get", {"accountId": account, "ids": []}, "e"],
        ]),
    )
    .await;

    // closeafter=state: nothing on connect, one event on the first change of
    // a requested type, then the stream ends.
    let response = open("types=Mailbox&closeafter=state&ping=0", None)
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "text/event-stream"
    );
    let mut body = response.into_body();
    let reader = tokio::spawn(async move {
        let first = next(&mut body).await;
        (first, next(&mut body).await)
    });
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    // An Email-only change (a keyword) is not a Mailbox change.
    let id = jmap(
        &router,
        &token,
        json!([["Email/query", {"accountId": account}, "q"]]),
    )
    .await[0][1]["ids"][0]
        .as_str()
        .unwrap()
        .to_owned();
    jmap(
        &router,
        &token,
        json!([["Email/set", {"accountId": account, "update": {id: {"keywords/work": true}}}, "s"]]),
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    assert!(!reader.is_finished(), "no event for an unrequested type");
    Maildir::open(&maildir_path)
        .unwrap()
        .deliver(b"Subject: Two\r\n\r\nhi\r\n", MaildirLimits::default())
        .unwrap();
    let (first, end) = reader.await.unwrap();
    let first = first.unwrap();
    assert!(first.starts_with("event: state\n"), "{first}");
    let change = event(&first);
    assert_eq!(change["@type"], "StateChange");
    let mailbox_now = jmap(
        &router,
        &token,
        json!([["Mailbox/get", {"accountId": account, "ids": []}, "m"]]),
    )
    .await;
    assert_ne!(mailbox_now[0][1]["state"], states[0][1]["state"]);
    assert_eq!(
        change["changed"][&account],
        json!({"Mailbox": mailbox_now[0][1]["state"]})
    );
    assert!(end.is_none());

    // A new message changes the Email state the methods report.
    let mut body = open("types=*&closeafter=no&ping=0", None)
        .await
        .unwrap()
        .into_body();
    let first = event(&next(&mut body).await.unwrap());
    let before = jmap(
        &router,
        &token,
        json!([["Email/get", {"accountId": account, "ids": []}, "e"]]),
    )
    .await;
    assert_eq!(first["changed"][&account]["Email"], before[0][1]["state"]);
    Maildir::open(&maildir_path)
        .unwrap()
        .deliver(b"Subject: New\r\n\r\nhi\r\n", MaildirLimits::default())
        .unwrap();
    let second = event(&next(&mut body).await.unwrap());
    let now = jmap(
        &router,
        &token,
        json!([["Email/get", {"accountId": account, "ids": []}, "e"]]),
    )
    .await;
    assert_ne!(
        second["changed"][&account]["Email"],
        first["changed"][&account]["Email"]
    );
    assert_eq!(second["changed"][&account]["Email"], now[0][1]["state"]);
}
