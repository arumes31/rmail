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
    let responses = vec![json!(["Email/query", {"ids": ["m1", "m2"]}, "c0"])];
    let args = |value: Value| value.as_object().unwrap().clone();
    let resolved = resolve_references(
        args(json!({"accountId": "A", "#ids": {"resultOf": "c0", "name": "Email/query", "path": "/ids"}})),
        &responses,
    )
    .unwrap();
    assert_eq!(resolved["ids"], json!(["m1", "m2"]));
    assert!(!resolved.contains_key("#ids"));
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

fn setup() -> (
    tempfile::TempDir,
    Router,
    String,
    PathBuf,
    String,
    &'static crate::webmail::BodySlots,
) {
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
    let router = Arc::new(state).router();
    (dir, router, token, maildir_path, other, slots)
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
    // Basic credentials the (unreachable) auth store cannot confirm.
    let (status, _, _) = call(
        &router,
        "GET",
        "/.well-known/jmap",
        Some("Basic YWxpY2VAZXhhbXBsZS50ZXN0Ong="),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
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
    assert!(session.get("uploadUrl").is_none());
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
    assert_eq!(set["notCreated"]["k1"]["type"], "forbidden");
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
