use super::*;
use crate::admin_session::{AdminRecord, LookupFuture, RecordFuture, Role, SessionLimits};
use axum::body::Body;
use axum::http::Request;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

const RP: &str = "mail.example.test";
const ORIGIN: &str = "https://mail.example.test";

// ---- a software authenticator (ES256, "none" attestation) ----------------

struct SoftKey {
    key: EcdsaKeyPair,
    credential_id: Vec<u8>,
    user_handle: Vec<u8>,
    counter: u32,
}

fn cbor_head(out: &mut Vec<u8>, major: u8, len: usize) {
    let major = major << 5;
    match len {
        0..=23 => out.push(major | len as u8),
        24..=255 => out.extend([major | 24, len as u8]),
        _ => {
            out.push(major | 25);
            out.extend((len as u16).to_be_bytes());
        }
    }
}

fn cbor_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    cbor_head(out, 2, bytes.len());
    out.extend_from_slice(bytes);
}

fn cbor_text(out: &mut Vec<u8>, text: &str) {
    cbor_head(out, 3, text.len());
    out.extend_from_slice(text.as_bytes());
}

fn challenge(options: &Value) -> String {
    options["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn client_data(kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "type": kind,
        "challenge": challenge,
        "origin": origin,
        "crossOrigin": false,
    }))
    .unwrap()
}

impl SoftKey {
    fn new() -> Self {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let mut credential_id = vec![0u8; 32];
        rustls::crypto::ring::default_provider()
            .secure_random
            .fill(&mut credential_id)
            .unwrap();
        Self {
            key,
            credential_id,
            user_handle: Vec::new(),
            counter: 0,
        }
    }

    /// navigator.credentials.create() for `options`.
    fn register(&mut self, options: &Value, origin: &str) -> RegisterPublicKeyCredential {
        let user = options["publicKey"]["user"]["id"].as_str().unwrap();
        self.user_handle = B64.decode(user).unwrap();
        let public = self.key.public_key().as_ref(); // 0x04 | x | y
        let mut cose = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21];
        cbor_bytes(&mut cose, &public[1..33]);
        cose.push(0x22);
        cbor_bytes(&mut cose, &public[33..65]);
        let mut auth_data = Sha256::digest(RP.as_bytes()).to_vec();
        auth_data.push(0x45); // user present, user verified, attested data
        auth_data.extend(self.counter.to_be_bytes());
        auth_data.extend([0u8; 16]); // AAGUID
        auth_data.extend((self.credential_id.len() as u16).to_be_bytes());
        auth_data.extend(&self.credential_id);
        auth_data.extend(cose);
        let mut attestation = vec![0xa3];
        cbor_text(&mut attestation, "fmt");
        cbor_text(&mut attestation, "none");
        cbor_text(&mut attestation, "attStmt");
        attestation.push(0xa0);
        cbor_text(&mut attestation, "authData");
        cbor_bytes(&mut attestation, &auth_data);
        let id = B64.encode(&self.credential_id);
        serde_json::from_value(json!({
            "id": id,
            "rawId": id,
            "type": "public-key",
            "response": {
                "attestationObject": B64.encode(attestation),
                "clientDataJSON": B64.encode(client_data("webauthn.create", &challenge(options), origin)),
            },
            "extensions": {},
        }))
        .unwrap()
    }

    /// navigator.credentials.get() for `options`; the counter advances.
    fn assert(&mut self, options: &Value, origin: &str) -> PublicKeyCredential {
        self.counter += 1;
        let mut auth_data = Sha256::digest(RP.as_bytes()).to_vec();
        auth_data.push(0x05); // user present, user verified
        auth_data.extend(self.counter.to_be_bytes());
        let client = client_data("webauthn.get", &challenge(options), origin);
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(&client));
        let signature = self
            .key
            .sign(&ring::rand::SystemRandom::new(), &signed)
            .unwrap();
        let id = B64.encode(&self.credential_id);
        serde_json::from_value(json!({
            "id": id,
            "rawId": id,
            "type": "public-key",
            "response": {
                "authenticatorData": B64.encode(auth_data),
                "clientDataJSON": B64.encode(client),
                "signature": B64.encode(signature.as_ref()),
                "userHandle": B64.encode(&self.user_handle),
            },
            "extensions": {},
        }))
        .unwrap()
    }
}

// ---- in-memory store ---------------------------------------------------------

/// Kind, owner, listing, user handle, passkey record, sign count.
type Row = (Kind, String, StoredPasskey, Uuid, Value, i64);

#[derive(Default)]
struct MemoryStore {
    rows: Mutex<Vec<Row>>,
}

impl PasskeyStore for MemoryStore {
    fn list<'a>(&'a self, kind: Kind, owner: &'a str) -> StoreFuture<'a, Vec<StoredPasskey>> {
        let rows = self.rows.lock().unwrap();
        let list = rows
            .iter()
            .filter(|row| row.0 == kind && row.1 == owner)
            .map(|row| row.2.clone())
            .collect();
        Box::pin(async move { Ok(list) })
    }

    fn add<'a>(
        &'a self,
        kind: Kind,
        owner: &'a str,
        name: &'a str,
        credential_id: &'a [u8],
        user_handle: Uuid,
        passkey: Value,
    ) -> StoreFuture<'a, bool> {
        let mut rows = self.rows.lock().unwrap();
        let fresh = !rows
            .iter()
            .any(|row| row.0 == kind && row.2.credential_id == credential_id);
        if fresh {
            let id = rows.len() as i64 + 1;
            let stored = StoredPasskey {
                id,
                name: name.to_owned(),
                credential_id: credential_id.to_vec(),
                created_at: 1,
                last_used_at: None,
            };
            rows.push((kind, owner.to_owned(), stored, user_handle, passkey, 0));
        }
        Box::pin(async move { Ok(fresh) })
    }

    fn find<'a>(
        &'a self,
        kind: Kind,
        credential_id: &'a [u8],
    ) -> StoreFuture<'a, Option<FoundPasskey>> {
        let found = self
            .rows
            .lock()
            .unwrap()
            .iter()
            .find(|row| row.0 == kind && row.2.credential_id == credential_id)
            .map(|row| FoundPasskey {
                owner: row.1.clone(),
                user_handle: row.3,
                passkey: row.4.clone(),
            });
        Box::pin(async move { Ok(found) })
    }

    fn used<'a>(
        &'a self,
        kind: Kind,
        credential_id: &'a [u8],
        passkey: Value,
        sign_count: i64,
    ) -> StoreFuture<'a, bool> {
        let mut rows = self.rows.lock().unwrap();
        // Same rule as the SQL function: a nonzero counter must grow.
        let ok = rows
            .iter_mut()
            .find(|row| row.0 == kind && row.2.credential_id == credential_id)
            .filter(|row| sign_count == 0 && row.5 == 0 || sign_count > row.5)
            .map(|row| {
                row.4 = passkey;
                row.5 = sign_count;
                row.2.last_used_at = Some(2);
            })
            .is_some();
        Box::pin(async move { Ok(ok) })
    }

    fn rename<'a>(
        &'a self,
        kind: Kind,
        owner: &'a str,
        id: i64,
        name: &'a str,
    ) -> StoreFuture<'a, bool> {
        let mut rows = self.rows.lock().unwrap();
        let ok = rows
            .iter_mut()
            .find(|row| row.0 == kind && row.1 == owner && row.2.id == id)
            .map(|row| row.2.name = name.to_owned())
            .is_some();
        Box::pin(async move { Ok(ok) })
    }

    fn delete<'a>(&'a self, kind: Kind, owner: &'a str, id: i64) -> StoreFuture<'a, bool> {
        let mut rows = self.rows.lock().unwrap();
        let before = rows.len();
        rows.retain(|row| !(row.0 == kind && row.1 == owner && row.2.id == id));
        let ok = rows.len() != before;
        Box::pin(async move { Ok(ok) })
    }
}

fn service() -> (Arc<PasskeyService>, Arc<MemoryStore>) {
    let store = Arc::new(MemoryStore::default());
    let service = PasskeyService::new(RP, ORIGIN, store.clone()).unwrap();
    (Arc::new(service), store)
}

async fn enroll(service: &PasskeyService, kind: Kind, owner: &str) -> SoftKey {
    let mut key = SoftKey::new();
    let (request, options) = service.register_start(kind, owner, 0).await.unwrap();
    let credential = key.register(&options, ORIGIN);
    service
        .register_finish(kind, owner, &request, "Laptop", &credential, 1)
        .await
        .unwrap();
    key
}

// ---- challenge store -----------------------------------------------------------

#[test]
fn challenges_are_single_use_expire_and_stay_bounded() {
    let store = ChallengeStore::new(3, Duration::from_secs(300));
    let id = store.insert("a", 0).unwrap();
    assert_eq!(id.len(), 32);
    assert_eq!(store.take(&id, 1), Some("a"));
    assert_eq!(store.take(&id, 1), None, "second use");
    let late = store.insert("b", 0).unwrap();
    assert_eq!(store.take(&late, 300_000), None, "expired at the TTL");
    assert!(store.take("unknown", 0).is_none());
    // Full: the oldest entry makes room, the size never exceeds the bound.
    let ids: Vec<String> = (0..5u64).map(|n| store.insert("x", n).unwrap()).collect();
    assert_eq!(store.len(), 3);
    assert_eq!(store.take(&ids[0], 10), None);
    assert_eq!(store.take(&ids[4], 10), Some("x"));
    // Expired entries are dropped on the next insert.
    store.insert("y", 400_000).unwrap();
    assert_eq!(store.len(), 1);
}

#[test]
fn origin_must_belong_to_the_host() {
    let store: Arc<dyn PasskeyStore> = Arc::new(MemoryStore::default());
    assert!(PasskeyService::new(RP, "https://mail.example.test:8443", store.clone()).is_ok());
    assert!(PasskeyService::new(RP, "https://other.example.test", store.clone()).is_err());
    assert!(PasskeyService::new(RP, "not a url", store).is_err());
}

// ---- ceremonies ---------------------------------------------------------------

#[tokio::test]
async fn register_then_sign_in_with_a_soft_authenticator() {
    let (service, store) = service();
    let mut key = SoftKey::new();
    let (request, options) = service.register_start(Kind::Admin, "ops", 0).await.unwrap();
    assert_eq!(
        options["publicKey"]["authenticatorSelection"]["residentKey"],
        "required"
    );
    assert_eq!(options["publicKey"]["rp"]["id"], RP);
    let credential = key.register(&options, ORIGIN);
    service
        .register_finish(Kind::Admin, "ops", &request, " Laptop ", &credential, 1)
        .await
        .unwrap();
    // The request id worked once.
    assert_eq!(
        service
            .register_finish(Kind::Admin, "ops", &request, "Laptop", &credential, 2)
            .await,
        Err(PasskeyError::Expired)
    );
    let listed = service.list(Kind::Admin, "ops").await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "Laptop");

    // A second registration excludes the first credential.
    let (_, options) = service.register_start(Kind::Admin, "ops", 3).await.unwrap();
    assert_eq!(
        options["publicKey"]["excludeCredentials"][0]["id"],
        B64.encode(&key.credential_id)
    );

    let (request, options) = service.login_start_from(Kind::Admin, None, 10).unwrap();
    assert!(options.get("mediation").is_none());
    assert!(
        options["publicKey"]["allowCredentials"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "discoverable: no credential list, no account hint"
    );
    let assertion = key.assert(&options, ORIGIN);
    assert_eq!(
        service
            .login_finish(Kind::Admin, &request, &assertion, 11)
            .await
            .unwrap(),
        "ops"
    );
    // Replaying the same answer: the request id is gone.
    assert_eq!(
        service
            .login_finish(Kind::Admin, &request, &assertion, 12)
            .await,
        Err(PasskeyError::Expired)
    );
    // ... and against a new challenge the signature does not match.
    let (request, _) = service.login_start_from(Kind::Admin, None, 13).unwrap();
    assert_eq!(
        service
            .login_finish(Kind::Admin, &request, &assertion, 14)
            .await,
        Err(PasskeyError::Rejected)
    );
    assert_eq!(store.rows.lock().unwrap()[0].5, 1, "counter stored");
}

#[tokio::test]
async fn a_cloned_authenticator_with_an_old_counter_is_refused() {
    let (service, _) = service();
    let mut key = enroll(&service, Kind::Admin, "ops").await;
    for _ in 0..2 {
        let (request, options) = service.login_start_from(Kind::Admin, None, 10).unwrap();
        let assertion = key.assert(&options, ORIGIN);
        service
            .login_finish(Kind::Admin, &request, &assertion, 11)
            .await
            .unwrap();
    }
    key.counter = 1; // the clone signs with counter 2, already seen
    let (request, options) = service.login_start_from(Kind::Admin, None, 20).unwrap();
    let assertion = key.assert(&options, ORIGIN);
    assert_eq!(
        service
            .login_finish(Kind::Admin, &request, &assertion, 21)
            .await,
        Err(PasskeyError::Rejected)
    );
}

#[tokio::test]
async fn wrong_origin_kind_owner_or_expired_requests_are_refused() {
    let (service, _) = service();
    let mut key = enroll(&service, Kind::Admin, "ops").await;
    // Another origin (phishing site) does not verify.
    let (request, options) = service.login_start_from(Kind::Admin, None, 0).unwrap();
    let assertion = key.assert(&options, "https://evil.example.org");
    assert_eq!(
        service
            .login_finish(Kind::Admin, &request, &assertion, 1)
            .await,
        Err(PasskeyError::Rejected)
    );
    // An admin passkey does not open a mailbox (separate credentials).
    let (request, options) = service.login_start_from(Kind::Mailbox, None, 0).unwrap();
    let assertion = key.assert(&options, ORIGIN);
    assert_eq!(
        service
            .login_finish(Kind::Mailbox, &request, &assertion, 1)
            .await,
        Err(PasskeyError::Unknown)
    );
    // A request id of the other kind is refused.
    let (request, options) = service.login_start_from(Kind::Admin, None, 0).unwrap();
    let assertion = key.assert(&options, ORIGIN);
    assert_eq!(
        service
            .login_finish(Kind::Mailbox, &request, &assertion, 1)
            .await,
        Err(PasskeyError::Expired)
    );
    // Expired after the TTL.
    let (request, options) = service.login_start_from(Kind::Admin, None, 0).unwrap();
    let assertion = key.assert(&options, ORIGIN);
    let late = CHALLENGE_TTL.as_millis() as u64;
    assert_eq!(
        service
            .login_finish(Kind::Admin, &request, &assertion, late)
            .await,
        Err(PasskeyError::Expired)
    );
    // A registration started by one owner cannot be finished by another.
    let mut other = SoftKey::new();
    let (request, options) = service.register_start(Kind::Admin, "ops", 0).await.unwrap();
    let credential = other.register(&options, ORIGIN);
    assert_eq!(
        service
            .register_finish(Kind::Admin, "eve", &request, "x", &credential, 1)
            .await,
        Err(PasskeyError::Expired)
    );
    // Names are validated before the request id is used.
    let (request, options) = service.register_start(Kind::Admin, "ops", 0).await.unwrap();
    let credential = other.register(&options, ORIGIN);
    for name in ["", "   ", "a\u{7}b", &"n".repeat(101)] {
        assert_eq!(
            service
                .register_finish(Kind::Admin, "ops", &request, name, &credential, 1)
                .await,
            Err(PasskeyError::InvalidName)
        );
    }
    service
        .register_finish(Kind::Admin, "ops", &request, "Phone", &credential, 1)
        .await
        .unwrap();
}

#[tokio::test]
async fn the_number_of_passkeys_is_bounded() {
    let (service, store) = service();
    for n in 0..MAX_PASSKEYS {
        store.rows.lock().unwrap().push((
            Kind::Mailbox,
            "a@example.test".into(),
            StoredPasskey {
                id: n as i64,
                name: "k".into(),
                credential_id: vec![n as u8],
                created_at: 0,
                last_used_at: None,
            },
            Uuid::nil(),
            json!({}),
            0,
        ));
    }
    assert_eq!(
        service
            .register_start(Kind::Mailbox, "a@example.test", 0)
            .await
            .unwrap_err(),
        PasskeyError::Limit
    );
}

// ---- admin routes ----------------------------------------------------------------

const ADMIN_PASSWORD: &str = "ops password";

struct Admins {
    disabled: std::sync::atomic::AtomicBool,
    logins: Mutex<Vec<i64>>,
    hash: String,
    role: Role,
    domains: Vec<String>,
}

impl Admins {
    fn new(role: Role, domains: &[&str]) -> Arc<Self> {
        Arc::new(Self {
            disabled: false.into(),
            logins: Mutex::new(Vec::new()),
            hash: crate::admin_users::hash_with_rounds(ADMIN_PASSWORD.as_bytes(), 1_000).unwrap(),
            role,
            domains: domains.iter().map(|d| d.to_string()).collect(),
        })
    }
}

impl AdminUserLookup for Admins {
    fn lookup(&self, username: &str) -> LookupFuture<'_> {
        let record = (username == "ops").then(|| AdminRecord {
            id: 7,
            password_hash: self.hash.clone(),
            disabled: self.disabled.load(std::sync::atomic::Ordering::Relaxed),
            role: self.role,
            domains: self.domains.clone(),
        });
        Box::pin(async move { Ok(record) })
    }

    fn record_login(&self, id: i64) -> RecordFuture<'_> {
        self.logins.lock().unwrap().push(id);
        Box::pin(async {})
    }
}

async fn call(
    router: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let body = match body {
        Some(body) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(body.to_string())
        }
        None => Body::empty(),
    };
    let response = router
        .clone()
        .oneshot(builder.body(body).unwrap())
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

async fn admin_login_options(router: &Router) -> Value {
    let (status, start) = call(
        router,
        "POST",
        "/api/v1/admin/session/passkey/options",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    start
}

#[tokio::test]
async fn admin_routes_register_sign_in_and_refuse_disabled_accounts() {
    let (service, _) = service();
    let sessions = Arc::new(SessionStore::new(SessionLimits::default()).unwrap());
    let admins = Admins::new(Role::Viewer, &[]);
    let router = Arc::new(AdminPasskeys::new(
        service,
        sessions.clone(),
        admins.clone(),
    ))
    .router();

    // Managing passkeys needs a session.
    for (method, uri) in [
        ("GET", "/api/v1/admin/session/passkeys"),
        ("POST", "/api/v1/admin/session/passkeys/options"),
        ("DELETE", "/api/v1/admin/session/passkeys/1"),
    ] {
        assert_eq!(
            call(&router, method, uri, None, None).await.0,
            StatusCode::UNAUTHORIZED,
            "{method} {uri}"
        );
    }

    let token = sessions
        .grant_passkey(admins.as_ref(), "ops", crate::failure_throttle::now_ms())
        .await
        .unwrap()
        .0;
    // Adding a passkey re-proves the password: a session alone is not enough.
    let options = "/api/v1/admin/session/passkeys/options";
    for (body, wanted) in [
        (json!({}), StatusCode::BAD_REQUEST),
        (json!({ "password": "wrong" }), StatusCode::UNAUTHORIZED),
    ] {
        assert_eq!(
            call(&router, "POST", options, Some(&token), Some(body))
                .await
                .0,
            wanted
        );
    }
    let (status, start) = call(
        &router,
        "POST",
        options,
        Some(&token),
        Some(json!({ "password": ADMIN_PASSWORD })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let mut key = SoftKey::new();
    let credential = key.register(&start["options"], ORIGIN);
    let (status, _) = call(
        &router,
        "POST",
        "/api/v1/admin/session/passkeys",
        Some(&token),
        Some(json!({ "request": start["request"], "name": "Laptop", "credential": credential })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, listed) = call(
        &router,
        "GET",
        "/api/v1/admin/session/passkeys",
        Some(&token),
        None,
    )
    .await;
    let id = listed["passkeys"][0]["id"].as_i64().unwrap();
    assert_eq!(listed["passkeys"][0]["name"], "Laptop");
    let (status, _) = call(
        &router,
        "PUT",
        &format!("/api/v1/admin/session/passkeys/{id}"),
        Some(&token),
        Some(json!({ "name": "Work laptop" })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Sign in: a session with the stored role, login recorded.
    let start = admin_login_options(&router).await;
    let assertion = key.assert(&start["options"], ORIGIN);
    let (status, session) = call(
        &router,
        "POST",
        "/api/v1/admin/session/passkey",
        None,
        Some(json!({ "request": start["request"], "credential": assertion })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(session["username"], "ops");
    assert_eq!(session["role"], "viewer");
    let fresh = session["token"].as_str().unwrap();
    assert_eq!(
        call(
            &router,
            "GET",
            "/api/v1/admin/session/passkeys",
            Some(fresh),
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(*admins.logins.lock().unwrap(), vec![7, 7]);

    // A disabled account cannot sign in, even with a valid passkey.
    admins
        .disabled
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let start = admin_login_options(&router).await;
    let assertion = key.assert(&start["options"], ORIGIN);
    let (status, _) = call(
        &router,
        "POST",
        "/api/v1/admin/session/passkey",
        None,
        Some(json!({ "request": start["request"], "credential": assertion })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    admins
        .disabled
        .store(false, std::sync::atomic::Ordering::Relaxed);

    // Delete removes it; deleting again is 404.
    let path = format!("/api/v1/admin/session/passkeys/{id}");
    assert_eq!(
        call(&router, "DELETE", &path, Some(&token), None).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(&router, "DELETE", &path, Some(&token), None).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn failed_passkey_sign_ins_are_throttled_per_client() {
    let (service, _) = service();
    let sessions = Arc::new(SessionStore::new(SessionLimits::default()).unwrap());
    let admins = Admins::new(Role::Viewer, &[]);
    let mut key = enroll(&service, Kind::Admin, "nobody-known").await;
    let router = Arc::new(AdminPasskeys::new(service, sessions, admins)).router();
    // A valid signature for an account that does not exist counts as a failure.
    for _ in 0..5 {
        let start = admin_login_options(&router).await;
        let assertion = key.assert(&start["options"], ORIGIN);
        let (status, _) = call(
            &router,
            "POST",
            "/api/v1/admin/session/passkey",
            None,
            Some(json!({ "request": start["request"], "credential": assertion })),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let start = admin_login_options(&router).await;
    let assertion = key.assert(&start["options"], ORIGIN);
    let (status, _) = call(
        &router,
        "POST",
        "/api/v1/admin/session/passkey",
        None,
        Some(json!({ "request": start["request"], "credential": assertion })),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

// ---- webmail routes ----------------------------------------------------------------

#[tokio::test]
async fn mailbox_passkey_routes_need_a_webmail_session() {
    let dir = tempfile::tempdir().unwrap();
    let queue = Arc::new(
        crate::alias_forward::QueueForwarder::new(
            crate::queue_spool::QueueSpool::create(dir.path().join("queue")).unwrap(),
            crate::queue_spool::QueuePolicy::default(),
        )
        .unwrap(),
    );
    let users = Arc::new(UserQuarantineState::new(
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
    let (service, store) = service();
    let router = Arc::new(MailPasskeys::new(service, users.clone())).router();
    for (method, uri) in [
        ("GET", "/api/v1/user/passkeys"),
        ("POST", "/api/v1/user/passkeys/options"),
        ("DELETE", "/api/v1/user/passkeys/1"),
    ] {
        assert_eq!(
            call(&router, method, uri, None, None).await.0,
            StatusCode::UNAUTHORIZED,
            "{method} {uri}"
        );
    }
    // A session alone does not start a registration: the password is
    // needed (checked against the database in tests/passkeys_pg.rs).
    let token = users.session_for_test("alice@example.test");
    let (status, _) = call(
        &router,
        "POST",
        "/api/v1/user/passkeys/options",
        Some(&token),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(store.rows.lock().unwrap().is_empty());
}

// ---- review fixes --------------------------------------------------------------

#[tokio::test]
async fn one_client_flooding_sign_in_options_evicts_only_its_own() {
    let (service, _) = service();
    let mut key = enroll(&service, Kind::Admin, "ops").await;
    let flooder = Some("198.51.100.9".parse().unwrap());
    let (request, options) = service
        .login_start_from(Kind::Admin, Some("192.0.2.1".parse().unwrap()), 0)
        .unwrap();
    let (first, _) = service.login_start_from(Kind::Admin, flooder, 0).unwrap();
    for _ in 0..=MAX_PENDING {
        service.login_start_from(Kind::Admin, flooder, 1).unwrap();
    }
    assert_eq!(service.admin_logins.len(), 1 + MAX_PENDING_PER_CLIENT);
    let assertion = key.assert(&options, ORIGIN);
    assert_eq!(
        service
            .login_finish(Kind::Admin, &request, &assertion, 2)
            .await
            .unwrap(),
        "ops"
    );
    // The flooder's own oldest request is the one that went.
    assert_eq!(
        service
            .login_finish(Kind::Admin, &first, &assertion, 2)
            .await,
        Err(PasskeyError::Expired)
    );
}

#[tokio::test]
async fn sign_in_option_flooding_does_not_evict_a_registration() {
    let (service, _) = service();
    let mut key = SoftKey::new();
    let (register, options) = service.register_start(Kind::Admin, "ops", 0).await.unwrap();
    let credential = key.register(&options, ORIGIN);
    let (admin_login, admin_options) = service.login_start_from(Kind::Admin, None, 0).unwrap();
    // The open sign-in endpoint of the mailbox side, flooded past the bound.
    for _ in 0..=MAX_PENDING {
        service.login_start_from(Kind::Mailbox, None, 0).unwrap();
    }
    service
        .register_finish(Kind::Admin, "ops", &register, "Laptop", &credential, 1)
        .await
        .unwrap();
    let assertion = key.assert(&admin_options, ORIGIN);
    assert_eq!(
        service
            .login_finish(Kind::Admin, &admin_login, &assertion, 2)
            .await
            .unwrap(),
        "ops"
    );
    // Flooding admin sign-in options leaves registrations alone too.
    let (register, options) = service.register_start(Kind::Admin, "ops", 3).await.unwrap();
    for _ in 0..=MAX_PENDING {
        service.login_start_from(Kind::Admin, None, 3).unwrap();
    }
    let credential = SoftKey::new().register(&options, ORIGIN);
    service
        .register_finish(Kind::Admin, "ops", &register, "Phone", &credential, 4)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_passkey_of_the_other_kind_is_not_a_failed_sign_in() {
    let (service, _) = service();
    let sessions = Arc::new(SessionStore::new(SessionLimits::default()).unwrap());
    let mut key = enroll(&service, Kind::Mailbox, "a@example.test").await;
    let router = Arc::new(AdminPasskeys::new(
        service,
        sessions,
        Admins::new(Role::Admin, &[]),
    ))
    .router();
    for _ in 0..8 {
        let start = admin_login_options(&router).await;
        let assertion = key.assert(&start["options"], ORIGIN);
        let (status, _) = call(
            &router,
            "POST",
            "/api/v1/admin/session/passkey",
            None,
            Some(json!({ "request": start["request"], "credential": assertion })),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "refused, never throttled");
    }
}

#[tokio::test]
async fn a_domain_admin_signed_in_by_passkey_is_scoped_to_its_domains() {
    use crate::admin_session::SessionAuthorizer;
    let (service, _) = service();
    let sessions = Arc::new(SessionStore::new(SessionLimits::default()).unwrap());
    let mut key = enroll(&service, Kind::Admin, "ops").await;
    let passkeys = Arc::new(AdminPasskeys::new(
        service,
        sessions.clone(),
        Admins::new(Role::Domain, &["own.test"]),
    ))
    .router();
    let seen = |headers: HeaderMap| async move {
        Json(json!({
            "scope": headers
                .get(crate::admin_scope::DOMAIN_MARKER)
                .map(|value| value.to_str().unwrap().to_owned()),
        }))
    };
    let inner = passkeys
        .route("/api/v1/admin/mailboxes", axum::routing::get(seen))
        .route("/api/v1/admin/settings", axum::routing::get(seen));
    let app = crate::admin_api::with_auth_scoped(
        inner,
        Arc::new(SessionAuthorizer::new(sessions.clone(), Role::Admin)),
        Some(sessions),
    );
    let start = admin_login_options(&app).await;
    let assertion = key.assert(&start["options"], ORIGIN);
    let (status, session) = call(
        &app,
        "POST",
        "/api/v1/admin/session/passkey",
        None,
        Some(json!({ "request": start["request"], "credential": assertion })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(session["role"], "domain");
    assert_eq!(session["domains"], json!(["own.test"]));
    let token = session["token"].as_str().unwrap();
    let (status, body) = call(&app, "GET", "/api/v1/admin/mailboxes", Some(token), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["scope"], "own.test");
    let (status, _) = call(&app, "GET", "/api/v1/admin/settings", Some(token), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}
