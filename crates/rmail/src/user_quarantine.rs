//! End-user quarantine: a mailbox sign-in page and periodic digest emails.
//!
//! Users sign in with their mailbox address and password (the same check as
//! SMTP AUTH, throttled) and see only their own share of held mail. A digest
//! links to `/quarantine/`; a forwarded digest cannot release anything.
//!
//! ```text
//! POST   /api/v1/user/session                {"login","password"} -> {"token","address"}
//! DELETE /api/v1/user/session
//! GET    /api/v1/user/quarantine
//! POST   /api/v1/user/quarantine/{id}/release
//! DELETE /api/v1/user/quarantine/{id}
//! ```

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::alias_forward::AliasForwarder;
use crate::quarantine_store::{QuarantineError, QuarantineStore};
use crate::smtp_auth::{SmtpAuthGrant, SmtpAuthenticator};

const SESSION_TTL: Duration = Duration::from_secs(3600);
const MAX_SESSIONS: usize = 4096;

/// Signed-in user: mailbox address, the grant that proved it (webmail sends
/// with it; it is re-validated on every use), and expiry.
type UserSession = (String, Option<Arc<SmtpAuthGrant>>, Instant);

/// Bounded in-memory sessions: token hash -> session.
#[derive(Default)]
struct Sessions {
    map: Mutex<HashMap<[u8; 32], UserSession>>,
}

impl Sessions {
    fn issue(&self, address: &str, grant: Option<Arc<SmtpAuthGrant>>) -> Option<String> {
        let mut raw = [0u8; 32];
        rustls::crypto::ring::default_provider()
            .secure_random
            .fill(&mut raw)
            .ok()?;
        let token: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        let mut map = self.map.lock().ok()?;
        let now = Instant::now();
        map.retain(|_, (_, _, expiry)| *expiry > now);
        if map.len() >= MAX_SESSIONS {
            return None;
        }
        map.insert(hash(&token), (address.to_owned(), grant, now + SESSION_TTL));
        Some(token)
    }

    fn get(&self, token: &str) -> Option<(String, Option<Arc<SmtpAuthGrant>>)> {
        let map = self.map.lock().ok()?;
        let (address, grant, expiry) = map.get(&hash(token))?;
        (*expiry > Instant::now()).then(|| (address.clone(), grant.clone()))
    }

    fn revoke(&self, token: &str) {
        if let Ok(mut map) = self.map.lock() {
            map.remove(&hash(token));
        }
    }
}

fn hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

pub struct UserQuarantineState {
    store: Arc<QuarantineStore>,
    auth: SmtpAuthenticator,
    throttle: Arc<crate::failure_throttle::FailureThrottle>,
    sessions: Sessions,
}

impl UserQuarantineState {
    /// `throttle` is shared with SMTP AUTH, so both count against one budget.
    pub fn new(
        store: Arc<QuarantineStore>,
        auth: SmtpAuthenticator,
        throttle: Arc<crate::failure_throttle::FailureThrottle>,
    ) -> Self {
        Self {
            store,
            auth,
            throttle,
            sessions: Sessions::default(),
        }
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/user/session", post(login).delete(logout))
            .route("/api/v1/user/quarantine", get(list))
            .route("/api/v1/user/quarantine/{id}/release", post(release))
            .route("/api/v1/user/quarantine/{id}", delete(remove))
            .layer(axum::extract::DefaultBodyLimit::max(4096))
            .with_state(self)
    }

    /// A session for `address` without a password check (tests only).
    #[cfg(test)]
    pub(crate) fn session_for_test(&self, address: &str) -> String {
        self.sessions.issue(address, None).expect("session")
    }

    pub(crate) fn signed_in(&self, headers: &HeaderMap) -> Option<String> {
        let token = bearer(headers)?;
        self.sessions.get(token).map(|(address, _)| address)
    }

    /// The signed-in address and its authentication grant.
    pub(crate) fn session_grant(
        &self,
        headers: &HeaderMap,
    ) -> Option<(String, Arc<SmtpAuthGrant>)> {
        let token = bearer(headers)?;
        let (address, grant) = self.sessions.get(token)?;
        Some((address, grant?))
    }

    /// The authenticator that issued the session grants.
    pub(crate) fn authenticator(&self) -> &SmtpAuthenticator {
        &self.auth
    }
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .filter(|t| t.len() == 64)
}

fn reply(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

#[derive(Deserialize)]
struct Login {
    login: String,
    password: String,
}

async fn login(
    State(state): State<Arc<UserQuarantineState>>,
    client: Option<Extension<crate::http_guard::ClientAddr>>,
    Json(body): Json<Login>,
) -> Response {
    // Same keys as SMTP AUTH: one failure budget per login and per client IP.
    let key = format!("login:{}", body.login.trim().to_ascii_lowercase());
    let ip_key = client.map(|Extension(addr)| format!("ip:{}", addr.0));
    let now = crate::failure_throttle::now_ms();
    let too_many = || {
        reply(
            StatusCode::TOO_MANY_REQUESTS,
            "too many attempts, try again later",
        )
    };
    if state.throttle.reserve(&key, now).is_err() {
        return too_many();
    }
    if let Some(ip_key) = &ip_key
        && state.throttle.reserve(ip_key, now).is_err()
    {
        state.throttle.release(&key);
        return too_many();
    }
    let release = || {
        state.throttle.release(&key);
        if let Some(ip_key) = &ip_key {
            state.throttle.release(ip_key);
        }
    };
    let password = zeroize::Zeroizing::new(body.password.into_bytes());
    let grant = match state
        .auth
        .authenticate_grant(body.login.trim(), &password)
        .await
    {
        Ok(Some(grant)) => grant,
        Ok(None) | Err(crate::smtp_auth::SmtpAuthError::InvalidInput) => {
            return reply(StatusCode::UNAUTHORIZED, "wrong address or password");
        }
        Err(_) => {
            release();
            return reply(StatusCode::SERVICE_UNAVAILABLE, "sign-in unavailable");
        }
    };
    let address = match state.auth.read_sender_context(&grant).await {
        Ok(Some(context)) if context.disabled() != Some(true) => {
            context.address().to_ascii_lowercase()
        }
        Ok(_) => return reply(StatusCode::UNAUTHORIZED, "wrong address or password"),
        Err(_) => {
            release();
            return reply(StatusCode::SERVICE_UNAVAILABLE, "sign-in unavailable");
        }
    };
    state.throttle.clear(&key);
    if let Some(ip_key) = &ip_key {
        state.throttle.release(ip_key);
    }
    match state.sessions.issue(&address, Some(Arc::new(grant))) {
        Some(token) => Json(json!({ "token": token, "address": address })).into_response(),
        None => reply(StatusCode::SERVICE_UNAVAILABLE, "too many sessions"),
    }
}

async fn logout(State(state): State<Arc<UserQuarantineState>>, headers: HeaderMap) -> Response {
    if let Some(token) = bearer(&headers) {
        state.sessions.revoke(token);
    }
    StatusCode::NO_CONTENT.into_response()
}

fn store_error(error: QuarantineError) -> Response {
    match error {
        QuarantineError::NotFound => reply(StatusCode::NOT_FOUND, "no such held message"),
        QuarantineError::Invalid => reply(StatusCode::BAD_REQUEST, "invalid request"),
        QuarantineError::Unavailable => {
            reply(StatusCode::SERVICE_UNAVAILABLE, "quarantine unavailable")
        }
    }
}

async fn list(State(state): State<Arc<UserQuarantineState>>, headers: HeaderMap) -> Response {
    let Some(address) = state.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let store = state.store.clone();
    let wanted = address.clone();
    match tokio::task::spawn_blocking(move || store.list(Some(&wanted))).await {
        Ok(Ok(mut held)) => {
            // Never show who else a message was held for.
            for message in &mut held {
                message.recipients = vec![address.clone()];
            }
            Json(json!({ "address": address, "messages": held })).into_response()
        }
        Ok(Err(error)) => store_error(error),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "quarantine unavailable"),
    }
}

async fn release(
    State(state): State<Arc<UserQuarantineState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    act(&state, &headers, id, true).await
}

async fn remove(
    State(state): State<Arc<UserQuarantineState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    act(&state, &headers, id, false).await
}

async fn act(
    state: &UserQuarantineState,
    headers: &HeaderMap,
    id: String,
    deliver: bool,
) -> Response {
    let Some(address) = state.signed_in(headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let store = state.store.clone();
    let result = tokio::task::spawn_blocking(move || {
        if deliver {
            store.release(&id, Some(&address))
        } else {
            store.delete(&id, Some(&address))
        }
    })
    .await;
    match result {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(error)) => store_error(error),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "quarantine unavailable"),
    }
}

/// Digest settings: `QUARANTINE_DIGEST_HOURS` (default 24, 0 = off).
pub fn digest_interval(
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<Option<Duration>, &'static str> {
    let hours: u64 = lookup("QUARANTINE_DIGEST_HOURS")
        .map_or(Ok(24), |v| v.trim().parse())
        .map_err(|_| "invalid QUARANTINE_DIGEST_HOURS")?;
    if hours > 168 {
        return Err("QUARANTINE_DIGEST_HOURS must be between 0 and 168");
    }
    Ok((hours > 0).then(|| Duration::from_secs(hours * 3600)))
}

/// Build one digest message for `recipient` (plain text, CRLF).
pub fn digest_message(
    hostname: &str,
    recipient: &str,
    held: &[crate::quarantine_store::HeldMessage],
    now: u64,
) -> Vec<u8> {
    let clean = |s: &str| {
        s.chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect::<String>()
    };
    let mut body = format!(
        "{} message(s) addressed to you were held as suspected spam.\r\n\
         Review, release or delete them at https://{hostname}/quarantine/\r\n\
         (sign in with your mailbox address and password). Held mail is\r\n\
         deleted automatically after 30 days.\r\n\r\n",
        held.len()
    );
    for message in held.iter().take(100) {
        body.push_str(&format!(
            "- {} | from {} | score {}\r\n",
            clean(&message.subject),
            clean(&message.sender),
            message
                .score
                .map_or_else(|| "-".to_owned(), |s| format!("{s:.1}"))
        ));
    }
    format!(
        "From: Quarantine <postmaster@{hostname}>\r\nTo: <{recipient}>\r\n\
         Subject: You have {} held message(s)\r\nDate: {}\r\n\
         Auto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\r\n{body}",
        held.len(),
        crate::queue_dsn::rfc5322_date(now)
    )
    .into_bytes()
}

/// Every `interval`, send each local mailbox a digest of mail held for it
/// since the previous round.
pub async fn digest_loop(
    store: Arc<QuarantineStore>,
    directory: Arc<dyn crate::mx::RecipientDirectory>,
    queue: Arc<dyn AliasForwarder + Send + Sync>,
    hostname: String,
    interval: Duration,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(), &'static str> {
    loop {
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return Ok(());
                }
            }
            _ = tokio::time::sleep(interval) => {}
        }
        let (store, directory, queue, hostname) = (
            store.clone(),
            directory.clone(),
            queue.clone(),
            hostname.clone(),
        );
        let since = interval.as_secs();
        let sent = tokio::task::spawn_blocking(move || {
            send_digests(&store, &*directory, &*queue, &hostname, since)
        })
        .await;
        if !matches!(sent, Ok(Ok(_))) {
            eprintln!("quarantine digest round failed");
        }
    }
}

/// One digest round (blocking); returns how many digests were queued.
pub fn send_digests(
    store: &QuarantineStore,
    directory: &dyn crate::mx::RecipientDirectory,
    queue: &(dyn AliasForwarder + Send + Sync),
    hostname: &str,
    window_secs: u64,
) -> Result<usize, QuarantineError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut by_recipient: HashMap<String, Vec<crate::quarantine_store::HeldMessage>> =
        HashMap::new();
    for message in store.list(None)? {
        if message.held_at + window_secs < now {
            continue;
        }
        for recipient in &message.recipients {
            by_recipient
                .entry(recipient.clone())
                .or_default()
                .push(message.clone());
        }
    }
    let mut sent = 0;
    for (recipient, held) in by_recipient {
        let domain = recipient.rsplit_once('@').map_or("", |(_, d)| d);
        if !directory.is_local_domain(domain).unwrap_or(false) {
            continue;
        }
        let digest = digest_message(hostname, &recipient, &held, now);
        if queue
            .publish(None, std::slice::from_ref(&recipient), &digest)
            .is_ok()
        {
            sent += 1;
        }
    }
    Ok(sent)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Local;
    impl crate::mx::RecipientDirectory for Local {
        fn route(&self, _: &str) -> Result<crate::mx::Route, crate::mx::LookupError> {
            Err(crate::mx::LookupError)
        }
        fn is_local_domain(&self, domain: &str) -> Result<bool, crate::mx::LookupError> {
            Ok(domain == "example.test")
        }
    }

    type Published = (Option<String>, Vec<String>, Vec<u8>);

    #[derive(Default)]
    struct Queue(Mutex<Vec<Published>>);
    impl AliasForwarder for Queue {
        fn publish(
            &self,
            sender: Option<&str>,
            recipients: &[String],
            message: &[u8],
        ) -> Result<(), crate::alias_forward::ForwardError> {
            self.0.lock().unwrap().push((
                sender.map(str::to_owned),
                recipients.to_vec(),
                message.to_vec(),
            ));
            Ok(())
        }
    }

    #[test]
    fn digests_go_only_to_local_mailboxes_with_new_held_mail() {
        let dir = tempfile::tempdir().unwrap();
        let store = QuarantineStore::open(dir.path(), Arc::new(Queue::default())).unwrap();
        store
            .hold(
                Some("spam@bad.example"),
                &["ann@example.test".into(), "out@remote.example".into()],
                b"X-Spam-Score: 9.0 / 15\r\nSubject: Prize\r\n\r\nx\r\n",
            )
            .unwrap();
        let queue = Queue::default();
        assert_eq!(
            send_digests(&store, &Local, &queue, "mx.test", 86_400).unwrap(),
            1
        );
        let sent = queue.0.lock().unwrap();
        assert_eq!(sent[0].0, None, "null sender: digests never bounce");
        assert_eq!(sent[0].1, ["ann@example.test"]);
        let text = String::from_utf8(sent[0].2.clone()).unwrap();
        assert!(text.contains("Subject: You have 1 held message(s)"));
        assert!(text.contains("https://mx.test/quarantine/"));
        assert!(text.contains("- Prize | from spam@bad.example | score 9.0"));
        assert!(!text.contains("out@remote.example"));
    }

    #[test]
    fn sessions_expire_and_revoke() {
        let sessions = Sessions::default();
        let token = sessions.issue("ann@example.test", None).unwrap();
        assert_eq!(
            sessions.get(&token).map(|(address, _)| address).as_deref(),
            Some("ann@example.test")
        );
        sessions.revoke(&token);
        assert!(sessions.get(&token).is_none());
        assert_eq!(
            digest_interval(|_| None).unwrap(),
            Some(Duration::from_secs(86_400))
        );
        assert_eq!(digest_interval(|_| Some("0".into())).unwrap(), None);
        assert!(digest_interval(|_| Some("999".into())).is_err());
    }
}
