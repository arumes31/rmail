//! Push over EventSource (RFC 8620 section 7.3):
//! `GET /jmap/eventsource/?types=&closeafter=&ping=`. Like the webmail's
//! `mail/events` stream it polls the folders' change tokens (with its own
//! stream slots, so JMAP clients never crowd out the webmail's); when a token
//! moves it computes the Mailbox and Email states the methods return and
//! sends a StateChange if one of the requested types differs.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::SystemTime;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value, json};

use super::{ClientAddr, JmapState, account_id, client_ip};
use crate::imap::Mailbox;
use crate::user_mailbox::UserMailbox;

/// Bounds on the client's `ping` interval (seconds).
const MIN_PING: u64 = 30;
const MAX_PING: u64 = 300;
/// With a folder whose change token cannot be read, states are recomputed
/// at most this often.
const UNKNOWN_RECHECK: std::time::Duration = std::time::Duration::from_secs(30);
/// Basic/app-password credential bindings are re-checked this often.
const BINDING_RECHECK: std::time::Duration = std::time::Duration::from_secs(60);

pub(super) type Tokens = Vec<(String, Option<Vec<SystemTime>>)>;

pub(super) fn tokens(mailbox: &UserMailbox) -> Option<Tokens> {
    Some(
        mailbox
            .entries()
            .ok()?
            .into_iter()
            .map(|entry| {
                let token = mailbox.change_token(&entry.name);
                (entry.name, token)
            })
            .collect(),
    )
}

/// The Mailbox and Email states, as Mailbox/get and Email/get report them.
pub(super) fn states(mailbox: &UserMailbox) -> Option<(String, String)> {
    let mailbox_state = super::mail::mailboxes(mailbox, Some(&[])).ok()?.1;
    let email_state = super::mail::build_index(mailbox).ok()?.state;
    Some((mailbox_state, email_state))
}

/// The `changed` map for new states, filtered by `types` (`None`: every type).
pub(super) fn changed(
    types: Option<&[String]>,
    (mailbox, email): &(String, String),
) -> Map<String, Value> {
    let mut changed = Map::new();
    for (kind, value) in [("Mailbox", mailbox), ("Email", email), ("Thread", email)] {
        if types.is_none_or(|types| types.iter().any(|t| t == kind)) {
            changed.insert(kind.to_owned(), Value::from(value.clone()));
        }
    }
    changed
}

struct Stream {
    state: Arc<JmapState>,
    _slot: crate::webmail::BodySlot<'static>,
    address: String,
    account: String,
    /// Bearer sign-in: re-checked before every event, like the webmail's.
    headers: Option<HeaderMap>,
    /// Basic/app-password credential binding, re-checked every [`BINDING_RECHECK`].
    binding: Option<String>,
    last_checked: tokio::time::Instant,
    mailbox: Option<UserMailbox>,
    tokens: Option<Tokens>,
    computed: Option<tokio::time::Instant>,
    /// The last `changed` map (only the requested types) sent or seeded.
    sent: Option<Map<String, Value>>,
    /// `None`: every type.
    types: Option<Vec<String>>,
    close_after_state: bool,
    ping: Option<std::time::Duration>,
    polled: bool,
    done: bool,
    last_sent: tokio::time::Instant,
    deadline: tokio::time::Instant,
}

impl Stream {
    fn changed(&self, states: &(String, String)) -> Map<String, Value> {
        changed(self.types.as_deref(), states)
    }

    fn state_change(&self, changed: Map<String, Value>) -> String {
        let event = json!({
            "@type": "StateChange",
            "changed": { self.account.clone(): changed },
        });
        format!("event: state\ndata: {event}\n\n")
    }

    async fn next(&mut self) -> Option<String> {
        loop {
            if self.done {
                return None;
            }
            if self.polled {
                tokio::time::sleep(crate::webmail::EVENT_POLL).await;
            }
            self.polled = true;
            let now = tokio::time::Instant::now();
            let mut signed_out = self.headers.as_ref().is_some_and(|headers| {
                self.state.webmail.users.signed_in(headers).as_deref()
                    != Some(self.address.as_str())
            });
            if !signed_out
                && self.headers.is_none()
                && now.duration_since(self.last_checked) >= BINDING_RECHECK
                && let Some(binding) = &self.binding
            {
                self.last_checked = now;
                if matches!(
                    self.state
                        .webmail
                        .users
                        .authenticator()
                        .binding_current(binding)
                        .await,
                    Ok(false)
                ) {
                    signed_out = true;
                }
            }
            if signed_out || now >= self.deadline {
                return None;
            }
            let mailbox = self.mailbox.take()?;
            let previous = self.tokens.take();
            let recheck = self
                .computed
                .is_none_or(|at| at.elapsed() >= UNKNOWN_RECHECK);
            let (mailbox, tokens, states) = tokio::task::spawn_blocking(move || {
                let tokens = tokens(&mailbox);
                let unknown = tokens
                    .as_ref()
                    .is_none_or(|t| t.iter().any(|(_, token)| token.is_none()));
                let moved = tokens.is_none() || tokens != previous;
                let states = (moved || (unknown && recheck))
                    .then(|| states(&mailbox))
                    .flatten();
                (mailbox, tokens, states)
            })
            .await
            .ok()?;
            self.mailbox = Some(mailbox);
            self.tokens = tokens;
            if let Some(states) = states {
                self.computed = Some(tokio::time::Instant::now());
                let changed = self.changed(&states);
                let first = self.sent.is_none();
                if self.sent.as_ref() != Some(&changed) {
                    self.sent = Some(changed.clone());
                    // closeafter=state waits for a real change: the states
                    // on connect only seed the comparison.
                    if !changed.is_empty() && !(first && self.close_after_state) {
                        self.done = self.close_after_state;
                        self.last_sent = tokio::time::Instant::now();
                        return Some(self.state_change(changed));
                    }
                }
            }
            if let Some(ping) = self.ping
                && self.last_sent.elapsed() >= ping
            {
                self.last_sent = tokio::time::Instant::now();
                return Some(format!(
                    "event: ping\ndata: {}\n\n",
                    json!({ "interval": ping.as_secs() })
                ));
            }
            if self.last_sent.elapsed() >= crate::webmail::EVENT_KEEPALIVE {
                self.last_sent = tokio::time::Instant::now();
                return Some(": keepalive\n\n".to_owned());
            }
        }
    }
}

pub(super) async fn event_source(
    State(state): State<Arc<JmapState>>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
    client: ClientAddr,
) -> Response {
    if state.cross_site(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let (address, grant) = match state.sign_in(&headers, client_ip(client)).await {
        Ok(signed_in) => signed_in,
        Err(response) => return response,
    };
    let types = match query.get("types").map(String::as_str) {
        None | Some("*") => None,
        Some(list) => Some(list.split(',').map(|t| t.trim().to_owned()).collect()),
    };
    let close_after_state = match query.get("closeafter").map(String::as_str) {
        None | Some("no") => false,
        Some("state") => true,
        Some(_) => {
            return (StatusCode::BAD_REQUEST, "closeafter must be state or no").into_response();
        }
    };
    let ping = match query.get("ping").map(|p| p.parse::<u64>()) {
        None | Some(Ok(0)) => None,
        Some(Ok(seconds)) => Some(std::time::Duration::from_secs(
            seconds.clamp(MIN_PING, MAX_PING),
        )),
        Some(Err(_)) => return (StatusCode::BAD_REQUEST, "ping must be a number").into_response(),
    };
    let mailbox = match state.webmail.open_address(&address) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    let Some(slot) = state.streams.try_acquire(&address) else {
        return (StatusCode::TOO_MANY_REQUESTS, "too many open event streams").into_response();
    };
    let bearer = state.webmail.users.signed_in(&headers).is_some();
    let now = tokio::time::Instant::now();
    let stream = Stream {
        state: state.clone(),
        _slot: slot,
        account: account_id(&address),
        address,
        headers: bearer.then_some(headers),
        binding: grant.map(|g| g.binding()),
        last_checked: now,
        mailbox: Some(mailbox),
        tokens: None,
        computed: None,
        sent: None,
        types,
        close_after_state,
        ping,
        polled: false,
        done: false,
        last_sent: now,
        deadline: now + crate::webmail::EVENT_MAX_AGE,
    };
    let body = futures_util::stream::unfold(stream, |mut stream| async move {
        let chunk = stream.next().await?;
        Some((Ok::<_, std::convert::Infallible>(chunk), stream))
    });
    (
        [
            (header::CONTENT_TYPE, "text/event-stream"),
            (header::CACHE_CONTROL, "no-store"),
            // Nginx (Proxy Manager) would otherwise hold the events back.
            (header::HeaderName::from_static("x-accel-buffering"), "no"),
        ],
        axum::body::Body::from_stream(body),
    )
        .into_response()
}
