//! Bounded post-login audit log for IMAP and POP3.
//!
//! Records one line per login decision (success, failure, unavailable) and fixed
//! counters per protocol. Usernames are sanitized and truncated, peer addresses
//! are rendered from the socket, and passwords never enter this module.
//!
//! The listener owns one shared [`LoginAuditor`]; the ring is bounded so a
//! hostile login rate cannot grow memory without limit.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::Mutex;

pub const MAX_RECORDS: usize = 1_024;
pub const MAX_USERNAME_BYTES: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginService {
    Imap,
    Pop3,
    Sieve,
}

impl LoginService {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Imap => "imap",
            Self::Pop3 => "pop3",
            Self::Sieve => "sieve",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginOutcome {
    Success,
    Failure,
    Unavailable,
}

impl LoginOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoginCounters {
    pub imap_success: u64,
    pub imap_failure: u64,
    pub imap_unavailable: u64,
    pub pop3_success: u64,
    pub pop3_failure: u64,
    pub pop3_unavailable: u64,
    pub sieve_success: u64,
    pub sieve_failure: u64,
    pub sieve_unavailable: u64,
}

impl LoginCounters {
    fn increment(&mut self, service: LoginService, outcome: LoginOutcome) {
        let slot = match (service, outcome) {
            (LoginService::Imap, LoginOutcome::Success) => &mut self.imap_success,
            (LoginService::Imap, LoginOutcome::Failure) => &mut self.imap_failure,
            (LoginService::Imap, LoginOutcome::Unavailable) => &mut self.imap_unavailable,
            (LoginService::Pop3, LoginOutcome::Success) => &mut self.pop3_success,
            (LoginService::Pop3, LoginOutcome::Failure) => &mut self.pop3_failure,
            (LoginService::Pop3, LoginOutcome::Unavailable) => &mut self.pop3_unavailable,
            (LoginService::Sieve, LoginOutcome::Success) => &mut self.sieve_success,
            (LoginService::Sieve, LoginOutcome::Failure) => &mut self.sieve_failure,
            (LoginService::Sieve, LoginOutcome::Unavailable) => &mut self.sieve_unavailable,
        };
        *slot = slot.saturating_add(1);
    }
}

#[derive(Debug)]
pub struct LoginAuditor {
    records: Mutex<VecDeque<String>>,
    counters: Mutex<LoginCounters>,
    capacity: usize,
}

impl Default for LoginAuditor {
    fn default() -> Self {
        Self::new(MAX_RECORDS)
    }
}

impl LoginAuditor {
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.clamp(1, 65_536);
        Self {
            records: Mutex::new(VecDeque::with_capacity(capacity.min(MAX_RECORDS))),
            counters: Mutex::new(LoginCounters::default()),
            capacity,
        }
    }

    /// Record one decision and return the rendered line (also retained).
    /// The result is always a single printable line.
    pub fn record(
        &self,
        service: LoginService,
        outcome: LoginOutcome,
        username: &str,
        peer: IpAddr,
        tls: bool,
        now_unix: u64,
    ) -> String {
        let username = sanitize_username(username);
        let mut line = String::with_capacity(160);
        let _ = write!(
            line,
            "{} login {} user={} peer={} tls={} at={}",
            service.as_str(),
            outcome.as_str(),
            username,
            peer,
            if tls { "yes" } else { "no" },
            now_unix
        );
        if let Ok(mut counters) = self.counters.lock() {
            counters.increment(service, outcome);
        }
        if let Ok(mut records) = self.records.lock() {
            if records.len() == self.capacity {
                records.pop_front();
            }
            records.push_back(line.clone());
        }
        line
    }

    pub fn counters(&self) -> LoginCounters {
        self.counters.lock().map(|value| *value).unwrap_or_default()
    }

    pub fn snapshot(&self) -> Vec<String> {
        self.records
            .lock()
            .map(|records| records.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn len(&self) -> usize {
        self.records
            .lock()
            .map(|records| records.len())
            .unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn sanitize_username(username: &str) -> String {
    let mut out = String::with_capacity(username.len().min(MAX_USERNAME_BYTES));
    for character in username.chars() {
        let character = if character.is_control() || character == ' ' {
            '_'
        } else {
            character
        };
        if out.len() + character.len_utf8() > MAX_USERNAME_BYTES {
            break;
        }
        out.push(character);
    }
    if out.is_empty() { "-".to_owned() } else { out }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer() -> IpAddr {
        "203.0.113.7".parse().unwrap()
    }

    #[test]
    fn records_one_printable_line_and_counts_per_protocol() {
        let auditor = LoginAuditor::default();
        let line = auditor.record(
            LoginService::Imap,
            LoginOutcome::Success,
            "alice",
            peer(),
            true,
            1_700_000_000,
        );
        assert_eq!(
            line,
            "imap login success user=alice peer=203.0.113.7 tls=yes at=1700000000"
        );
        auditor.record(
            LoginService::Imap,
            LoginOutcome::Failure,
            "alice",
            peer(),
            false,
            1,
        );
        auditor.record(
            LoginService::Pop3,
            LoginOutcome::Unavailable,
            "bob",
            peer(),
            true,
            2,
        );
        let counters = auditor.counters();
        assert_eq!(counters.imap_success, 1);
        assert_eq!(counters.imap_failure, 1);
        assert_eq!(counters.pop3_unavailable, 1);
        assert_eq!(counters.pop3_success, 0);
        assert_eq!(auditor.snapshot().len(), 3);
        assert!(auditor.snapshot().iter().all(|line| !line.contains('\n')));
    }

    #[test]
    fn usernames_are_sanitized_and_truncated() {
        let auditor = LoginAuditor::default();
        let line = auditor.record(
            LoginService::Pop3,
            LoginOutcome::Failure,
            "bad\r\nuser name",
            peer(),
            false,
            0,
        );
        assert!(
            line.starts_with("pop3 login failure user=bad__user_name "),
            "{line}"
        );
        assert!(!line.contains('\n') && !line.contains('\r'));
        let long = auditor.record(
            LoginService::Imap,
            LoginOutcome::Failure,
            &"x".repeat(MAX_USERNAME_BYTES + 50),
            peer(),
            false,
            0,
        );
        let user = long
            .split("user=")
            .nth(1)
            .unwrap()
            .split(' ')
            .next()
            .unwrap();
        assert!(user.len() <= MAX_USERNAME_BYTES);
        let empty = auditor.record(
            LoginService::Imap,
            LoginOutcome::Failure,
            "",
            peer(),
            false,
            0,
        );
        assert!(empty.contains("user=- "), "{empty}");
    }

    #[test]
    fn ring_is_bounded_and_keeps_the_newest_records() {
        let auditor = LoginAuditor::new(3);
        for index in 0..5 {
            auditor.record(
                LoginService::Imap,
                LoginOutcome::Success,
                &format!("u{index}"),
                peer(),
                true,
                index,
            );
        }
        let snapshot = auditor.snapshot();
        assert_eq!(snapshot.len(), 3);
        assert!(snapshot[0].contains("user=u2 "), "{snapshot:?}");
        assert!(snapshot[2].contains("user=u4 "), "{snapshot:?}");
        assert_eq!(auditor.counters().imap_success, 5);
    }

    #[test]
    fn sieve_and_all_outcomes_are_counted() {
        let auditor = LoginAuditor::new(1);
        for outcome in [
            LoginOutcome::Success,
            LoginOutcome::Failure,
            LoginOutcome::Unavailable,
        ] {
            auditor.record(LoginService::Sieve, outcome, "x", peer(), true, 0);
        }
        let counters = auditor.counters();
        assert_eq!(counters.sieve_success, 1);
        assert_eq!(counters.sieve_failure, 1);
        assert_eq!(counters.sieve_unavailable, 1);
        assert_eq!(auditor.len(), 1);
        assert!(!auditor.is_empty());
    }
}

/// `GET /api/v1/admin/logins`: the retained login decisions, newest first,
/// for the admin center's sign-in log (memory only; cleared on restart).
pub fn admin_router(
    auditor: std::sync::Arc<LoginAuditor>,
    authorizer: std::sync::Arc<dyn crate::admin_auth::AdminAuthorizer + Send + Sync>,
) -> axum::Router {
    use axum::response::IntoResponse;
    axum::Router::new().route(
        "/api/v1/admin/logins",
        axum::routing::get(move |headers: axum::http::HeaderMap| {
            let auditor = auditor.clone();
            let authorizer = authorizer.clone();
            async move {
                if !authorizer.authorize(&headers) {
                    return (
                        axum::http::StatusCode::UNAUTHORIZED,
                        axum::Json(serde_json::json!({ "error": "unauthorized" })),
                    )
                        .into_response();
                }
                let records: Vec<serde_json::Value> = auditor
                    .snapshot()
                    .iter()
                    .rev()
                    .map(|line| parse_line(line))
                    .collect();
                axum::Json(serde_json::json!({ "records": records })).into_response()
            }
        }),
    )
}

/// `imap login failure user=x peer=1.2.3.4 tls=yes at=170...` as JSON.
fn parse_line(line: &str) -> serde_json::Value {
    let mut parts = line.split(' ');
    let service = parts.next().unwrap_or("");
    let _ = parts.next();
    let outcome = parts.next().unwrap_or("");
    let mut record = serde_json::json!({ "service": service, "outcome": outcome });
    for part in parts {
        if let Some((key, value)) = part.split_once('=') {
            record[key] = serde_json::Value::String(value.to_owned());
        }
    }
    record
}

#[cfg(test)]
mod admin_tests {
    use super::*;

    #[test]
    fn lines_parse_into_fields() {
        let auditor = LoginAuditor::new(4);
        let line = auditor.record(
            LoginService::Imap,
            LoginOutcome::Failure,
            "alice@example.test",
            "192.0.2.1".parse().unwrap(),
            true,
            1_700_000_000,
        );
        let record = parse_line(&line);
        assert_eq!(record["service"], "imap");
        assert_eq!(record["outcome"], "failure");
        assert_eq!(record["user"], "alice@example.test");
        assert_eq!(record["peer"], "192.0.2.1");
        assert_eq!(record["at"], "1700000000");
    }
}
