//! Calendar and contacts for the web client, on the same files the CalDAV /
//! CardDAV server ([`crate::dav_server`]) serves, so phones and desktop
//! clients see the same events and contacts.
//!
//! ```text
//! GET    /api/v1/user/calendar/events?from=2026-11-01&to=2026-12-01
//! POST   /api/v1/user/calendar/events     {"summary","start","end","all_day","location","description"}
//! DELETE /api/v1/user/calendar/events/{uid}
//! GET    /api/v1/user/calendar/shares     {"shares":[{"address","write"}]}
//! PUT    /api/v1/user/calendar/shares     share the default calendar
//! GET    /api/v1/user/contacts
//! POST   /api/v1/user/contacts            {"name","email","phone","org"}
//! DELETE /api/v1/user/contacts/{uid}
//! ```
//! shortcut: recurring events (RRULE) are listed at their first occurrence
//! only; expand recurrences here if users rely on repeating events in web mail.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::{Path as UrlPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::dav_server::{Kind, Share};
use crate::user_quarantine::UserQuarantineState;

const MAX_FIELD: usize = 2000;

pub struct PimState {
    users: Arc<UserQuarantineState>,
    root: PathBuf,
}

impl PimState {
    pub fn new(users: Arc<UserQuarantineState>, root: PathBuf) -> Self {
        Self { users, root }
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route(
                "/api/v1/user/calendar/events",
                get(list_events).post(create_event),
            )
            .route("/api/v1/user/calendar/events/{uid}", delete(delete_event))
            .route(
                "/api/v1/user/calendar/shares",
                get(get_shares).put(put_shares),
            )
            .route(
                "/api/v1/user/contacts",
                get(list_contacts).post(create_contact),
            )
            .route("/api/v1/user/contacts/{uid}", delete(delete_contact))
            .route("/api/v1/user/tasks", get(list_tasks).post(create_task))
            .route(
                "/api/v1/user/tasks/{uid}",
                axum::routing::put(complete_task).delete(delete_task),
            )
            .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
            .with_state(self)
    }

    fn dir(&self, owner: &str, kind: Kind) -> PathBuf {
        let dir = self
            .root
            .join(owner)
            .join(match kind {
                Kind::Calendar => "calendars",
                Kind::Contacts => "addressbooks",
            })
            .join("default");
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    /// The `tasks` calendar (VTODO), also visible over CalDAV.
    fn tasks_dir(&self, owner: &str) -> PathBuf {
        let dir = self.root.join(owner).join("calendars").join("tasks");
        let _ = std::fs::create_dir_all(&dir);
        dir
    }
}

fn reply(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

/// Unfolded `NAME;PARAMS:VALUE` lines of an iCalendar / vCard text.
pub(crate) fn lines(text: &str) -> Vec<(String, String, String)> {
    let mut unfolded: Vec<String> = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix([' ', '\t']) {
            if let Some(last) = unfolded.last_mut() {
                last.push_str(rest);
            }
        } else {
            unfolded.push(line.trim_end_matches('\r').to_owned());
        }
    }
    unfolded
        .into_iter()
        .filter_map(|line| {
            let (head, value) = line.split_once(':')?;
            let (name, params) = head.split_once(';').unwrap_or((head, ""));
            Some((
                name.to_ascii_uppercase(),
                params.to_owned(),
                unescape(value),
            ))
        })
        .collect()
}

fn unescape(value: &str) -> String {
    value
        .replace("\\n", "\n")
        .replace("\\N", "\n")
        .replace("\\,", ",")
        .replace("\\;", ";")
        .replace("\\\\", "\\")
}

pub(crate) fn escape(value: &str) -> String {
    value
        .chars()
        .filter(|c| *c == '\n' || !c.is_control())
        .take(MAX_FIELD)
        .collect::<String>()
        .replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace(',', "\\,")
        .replace(';', "\\;")
}

/// iCalendar date/date-time -> ISO 8601 (`2026-11-13`, `2026-11-13T10:00:00Z`).
fn iso(value: &str) -> String {
    let v = value.trim();
    if v.len() >= 8 && v[..8].chars().all(|c| c.is_ascii_digit()) {
        let date = format!("{}-{}-{}", &v[..4], &v[4..6], &v[6..8]);
        if v.len() >= 15 && v.as_bytes()[8] == b'T' {
            let time = format!("{}:{}:{}", &v[9..11], &v[11..13], &v[13..15]);
            let zone = if v.ends_with('Z') { "Z" } else { "" };
            return format!("{date}T{time}{zone}");
        }
        return date;
    }
    v.to_owned()
}

/// ISO 8601 from the client -> iCalendar (`20261113`, `20261113T100000Z`).
fn ics_time(value: &str, all_day: bool) -> Option<String> {
    let digits: String = value.chars().filter(|c| c.is_ascii_digit()).collect();
    if all_day {
        return (digits.len() >= 8).then(|| digits[..8].to_owned());
    }
    if digits.len() < 12 {
        return None;
    }
    let seconds = if digits.len() >= 14 {
        &digits[12..14]
    } else {
        "00"
    };
    Some(format!("{}T{}{}Z", &digits[..8], &digits[8..12], seconds))
}

fn safe_uid(uid: &str) -> bool {
    !uid.is_empty()
        && uid.len() <= 120
        && uid
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "@._-".contains(c))
}

pub(crate) fn new_uid() -> String {
    let mut raw = [0u8; 12];
    let _ = rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut raw);
    raw.iter().map(|b| format!("{b:02x}")).collect()
}

fn event_json(text: &str, owner: &str, file: &str) -> Option<Value> {
    let fields = lines(text);
    let get = |name: &str| fields.iter().find(|(n, _, _)| n == name);
    let start = get("DTSTART")?;
    let all_day = start.1.to_ascii_uppercase().contains("VALUE=DATE") || start.2.trim().len() == 8;
    Some(json!({
        "uid": file.trim_end_matches(".ics"),
        "summary": get("SUMMARY").map(|f| f.2.clone()).unwrap_or_default(),
        "location": get("LOCATION").map(|f| f.2.clone()).unwrap_or_default(),
        "description": get("DESCRIPTION").map(|f| f.2.clone()).unwrap_or_default(),
        "start": iso(&start.2),
        "end": get("DTEND").map(|f| iso(&f.2)).unwrap_or_default(),
        "all_day": all_day,
        "recurring": get("RRULE").is_some(),
        "owner": owner,
    }))
}

pub(crate) fn files(dir: &Path, extension: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = std::fs::read_dir(dir)
        .map(|read| {
            read.filter_map(|e| e.ok())
                .filter_map(|e| {
                    let name = e.file_name().into_string().ok()?;
                    if !name.ends_with(extension) || name.starts_with('.') {
                        return None;
                    }
                    Some((name, std::fs::read_to_string(e.path()).ok()?))
                })
                .take(20_000)
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

#[derive(Deserialize)]
struct RangeQuery {
    from: Option<String>,
    to: Option<String>,
}

async fn list_events(
    State(state): State<Arc<PimState>>,
    headers: HeaderMap,
    Query(range): Query<RangeQuery>,
) -> Response {
    let Some(user) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let from = range.from.unwrap_or_default();
    let to = range.to.unwrap_or_else(|| "9999".into());
    let state2 = state.clone();
    let events = tokio::task::spawn_blocking(move || {
        let mut calendars = vec![(user.clone(), state2.dir(&user, Kind::Calendar))];
        // Calendars other users shared with this user.
        if let Ok(owners) = std::fs::read_dir(&state2.root) {
            for owner in owners.filter_map(|e| e.ok()).take(10_000) {
                let Ok(name) = owner.file_name().into_string() else {
                    continue;
                };
                let dir = owner.path().join("calendars").join("default");
                if name != user
                    && shares_of(&dir)
                        .iter()
                        .any(|s| s.address.eq_ignore_ascii_case(&user))
                {
                    calendars.push((name, dir));
                }
            }
        }
        let mut events: Vec<Value> = Vec::new();
        for (owner, dir) in calendars {
            for (file, text) in files(&dir, ".ics") {
                if let Some(event) = event_json(&text, &owner, &file) {
                    let start = event["start"].as_str().unwrap_or_default().to_owned();
                    let end = event["end"].as_str().unwrap_or(&start).to_owned();
                    // Overlaps [from, to): compare ISO strings (date first).
                    let end = if end.is_empty() { start.clone() } else { end };
                    if end.as_str() >= from.as_str() && start.as_str() < to.as_str() {
                        events.push(event);
                    }
                }
            }
        }
        events.sort_by(|a, b| a["start"].as_str().cmp(&b["start"].as_str()));
        events
    })
    .await
    .unwrap_or_default();
    Json(json!({ "events": events })).into_response()
}

#[derive(Deserialize)]
struct NewEvent {
    summary: String,
    start: String,
    end: Option<String>,
    #[serde(default)]
    all_day: bool,
    #[serde(default)]
    location: String,
    #[serde(default)]
    description: String,
}

async fn create_event(
    State(state): State<Arc<PimState>>,
    headers: HeaderMap,
    Json(event): Json<NewEvent>,
) -> Response {
    let Some(user) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let (Some(start), end) = (
        ics_time(&event.start, event.all_day),
        event
            .end
            .as_deref()
            .and_then(|e| ics_time(e, event.all_day)),
    ) else {
        return reply(StatusCode::BAD_REQUEST, "check the start time");
    };
    if event.summary.trim().is_empty() {
        return reply(StatusCode::BAD_REQUEST, "give the event a title");
    }
    let uid = new_uid();
    let kind = if event.all_day { ";VALUE=DATE" } else { "" };
    let stamp = ics_time(&crate::queue_dsn::rfc5322_date(0), false).unwrap_or_default();
    let _ = stamp;
    let mut ics = format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Rmail//Web//EN\r\nBEGIN:VEVENT\r\nUID:{uid}\r\n\
SUMMARY:{}\r\nDTSTART{kind}:{start}\r\n",
        escape(event.summary.trim())
    );
    if let Some(end) = end {
        ics.push_str(&format!("DTEND{kind}:{end}\r\n"));
    }
    if !event.location.trim().is_empty() {
        ics.push_str(&format!("LOCATION:{}\r\n", escape(event.location.trim())));
    }
    if !event.description.trim().is_empty() {
        ics.push_str(&format!(
            "DESCRIPTION:{}\r\n",
            escape(event.description.trim())
        ));
    }
    ics.push_str("END:VEVENT\r\nEND:VCALENDAR\r\n");
    let path = state.dir(&user, Kind::Calendar).join(format!("{uid}.ics"));
    match std::fs::write(path, ics) {
        Ok(()) => (StatusCode::CREATED, Json(json!({ "uid": uid }))).into_response(),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "calendar unavailable"),
    }
}

async fn delete_event(
    State(state): State<Arc<PimState>>,
    headers: HeaderMap,
    UrlPath(uid): UrlPath<String>,
) -> Response {
    remove(&state, &headers, Kind::Calendar, &uid, "ics")
}

fn remove(
    state: &PimState,
    headers: &HeaderMap,
    kind: Kind,
    uid: &str,
    extension: &str,
) -> Response {
    let Some(user) = state.users.signed_in(headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    if !safe_uid(uid) {
        return reply(StatusCode::BAD_REQUEST, "invalid id");
    }
    match std::fs::remove_file(state.dir(&user, kind).join(format!("{uid}.{extension}"))) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => reply(StatusCode::NOT_FOUND, "not found"),
    }
}

fn task_json(text: &str, file: &str) -> Option<Value> {
    let fields = lines(text);
    if !fields.iter().any(|(n, _, v)| n == "BEGIN" && v == "VTODO") {
        return None;
    }
    let get = |name: &str| {
        fields
            .iter()
            .find(|(n, _, _)| n == name)
            .map(|(_, _, v)| v.clone())
    };
    let completed = get("STATUS").is_some_and(|s| s.eq_ignore_ascii_case("COMPLETED"));
    Some(json!({
        "uid": file.trim_end_matches(".ics"),
        "summary": get("SUMMARY").unwrap_or_default(),
        "notes": get("DESCRIPTION").unwrap_or_default(),
        "due": get("DUE").map(|d| iso(&d)),
        "completed": completed,
    }))
}

async fn list_tasks(State(state): State<Arc<PimState>>, headers: HeaderMap) -> Response {
    let Some(user) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let mut tasks: Vec<Value> = files(&state.tasks_dir(&user), ".ics")
        .iter()
        .filter_map(|(file, text)| task_json(text, file))
        .collect();
    // Open tasks first, then by due date (none last).
    tasks.sort_by_key(|t| {
        (
            t["completed"].as_bool().unwrap_or(false),
            t["due"]
                .as_str()
                .map_or_else(|| "~".to_owned(), str::to_owned),
        )
    });
    Json(json!({ "tasks": tasks })).into_response()
}

#[derive(Deserialize)]
struct NewTask {
    summary: String,
    #[serde(default)]
    due: Option<String>,
    #[serde(default)]
    notes: String,
}

fn task_ics(uid: &str, summary: &str, due: Option<&str>, notes: &str, completed: bool) -> String {
    let mut ics = format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Rmail//Web//EN\r\nBEGIN:VTODO\r\nUID:{uid}\r\nSUMMARY:{}\r\n",
        escape(summary)
    );
    if let Some(due) = due {
        ics.push_str(&format!("DUE;VALUE=DATE:{due}\r\n"));
    }
    if !notes.is_empty() {
        ics.push_str(&format!("DESCRIPTION:{}\r\n", escape(notes)));
    }
    ics.push_str(if completed {
        "STATUS:COMPLETED\r\nPERCENT-COMPLETE:100\r\n"
    } else {
        "STATUS:NEEDS-ACTION\r\n"
    });
    ics.push_str("END:VTODO\r\nEND:VCALENDAR\r\n");
    ics
}

async fn create_task(
    State(state): State<Arc<PimState>>,
    headers: HeaderMap,
    Json(task): Json<NewTask>,
) -> Response {
    let Some(user) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let summary = task.summary.trim();
    if summary.is_empty() || summary.len() > MAX_FIELD || task.notes.len() > MAX_FIELD {
        return reply(StatusCode::BAD_REQUEST, "give the task a title");
    }
    let due = match task.due.as_deref().map(str::trim).filter(|d| !d.is_empty()) {
        Some(due) => match ics_time(due, true) {
            Some(due) => Some(due),
            None => return reply(StatusCode::BAD_REQUEST, "check the due date"),
        },
        None => None,
    };
    let uid = new_uid();
    let ics = task_ics(&uid, summary, due.as_deref(), task.notes.trim(), false);
    match std::fs::write(state.tasks_dir(&user).join(format!("{uid}.ics")), ics) {
        Ok(()) => (StatusCode::CREATED, Json(json!({ "uid": uid }))).into_response(),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "tasks unavailable"),
    }
}

#[derive(Deserialize)]
struct TaskUpdate {
    completed: bool,
}

/// Mark a task done or open again (other fields are kept).
async fn complete_task(
    State(state): State<Arc<PimState>>,
    headers: HeaderMap,
    UrlPath(uid): UrlPath<String>,
    Json(update): Json<TaskUpdate>,
) -> Response {
    let Some(user) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    if !safe_uid(&uid) {
        return reply(StatusCode::BAD_REQUEST, "invalid id");
    }
    let path = state.tasks_dir(&user).join(format!("{uid}.ics"));
    let Ok(text) = std::fs::read_to_string(&path) else {
        return reply(StatusCode::NOT_FOUND, "not found");
    };
    // Drop the old status lines and insert the new ones before END:VTODO.
    let mut out = String::with_capacity(text.len() + 40);
    for line in text.split_inclusive('\n') {
        let upper = line.to_ascii_uppercase();
        if upper.starts_with("STATUS")
            || upper.starts_with("PERCENT-COMPLETE")
            || upper.starts_with("COMPLETED")
        {
            continue;
        }
        if upper.starts_with("END:VTODO") {
            out.push_str(if update.completed {
                "STATUS:COMPLETED\r\nPERCENT-COMPLETE:100\r\n"
            } else {
                "STATUS:NEEDS-ACTION\r\n"
            });
        }
        out.push_str(line);
    }
    match std::fs::write(&path, out) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "tasks unavailable"),
    }
}

async fn delete_task(
    State(state): State<Arc<PimState>>,
    headers: HeaderMap,
    UrlPath(uid): UrlPath<String>,
) -> Response {
    let Some(user) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    if !safe_uid(&uid) {
        return reply(StatusCode::BAD_REQUEST, "invalid id");
    }
    match std::fs::remove_file(state.tasks_dir(&user).join(format!("{uid}.ics"))) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => reply(StatusCode::NOT_FOUND, "not found"),
    }
}

fn shares_of(dir: &Path) -> Vec<Share> {
    std::fs::read(dir.join(".shares.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

async fn get_shares(State(state): State<Arc<PimState>>, headers: HeaderMap) -> Response {
    let Some(user) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    Json(json!({ "shares": shares_of(&state.dir(&user, Kind::Calendar)) })).into_response()
}

#[derive(Deserialize)]
struct SharesRequest {
    shares: Vec<Share>,
}

async fn put_shares(
    State(state): State<Arc<PimState>>,
    headers: HeaderMap,
    Json(request): Json<SharesRequest>,
) -> Response {
    let Some(user) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let valid = request.shares.len() <= 100
        && request.shares.iter().all(|s| {
            let a = s.address.trim();
            a.len() <= 320
                && a.contains('@')
                && !a.eq_ignore_ascii_case(&user)
                && a.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "@._+-".contains(c))
        });
    if !valid {
        return reply(StatusCode::BAD_REQUEST, "check the addresses");
    }
    let shares: Vec<Share> = request
        .shares
        .into_iter()
        .map(|s| Share {
            address: s.address.trim().to_ascii_lowercase(),
            write: s.write,
        })
        .collect();
    state.dir(&user, Kind::Calendar);
    match crate::dav_server::set_shares(&state.root, &user, Kind::Calendar, "default", &shares) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "calendar unavailable"),
    }
}

async fn list_contacts(State(state): State<Arc<PimState>>, headers: HeaderMap) -> Response {
    let Some(user) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let dir = state.dir(&user, Kind::Contacts);
    let contacts: Vec<Value> = tokio::task::spawn_blocking(move || {
        files(&dir, ".vcf")
            .into_iter()
            .map(|(file, text)| {
                let fields = lines(&text);
                let get = |name: &str| {
                    fields
                        .iter()
                        .find(|(n, _, _)| n == name)
                        .map(|f| f.2.clone())
                        .unwrap_or_default()
                };
                json!({
                    "uid": file.trim_end_matches(".vcf"),
                    "name": get("FN"),
                    "email": get("EMAIL"),
                    "phone": get("TEL"),
                    "org": get("ORG").replace(';', " ").trim().to_owned(),
                })
            })
            .collect()
    })
    .await
    .unwrap_or_default();
    Json(json!({ "contacts": contacts })).into_response()
}

#[derive(Deserialize)]
struct NewContact {
    name: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    phone: String,
    #[serde(default)]
    org: String,
}

async fn create_contact(
    State(state): State<Arc<PimState>>,
    headers: HeaderMap,
    Json(contact): Json<NewContact>,
) -> Response {
    let Some(user) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    if contact.name.trim().is_empty() {
        return reply(StatusCode::BAD_REQUEST, "enter a name");
    }
    let uid = new_uid();
    let mut vcf = format!(
        "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:{uid}\r\nFN:{}\r\nN:{};;;;\r\n",
        escape(contact.name.trim()),
        escape(contact.name.trim())
    );
    for (name, value) in [
        ("EMAIL;TYPE=INTERNET", &contact.email),
        ("TEL", &contact.phone),
        ("ORG", &contact.org),
    ] {
        if !value.trim().is_empty() {
            vcf.push_str(&format!("{name}:{}\r\n", escape(value.trim())));
        }
    }
    vcf.push_str("END:VCARD\r\n");
    match std::fs::write(
        state.dir(&user, Kind::Contacts).join(format!("{uid}.vcf")),
        vcf,
    ) {
        Ok(()) => (StatusCode::CREATED, Json(json!({ "uid": uid }))).into_response(),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "contacts unavailable"),
    }
}

async fn delete_contact(
    State(state): State<Arc<PimState>>,
    headers: HeaderMap,
    UrlPath(uid): UrlPath<String>,
) -> Response {
    remove(&state, &headers, Kind::Contacts, &uid, "vcf")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tasks_round_trip() {
        let ics = task_ics(
            "t1",
            "Buy milk, eggs",
            Some("20261113"),
            "two\nlines",
            false,
        );
        let task = task_json(&ics, "t1.ics").unwrap();
        assert_eq!(task["summary"], "Buy milk, eggs");
        assert_eq!(task["notes"], "two\nlines");
        assert_eq!(task["completed"], false);
        assert!(task["due"].as_str().unwrap().starts_with("2026-11-13"));
        let done = task_ics("t1", "x", None, "", true);
        assert_eq!(task_json(&done, "t1.ics").unwrap()["completed"], true);
        assert!(task_json("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nEND:VEVENT\r\n", "e.ics").is_none());
    }

    #[test]
    fn ics_round_trip_and_folding() {
        let text = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:x\r\nSUMMARY:Team\\, weekly\r\n\
DESCRIPTION:Line one\\nline\r\n  two\r\nDTSTART;TZID=Europe/Vienna:20261113T100000\r\n\
DTEND;TZID=Europe/Vienna:20261113T110000\r\nRRULE:FREQ=WEEKLY\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let event = event_json(text, "ann@x.test", "x.ics").unwrap();
        assert_eq!(event["summary"], "Team, weekly");
        assert_eq!(event["description"], "Line one\nline two");
        assert_eq!(event["start"], "2026-11-13T10:00:00");
        assert_eq!(event["all_day"], false);
        assert_eq!(event["recurring"], true);
        let day = "BEGIN:VEVENT\r\nDTSTART;VALUE=DATE:20261224\r\nEND:VEVENT\r\n";
        let event = event_json(day, "a", "d.ics").unwrap();
        assert_eq!(event["start"], "2026-12-24");
        assert_eq!(event["all_day"], true);
        assert_eq!(
            ics_time("2026-11-13T09:30:00Z", false).as_deref(),
            Some("20261113T093000Z")
        );
        assert_eq!(ics_time("2026-12-24", true).as_deref(), Some("20261224"));
        assert_eq!(ics_time("garbage", false), None);
        assert_eq!(escape("a,b;c\nd"), "a\\,b\\;c\\nd");
        assert!(!safe_uid("../x"));
    }
}
