//! Calendar and contacts for the web client, on the same files the CalDAV /
//! CardDAV server ([`crate::dav_server`]) serves, so phones and desktop
//! clients see the same events and contacts.
//!
//! ```text
//! GET    /api/v1/user/calendar/events?from=2026-11-01&to=2026-12-01
//! POST   /api/v1/user/calendar/events     {"summary","start","end","all_day","location","description","reminder","repeat","attendees":[..]}
//!        attendees make it a meeting the user organises: invitations (and
//!        later updates, cancels) go out as iMIP through submission
//! PUT    /api/v1/user/calendar/events/{uid}  {"reminder": minutes before start | null, "repeat"} (fields optional)
//!        repeat: {"freq": none|daily|weekly|monthly|yearly, "until": "2026-12-31", "count": 1..=1000}
//! DELETE /api/v1/user/calendar/events/{uid}
//! GET    /api/v1/user/calendar/shares     {"shares":[{"address","write"}]}
//! PUT    /api/v1/user/calendar/shares     share the default calendar
//! GET    /api/v1/user/calendar/freebusy?from=2026-11-02T08:00:00Z&to=...&attendees=a@x,b@y
//!        -> {"attendees":[{"address","known":true,"busy":[{"start","end","tentative"}]}]}
//!        (see crate::freebusy: at most 31 days and 20 attendees, rate-limited)
//! GET    /api/v1/user/calendar/resources  rooms and equipment of the user's domain
//! GET|PUT /api/v1/user/calendar/freebusy-sharing  {"other_domains": bool}
//! GET    /api/v1/user/contacts
//! POST   /api/v1/user/contacts            {"name","email","phone","org","groups":[..]}
//! PUT    /api/v1/user/contacts/{uid}      {"groups":[..]}
//! DELETE /api/v1/user/contacts/{uid}
//! POST   /api/v1/user/contacts/import     {"vcf":"BEGIN:VCARD..."}  -> {"imported","skipped"}
//! GET    /api/v1/user/contacts/export?group=Team                    one .vcf file
//! ```
//! Contact groups are vCard `CATEGORIES`, which CardDAV clients show too.
//! Reminders are a standard `VALARM` (`ACTION:DISPLAY`, `TRIGGER:-PT15M`), so
//! CalDAV and ActiveSync clients ring too; `reminder` is minutes before start.
//! Recurring events are expanded within the listed range for FREQ=DAILY /
//! WEEKLY / MONTHLY / YEARLY with INTERVAL, COUNT, UNTIL, WKST, BYDAY (daily
//! and weekly), EXDATE and `RECURRENCE-ID` overrides.
//! shortcut: other rule parts (BYSETPOS, BYMONTHDAY, monthly BYDAY, ...) and
//! RDATE list the event at its first occurrence only; extend [`expand`] if
//! users rely on those in web mail.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::{Path as UrlPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::admin_audit::reply;
use crate::dav_server::{Kind, Share};
use crate::user_quarantine::UserQuarantineState;

const MAX_FIELD: usize = 2000;
/// An uploaded .vcf file; photos make cards large.
const MAX_IMPORT_BYTES: usize = 4 * 1024 * 1024;
const MAX_CARD_BYTES: usize = 256 * 1024;
const MAX_IMPORT_CARDS: usize = 5000;

pub struct PimState {
    users: Arc<UserQuarantineState>,
    root: PathBuf,
    /// Mailboxes and resources for free/busy; none answers "unknown".
    pool: Option<sqlx::PgPool>,
    /// Sends iMIP for meetings the user organises or answers.
    submit: std::sync::OnceLock<(crate::submit::SubmitServices, tokio::runtime::Handle)>,
}

impl PimState {
    pub fn new(users: Arc<UserQuarantineState>, root: PathBuf) -> Self {
        Self {
            users,
            root,
            pool: None,
            submit: std::sync::OnceLock::new(),
        }
    }

    pub fn with_pool(mut self, pool: sqlx::PgPool) -> Self {
        self.pool = Some(pool);
        self
    }

    /// Send iMIP for meeting changes. Must be called inside the server runtime.
    pub fn enable_sending(&self, services: crate::submit::SubmitServices) {
        let _ = self
            .submit
            .set((services, tokio::runtime::Handle::current()));
    }

    /// iMIP for the signed-in user's change of the event at `path`, as
    /// CalDAV sends it ([`crate::dav_server::send_scheduling`]).
    fn schedule(&self, headers: &HeaderMap, path: &Path, old: Option<&str>, new: Option<&str>) {
        if let (Some(submit), Some((user, grant))) = (
            self.submit.get().cloned(),
            self.users.session_grant(headers),
        ) {
            crate::dav_server::send_scheduling(submit, &self.root, &user, grant, path, old, new);
        }
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route(
                "/api/v1/user/calendar/events",
                get(list_events).post(create_event),
            )
            .route(
                "/api/v1/user/calendar/events/{uid}",
                delete(delete_event).put(update_event),
            )
            .route(
                "/api/v1/user/calendar/shares",
                get(get_shares).put(put_shares),
            )
            .route("/api/v1/user/calendar/freebusy", get(free_busy))
            .route("/api/v1/user/calendar/resources", get(list_resources))
            .route(
                "/api/v1/user/calendar/freebusy-sharing",
                get(get_sharing).put(put_sharing),
            )
            .route(
                "/api/v1/user/contacts",
                get(list_contacts).post(create_contact),
            )
            .route(
                "/api/v1/user/contacts/{uid}",
                axum::routing::put(update_contact).delete(delete_contact),
            )
            .route(
                "/api/v1/user/contacts/import",
                axum::routing::post(import_contacts)
                    // JSON escaping can double the size of the file.
                    .layer(axum::extract::DefaultBodyLimit::max(MAX_IMPORT_BYTES * 2)),
            )
            .route("/api/v1/user/contacts/export", get(export_contacts))
            .route("/api/v1/user/tasks", get(list_tasks).post(create_task))
            .route(
                "/api/v1/user/tasks/{uid}",
                axum::routing::put(complete_task).delete(delete_task),
            )
            .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
            .route_layer(axum::middleware::from_fn_with_state(
                self.users.clone(),
                crate::user_quarantine::require_session,
            ))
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

/// Unfolded `NAME;PARAMS:VALUE` lines of an iCalendar / vCard text.
pub(crate) fn lines(text: &str) -> Vec<(String, String, String)> {
    raw_lines(text)
        .into_iter()
        .map(|(name, params, value)| (name, params, unescape(&value)))
        .collect()
}

/// Like [`lines`], values still escaped.
pub(crate) fn raw_lines(text: &str) -> Vec<(String, String, String)> {
    crate::itip::unfold(text)
        .iter()
        .filter(|line| line.contains(':'))
        .map(|line| {
            let (name, params, value) = crate::itip::split_line(line);
            (name, params.to_owned(), value.to_owned())
        })
        .collect()
}

pub(crate) fn unescape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n' | 'N') => out.push('\n'),
            Some(e @ ('\\' | ',' | ';')) => out.push(e),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

pub fn escape(value: &str) -> String {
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
    // The byte slices below need ASCII; stored text may hold anything.
    if !v.is_ascii() {
        return v.to_owned();
    }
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
    // Never fall back to a fixed UID: identical UIDs would overwrite each other.
    crate::util::random_hex(12).expect("system random number generator unavailable")
}

/// One `VEVENT`: its own properties (not those of nested `VALARM`s or of a
/// `VTIMEZONE`) and the `TRIGGER`s (params, value) of its `DISPLAY` alarms.
#[derive(Default)]
pub(crate) struct Vevent {
    pub(crate) props: Vec<(String, String, String)>,
    triggers: Vec<(String, String)>,
}

impl Vevent {
    pub(crate) fn from_props(props: Vec<(String, String, String)>) -> Self {
        Self {
            props,
            triggers: Vec::new(),
        }
    }

    pub(crate) fn get(&self, name: &str) -> Option<&(String, String, String)> {
        self.props.iter().find(|(n, _, _)| n == name)
    }
}

pub(crate) fn vevents(text: &str) -> Vec<Vevent> {
    let mut out = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    // The current alarm's TRIGGER and whether it is a DISPLAY alarm.
    let mut alarm: (Option<(String, String)>, bool) = (None, true);
    for (name, params, value) in lines(text) {
        match name.as_str() {
            "BEGIN" => {
                let component = value.trim().to_ascii_uppercase();
                if component == "VEVENT" && stack.last().is_none_or(|c| c == "VCALENDAR") {
                    out.push(Vevent::default());
                }
                stack.push(component);
            }
            "END" => {
                let at_alarm = stack.len() >= 2
                    && stack[stack.len() - 1] == "VALARM"
                    && stack[stack.len() - 2] == "VEVENT";
                let (trigger, display) = std::mem::replace(&mut alarm, (None, true));
                if let (true, true, Some(trigger), Some(event)) =
                    (at_alarm, display, trigger, out.last_mut())
                {
                    event.triggers.push(trigger);
                }
                stack.pop();
            }
            _ => {
                let Some(event) = out.last_mut() else {
                    continue;
                };
                let inner = stack.last().map(String::as_str);
                let outer = stack.len().checked_sub(2).map(|i| stack[i].as_str());
                match (inner, outer) {
                    (Some("VEVENT"), _) => event.props.push((name, params, value)),
                    (Some("VALARM"), Some("VEVENT")) if name == "TRIGGER" => {
                        alarm.0 = Some((params, value))
                    }
                    (Some("VALARM"), Some("VEVENT")) if name == "ACTION" => {
                        alarm.1 = value.trim().eq_ignore_ascii_case("DISPLAY")
                    }
                    _ => {}
                }
            }
        }
    }
    out
}

/// Minutes before start of an alarm trigger (`-PT15M`, `-P1D`, `PT0S`); none
/// for absolute triggers, triggers relative to the end or after the start.
fn trigger_minutes(params: &str, value: &str) -> Option<i64> {
    let params = params.to_ascii_uppercase();
    if params.contains("VALUE=DATE-TIME") || params.contains("RELATED=END") {
        return None;
    }
    // Bounded as before (100 000 weeks): the minutes stay exact as JSON numbers.
    const MAX_SECONDS: i64 = 100_000 * 604_800;
    let seconds = crate::freebusy::duration_secs(&value.to_ascii_uppercase())?;
    (-MAX_SECONDS..=0)
        .contains(&seconds)
        .then_some(-seconds / 60)
}

/// Longest reminder offered: four weeks before.
const MAX_REMINDER: i64 = 4 * 7 * 1440;

fn alarm_block(minutes: i64) -> String {
    let trigger = match minutes {
        0 => "PT0S".to_owned(),
        m if m % 1440 == 0 => format!("-P{}D", m / 1440),
        m if m % 60 == 0 => format!("-PT{}H", m / 60),
        m => format!("-PT{m}M"),
    };
    format!(
        "BEGIN:VALARM\r\nACTION:DISPLAY\r\nDESCRIPTION:Reminder\r\nTRIGGER:{trigger}\r\nEND:VALARM\r\n"
    )
}

/// The calendar text with every event's `DISPLAY` alarms (the reminders)
/// replaced by one reminder (or removed); other alarms (`EMAIL`, `AUDIO`) and
/// all other lines stay as they are. None without an event.
fn with_reminder(text: &str, minutes: Option<i64>) -> Option<String> {
    let mut out = String::with_capacity(text.len() + 120);
    let mut events = 0;
    // The lines of the alarm being read, and whether it is a reminder.
    let mut alarm: Option<(String, bool)> = None;
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        // Folded continuation lines (leading space or tab) are never markers.
        let marker = if line.starts_with([' ', '\t']) {
            String::new()
        } else {
            line.trim_end().to_ascii_uppercase()
        };
        if marker == "BEGIN:VALARM" {
            alarm = Some((String::new(), false));
        }
        if let Some((lines, display)) = &mut alarm {
            lines.push_str(line);
            lines.push_str("\r\n");
            *display |= marker == "ACTION:DISPLAY";
            if marker == "END:VALARM" {
                if !*display {
                    out.push_str(lines);
                }
                alarm = None;
            }
            continue;
        }
        if marker == "END:VEVENT" {
            events += 1;
            if let Some(minutes) = minutes {
                out.push_str(&alarm_block(minutes));
            }
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    // An unterminated alarm stays as it was.
    if let Some((lines, _)) = alarm {
        out.push_str(&lines);
    }
    (events > 0).then_some(out)
}

/// Repeat choices of the web form; the `RRULE` is built from these fields,
/// never from client text.
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Freq {
    None,
    Daily,
    Weekly,
    Monthly,
    Yearly,
}

#[derive(Deserialize)]
struct Repeat {
    freq: Freq,
    /// Last day of the series (`2026-12-31`).
    #[serde(default)]
    until: Option<String>,
    /// For a timed series: the UTC instant of the last day's occurrence in
    /// the user's zone (`2026-12-31T09:00:00.000Z`), the UNTIL of a zoned or
    /// UTC start (RFC 5545 3.3.10).
    #[serde(default)]
    until_utc: Option<String>,
    /// Number of occurrences, 1..=1000.
    #[serde(default)]
    count: Option<u32>,
}

const MAX_COUNT: u32 = 1000;

/// A client's wall-clock time `2026-11-13T10:00[:00]` -> `20261113T100000`.
fn wall_time(value: &str) -> Option<String> {
    let v = value.trim();
    let shape = matches!(v.len(), 16 | 19)
        && v.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b'-',
            10 => b == b'T',
            13 | 16 => b == b':',
            _ => b.is_ascii_digit(),
        });
    if !shape {
        return None;
    }
    let d: String = v.chars().filter(char::is_ascii_digit).collect();
    let t = format!("{}T{}{}", &d[..8], &d[8..12], d.get(12..14).unwrap_or("00"));
    parse_ics(&t).is_some().then_some(t)
}

/// A UTC instant `2026-12-31T09:00:00[.000]Z` -> `20261231T090000Z`.
fn utc_instant(value: &str) -> Option<String> {
    let v = value.trim().strip_suffix('Z')?;
    let v = match v.split_once('.') {
        Some((v, ms)) if (1..=3).contains(&ms.len()) && ms.bytes().all(|b| b.is_ascii_digit()) => v,
        Some(_) => return None,
        None => v,
    };
    if v.len() != 19 {
        return None;
    }
    wall_time(v).map(|t| t + "Z")
}

/// An IANA zone name from the browser (`Europe/Vienna`), used as TZID.
fn zone_ok(zone: &str) -> bool {
    (1..=64).contains(&zone.len())
        // Only IANA names for settings; zone() also reads foreign TZIDs.
        && !zone.starts_with('/')
        && zone
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_+/-".contains(c))
        && crate::ical_tz::zone(zone).is_some()
}

/// `text` with a VTIMEZONE for the TZID in `params` (`;TZID=<zone>`) of the
/// local time `start`, unless the calendar already has one.
fn with_vtimezone(text: String, params: &str, start: &str) -> String {
    let Some(zone) = params.strip_prefix(";TZID=") else {
        return text;
    };
    let lf_only = !text.contains("\r\n");
    let block = crate::ical_tz::instant(start, Some(zone))
        .and_then(|at| crate::ical_tz::vtimezone(zone, at))
        .map(|b| if lf_only { b.replace("\r\n", "\n") } else { b });
    let component = |name: &str| match text.starts_with(name) {
        true => Some(0),
        false => text.find(&format!("\n{name}")).map(|at| at + 1),
    };
    let event = component("BEGIN:VEVENT").or_else(|| component("BEGIN:VTODO"));
    let upper = text.to_ascii_uppercase();
    let line = format!("\nTZID:{}", zone.to_ascii_uppercase());
    let known = [format!("{line}\r"), format!("{line}\n")]
        .iter()
        .any(|l| upper.contains(l.as_str()));
    match (block, event) {
        (Some(block), Some(at)) if !known => {
            format!("{}{block}{}", &text[..at], &text[at..])
        }
        _ => text,
    }
}

/// `text` with a VTIMEZONE for every known TZID its properties use that has
/// none yet, for events stored before webmail wrote them; the rest unchanged.
pub(crate) fn add_missing_vtimezones(text: &str) -> String {
    let mut zones: Vec<(String, String)> = Vec::new();
    for line in text.split('\n').map(|l| l.trim_end_matches('\r')) {
        let Some((head, value)) = line.split_once(':') else {
            continue;
        };
        let Some(at) = head.to_ascii_uppercase().find(";TZID=") else {
            continue;
        };
        let zone = head[at + 6..]
            .split(';')
            .next()
            .unwrap_or("")
            .trim_matches('"');
        let start = value.split(',').next().unwrap_or("");
        let parses = crate::ical_tz::instant(start, Some(zone)).is_some();
        if parses && zone_ok(zone) && !zones.iter().any(|(z, _)| z == zone) {
            zones.push((zone.to_owned(), start.to_owned()));
        }
    }
    zones
        .into_iter()
        .fold(text.to_owned(), |text, (zone, start)| {
            with_vtimezone(text, &format!(";TZID={zone}"), &start)
        })
}

/// The `RRULE` value for `repeat` of an event starting `start` (DTSTART value
/// and params), none for no repeat. UNTIL takes DTSTART's value type (RFC
/// 5545 3.3.10): a date, a floating local time, or UTC for a zoned or UTC
/// start.
fn build_rrule(repeat: &Repeat, params: &str, start: &str) -> Result<Option<String>, &'static str> {
    let freq = match repeat.freq {
        Freq::None => return Ok(None),
        Freq::Daily => "DAILY",
        Freq::Weekly => "WEEKLY",
        Freq::Monthly => "MONTHLY",
        Freq::Yearly => "YEARLY",
    };
    let until = repeat.until.as_deref().map(str::trim);
    match (until, repeat.count) {
        (None, None) => Ok(Some(format!("FREQ={freq}"))),
        (Some(_), Some(_)) => Err("choose an end date or a number of times"),
        (None, Some(count)) if (1..=MAX_COUNT).contains(&count) => {
            Ok(Some(format!("FREQ={freq};COUNT={count}")))
        }
        (None, Some(_)) => Err("repeat 1 to 1000 times"),
        (Some(until), None) => {
            let shape = until.len() == 10
                && until.bytes().enumerate().all(|(i, b)| match i {
                    4 | 7 => b == b'-',
                    _ => b.is_ascii_digit(),
                });
            let day = until.replace('-', "");
            if !shape || parse_ics(&day).is_none() {
                return Err("check the end date");
            }
            let start = start.trim();
            let before = "the end date is before the start";
            let day_before = start.get(..8).is_none_or(|first| day.as_str() < first);
            let utc = start.ends_with('Z');
            if start.len() == 8 || (!utc && !params.to_ascii_uppercase().contains("TZID=")) {
                // A date or a floating start: UNTIL is a date or floating too.
                let time = if start.len() == 8 { "" } else { "T235959" };
                return if day_before {
                    Err(before)
                } else {
                    Ok(Some(format!("FREQ={freq};UNTIL={day}{time}")))
                };
            }
            let Some(instant) = repeat.until_utc.as_deref().and_then(utc_instant) else {
                return Err("check the end date");
            };
            // A zoned start compares wall-clock dates, a UTC one instants.
            if (utc && instant.as_str() < start) || (!utc && day_before) {
                return Err(before);
            }
            Ok(Some(format!("FREQ={freq};UNTIL={instant}")))
        }
    }
}

/// `FREQ` of an RRULE value, upper case.
fn rule_freq(rule: &str) -> Option<String> {
    rule.split(';').find_map(|part| {
        let (key, value) = part.split_once('=')?;
        key.trim()
            .eq_ignore_ascii_case("FREQ")
            .then(|| value.trim().to_ascii_uppercase())
    })
}

/// The web form's view of an RRULE: `{"freq","until","count"}` (until as an
/// ISO date or date-time), or freq `custom` for rules the form cannot show
/// (kept unless the user changes it).
fn repeat_json(rule: Option<&str>) -> Value {
    let Some(rule) = rule else {
        return Value::Null;
    };
    let custom = json!({ "freq": "custom" });
    let (mut freq, mut until, mut count) = (None, Value::Null, Value::Null);
    for part in rule.trim().split(';') {
        let Some((key, value)) = part.split_once('=') else {
            return custom;
        };
        let value = value.trim();
        match key.trim().to_ascii_uppercase().as_str() {
            "FREQ" if freq.is_none() => {
                let Some(name) = ["DAILY", "WEEKLY", "MONTHLY", "YEARLY"]
                    .iter()
                    .find(|f| f.eq_ignore_ascii_case(value))
                else {
                    return custom;
                };
                freq = Some(name.to_ascii_lowercase());
            }
            "INTERVAL" if value == "1" => {}
            "UNTIL" if until.is_null() && parse_ics(value).is_some() => {
                until = json!(iso(value));
            }
            "COUNT" if count.is_null() => match value.parse::<u32>() {
                Ok(n) if (1..=MAX_COUNT).contains(&n) => count = json!(n),
                _ => return custom,
            },
            _ => return custom,
        }
    }
    match freq {
        Some(freq) if until.is_null() || count.is_null() => {
            json!({ "freq": freq, "until": until, "count": count })
        }
        _ => custom,
    }
}

/// An event [`with_rrule`] is reading: kept lines, where its first nested
/// component starts, moved lines, and whether it is an override.
type OpenEvent = (String, Option<usize>, Vec<(Slot, String)>, bool);

/// Own properties of an event that [`with_rrule`] moves or replaces.
#[derive(Clone, Copy, PartialEq)]
enum Slot {
    Keep,
    Times,
    Rule,
    Exceptions,
}

/// The calendar text with the series event's `RRULE` replaced by `rule` (or
/// removed), placed before its alarms. `drop_exceptions` also removes the
/// overrides (`RECURRENCE-ID`) and the series' EXDATE / RDATE, which no
/// longer match a new or removed rule; `times` (DTSTART / DTEND lines)
/// replaces the series' start and end. Time zones and all other lines stay.
/// None without a series event.
fn with_rrule(
    text: &str,
    rule: Option<&str>,
    drop_exceptions: bool,
    times: Option<&str>,
) -> Option<String> {
    let mut out = String::with_capacity(text.len() + 60);
    let mut event: Option<OpenEvent> = None;
    let (mut depth, mut slot, mut masters) = (0usize, Slot::Keep, 0);
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        // Folded continuation lines (leading space or tab) belong to the
        // property before them.
        let folded = line.starts_with([' ', '\t']);
        let upper = if folded {
            String::new()
        } else {
            line.trim_end().to_ascii_uppercase()
        };
        if event.is_none() && upper == "BEGIN:VEVENT" {
            event = Some((String::new(), None, Vec::new(), false));
            depth = 0;
        }
        let Some((lines, nested, moved, recurrence)) = event.as_mut() else {
            out.push_str(line);
            out.push_str("\r\n");
            continue;
        };
        if upper.starts_with("BEGIN:") {
            depth += 1;
            if depth == 2 && nested.is_none() {
                *nested = Some(lines.len());
            }
        }
        let property = |name: &str| {
            upper
                .strip_prefix(name)
                .is_some_and(|r| r.starts_with([':', ';']))
        };
        if !folded {
            slot = match depth {
                1 if property("RRULE") => Slot::Rule,
                1 if property("EXDATE") || property("RDATE") => Slot::Exceptions,
                1 if property("DTSTART") || property("DTEND") => Slot::Times,
                _ => Slot::Keep,
            };
            *recurrence |= depth == 1 && property("RECURRENCE-ID");
        }
        if upper == "END:VEVENT" && depth == 1 {
            let original = |wanted: Option<Slot>| -> String {
                moved
                    .iter()
                    .filter(|(s, _)| wanted.is_none_or(|w| w == *s))
                    .map(|(_, l)| l.as_str())
                    .collect()
            };
            let insert = if *recurrence {
                if drop_exceptions {
                    event = None;
                    continue;
                }
                original(None)
            } else {
                masters += 1;
                let mut insert = times.map_or_else(|| original(Some(Slot::Times)), str::to_owned);
                if let Some(rule) = rule {
                    insert.push_str(&format!("RRULE:{rule}\r\n"));
                }
                if !drop_exceptions {
                    insert.push_str(&original(Some(Slot::Exceptions)));
                }
                insert
            };
            lines.insert_str(nested.unwrap_or(lines.len()), &insert);
            out.push_str(lines);
            out.push_str(line);
            out.push_str("\r\n");
            event = None;
            continue;
        }
        if upper.starts_with("END:") {
            depth = depth.saturating_sub(1);
        }
        let text = format!("{line}\r\n");
        match (slot, moved.last_mut()) {
            (Slot::Keep, _) => lines.push_str(&text),
            (s, Some((last, l))) if folded && *last == s => l.push_str(&text),
            (s, _) => moved.push((s, text)),
        }
    }
    // An unterminated event stays (its moved lines at the end).
    if let Some((lines, _, moved, _)) = event {
        out.push_str(&lines);
        moved.iter().for_each(|(_, l)| out.push_str(l));
    }
    (masters > 0).then_some(out)
}

/// The series (master) event of a calendar file.
#[cfg(test)]
fn event_json(text: &str, owner: &str, file: &str) -> Option<Value> {
    let events = vevents(text);
    let master = events.iter().find(|e| e.get("RECURRENCE-ID").is_none())?;
    event_value(master, owner, file)
}

fn event_value(event: &Vevent, owner: &str, file: &str) -> Option<Value> {
    let get = |name: &str| event.get(name);
    let start = get("DTSTART")?;
    let all_day = start.1.to_ascii_uppercase().contains("VALUE=DATE") || start.2.trim().len() == 8;
    let reminder = event
        .triggers
        .iter()
        .find_map(|(params, value)| trigger_minutes(params, value));
    Some(json!({
        "uid": file.trim_end_matches(".ics"),
        // The iCalendar UID (the file name may differ): matches an invitation.
        "ical_uid": get("UID").map(|f| f.2.clone()).unwrap_or_default(),
        "summary": get("SUMMARY").map(|f| f.2.clone()).unwrap_or_default(),
        "location": get("LOCATION").map(|f| f.2.clone()).unwrap_or_default(),
        "description": get("DESCRIPTION").map(|f| f.2.clone()).unwrap_or_default(),
        "start": iso(&start.2),
        "end": get("DTEND").map(|f| iso(&f.2)).unwrap_or_default(),
        "all_day": all_day,
        "recurring": get("RRULE").is_some() || get("RECURRENCE-ID").is_some(),
        "repeat": repeat_json(get("RRULE").map(|f| f.2.as_str())),
        // A meeting: changes go through the organiser (iTIP).
        "scheduled": get("ORGANIZER").is_some() || get("ATTENDEE").is_some(),
        "reminder": reminder,
        "owner": owner,
    }))
}

/// Most occurrences one recurring event lists, periods (days, weeks, months,
/// years) the expansion steps through past the range end, and at most in all.
pub(crate) const MAX_OCCURRENCES: usize = 500;
const MAX_PERIODS: i64 = 5000;
const MAX_STEPS: i64 = 100_000;

/// A date, with a wall-clock time unless it is an all-day value.
pub(crate) type Moment = (time::Date, Option<time::Time>);

/// `20261113`, `20261113T100000` or `20261113T100000Z` (UTC flag second).
pub(crate) fn parse_ics(value: &str) -> Option<(Moment, bool)> {
    let v = value.trim();
    if v.contains(['\r', '\n']) {
        return None;
    }
    let num = |range: std::ops::Range<usize>| v.get(range)?.parse::<u8>().ok();
    let year: i32 = v.get(..4)?.parse().ok()?;
    let month = time::Month::try_from(num(4..6)?).ok()?;
    let date = time::Date::from_calendar_date(year, month, num(6..8)?).ok()?;
    if v.len() == 8 {
        return Some(((date, None), false));
    }
    if v.as_bytes().get(8) != Some(&b'T') {
        return None;
    }
    if !(v.len() == 15 || (v.len() == 16 && v.ends_with('Z'))) {
        return None;
    }
    let clock = time::Time::from_hms(num(9..11)?, num(11..13)?, num(13..15)?).ok()?;
    Some(((date, Some(clock)), v.ends_with('Z')))
}

pub(crate) fn format_ics((date, clock): Moment, utc: bool) -> String {
    let day = format!(
        "{:04}{:02}{:02}",
        date.year(),
        u8::from(date.month()),
        date.day()
    );
    match clock {
        None => day,
        Some(t) => format!(
            "{day}T{:02}{:02}{:02}{}",
            t.hour(),
            t.minute(),
            t.second(),
            if utc { "Z" } else { "" }
        ),
    }
}

pub(crate) fn at_time((date, clock): Moment) -> time::PrimitiveDateTime {
    time::PrimitiveDateTime::new(date, clock.unwrap_or(time::Time::MIDNIGHT))
}

pub(crate) fn shift(moment: Moment, by: time::Duration) -> Option<Moment> {
    let moved = at_time(moment).checked_add(by)?;
    Some((moved.date(), moment.1.map(|_| moved.time())))
}

fn add_months(date: time::Date, months: i64) -> Option<time::Date> {
    let total = i64::from(date.year()) * 12 + i64::from(u8::from(date.month())) - 1 + months;
    let month = time::Month::try_from(u8::try_from(total.rem_euclid(12) + 1).ok()?).ok()?;
    let year = i32::try_from(total.div_euclid(12)).ok()?;
    // Months without that day (the 31st, February 29th) have no occurrence.
    time::Date::from_calendar_date(year, month, date.day()).ok()
}

/// Start times of a recurring event's occurrences from the day before
/// `first_day` (listing range start) up to the day `last_day` (range end),
/// skipping `excluded`; `utc` is whether DTSTART is in UTC. None when the
/// rule uses parts this expansion does not support.
pub(crate) fn expand(
    rule: &str,
    start: Moment,
    utc: bool,
    excluded: &[Moment],
    first_day: Option<time::Date>,
    last_day: Option<time::Date>,
) -> Option<Vec<Moment>> {
    use time::Duration;
    let (mut freq, mut interval, mut count, mut until) = (String::new(), 1i64, None, None);
    let (mut days, mut week_start): (Vec<i64>, i64) = (Vec::new(), 0);
    let weekday = |day: &str| {
        ["MO", "TU", "WE", "TH", "FR", "SA", "SU"]
            .iter()
            .position(|d| d.eq_ignore_ascii_case(day.trim()))
            .map(|i| i as i64)
    };
    for part in rule.trim().split(';').filter(|p| !p.trim().is_empty()) {
        let (key, value) = part.split_once('=')?;
        let value = value.trim();
        match key.trim().to_ascii_uppercase().as_str() {
            "FREQ" => freq = value.to_ascii_uppercase(),
            "INTERVAL" => interval = value.parse().ok().filter(|i| (1..=1000).contains(i))?,
            "COUNT" => count = Some(value.parse::<u32>().ok()?),
            "UNTIL" => until = Some(parse_ics(value)?),
            "BYDAY" => {
                for day in value.split(',') {
                    days.push(weekday(day)?);
                }
            }
            "WKST" => week_start = weekday(value)?,
            _ => return None,
        }
    }
    // Days of the week as offsets from the week start, in date order.
    let mut offsets: Vec<i64> = days
        .iter()
        .map(|d| (d - week_start).rem_euclid(7))
        .collect();
    offsets.sort_unstable();
    offsets.dedup();
    let period_days = match freq.as_str() {
        "WEEKLY" => 7,
        "DAILY" => 1,
        _ if !days.is_empty() => return None,
        "MONTHLY" => 31,
        "YEARLY" => 366,
        _ => return None,
    };
    let (first, clock) = start;
    let week0 = first.checked_sub(Duration::days(
        (i64::from(first.weekday().number_days_from_monday()) - week_start).rem_euclid(7),
    ))?;
    let candidates = |k: i64| -> Vec<time::Date> {
        let step = k * interval;
        match freq.as_str() {
            "DAILY" => first
                .checked_add(Duration::days(step))
                .filter(|d| {
                    days.is_empty()
                        || days.contains(&i64::from(d.weekday().number_days_from_monday()))
                })
                .into_iter()
                .collect(),
            "WEEKLY" if days.is_empty() => first
                .checked_add(Duration::weeks(step))
                .into_iter()
                .collect(),
            "WEEKLY" => offsets
                .iter()
                .filter_map(|d| week0.checked_add(Duration::days(step * 7 + d)))
                .filter(|d| *d >= first)
                .collect(),
            "MONTHLY" => add_months(first, step).into_iter().collect(),
            _ => add_months(first, step * 12).into_iter().collect(),
        }
    };
    let periods_to = |day: time::Date| (day - first).whole_days() / (period_days * interval);
    // Skip whole periods before the range (a conservative lower bound, so
    // occurrences overlapping its start are still listed). With COUNT only
    // where each period has exactly one occurrence, so they can be counted.
    let one_per_period = days.is_empty() && matches!(freq.as_str(), "DAILY" | "WEEKLY");
    let skip = match first_day {
        Some(day) if count.is_none() || one_per_period => (periods_to(day) - 2).max(0),
        _ => 0,
    };
    let mut seen = if count.is_some() {
        u32::try_from(skip).unwrap_or(u32::MAX)
    } else {
        0
    };
    // Steps through the whole range (a COUNT series from long before it is
    // counted from its start), bounded for absurd rules.
    let limit = last_day
        .map_or(0, periods_to)
        .max(skip)
        .saturating_add(MAX_PERIODS)
        .min(skip.saturating_add(MAX_STEPS));
    let from = first_day.and_then(|d| d.previous_day());
    let mut out = Vec::new();
    for k in skip..limit {
        let mut dates = candidates(k);
        // DTSTART is always the first instance, even off the BYDAY pattern.
        if k == 0 && dates.first() != Some(&first) {
            dates.insert(0, first);
        }
        for date in dates {
            let moment = (date, clock);
            // shortcut: the zone's UTC offset is unknown here. A UTC UNTIL
            // at the last occurrence's start (as web mail and most clients
            // write it: same seconds, minutes a whole quarter hour apart)
            // allows wall-clock times up to 13 hours past it, exact for zones
            // UTC-10..UTC+13; other UTC UNTILs with a zoned (or floating)
            // DTSTART compare dates only. EXDATE in another zone compares as
            // wall-clock values.
            let past_until =
                until.is_some_and(|(end, end_utc): (Moment, bool)| match (end.1, clock) {
                    (Some(_), Some(_)) if end_utc == utc => moment > end,
                    (Some(e), Some(c))
                        if e.second() == c.second()
                            && (i16::from(e.minute()) - i16::from(c.minute())) % 15 == 0 =>
                    {
                        at_time(end)
                            .checked_add(Duration::hours(13))
                            .is_some_and(|limit| at_time(moment) > limit)
                    }
                    _ => date > end.0,
                });
            if past_until
                || count.is_some_and(|c| seen >= c)
                || last_day.is_some_and(|day| date > day)
                || out.len() >= MAX_OCCURRENCES
            {
                return Some(out);
            }
            seen += 1;
            let skipped = excluded
                .iter()
                .any(|(day, at)| *day == date && (at.is_none() || *at == clock));
            if !skipped && from.is_none_or(|from| date >= from) {
                out.push(moment);
            }
        }
    }
    Some(out)
}

/// The events of one calendar file for the range `from`..`to` (ISO dates):
/// a recurring event once per occurrence, overrides (`RECURRENCE-ID`) in
/// place of their occurrence.
fn file_events(text: &str, owner: &str, file: &str, from: &str, to: &str) -> Vec<Value> {
    let day = |v: &str| parse_ics(&v.get(..10)?.replace('-', "")).map(|((d, _), _)| d);
    let events = vevents(text);
    let overrides: Vec<(Option<String>, String, String)> = events
        .iter()
        .filter_map(|e| {
            let uid = e.get("UID").map(|(_, _, v)| v.trim().to_owned());
            let (_, params, value) = e.get("RECURRENCE-ID")?;
            Some((uid, params.clone(), value.clone()))
        })
        .collect();
    // Overrides show the series' repeat, which editing changes.
    let series_repeat = events
        .iter()
        .find(|e| e.get("RECURRENCE-ID").is_none())
        .map(|e| repeat_json(e.get("RRULE").map(|f| f.2.as_str())));
    let mut out = Vec::new();
    for event in &events {
        if event.get("RECURRENCE-ID").is_some()
            && event
                .get("STATUS")
                .is_some_and(|(_, _, v)| v.trim().eq_ignore_ascii_case("CANCELLED"))
        {
            continue;
        }
        let Some(mut value) = event_value(event, owner, file) else {
            continue;
        };
        if let Some(repeat) = &series_repeat {
            value["repeat"] = repeat.clone();
        }
        let rule = event
            .get("RRULE")
            .filter(|_| event.get("RECURRENCE-ID").is_none());
        let start = event
            .get("DTSTART")
            .and_then(|(_, params, v)| Some((params, parse_ics(v)?)));
        let (Some(rule), Some((start_params, (start, utc)))) = (rule, start) else {
            out.push(value);
            continue;
        };
        let master_zone = if utc || start.1.is_none() {
            None
        } else {
            crate::freebusy::tzid_param(start_params)
                .and_then(|id| crate::ical_tz::file_zone(text, id))
        };
        let event_uid = event.get("UID").map(|(_, _, v)| v.trim());
        let mut excluded: Vec<Moment> = overrides
            .iter()
            .filter(|(uid, _, _)| uid.as_deref() == event_uid)
            .filter_map(|(_, p, v)| {
                crate::freebusy::normalize_master_moment(text, p, v, utc, master_zone.as_ref())
                    .or_else(|| parse_ics(v).map(|(m, _)| m))
            })
            .collect();
        for (_, p, list) in event.props.iter().filter(|(n, _, _)| n == "EXDATE") {
            excluded.extend(list.split(',').filter_map(|v| {
                crate::freebusy::normalize_master_moment(text, p, v, utc, master_zone.as_ref())
                    .or_else(|| parse_ics(v).map(|(m, _)| m))
            }));
        }
        let Some(starts) = expand(&rule.2, start, utc, &excluded, day(from), day(to)) else {
            out.push(value);
            continue;
        };
        let length = crate::freebusy::event_length(text, event);
        for at in starts {
            let mut occurrence = value.clone();
            occurrence["start"] = json!(iso(&format_ics(at, utc)));
            occurrence["end"] = match length.and_then(|l| l.end_value(text, event, at, utc)) {
                Some(end) => json!(iso(&end)),
                None => json!(""),
            };
            out.push(occurrence);
        }
    }
    out
}

/// A DAV collection's items as text, or `None` when it is over the read
/// limits (see [`crate::dav_server::read_collection`]): callers fail the
/// request rather than show a partial list.
pub(crate) fn files(dir: &Path, extension: &str) -> Option<Vec<(String, String)>> {
    Some(
        crate::dav_server::read_collection(dir, extension)?
            .into_iter()
            .map(|(name, bytes)| (name, String::from_utf8_lossy(&bytes).into_owned()))
            .collect(),
    )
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
        let mut too_large = Vec::new();
        for (owner, dir) in calendars {
            // One calendar over the read limits must not hide all the others.
            let Some(list) = files(&dir, ".ics") else {
                too_large.push(owner);
                continue;
            };
            for (file, text) in list {
                for event in file_events(&text, &owner, &file, &from, &to) {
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
        (events, too_large)
    })
    .await;
    match events {
        Ok((events, too_large)) if too_large.is_empty() => {
            Json(json!({ "events": events })).into_response()
        }
        Ok((events, too_large)) => Json(json!({
            "events": events,
            "too_large": too_large,
            "note": "some calendars are too large to show",
        }))
        .into_response(),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "calendar unavailable"),
    }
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
    /// Minutes before start; none for no reminder.
    reminder: Option<i64>,
    #[serde(default)]
    repeat: Option<Repeat>,
    /// The browser's IANA zone: start and end are then wall-clock times.
    #[serde(default)]
    zone: Option<String>,
    /// People and resources to invite (at most [`MAX_INVITEES`]).
    #[serde(default)]
    attendees: Vec<String>,
}

const MAX_INVITEES: usize = 20;

/// A plain address as the share list accepts it (no header or iCalendar
/// syntax can ride along), lower case.
fn plain_address(address: &str) -> Option<String> {
    let a = address.trim();
    let (local, domain) = a.split_once('@')?;
    (a.len() <= 254
        && !local.is_empty()
        && domain.contains('.')
        && !domain.contains('@')
        && a.chars()
            .all(|c| c.is_ascii_alphanumeric() || "@._+-".contains(c)))
    .then(|| a.to_ascii_lowercase())
}

/// Wall-clock start / end in the browser's zone -> `;TZID=` params and
/// values, so a series keeps its local time across daylight saving changes.
/// The calendar gets the zone's VTIMEZONE ([`with_vtimezone`]).
fn zoned(zone: &str, start: &str, end: Option<&str>) -> Option<(String, String, Option<String>)> {
    let end = match end {
        Some(end) => Some(wall_time(end)?),
        None => None,
    };
    zone_ok(zone).then_some(())?;
    Some((format!(";TZID={zone}"), wall_time(start)?, end))
}

async fn create_event(
    State(state): State<Arc<PimState>>,
    headers: HeaderMap,
    Json(event): Json<NewEvent>,
) -> Response {
    let Some(user) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let times = match event.zone.as_deref().filter(|_| !event.all_day) {
        Some(zone) => zoned(zone, &event.start, event.end.as_deref()),
        None => ics_time(&event.start, event.all_day).map(|start| {
            let kind = if event.all_day { ";VALUE=DATE" } else { "" };
            let end = event
                .end
                .as_deref()
                .and_then(|e| ics_time(e, event.all_day));
            (kind.to_owned(), start, end)
        }),
    };
    let Some((kind, start, end)) = times else {
        return reply(StatusCode::BAD_REQUEST, "check the start time");
    };
    if event.summary.trim().is_empty() {
        return reply(StatusCode::BAD_REQUEST, "give the event a title");
    }
    if event
        .reminder
        .is_some_and(|m| !(0..=MAX_REMINDER).contains(&m))
    {
        return reply(StatusCode::BAD_REQUEST, "check the reminder");
    }
    let rule = match event.repeat.as_ref().map(|r| build_rrule(r, &kind, &start)) {
        Some(Err(message)) => return reply(StatusCode::BAD_REQUEST, message),
        Some(Ok(rule)) => rule,
        None => None,
    };
    let mut invitees: Vec<String> = Vec::new();
    for address in &event.attendees {
        match plain_address(address) {
            Some(a) if a != user && !invitees.contains(&a) => invitees.push(a),
            Some(_) => {}
            None => return reply(StatusCode::BAD_REQUEST, "check the attendees"),
        }
    }
    if invitees.len() > MAX_INVITEES {
        return reply(
            StatusCode::BAD_REQUEST,
            "invite at most 20 people and resources",
        );
    }
    if !invitees.is_empty()
        && (state.submit.get().is_none() || state.users.session_grant(&headers).is_none())
    {
        return reply(
            StatusCode::SERVICE_UNAVAILABLE,
            "sending invitations is not available",
        );
    }
    // Only the user's own domain: the event must not reveal other domains' resources.
    let colleagues: Vec<String> = invitees
        .iter()
        .filter(|a| crate::freebusy::same_domain(a, &user))
        .cloned()
        .collect();
    let kinds = resource_kinds(state.pool.as_ref(), &colleagues).await;
    let uid = new_uid();
    let mut ics = format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Rmail//Web//EN\r\nBEGIN:VEVENT\r\nUID:{uid}\r\n\
DTSTAMP:{}\r\nSUMMARY:{}\r\nDTSTART{kind}:{start}\r\n",
        crate::itip::stamp_now(),
        escape(event.summary.trim())
    );
    if let Some(end) = end {
        ics.push_str(&format!("DTEND{kind}:{end}\r\n"));
    }
    if let Some(rule) = rule {
        ics.push_str(&format!("RRULE:{rule}\r\n"));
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
    if !invitees.is_empty() {
        ics.push_str(&format!("ORGANIZER:mailto:{user}\r\n"));
    }
    for address in &invitees {
        let cutype = match kinds.iter().find(|(a, _)| a == address) {
            Some((_, kind)) if kind == "room" => ";CUTYPE=ROOM",
            Some(_) => ";CUTYPE=RESOURCE",
            None => "",
        };
        ics.push_str(&format!(
            "ATTENDEE{cutype};ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:{address}\r\n"
        ));
    }
    if let Some(minutes) = event.reminder {
        ics.push_str(&alarm_block(minutes));
    }
    ics.push_str("END:VEVENT\r\nEND:VCALENDAR\r\n");
    let ics = with_vtimezone(ics, &kind, &start);
    let ics_bytes = ics.clone().into_bytes();
    let state2 = state.clone();
    let written = tokio::task::spawn_blocking(move || {
        let dir = state2.dir(&user, Kind::Calendar);
        let path = dir.join(format!("{uid}.ics"));
        if !crate::dav_server::fits(&path, ics_bytes.len()) {
            return Err(StatusCode::INSUFFICIENT_STORAGE);
        }
        crate::util::write_atomic(&path, &ics_bytes, 0o600)
            .map(|()| (path, uid))
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    })
    .await;
    match written {
        Ok(Ok((path, uid))) => {
            state.schedule(&headers, &path, None, Some(&ics));
            (StatusCode::CREATED, Json(json!({ "uid": uid }))).into_response()
        }
        Ok(Err(StatusCode::INSUFFICIENT_STORAGE)) => {
            reply(StatusCode::INSUFFICIENT_STORAGE, "the calendar is full")
        }
        _ => reply(StatusCode::SERVICE_UNAVAILABLE, "calendar unavailable"),
    }
}

/// (address, kind) of the resources among `addresses`.
async fn resource_kinds(
    pool: Option<&sqlx::PgPool>,
    addresses: &[String],
) -> Vec<(String, String)> {
    match pool {
        Some(pool) if !addresses.is_empty() => sqlx::query_as(
            "SELECT address, kind FROM rmail.mailbox_resources WHERE address = ANY($1)",
        )
        .bind(addresses)
        .fetch_all(pool)
        .await
        .unwrap_or_default(),
        _ => Vec::new(),
    }
}

#[derive(Deserialize)]
struct EventChange {
    /// Minutes before start; null removes the reminder, absent keeps it.
    #[serde(default, deserialize_with = "present")]
    reminder: Option<Option<i64>>,
    /// The new repeat of the whole series; absent keeps the RRULE as it is.
    #[serde(default)]
    repeat: Option<Repeat>,
    /// With `repeat` on an event stored in UTC: the browser's zone and the
    /// event's wall-clock start / end in it, so the new series is zoned.
    #[serde(default)]
    zone: Option<String>,
    #[serde(default)]
    start: Option<String>,
    #[serde(default)]
    end: Option<String>,
    /// New title, place or notes; absent keeps them, empty removes place and notes.
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    location: Option<String>,
    #[serde(default)]
    description: Option<String>,
    /// Move the whole event (every occurrence of a series) by this many minutes.
    #[serde(default)]
    shift_minutes: Option<i64>,
    /// Make the event this many minutes longer (negative: shorter).
    #[serde(default)]
    extend_minutes: Option<i64>,
}

/// Longest move or length change the calendar accepts (ten years).
const MAX_SHIFT_MINUTES: i64 = 10 * 366 * 1440;

/// `value` (one date or a comma list) moved by `minutes`; all-day dates move
/// only by whole days.
fn shifted_values(value: &str, minutes: i64) -> Result<String, &'static str> {
    value
        .split(',')
        .map(|one| {
            let ((date, clock), utc) = parse_ics(one).ok_or("not an event")?;
            if clock.is_none() && minutes % 1440 != 0 {
                return Err("all-day events move by whole days");
            }
            let moved = shift((date, clock), time::Duration::minutes(minutes))
                .ok_or("check the new time")?;
            Ok(format_ics(moved, utc))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(|values| values.join(","))
}

/// Physical lines for `name` + `rest` (params and value), folded at 75 octets.
fn folded(line: &str) -> String {
    let mut out = String::with_capacity(line.len() + 8);
    let mut width = 0;
    for c in line.chars() {
        if width + c.len_utf8() > 75 {
            out.push_str("\r\n ");
            width = 1;
        }
        out.push(c);
        width += c.len_utf8();
    }
    out.push_str("\r\n");
    out
}

/// The calendar text with the title, place, notes, time or length of the
/// event changed. A move shifts the series start, its exceptions and its
/// overrides together, so every occurrence keeps its place in the series.
fn edited_event(text: &str, change: &EventChange) -> Result<String, &'static str> {
    let shift_by = change.shift_minutes.filter(|m| *m != 0);
    let extend_by = change.extend_minutes.filter(|m| *m != 0);
    // Logical (unfolded) lines, each with its original physical text.
    let mut logical: Vec<(String, String)> = Vec::new();
    for line in text.split('\n') {
        let raw = line.trim_end_matches('\r');
        if raw.starts_with([' ', '\t'])
            && let Some(last) = logical.last_mut()
        {
            last.0.push_str(&raw[1..]);
            last.1.push_str("\r\n");
            last.1.push_str(raw);
            continue;
        }
        if raw.is_empty() {
            continue;
        }
        logical.push((raw.to_owned(), raw.to_owned()));
    }
    let name_of = |line: &str| -> String {
        line.split([':', ';'])
            .next()
            .unwrap_or_default()
            .to_ascii_uppercase()
    };
    // VEVENT blocks: (first, last) line index; the master has no RECURRENCE-ID.
    let mut blocks = Vec::new();
    let (mut start, mut depth) = (None, 0usize);
    for (i, (line, _)) in logical.iter().enumerate() {
        let upper = line.to_ascii_uppercase();
        if start.is_none() && upper == "BEGIN:VEVENT" {
            start = Some(i);
            depth = 0;
        }
        if start.is_some() {
            if upper.starts_with("BEGIN:") {
                depth += 1;
            } else if upper.starts_with("END:") {
                depth -= 1;
                if depth == 0 {
                    blocks.push((start.take().unwrap_or(i), i));
                }
            }
        }
    }
    let top_level = |first: usize, last: usize| {
        let mut out = Vec::new();
        let mut depth = 0usize;
        for (i, (line, _)) in logical.iter().enumerate().take(last + 1).skip(first) {
            let upper = line.to_ascii_uppercase();
            if upper.starts_with("BEGIN:") {
                depth += 1;
            } else if upper.starts_with("END:") {
                depth -= 1;
            } else if depth == 1 {
                out.push(i);
            }
        }
        out
    };
    let master = blocks
        .iter()
        .copied()
        .find(|&(a, b)| {
            !top_level(a, b)
                .iter()
                .any(|&i| name_of(&logical[i].0) == "RECURRENCE-ID")
        })
        .ok_or("not an event")?;
    let master_lines = top_level(master.0, master.1);
    if master_lines
        .iter()
        .any(|&i| matches!(name_of(&logical[i].0).as_str(), "ORGANIZER" | "ATTENDEE"))
    {
        return Err("this is a meeting: change it in the organiser's calendar app");
    }
    let mut replaced: Vec<Option<String>> = logical.iter().map(|_| None).collect();
    let mut removed = vec![false; logical.len()];
    let mut inserts: Vec<String> = Vec::new();
    let split_value = |line: &str| -> (String, String) {
        // The value starts after the first colon outside quoted parameters.
        let mut quoted = false;
        for (at, c) in line.char_indices() {
            match c {
                '"' => quoted = !quoted,
                ':' if !quoted => return (line[..at].to_owned(), line[at + 1..].to_owned()),
                _ => {}
            }
        }
        (line.to_owned(), String::new())
    };
    if let Some(minutes) = shift_by {
        // Days the series start moves on the calendar (a short move can cross midnight).
        let start = master_lines
            .iter()
            .find(|&&i| name_of(&logical[i].0) == "DTSTART")
            .map(|&i| split_value(&logical[i].0));
        let days = start
            .as_ref()
            .and_then(|(_, value)| {
                let ((old, _), _) = parse_ics(value)?;
                let ((new, _), _) = parse_ics(&shifted_values(value, minutes).ok()?)?;
                Some((new - old).whole_days())
            })
            .unwrap_or(0);
        let zone = start
            .as_ref()
            .and_then(|(head, _)| head.split(';').find_map(|p| p.strip_prefix("TZID=")))
            .and_then(|tzid| crate::ical_tz::file_zone(text, tzid.trim_matches('"')));
        for &(a, b) in &blocks {
            for i in top_level(a, b) {
                let name = name_of(&logical[i].0);
                if matches!(
                    name.as_str(),
                    "DTSTART" | "DTEND" | "RECURRENCE-ID" | "EXDATE"
                ) {
                    let (head, value) = split_value(&logical[i].0);
                    replaced[i] = Some(format!("{head}:{}", shifted_values(&value, minutes)?));
                } else if name == "RRULE" {
                    let (head, value) = split_value(&logical[i].0);
                    let mut parts = Vec::new();
                    for part in value.split(';') {
                        let (key, rest) = part.split_once('=').unwrap_or((part, ""));
                        // The rule would keep naming the old days. Plain weekdays
                        // survive a move by whole weeks.
                        let stale = match key.to_ascii_uppercase().as_str() {
                            "BYMONTHDAY" | "BYYEARDAY" | "BYWEEKNO" | "BYSETPOS" => true,
                            "BYDAY" => days % 7 != 0 || rest.contains(|c: char| c.is_ascii_digit()),
                            _ => false,
                        };
                        if stale && days != 0 {
                            return Err(
                                "this series repeats on set days: move it in a calendar app",
                            );
                        }
                        if key.eq_ignore_ascii_case("UNTIL") {
                            let moved = match &zone {
                                // The start moves in local time: so does a UTC end (DST).
                                Some(tz) if rest.ends_with(['Z', 'z']) => {
                                    let at = crate::ical_tz::instant(rest, None)
                                        .ok_or("not an event")?;
                                    let local = crate::ical_tz::local_in(at, tz);
                                    let local = shifted_values(&local, minutes)?;
                                    crate::ical_tz::instant_in(&local, tz)
                                        .map(crate::ical_tz::utc_value)
                                        .ok_or("check the new time")?
                                }
                                // A date-only UNTIL follows the start's date, a timed one its time.
                                _ if rest.contains('T') => shifted_values(rest, minutes)?,
                                _ => shifted_values(rest, days * 1440)?,
                            };
                            parts.push(format!("{key}={moved}"));
                        } else {
                            parts.push(part.to_owned());
                        }
                    }
                    replaced[i] = Some(format!("{head}:{}", parts.join(";")));
                }
            }
        }
    }
    if let Some(minutes) = extend_by {
        let current = |name: &str| {
            master_lines
                .iter()
                .copied()
                .find(|&i| name_of(&logical[i].0) == name)
                .map(|i| {
                    let line = replaced[i].clone().unwrap_or_else(|| logical[i].0.clone());
                    (i, split_value(&line))
                })
        };
        let (_, (start_head, start_value)) = current("DTSTART").ok_or("not an event")?;
        if current("DURATION").is_some() {
            return Err("this event's length is set as a duration: change it in a calendar app");
        }
        let start_at = parse_ics(&start_value).ok_or("not an event")?;
        let (index, end_head, end_value) = match current("DTEND") {
            Some((i, (head, value))) => (Some(i), head, value),
            // No end: an all-day event lasts its day, a timed one has no length.
            None => {
                let end = if start_at.0.1.is_none() {
                    shifted_values(&start_value, 1440)?
                } else {
                    start_value.clone()
                };
                (None, start_head.replacen("DTSTART", "DTEND", 1), end)
            }
        };
        let new_end = shifted_values(&end_value, minutes)?;
        let end_at = parse_ics(&new_end).ok_or("check the new time")?;
        if at_time(end_at.0) <= at_time(start_at.0) {
            return Err("the end must be after the start");
        }
        let line = format!("{end_head}:{new_end}");
        match index {
            Some(i) => replaced[i] = Some(line),
            None => inserts.push(line),
        }
    }
    for (name, value, required) in [
        ("SUMMARY", &change.summary, true),
        ("LOCATION", &change.location, false),
        ("DESCRIPTION", &change.description, false),
    ] {
        let Some(value) = value else { continue };
        let value = value.trim();
        if required && value.is_empty() {
            return Err("give the event a title");
        }
        let existing = master_lines
            .iter()
            .copied()
            .find(|&i| name_of(&logical[i].0) == name);
        match (existing, value.is_empty()) {
            (Some(i), true) => removed[i] = true,
            (Some(i), false) => replaced[i] = Some(format!("{name}:{}", escape(value))),
            (None, true) => {}
            (None, false) => inserts.push(format!("{name}:{}", escape(value))),
        }
    }
    let mut out = String::with_capacity(text.len() + 64);
    for (i, (_, raw)) in logical.iter().enumerate() {
        if removed[i] {
            continue;
        }
        if i == master.1 {
            for line in &inserts {
                out.push_str(&folded(line));
            }
        }
        match &replaced[i] {
            Some(line) => out.push_str(&folded(line)),
            None => {
                out.push_str(raw);
                out.push_str("\r\n");
            }
        }
    }
    Ok(out)
}

/// The calendar text with the series' repeat set to `repeat`. A one-off
/// event stored in UTC that starts repeating moves to `zone` (TZID params,
/// wall-clock start / end). Meetings are refused: their organiser sends
/// changes (iTIP).
fn changed_repeat(
    text: &str,
    repeat: &Repeat,
    zone: Option<(String, String, Option<String>)>,
) -> Result<String, &'static str> {
    let events = vevents(text);
    let master = events
        .iter()
        .find(|e| e.get("RECURRENCE-ID").is_none())
        .ok_or("not an event")?;
    if master.get("ORGANIZER").is_some() || master.get("ATTENDEE").is_some() {
        return Err("this is a meeting: change it in the organiser's calendar app");
    }
    let (_, params, start) = master.get("DTSTART").ok_or("not an event")?;
    let old = master.get("RRULE").map(|f| f.2.as_str());
    let times = zone.filter(|_| {
        old.is_none() && start.trim().ends_with('Z') && !matches!(repeat.freq, Freq::None)
    });
    let rule = match &times {
        Some((params, start, _)) => build_rrule(repeat, params, start)?,
        None => build_rrule(repeat, params, start)?,
    };
    let zone = times
        .as_ref()
        .map(|(params, start, _)| (params.clone(), start.clone()));
    let times = match times {
        Some((params, start, end)) => {
            let end = match (end, master.get("DTEND")) {
                (Some(end), _) => format!("DTEND{params}:{end}\r\n"),
                (None, None) => String::new(),
                (None, Some(_)) => return Err("check the end time"),
            };
            Some(format!("DTSTART{params}:{start}\r\n{end}"))
        }
        None => None,
    };
    // Overrides and exception dates no longer match a removed or new rule.
    let drop = rule.is_none() || old.and_then(rule_freq) != rule.as_deref().and_then(rule_freq);
    let text = with_rrule(text, rule.as_deref(), drop, times.as_deref()).ok_or("not an event")?;
    Ok(match zone {
        Some((params, start)) => with_vtimezone(text, &params, &start),
        None => text,
    })
}

/// Tells a JSON null (`Some(None)`) from an absent field (`None`).
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Option<i64>>, D::Error> {
    Option::<i64>::deserialize(d).map(Some)
}

/// Sets or removes the reminder or the repeat (the whole series) of one of
/// the user's own events; the rest of the event (written by any client)
/// stays unchanged.
async fn update_event(
    State(state): State<Arc<PimState>>,
    headers: HeaderMap,
    UrlPath(uid): UrlPath<String>,
    Json(change): Json<EventChange>,
) -> Response {
    let Some(user) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    if !safe_uid(&uid) {
        return reply(StatusCode::BAD_REQUEST, "invalid id");
    }
    if change
        .reminder
        .flatten()
        .is_some_and(|m| !(0..=MAX_REMINDER).contains(&m))
    {
        return reply(StatusCode::BAD_REQUEST, "check the reminder");
    }
    if [change.shift_minutes, change.extend_minutes]
        .iter()
        .flatten()
        .any(|m| m.abs() > MAX_SHIFT_MINUTES)
    {
        return reply(StatusCode::BAD_REQUEST, "check the new time");
    }
    let state2 = state.clone();
    let result = tokio::task::spawn_blocking(move || {
        let dir = state2.dir(&user, Kind::Calendar);
        let path = dir.join(format!("{uid}.ics"));
        let _guard = dir
            .is_dir()
            .then(|| crate::dav_server::lock_collection(&dir).ok())
            .flatten();
        let Ok(mut updated) = std::fs::read_to_string(&path) else {
            return Err((StatusCode::NOT_FOUND, "not found"));
        };
        let old = updated.clone();
        if let Some(reminder) = change.reminder {
            let Some(text) = with_reminder(&updated, reminder) else {
                return Err((StatusCode::BAD_REQUEST, "not an event"));
            };
            updated = text;
        }
        if change.summary.is_some()
            || change.location.is_some()
            || change.description.is_some()
            || change.shift_minutes.is_some()
            || change.extend_minutes.is_some()
        {
            match edited_event(&updated, &change) {
                Ok(text) => updated = text,
                Err(message) => return Err((StatusCode::BAD_REQUEST, message)),
            }
        }
        if let Some(repeat) = &change.repeat {
            let zone = match change.zone.as_deref() {
                Some(zone) => match zoned(
                    zone,
                    change.start.as_deref().unwrap_or(""),
                    change.end.as_deref(),
                ) {
                    Some(times) => Some(times),
                    None => return Err((StatusCode::BAD_REQUEST, "check the start time")),
                },
                None => None,
            };
            match changed_repeat(&updated, repeat, zone) {
                Ok(text) => updated = text,
                Err(message) => return Err((StatusCode::BAD_REQUEST, message)),
            }
        }
        if !crate::dav_server::fits(&path, updated.len()) {
            return Err((StatusCode::INSUFFICIENT_STORAGE, "the calendar is full"));
        }
        crate::util::write_atomic(&path, updated.as_bytes(), 0o600)
            .map(|()| (path, old, updated))
            .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "calendar unavailable"))
    })
    .await;
    match result {
        Ok(Ok((path, old, updated))) => {
            state.schedule(&headers, &path, Some(&old), Some(&updated));
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(Err((status, message))) => reply(status, message),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "calendar unavailable"),
    }
}

async fn delete_event(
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
    let state2 = state.clone();
    let result = tokio::task::spawn_blocking(move || {
        let dir = state2.dir(&user, Kind::Calendar);
        let _guard = dir
            .is_dir()
            .then(|| crate::dav_server::lock_collection(&dir).ok())
            .flatten();
        let path = dir.join(format!("{uid}.ics"));
        let old = std::fs::read_to_string(&path).ok();
        match std::fs::remove_file(&path) {
            Ok(()) => Ok((path, old)),
            Err(_) => Err((StatusCode::NOT_FOUND, "not found")),
        }
    })
    .await;
    match result {
        Ok(Ok((path, old))) => {
            if let Some(old) = old {
                state.schedule(&headers, &path, Some(&old), None);
            }
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(Err((status, message))) => reply(status, message),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "calendar unavailable"),
    }
}

/// The first VTODO's own properties (nested VALARMs excluded), unfolded,
/// values still escaped; and its first alarm's date-time trigger, if any.
type TodoParts = (Vec<(String, String, String)>, Option<String>);

fn todo_parts(text: &str) -> Option<TodoParts> {
    let mut props = Vec::new();
    let mut trigger = None;
    let (mut inside, mut depth, mut seen) = (false, 0usize, false);
    for line in crate::itip::unfold(text) {
        let upper = line.trim().to_ascii_uppercase();
        if !inside {
            if upper == "BEGIN:VTODO" && !seen {
                inside = true;
                seen = true;
                depth = 1;
            }
            continue;
        }
        if upper.starts_with("BEGIN:") {
            depth += 1;
            continue;
        }
        if upper.starts_with("END:") {
            depth -= 1;
            if depth == 0 {
                inside = false;
            }
            continue;
        }
        if !line.contains(':') {
            continue;
        }
        let (name, params, value) = crate::itip::split_line(&line);
        if depth == 1 {
            props.push((
                bare_name(&name).to_ascii_uppercase(),
                params.to_owned(),
                value.to_owned(),
            ));
        } else if depth == 2
            && trigger.is_none()
            && name.eq_ignore_ascii_case("TRIGGER")
            && params.to_ascii_uppercase().contains("DATE-TIME")
        {
            trigger = Some(value.trim().to_owned());
        }
    }
    seen.then_some((props, trigger))
}

/// The web UI's name for an `RRULE` (`custom` for rules it cannot edit).
fn task_repeat(rule: &str) -> &'static str {
    let rule = rule.to_ascii_uppercase();
    let has = |part: &str| rule.split(';').any(|p| p == part);
    let freq = rule
        .split(';')
        .find_map(|p| p.strip_prefix("FREQ="))
        .unwrap_or("");
    let plain = rule
        .split(';')
        .all(|p| p.starts_with("FREQ=") || p == "INTERVAL=1" || p == "BYDAY=MO,TU,WE,TH,FR");
    match freq {
        "WEEKLY" if has("BYDAY=MO,TU,WE,TH,FR") && plain => "weekdays",
        "DAILY" if plain => "daily",
        "WEEKLY" if plain => "weekly",
        "MONTHLY" if plain => "monthly",
        "YEARLY" if plain => "yearly",
        _ => "custom",
    }
}

fn task_json(text: &str, file: &str) -> Option<Value> {
    let (props, trigger) = todo_parts(text)?;
    let raw = |name: &str| {
        props
            .iter()
            .find(|(n, _, _)| n == name)
            .map(|(_, p, v)| (p.clone(), v.clone()))
    };
    let get = |name: &str| raw(name).map(|(_, v)| unescape(&v).trim().to_owned());
    let completed = get("STATUS").is_some_and(|s| s.eq_ignore_ascii_case("COMPLETED"));
    let priority: u8 = get("PRIORITY").and_then(|p| p.parse().ok()).unwrap_or(0);
    let steps: Vec<Value> = props
        .iter()
        .filter(|(n, _, _)| n == "X-RMAIL-STEP")
        .map(|(_, params, value)| {
            json!({ "text": unescape(value).trim(), "done": params.to_ascii_uppercase().contains("X-DONE=TRUE") })
        })
        .collect();
    let list = raw("CATEGORIES")
        .map(|(_, v)| {
            groups_of(&format!("CATEGORIES:{v}\r\n"))
                .into_iter()
                .next()
                .unwrap_or_default()
        })
        .unwrap_or_default();
    // A local (floating) or UTC date-time; the page shows it in its zone.
    let reminder = trigger.map(|t| iso(&t));
    Some(json!({
        "uid": file.trim_end_matches(".ics"),
        "summary": get("SUMMARY").unwrap_or_default(),
        "notes": get("DESCRIPTION").unwrap_or_default(),
        "due": get("DUE").map(|d| iso(&d).chars().take(10).collect::<String>()),
        "completed": completed,
        "completed_at": get("COMPLETED").map(|c| iso(&c)),
        "created": get("CREATED").or_else(|| get("DTSTAMP")).map(|c| iso(&c)),
        "important": (1..=4).contains(&priority),
        "list": list,
        "my_day": get("X-RMAIL-MYDAY").unwrap_or_default(),
        "steps": steps,
        "reminder": reminder,
        "repeat": get("RRULE").map_or("none", |r| task_repeat(&r)),
        "order": get("X-RMAIL-ORDER").and_then(|o| o.parse::<f64>().ok()),
    }))
}

async fn list_tasks(State(state): State<Arc<PimState>>, headers: HeaderMap) -> Response {
    let Some(user) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let tasks = tokio::task::spawn_blocking(move || {
        let list = files(&state.tasks_dir(&user), ".ics")?;
        let mut tasks: Vec<Value> = list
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
        Some(tasks)
    })
    .await;
    match tasks {
        Ok(Some(tasks)) => Json(json!({ "tasks": tasks })).into_response(),
        Ok(None) => reply(StatusCode::INSUFFICIENT_STORAGE, "tasks too large to show"),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "tasks unavailable"),
    }
}

#[derive(Deserialize)]
struct NewTask {
    summary: String,
    #[serde(default)]
    due: Option<String>,
    #[serde(default)]
    notes: String,
    #[serde(flatten)]
    extras: TaskExtras,
}

#[derive(Deserialize, Debug)]
struct TaskStep {
    text: String,
    #[serde(default)]
    done: bool,
}

/// The To Do fields besides title, due date and notes; on update only the
/// fields present change.
#[derive(Deserialize, Default, Debug)]
struct TaskExtras {
    important: Option<bool>,
    /// The list (stored as the task's category); empty for the default list.
    list: Option<String>,
    /// The day the task was added to My Day (`YYYY-MM-DD`), empty to remove.
    my_day: Option<String>,
    steps: Option<Vec<TaskStep>>,
    /// Local date and time of the reminder (`YYYY-MM-DDTHH:MM`), empty to remove.
    reminder: Option<String>,
    /// none, daily, weekdays, weekly, monthly or yearly.
    repeat: Option<String>,
    /// Position in the user's own order.
    order: Option<f64>,
}

#[derive(Deserialize, Default, Debug)]
struct TaskChange {
    completed: Option<bool>,
    summary: Option<String>,
    notes: Option<String>,
    /// `YYYY-MM-DD`, or empty to remove the due date.
    due: Option<String>,
    #[serde(flatten)]
    extras: TaskExtras,
}

/// `YYYY-MM-DD` is a real date.
fn valid_day(day: &str) -> bool {
    let b = day.as_bytes();
    day.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && time::Month::try_from(day[5..7].parse::<u8>().unwrap_or(0))
            .ok()
            .zip(day[..4].parse::<i32>().ok())
            .and_then(|(m, y)| {
                time::Date::from_calendar_date(y, m, day[8..10].parse().unwrap_or(0)).ok()
            })
            .is_some()
}

/// Replacement lines (empty removes) for each To Do field present.
fn task_properties(extras: &TaskExtras) -> Result<Vec<(&'static str, String)>, &'static str> {
    let mut out = Vec::new();
    if let Some(important) = extras.important {
        out.push((
            "PRIORITY",
            if important {
                "PRIORITY:1\r\n".to_owned()
            } else {
                String::new()
            },
        ));
    }
    if let Some(list) = &extras.list {
        let list = list.trim();
        out.push((
            "CATEGORIES",
            if list.is_empty() {
                String::new()
            } else {
                categories_line(&[list.to_owned()]).ok_or("check the list name")?
            },
        ));
    }
    if let Some(day) = &extras.my_day {
        let day = day.trim();
        if !day.is_empty() && !valid_day(day) {
            return Err("check the My Day date");
        }
        out.push((
            "X-RMAIL-MYDAY",
            if day.is_empty() {
                String::new()
            } else {
                format!("X-RMAIL-MYDAY:{day}\r\n")
            },
        ));
    }
    if let Some(steps) = &extras.steps {
        if steps.len() > 100 {
            return Err("at most 100 steps");
        }
        let mut lines = String::new();
        for step in steps {
            let text = step.text.trim();
            if text.is_empty() {
                continue;
            }
            if text.chars().count() > 300 || text.chars().any(char::is_control) {
                return Err("check the steps");
            }
            let done = if step.done { ";X-DONE=TRUE" } else { "" };
            lines.push_str(&format!("X-RMAIL-STEP{done}:{}\r\n", escape(text)));
        }
        out.push(("X-RMAIL-STEP", lines));
    }
    if let Some(reminder) = &extras.reminder {
        let r = reminder.trim();
        let alarm = if r.is_empty() {
            String::new()
        } else {
            // UTC (`…Z`, what the web page sends) or a local wall time.
            // ASCII first: the byte slices below would panic mid-character.
            let utc = r.is_ascii() && r.len() == 17 && r.ends_with('Z');
            let r = if utc { &r[..16] } else { r };
            let ok = r.is_ascii()
                && r.len() == 16
                && valid_day(&r[..10])
                && r.as_bytes()[10] == b'T'
                && r[11..13].parse::<u8>().is_ok_and(|h| h < 24)
                && r.as_bytes()[13] == b':'
                && r[14..16].parse::<u8>().is_ok_and(|m| m < 60);
            if !ok {
                return Err("check the reminder");
            }
            let at = format!(
                "{}T{}{}00{}",
                r[..10].replace('-', ""),
                &r[11..13],
                &r[14..16],
                if utc { "Z" } else { "" }
            );
            format!(
                "BEGIN:VALARM\r\nACTION:DISPLAY\r\nDESCRIPTION:Reminder\r\nTRIGGER;VALUE=DATE-TIME:{at}\r\nEND:VALARM\r\n"
            )
        };
        out.push(("VALARM", alarm));
    }
    if let Some(repeat) = &extras.repeat {
        let rule = match repeat.as_str() {
            "none" | "" => "",
            "daily" => "FREQ=DAILY",
            "weekdays" => "FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR",
            "weekly" => "FREQ=WEEKLY",
            "monthly" => "FREQ=MONTHLY",
            "yearly" => "FREQ=YEARLY",
            _ => return Err("check the repeat"),
        };
        out.push((
            "RRULE",
            if rule.is_empty() {
                String::new()
            } else {
                format!("RRULE:{rule}\r\n")
            },
        ));
    }
    if let Some(order) = extras.order {
        if !order.is_finite() {
            return Err("check the order");
        }
        out.push(("X-RMAIL-ORDER", format!("X-RMAIL-ORDER:{order}\r\n")));
    }
    Ok(out)
}

/// The task text with the first VTODO's `property` lines (or, for `VALARM`,
/// its alarms) replaced by `replacement`, which goes right before
/// `END:VTODO`. Alarms and other nested parts keep their own lines.
fn with_todo_property(text: &str, property: &str, replacement: &str) -> String {
    let alarm = property == "VALARM";
    let mut out = String::with_capacity(text.len() + replacement.len());
    let (mut inside, mut done, mut depth, mut dropping) = (false, false, 0usize, false);
    for line in text.split_inclusive('\n') {
        if line.starts_with([' ', '\t']) {
            if !dropping {
                out.push_str(line);
            }
            continue;
        }
        let upper = line.trim_end().to_ascii_uppercase();
        if !inside {
            if upper == "BEGIN:VTODO" && !done {
                inside = true;
                depth = 1;
            }
            dropping = false;
            out.push_str(line);
            continue;
        }
        if upper.starts_with("BEGIN:") {
            depth += 1;
            if alarm && depth == 2 && upper == "BEGIN:VALARM" {
                dropping = true;
                continue;
            }
        } else if upper.starts_with("END:") {
            if depth == 1 {
                out.push_str(replacement);
                out.push_str(line);
                inside = false;
                done = true;
                dropping = false;
                continue;
            }
            depth -= 1;
            if alarm && dropping && depth == 1 {
                dropping = false;
                continue;
            }
        }
        if alarm {
            if !dropping {
                out.push_str(line);
            }
            continue;
        }
        let name = line.split([':', ';']).next().unwrap_or("");
        dropping = depth == 1 && bare_name(name.trim()).eq_ignore_ascii_case(property);
        if !dropping {
            out.push_str(line);
        }
    }
    out
}

/// When a reminder trigger is due: its instant (UTC), from `20261122T173000Z`
/// or a wall time (read as UTC: other apps write UTC or relative triggers).
fn trigger_instant(trigger: &str) -> Option<time::OffsetDateTime> {
    let (moment, _) = parse_ics(trigger)?;
    moment.1?;
    Some(at_time(moment).assume_utc())
}

/// The reminder mail for one task, from `To Do <todo@domain>` to `owner`.
fn reminder_mail(owner: &str, task: &Value, hostname: &str, now: u64) -> Vec<u8> {
    use base64::Engine as _;
    let domain = owner.rsplit_once('@').map_or(hostname, |(_, d)| d);
    let summary = task["summary"].as_str().unwrap_or("(no title)");
    let mut body = format!("Reminder: {summary}\n");
    if let Some(due) = task["due"].as_str() {
        body.push_str(&format!("Due: {due}\n"));
    }
    if let Some(steps) = task["steps"].as_array().filter(|s| !s.is_empty()) {
        body.push_str("\nSteps:\n");
        for step in steps {
            let mark = if step["done"].as_bool().unwrap_or(false) {
                "[x]"
            } else {
                "[ ]"
            };
            body.push_str(&format!("{mark} {}\n", step["text"].as_str().unwrap_or("")));
        }
    }
    if let Some(notes) = task["notes"].as_str().filter(|n| !n.is_empty()) {
        body.push_str(&format!("\n{notes}\n"));
    }
    body.push_str(&format!("\nOpen To Do: https://{hostname}/web/\n"));
    let encoded = base64::engine::general_purpose::STANDARD.encode(body.replace('\n', "\r\n"));
    let lines: Vec<&str> = encoded
        .as_bytes()
        .chunks(76)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect();
    format!(
        "From: To Do <todo@{domain}>\r\nTo: <{owner}>\r\nSubject: {}\r\nDate: {}\r\nMessage-ID: <todo-{}@{domain}>\r\n\
Auto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\
Content-Transfer-Encoding: base64\r\n\r\n{}\r\n",
        crate::webmail::encode_header(&format!("Reminder: {summary}")),
        crate::queue_dsn::rfc5322_date(now),
        crate::util::random_hex(12).unwrap_or_else(|| now.to_string()),
        lines.join("\r\n"),
    )
    .into_bytes()
}

/// Reminders older than this when first seen (server was down) are skipped.
const REMINDER_GRACE_SECS: i64 = 24 * 3600;

/// Due task reminders under `dav_root`: each open task whose alarm time has
/// come gets one mail in its owner's inbox; `X-RMAIL-REMINDED` remembers the
/// trigger it was sent for, so a moved reminder fires again.
pub fn send_due_reminders(
    dav_root: &Path,
    mail_root: &Path,
    hostname: &str,
    now: time::OffsetDateTime,
) -> usize {
    let mut sent = 0;
    let Ok(owners) = std::fs::read_dir(dav_root) else {
        return 0;
    };
    for owner in owners
        .filter_map(|e| e.ok())
        .take(crate::dav_server::MAX_ITEMS)
    {
        let Ok(address) = owner.file_name().into_string() else {
            continue;
        };
        if !address.contains('@') {
            continue;
        }
        let dir = owner.path().join("calendars").join("tasks");
        let Ok(files) = std::fs::read_dir(&dir) else {
            continue;
        };
        for file in files
            .filter_map(|e| e.ok())
            .take(crate::dav_server::MAX_ITEMS)
        {
            let path = file.path();
            if path.extension().and_then(|e| e.to_str()) != Some("ics") {
                continue;
            }
            // Held from read to write across processes/CalDAV so edits are not lost.
            let guard = crate::dav_server::lock_collection(&dir).ok();
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let Some((props, Some(trigger))) = todo_parts(&text) else {
                continue;
            };
            let value = |name: &str| {
                props
                    .iter()
                    .find(|(n, _, _)| n == name)
                    .map(|(_, _, v)| v.trim().to_owned())
            };
            if value("STATUS").is_some_and(|s| s.eq_ignore_ascii_case("COMPLETED"))
                || value("X-RMAIL-REMINDED").as_deref() == Some(trigger.as_str())
            {
                continue;
            }
            let Some(at) = trigger_instant(&trigger) else {
                continue;
            };
            let late = (now - at).whole_seconds();
            if !(0..=REMINDER_GRACE_SECS).contains(&late) {
                continue;
            }
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let Some(task) = task_json(&text, name) else {
                continue;
            };
            let mail = reminder_mail(
                &address,
                &task,
                hostname,
                u64::try_from(now.unix_timestamp()).unwrap_or(0),
            );
            // Mark first: a failed write must not mail the user every minute.
            let marked = with_todo_property(
                &text,
                "X-RMAIL-REMINDED",
                &format!("X-RMAIL-REMINDED:{trigger}\r\n"),
            );
            if crate::util::write_atomic(&path, marked.as_bytes(), 0o600).is_err() {
                continue;
            }
            drop(guard);
            match crate::webmail::file_copy(mail_root, &address, "INBOX", &mail, &[]) {
                Ok(()) => sent += 1,
                Err(_) => eprintln!("rmail: could not deliver a To Do reminder to {address}"),
            }
        }
    }
    sent
}

/// Checks for due task reminders once a minute.
pub async fn reminder_loop(
    dav_root: PathBuf,
    mail_root: PathBuf,
    hostname: String,
    mut lock: Option<crate::instance_lock::InstanceLock>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(), &'static str> {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = async { let _ = stop.wait_for(|stop| *stop).await; } => return Ok(()),
            _ = tick.tick() => {}
        }
        if !crate::instance_lock::try_acquire(&mut lock).await {
            continue;
        }
        let (dav, mail, host) = (dav_root.clone(), mail_root.clone(), hostname.clone());
        let _ = tokio::task::spawn_blocking(move || {
            send_due_reminders(&dav, &mail, &host, time::OffsetDateTime::now_utc())
        })
        .await;
    }
}

/// The status lines for done / open.
fn status_lines(completed: bool) -> [(&'static str, String); 3] {
    [
        (
            "STATUS",
            if completed {
                "STATUS:COMPLETED\r\n".to_owned()
            } else {
                "STATUS:NEEDS-ACTION\r\n".to_owned()
            },
        ),
        (
            "PERCENT-COMPLETE",
            if completed {
                "PERCENT-COMPLETE:100\r\n".to_owned()
            } else {
                String::new()
            },
        ),
        (
            "COMPLETED",
            if completed {
                format!("COMPLETED:{}\r\n", crate::itip::stamp_now())
            } else {
                String::new()
            },
        ),
    ]
}

fn task_ics(uid: &str, summary: &str, due: Option<&str>, notes: &str, completed: bool) -> String {
    let mut ics = format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Rmail//Web//EN\r\nBEGIN:VTODO\r\nUID:{uid}\r\nDTSTAMP:{}\r\nSUMMARY:{}\r\n",
        crate::itip::stamp_now(),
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
    let properties = match task_properties(&task.extras) {
        Ok(properties) => properties,
        Err(message) => return reply(StatusCode::BAD_REQUEST, message),
    };
    let uid = new_uid();
    let ics = properties.iter().fold(
        with_todo_property(
            &task_ics(&uid, summary, due.as_deref(), task.notes.trim(), false),
            "CREATED",
            &format!("CREATED:{}\r\n", crate::itip::stamp_now()),
        ),
        |ics, (name, line)| with_todo_property(&ics, name, line),
    );
    let written = tokio::task::spawn_blocking(move || {
        let dir = state.tasks_dir(&user);
        let path = dir.join(format!("{uid}.ics"));
        let _guard = crate::dav_server::lock_collection(&dir)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if !crate::dav_server::fits(&path, ics.len()) {
            return Err(StatusCode::INSUFFICIENT_STORAGE);
        }
        crate::util::write_atomic(&path, ics.as_bytes(), 0o600)
            .map(|()| uid)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    })
    .await;
    match written {
        Ok(Ok(uid)) => (StatusCode::CREATED, Json(json!({ "uid": uid }))).into_response(),
        Ok(Err(StatusCode::INSUFFICIENT_STORAGE)) => {
            reply(StatusCode::INSUFFICIENT_STORAGE, "the task list is full")
        }
        _ => reply(StatusCode::SERVICE_UNAVAILABLE, "tasks unavailable"),
    }
}

/// Change the fields present in the request (done, title, notes, due date,
/// importance, list, My Day, steps, reminder, repeat, order); everything
/// else in the task stays as other apps wrote it.
async fn complete_task(
    State(state): State<Arc<PimState>>,
    headers: HeaderMap,
    UrlPath(uid): UrlPath<String>,
    Json(change): Json<TaskChange>,
) -> Response {
    let Some(user) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    if !safe_uid(&uid) {
        return reply(StatusCode::BAD_REQUEST, "invalid id");
    }
    let mut properties = match task_properties(&change.extras) {
        Ok(properties) => properties,
        Err(message) => return reply(StatusCode::BAD_REQUEST, message),
    };
    if let Some(completed) = change.completed {
        properties.extend(status_lines(completed));
    }
    if let Some(summary) = &change.summary {
        let summary = summary.trim();
        if summary.is_empty() || summary.len() > MAX_FIELD {
            return reply(StatusCode::BAD_REQUEST, "give the task a title");
        }
        properties.push(("SUMMARY", format!("SUMMARY:{}\r\n", escape(summary))));
    }
    if let Some(notes) = &change.notes {
        if notes.len() > MAX_FIELD {
            return reply(StatusCode::BAD_REQUEST, "the note is too long");
        }
        let notes = notes.trim();
        properties.push((
            "DESCRIPTION",
            if notes.is_empty() {
                String::new()
            } else {
                format!("DESCRIPTION:{}\r\n", escape(notes))
            },
        ));
    }
    if let Some(due) = &change.due {
        let due = due.trim();
        if !due.is_empty() && !valid_day(due) {
            return reply(StatusCode::BAD_REQUEST, "check the due date");
        }
        properties.push((
            "DUE",
            if due.is_empty() {
                String::new()
            } else {
                format!("DUE;VALUE=DATE:{}\r\n", due.replace('-', ""))
            },
        ));
    }
    let result = tokio::task::spawn_blocking(move || {
        let dir = state.tasks_dir(&user);
        let path = dir.join(format!("{uid}.ics"));
        let _guard = dir
            .is_dir()
            .then(|| crate::dav_server::lock_collection(&dir).ok())
            .flatten();
        let Ok(text) = std::fs::read_to_string(&path) else {
            return Err((StatusCode::NOT_FOUND, "not found"));
        };
        let out = properties.iter().fold(text, |text, (name, line)| {
            with_todo_property(&text, name, line)
        });
        if !crate::dav_server::fits(&path, out.len()) {
            return Err((StatusCode::INSUFFICIENT_STORAGE, "the task list is full"));
        }
        crate::util::write_atomic(&path, out.as_bytes(), 0o600)
            .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "tasks unavailable"))
    })
    .await;
    match result {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err((status, message))) => reply(status, message),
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
    let result = tokio::task::spawn_blocking(move || {
        let dir = state.tasks_dir(&user);
        let _guard = dir
            .is_dir()
            .then(|| crate::dav_server::lock_collection(&dir).ok())
            .flatten();
        std::fs::remove_file(dir.join(format!("{uid}.ics")))
    })
    .await;
    match result {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(_)) => reply(StatusCode::NOT_FOUND, "not found"),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "tasks unavailable"),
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
    match tokio::task::spawn_blocking(move || shares_of(&state.dir(&user, Kind::Calendar))).await {
        Ok(shares) => Json(json!({ "shares": shares })).into_response(),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "calendar unavailable"),
    }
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
    match tokio::task::spawn_blocking(move || {
        state.dir(&user, Kind::Calendar);
        crate::dav_server::set_shares(&state.root, &user, Kind::Calendar, "default", &shares)
    })
    .await
    {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        _ => reply(StatusCode::SERVICE_UNAVAILABLE, "calendar unavailable"),
    }
}

#[derive(Deserialize)]
struct FreeBusyQuery {
    from: String,
    to: String,
    #[serde(default)]
    attendees: String,
}

/// Longest free/busy range the web client may ask for.
const MAX_FREEBUSY_DAYS: i64 = 31;

/// Free/busy of up to [`MAX_INVITEES`] addresses (see [`crate::freebusy`]):
/// `known: false` for anything the user may not see, whatever the reason.
async fn free_busy(
    State(state): State<Arc<PimState>>,
    headers: HeaderMap,
    Query(query): Query<FreeBusyQuery>,
) -> Response {
    let Some(user) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let (Ok(from), Ok(to)) = (
        query.from.trim().parse::<jiff::Timestamp>(),
        query.to.trim().parse::<jiff::Timestamp>(),
    ) else {
        return reply(StatusCode::BAD_REQUEST, "check the time range");
    };
    if to <= from || to.duration_since(from).as_secs() > MAX_FREEBUSY_DAYS * 86_400 {
        return reply(StatusCode::BAD_REQUEST, "ask for at most 31 days");
    }
    let mut attendees: Vec<String> = Vec::new();
    for address in query
        .attendees
        .split(',')
        .map(str::trim)
        .filter(|a| !a.is_empty())
    {
        let address = address.to_ascii_lowercase();
        if address.len() > 320 {
            return reply(StatusCode::BAD_REQUEST, "check the attendees");
        }
        if !attendees.contains(&address) {
            attendees.push(address);
        }
    }
    if attendees.len() > MAX_INVITEES {
        return reply(StatusCode::BAD_REQUEST, "ask for at most 20 attendees");
    }
    if !crate::freebusy::rate_ok(&user, std::time::Instant::now()) {
        return reply(
            StatusCode::TOO_MANY_REQUESTS,
            "too many free/busy queries, wait a minute",
        );
    }
    // Mailboxes (not aliases) among them; no database: all unknown.
    let mailboxes: Vec<String> = match &state.pool {
        Some(pool) => match sqlx::query_scalar(
            "SELECT lower(address) FROM rmail.identity_recipient_users \
             WHERE lower(address) = ANY($1) AND NOT coalesce(redirect_only, false) \
             AND NOT coalesce(disabled, false)",
        )
        .bind(&attendees)
        .fetch_all(pool)
        .await
        {
            Ok(rows) => rows,
            Err(_) => return reply(StatusCode::SERVICE_UNAVAILABLE, "free/busy unavailable"),
        },
        None => Vec::new(),
    };
    let root = state.root.clone();
    let answers = tokio::task::spawn_blocking(move || {
        attendees
            .iter()
            .map(|address| {
                let mailbox = |a: &str| mailboxes.iter().find(|m| *m == a).cloned();
                match crate::freebusy::lookup(&root, &user, address, mailbox, from, to) {
                    Some(busy) => json!({
                        "address": address,
                        "known": true,
                        "busy": busy.iter().map(|b| json!({
                            "start": b.start.to_string(),
                            "end": b.end.to_string(),
                            "tentative": b.tentative,
                        })).collect::<Vec<_>>(),
                    }),
                    None => json!({ "address": address, "known": false }),
                }
            })
            .collect::<Vec<_>>()
    })
    .await;
    match answers {
        Ok(answers) => Json(json!({ "attendees": answers })).into_response(),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "free/busy unavailable"),
    }
}

/// Rooms and equipment of the user's domain, for the invite dialog.
async fn list_resources(State(state): State<Arc<PimState>>, headers: HeaderMap) -> Response {
    let Some(user) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let Some(pool) = &state.pool else {
        return Json(json!({ "resources": [] })).into_response();
    };
    let domain = user.rsplit_once('@').map_or("", |(_, d)| d).to_owned();
    type Row = (String, Option<String>, String, Option<i32>);
    let rows: Result<Vec<Row>, _> = sqlx::query_as(
        "SELECT r.address, m.name, r.kind, r.capacity FROM rmail.mailbox_resources r \
         JOIN rmail.admin_mailbox_list($1) m ON lower(m.address) = r.address \
         WHERE NOT m.disabled ORDER BY r.kind DESC, r.address",
    )
    .bind(&domain)
    .fetch_all(pool)
    .await;
    match rows {
        Ok(rows) => Json(json!({
            "resources": rows
                .into_iter()
                .map(|(address, name, kind, capacity)| json!({
                    "address": address,
                    "name": name.unwrap_or_default(),
                    "kind": kind,
                    "capacity": capacity,
                }))
                .collect::<Vec<_>>(),
        }))
        .into_response(),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "resources unavailable"),
    }
}

async fn get_sharing(State(state): State<Arc<PimState>>, headers: HeaderMap) -> Response {
    let Some(user) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    match tokio::task::spawn_blocking(move || crate::freebusy::opted_in(&state.root, &user)).await {
        Ok(opted_in) => Json(json!({ "other_domains": opted_in })).into_response(),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "calendar unavailable"),
    }
}

#[derive(Deserialize)]
struct SharingRequest {
    other_domains: bool,
}

async fn put_sharing(
    State(state): State<Arc<PimState>>,
    headers: HeaderMap,
    Json(request): Json<SharingRequest>,
) -> Response {
    let Some(user) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    match tokio::task::spawn_blocking(move || {
        crate::freebusy::set_opt_in(&state.root, &user, request.other_domains)
    })
    .await
    {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        _ => reply(StatusCode::SERVICE_UNAVAILABLE, "calendar unavailable"),
    }
}

async fn list_contacts(State(state): State<Arc<PimState>>, headers: HeaderMap) -> Response {
    let Some(user) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let contacts: Option<Vec<Value>> = tokio::task::spawn_blocking(move || {
        let dir = state.dir(&user, Kind::Contacts);
        Some(
            files(&dir, ".vcf")?
                .into_iter()
                .map(|(file, text)| contact_json(&file, &text))
                .collect(),
        )
    })
    .await
    .ok()
    .flatten();
    let Some(contacts) = contacts else {
        return reply(
            StatusCode::INSUFFICIENT_STORAGE,
            "contacts too large to show",
        );
    };
    Json(json!({ "contacts": contacts })).into_response()
}

/// One email address or phone number with its label (`Work`, `Home`,
/// `Mobile`, `Fax`, `Other`).
#[derive(Deserialize, Clone, Debug)]
struct Labeled {
    #[serde(rename = "type", default)]
    kind: String,
    value: String,
}

/// Contact fields the web UI edits. On update only the fields present are
/// rewritten; everything else in the card (photos, fields other apps set)
/// stays as it is.
#[derive(Deserialize, Default, Debug)]
struct ContactFields {
    first: Option<String>,
    last: Option<String>,
    org: Option<String>,
    title: Option<String>,
    emails: Option<Vec<Labeled>>,
    phones: Option<Vec<Labeled>>,
    address: Option<String>,
    birthday: Option<String>,
    note: Option<String>,
    favorite: Option<bool>,
    groups: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct NewContact {
    /// Display name for clients that send one field (first/last win).
    #[serde(default)]
    name: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    phone: String,
    #[serde(flatten)]
    fields: ContactFields,
}

const MAX_CONTACT_VALUES: usize = 20;

/// A vCard property name without its group prefix (`item1.EMAIL` -> `EMAIL`).
fn bare_name(name: &str) -> &str {
    name.rsplit('.').next().unwrap_or(name)
}

/// Unescaped components of a structured value (`N`, `ADR`): split on
/// unescaped semicolons.
pub(crate) fn components(raw: &str) -> Vec<String> {
    let mut parts = vec![String::new()];
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        match c {
            ';' => parts.push(String::new()),
            '\\' => {
                if let Some(last) = parts.last_mut() {
                    last.push(c);
                    last.extend(chars.next());
                }
            }
            _ => {
                if let Some(last) = parts.last_mut() {
                    last.push(c);
                }
            }
        }
    }
    parts
        .iter()
        .map(|p| unescape(p).trim().to_owned())
        .collect()
}

/// The label of an `EMAIL` or `TEL` line from its parameters.
fn label_of(params: &str, phone: bool) -> &'static str {
    let p = params.to_ascii_uppercase();
    if phone && p.contains("FAX") {
        "Fax"
    } else if phone && p.contains("CELL") {
        "Mobile"
    } else if p.contains("HOME") {
        "Home"
    } else if p.contains("WORK") {
        "Work"
    } else {
        "Other"
    }
}

/// `YYYY-MM-DD` from a `BDAY` value (`19790211`, `1979-02-11`, with a time).
fn birthday_of(value: &str) -> String {
    let v = value.trim();
    let digits: String = v
        .chars()
        .take_while(|c| *c != 'T')
        .filter(|c| c.is_ascii_digit())
        .collect();
    if digits.len() == 8 && !v.starts_with("--") {
        format!("{}-{}-{}", &digits[..4], &digits[4..6], &digits[6..8])
    } else {
        String::new()
    }
}

/// One contact for the web UI. `name`, `email`, `phone` and `org` stay for
/// older callers (autocomplete, the compose address list).
fn contact_json(file: &str, text: &str) -> Value {
    let raw = raw_lines(text);
    let find = |name: &str| raw.iter().find(|(n, _, _)| bare_name(n) == name);
    let value = |name: &str| {
        find(name)
            .map(|(_, _, v)| unescape(v).trim().to_owned())
            .unwrap_or_default()
    };
    let labeled = |name: &str, phone: bool| -> Vec<Value> {
        raw.iter()
            .filter(|(n, _, v)| bare_name(n) == name && !v.trim().is_empty())
            .map(|(_, params, v)| json!({ "type": label_of(params, phone), "value": unescape(v).trim() }))
            .collect()
    };
    let n = find("N").map(|(_, _, v)| components(v)).unwrap_or_default();
    let address = find("ADR")
        .map(|(_, _, v)| {
            components(v)
                .into_iter()
                .filter(|c| !c.is_empty())
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    let emails = labeled("EMAIL", false);
    let phones = labeled("TEL", true);
    let org = find("ORG")
        .map(|(_, _, v)| {
            components(v)
                .into_iter()
                .filter(|c| !c.is_empty())
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    json!({
        "uid": file.trim_end_matches(".vcf"),
        "name": value("FN"),
        "first": n.get(1).cloned().unwrap_or_default(),
        "last": n.first().cloned().unwrap_or_default(),
        "email": emails.first().and_then(|e| e["value"].as_str()).unwrap_or_default(),
        "phone": phones.first().and_then(|e| e["value"].as_str()).unwrap_or_default(),
        "emails": emails,
        "phones": phones,
        "org": org,
        "title": value("TITLE"),
        "address": address,
        "birthday": birthday_of(&value("BDAY")),
        "note": value("NOTE"),
        "favorite": value("X-RMAIL-FAVORITE").eq_ignore_ascii_case("true"),
        "groups": groups_of(text),
    })
}

fn plain_text(value: &str, max: usize, multiline: bool) -> Result<String, &'static str> {
    let value = value.trim();
    if value.chars().count() > max
        || value
            .chars()
            .any(|c| c.is_control() && !(multiline && (c == '\n' || c == '\r' || c == '\t')))
    {
        return Err("a field is too long or contains control characters");
    }
    Ok(value.replace("\r\n", "\n").replace('\r', "\n"))
}

/// The replacement lines for every field present in `f` (an empty string
/// removes that property). `names` is `(first, last)` when either is given.
fn contact_properties(f: &ContactFields) -> Result<Vec<(&'static str, String)>, &'static str> {
    let mut out = Vec::new();
    if let Some(org) = &f.org {
        let org = plain_text(org, 200, false)?;
        out.push((
            "ORG",
            if org.is_empty() {
                String::new()
            } else {
                format!("ORG:{}\r\n", escape(&org))
            },
        ));
    }
    if let Some(title) = &f.title {
        let title = plain_text(title, 200, false)?;
        out.push((
            "TITLE",
            if title.is_empty() {
                String::new()
            } else {
                format!("TITLE:{}\r\n", escape(&title))
            },
        ));
    }
    if let Some(emails) = &f.emails {
        if emails.len() > MAX_CONTACT_VALUES {
            return Err("at most 20 email addresses");
        }
        let mut lines = String::new();
        for email in emails {
            let v = email.value.trim();
            if v.is_empty() {
                continue;
            }
            let valid = v.len() <= 254
                && v.split_once('@')
                    .is_some_and(|(l, d)| !l.is_empty() && d.contains('.'))
                && !v.chars().any(|c| {
                    c.is_whitespace() || c.is_control() || matches!(c, ',' | ';' | '<' | '>' | '"')
                });
            if !valid {
                return Err("check the email addresses");
            }
            let kind = match email.kind.as_str() {
                "Work" => ",WORK",
                "Home" => ",HOME",
                _ => "",
            };
            lines.push_str(&format!("EMAIL;TYPE=INTERNET{kind}:{v}\r\n"));
        }
        out.push(("EMAIL", lines));
    }
    if let Some(phones) = &f.phones {
        if phones.len() > MAX_CONTACT_VALUES {
            return Err("at most 20 phone numbers");
        }
        let mut lines = String::new();
        for phone in phones {
            let v = phone.value.trim();
            if v.is_empty() {
                continue;
            }
            if v.len() > 40
                || !v
                    .chars()
                    .all(|c| c.is_ascii_digit() || " +()-./".contains(c))
            {
                return Err("check the phone numbers");
            }
            let kind = match phone.kind.as_str() {
                "Mobile" => "CELL",
                "Home" => "HOME,VOICE",
                "Fax" => "FAX",
                "Work" => "WORK,VOICE",
                _ => "VOICE",
            };
            lines.push_str(&format!("TEL;TYPE={kind}:{v}\r\n"));
        }
        out.push(("TEL", lines));
    }
    if let Some(address) = &f.address {
        let address = plain_text(address, 300, false)?;
        out.push((
            "ADR",
            if address.is_empty() {
                String::new()
            } else {
                format!("ADR;TYPE=HOME:;;{};;;;\r\n", escape(&address))
            },
        ));
    }
    if let Some(birthday) = &f.birthday {
        let b = birthday.trim();
        let line = if b.is_empty() {
            String::new()
        } else {
            let ok = b.len() == 10
                && b.as_bytes()[4] == b'-'
                && b.as_bytes()[7] == b'-'
                && time::Month::try_from(b[5..7].parse::<u8>().unwrap_or(0))
                    .ok()
                    .zip(b[..4].parse::<i32>().ok())
                    .and_then(|(m, y)| {
                        time::Date::from_calendar_date(y, m, b[8..10].parse().unwrap_or(0)).ok()
                    })
                    .is_some();
            if !ok {
                return Err("check the birthday");
            }
            format!("BDAY:{b}\r\n")
        };
        out.push(("BDAY", line));
    }
    if let Some(note) = &f.note {
        let note = plain_text(note, 4000, true)?;
        out.push((
            "NOTE",
            if note.is_empty() {
                String::new()
            } else {
                format!("NOTE:{}\r\n", escape(&note))
            },
        ));
    }
    if let Some(favorite) = f.favorite {
        out.push((
            "X-RMAIL-FAVORITE",
            if favorite {
                "X-RMAIL-FAVORITE:TRUE\r\n".to_owned()
            } else {
                String::new()
            },
        ));
    }
    if let Some(groups) = &f.groups {
        out.push((
            "CATEGORIES",
            categories_line(groups).ok_or("check the group names")?,
        ));
    }
    Ok(out)
}

/// `N` and `FN` for a first and last name; the display name falls back to
/// `fallback` (company or email) when both are empty.
fn name_properties(
    first: &str,
    last: &str,
    fallback: &str,
) -> Result<[(&'static str, String); 2], &'static str> {
    let first = plain_text(first, 100, false)?;
    let last = plain_text(last, 100, false)?;
    let display = format!("{first} {last}").trim().to_owned();
    let display = if display.is_empty() {
        fallback.trim().to_owned()
    } else {
        display
    };
    if display.is_empty() {
        return Err("enter a name, a company or an email address");
    }
    Ok([
        (
            "N",
            format!("N:{};{};;;\r\n", escape(&last), escape(&first)),
        ),
        ("FN", format!("FN:{}\r\n", escape(&display))),
    ])
}

/// `card` with each `(property, replacement)` applied.
fn with_properties(card: &str, properties: &[(&'static str, String)]) -> String {
    properties
        .iter()
        .fold(card.to_owned(), |card, (name, replacement)| {
            with_property(&card, name, replacement)
        })
}

/// The groups of a card: every `CATEGORIES` line, split on unescaped commas
/// (`Smith\, Inc` is one group).
fn groups_of(card: &str) -> Vec<String> {
    let mut groups = Vec::new();
    for (_, _, value) in raw_lines(card).iter().filter(|l| l.0 == "CATEGORIES") {
        let mut current = String::new();
        let mut chars = value.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => {
                    current.push(c);
                    current.extend(chars.next());
                }
                ',' => groups.push(std::mem::take(&mut current)),
                _ => current.push(c),
            }
        }
        groups.push(current);
    }
    groups
        .iter()
        .map(|g| unescape(g).trim().to_owned())
        .filter(|g| !g.is_empty())
        .collect()
}

/// `CATEGORIES:` line for `groups`, or `None` when a group name is unusable.
fn categories_line(groups: &[String]) -> Option<String> {
    let mut names: Vec<&str> = Vec::new();
    for group in groups.iter().map(|g| g.trim()).filter(|g| !g.is_empty()) {
        if group.chars().count() > 60 || group.chars().any(|c| c.is_control() || c == ',') {
            return None;
        }
        if !names.iter().any(|n| n.eq_ignore_ascii_case(group)) {
            names.push(group);
        }
    }
    if names.len() > 20 {
        return None;
    }
    if names.is_empty() {
        return Some(String::new());
    }
    let escaped: Vec<String> = names.iter().map(|n| escape(n)).collect();
    Some(format!("CATEGORIES:{}\r\n", escaped.join(",")))
}

async fn create_contact(
    State(state): State<Arc<PimState>>,
    headers: HeaderMap,
    Json(contact): Json<NewContact>,
) -> Response {
    let Some(user) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let mut fields = contact.fields;
    // Older single-field clients: name, email and phone.
    if fields.emails.is_none() && !contact.email.trim().is_empty() {
        fields.emails = Some(vec![Labeled {
            kind: "Other".into(),
            value: contact.email.clone(),
        }]);
    }
    if fields.phones.is_none() && !contact.phone.trim().is_empty() {
        fields.phones = Some(vec![Labeled {
            kind: "Other".into(),
            value: contact.phone.clone(),
        }]);
    }
    let (first, last) = match (&fields.first, &fields.last) {
        (None, None) => (String::new(), contact.name.trim().to_owned()),
        (first, last) => (
            first.clone().unwrap_or_default(),
            last.clone().unwrap_or_default(),
        ),
    };
    let fallback = fields
        .org
        .clone()
        .filter(|o| !o.trim().is_empty())
        .or_else(|| {
            fields
                .emails
                .as_ref()
                .and_then(|e| e.iter().find(|e| !e.value.trim().is_empty()))
                .map(|e| e.value.clone())
        })
        .unwrap_or_default();
    let names = match name_properties(&first, &last, &fallback) {
        Ok(names) => names,
        Err(message) => return reply(StatusCode::BAD_REQUEST, message),
    };
    let properties = match contact_properties(&fields) {
        Ok(properties) => properties,
        Err(message) => return reply(StatusCode::BAD_REQUEST, message),
    };
    let uid = new_uid();
    let vcf = with_properties(
        &format!("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:{uid}\r\nEND:VCARD\r\n"),
        &[names.to_vec(), properties].concat(),
    );
    let written = tokio::task::spawn_blocking(move || {
        let dir = state.dir(&user, Kind::Contacts);
        let path = dir.join(format!("{uid}.vcf"));
        let _guard = crate::dav_server::lock_collection(&dir)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if !crate::dav_server::fits(&path, vcf.len()) {
            return Err(StatusCode::INSUFFICIENT_STORAGE);
        }
        crate::util::write_atomic(&path, vcf.as_bytes(), 0o600)
            .map(|()| uid)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    })
    .await;
    match written {
        Ok(Ok(uid)) => (StatusCode::CREATED, Json(json!({ "uid": uid }))).into_response(),
        Ok(Err(StatusCode::INSUFFICIENT_STORAGE)) => {
            reply(StatusCode::INSUFFICIENT_STORAGE, "the address book is full")
        }
        _ => reply(StatusCode::SERVICE_UNAVAILABLE, "contacts unavailable"),
    }
}

async fn delete_contact(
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
    let result = tokio::task::spawn_blocking(move || {
        let dir = state.dir(&user, Kind::Contacts);
        let _guard = dir
            .is_dir()
            .then(|| crate::dav_server::lock_collection(&dir).ok())
            .flatten();
        std::fs::remove_file(dir.join(format!("{uid}.vcf")))
    })
    .await;
    match result {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(_)) => reply(StatusCode::NOT_FOUND, "not found"),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "contacts unavailable"),
    }
}

/// `card` with every `property` line replaced by `replacement` (may be empty),
/// which goes right before `END:VCARD`.
fn with_property(card: &str, property: &str, replacement: &str) -> String {
    let mut out = String::with_capacity(card.len() + replacement.len());
    let mut dropping = false;
    for line in card.split_inclusive('\n') {
        // Folded continuation lines belong to the line before them.
        if line.starts_with([' ', '\t']) {
            if !dropping {
                out.push_str(line);
            }
            continue;
        }
        let name = line.split([':', ';']).next().unwrap_or("");
        dropping = bare_name(name.trim()).eq_ignore_ascii_case(property);
        if dropping {
            continue;
        }
        if line.trim_end().eq_ignore_ascii_case("END:VCARD") {
            out.push_str(replacement);
        }
        out.push_str(line);
    }
    out
}

/// Change the fields present in the request; everything else in the card
/// (including fields other apps set) is kept.
async fn update_contact(
    State(state): State<Arc<PimState>>,
    headers: HeaderMap,
    UrlPath(uid): UrlPath<String>,
    Json(update): Json<ContactFields>,
) -> Response {
    let Some(user) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    if !safe_uid(&uid) {
        return reply(StatusCode::BAD_REQUEST, "invalid id");
    }
    let mut properties = match contact_properties(&update) {
        Ok(properties) => properties,
        Err(message) => return reply(StatusCode::BAD_REQUEST, message),
    };
    let result = tokio::task::spawn_blocking(move || {
        let dir = state.dir(&user, Kind::Contacts);
        let path = dir.join(format!("{uid}.vcf"));
        let _guard = dir
            .is_dir()
            .then(|| crate::dav_server::lock_collection(&dir).ok())
            .flatten();
        let Ok(card) = std::fs::read_to_string(&path) else {
            return Err((StatusCode::NOT_FOUND, "not found"));
        };
        if update.first.is_some() || update.last.is_some() {
            let current = contact_json(&uid, &card);
            let pick = |new: &Option<String>, key: &str| {
                new.clone()
                    .unwrap_or_else(|| current[key].as_str().unwrap_or_default().to_owned())
            };
            let org = pick(&update.org, "org");
            let fallback = if org.trim().is_empty() {
                current["email"].as_str().unwrap_or_default().to_owned()
            } else {
                org
            };
            match name_properties(
                &pick(&update.first, "first"),
                &pick(&update.last, "last"),
                &fallback,
            ) {
                Ok(names) => properties.extend(names),
                Err(message) => return Err((StatusCode::BAD_REQUEST, message)),
            }
        }
        let card = with_properties(&card, &properties);
        if !crate::dav_server::fits(&path, card.len()) {
            return Err((StatusCode::INSUFFICIENT_STORAGE, "the address book is full"));
        }
        crate::util::write_atomic(&path, card.as_bytes(), 0o600)
            .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "contacts unavailable"))
    })
    .await;
    match result {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err((status, message))) => reply(status, message),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "contacts unavailable"),
    }
}

/// The `BEGIN:VCARD` .. `END:VCARD` blocks of an uploaded file, with CRLF lines.
fn split_vcards(text: &str) -> Vec<String> {
    let mut cards = Vec::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.trim().eq_ignore_ascii_case("BEGIN:VCARD") {
            current = Some(String::new());
        }
        if let Some(card) = current.as_mut() {
            card.push_str(line);
            card.push_str("\r\n");
        }
        if line.trim().eq_ignore_ascii_case("END:VCARD")
            && let Some(card) = current.take()
        {
            cards.push(card);
        }
    }
    cards
}

/// One imported card ready to store: its file id and text. A card needs a
/// name or an email address; a missing `FN` (which the lists show) is filled
/// in from `N` or the address. A missing or unusable `UID` becomes a hash of
/// the card, so importing the same card again finds the same file, and the
/// stored `UID` line is rewritten to match.
fn import_card(card: &str) -> Option<(String, String)> {
    if card.len() > MAX_CARD_BYTES {
        return None;
    }
    let raw_fields = raw_lines(card);
    let get_raw = |name: &str| {
        raw_fields
            .iter()
            .find(|(n, _, _)| n == name)
            .map(|(_, _, v)| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    let fields = lines(card);
    let get = |name: &str| {
        fields
            .iter()
            .find(|(n, _, _)| n == name)
            .map(|(_, _, v)| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    let name = get_raw("N")
        .map(|n| {
            // N is family;given;additional;prefix;suffix.
            let parts = components(&n);
            let given = parts.get(1).map(String::as_str).unwrap_or("");
            format!(
                "{given} {}",
                parts.first().map(String::as_str).unwrap_or("")
            )
            .trim()
            .to_owned()
        })
        .filter(|n| !n.is_empty());
    let display = get("FN").or(name).or_else(|| get("EMAIL"))?;
    let mut text = card.to_owned();
    if get("FN").is_none() {
        text = with_property(&text, "FN", &format!("FN:{}\r\n", escape(&display)));
    }
    let uid = match get("UID") {
        Some(uid) if safe_uid(&uid) => uid,
        _ => {
            let uid = crate::activesync::content_hash(card);
            text = with_property(&text, "UID", &format!("UID:{uid}\r\n"));
            uid
        }
    };
    Some((uid, text))
}

#[derive(Deserialize)]
struct ImportRequest {
    vcf: String,
}

async fn import_contacts(
    State(state): State<Arc<PimState>>,
    headers: HeaderMap,
    Json(request): Json<ImportRequest>,
) -> Response {
    let Some(user) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    if request.vcf.len() > MAX_IMPORT_BYTES {
        return reply(
            StatusCode::PAYLOAD_TOO_LARGE,
            "the file is larger than 4 MB",
        );
    }
    let cards = split_vcards(&request.vcf);
    if cards.is_empty() || cards.len() > MAX_IMPORT_CARDS {
        return reply(
            StatusCode::BAD_REQUEST,
            "choose a .vcf file with 1 to 5000 contacts",
        );
    }
    let counts = tokio::task::spawn_blocking(move || {
        let dir = state.dir(&user, Kind::Contacts);
        let (mut imported, mut skipped) = (0usize, 0usize);
        let mut usage = crate::dav_server::Usage::of(&dir, "vcf");
        for card in cards {
            let Some((uid, text)) = import_card(&card) else {
                skipped += 1;
                continue;
            };
            let path = dir.join(format!("{uid}.vcf"));
            if path.exists() || !usage.admit(None, text.len()) {
                skipped += 1;
                continue;
            }
            // Importing the same file twice must not duplicate or overwrite.
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let created = match opts.open(&path) {
                // A half-written card is removed, never left behind.
                Ok(mut file) => {
                    let written = std::io::Write::write_all(&mut file, text.as_bytes()).is_ok()
                        && file.sync_all().is_ok();
                    drop(file);
                    if !written {
                        let _ = std::fs::remove_file(&path);
                    }
                    written
                }
                Err(_) => false,
            };
            if created {
                imported += 1;
            } else {
                skipped += 1;
            }
        }
        (imported, skipped)
    })
    .await;
    match counts {
        Ok((imported, skipped)) => {
            Json(json!({ "imported": imported, "skipped": skipped })).into_response()
        }
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "contacts unavailable"),
    }
}

#[derive(Deserialize)]
struct ExportQuery {
    group: Option<String>,
}

/// All contacts (or one group) as a single .vcf file.
async fn export_contacts(
    State(state): State<Arc<PimState>>,
    headers: HeaderMap,
    Query(query): Query<ExportQuery>,
) -> Response {
    let Some(user) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let group = query.group.filter(|g| !g.trim().is_empty());
    let text = tokio::task::spawn_blocking(move || {
        let dir = state.dir(&user, Kind::Contacts);
        let mut out = String::new();
        for (_, card) in files(&dir, ".vcf")? {
            let in_group = group.as_deref().is_none_or(|wanted| {
                groups_of(&card)
                    .iter()
                    .any(|g| g.eq_ignore_ascii_case(wanted.trim()))
            });
            if in_group {
                out.push_str(card.trim_end());
                out.push_str("\r\n");
            }
        }
        Some(out)
    })
    .await
    .ok()
    .flatten();
    let Some(text) = text else {
        return reply(
            StatusCode::INSUFFICIENT_STORAGE,
            "contacts too large to export",
        );
    };
    (
        [
            (
                axum::http::header::CONTENT_TYPE,
                "text/vcard; charset=utf-8",
            ),
            (
                axum::http::header::CONTENT_DISPOSITION,
                "attachment; filename=\"contacts.vcf\"",
            ),
        ],
        text,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    #[test]
    fn due_task_reminders_are_mailed_once() {
        let dir = tempfile::tempdir().unwrap();
        let dav = dir.path().join("dav");
        let mail = dir.path().join("mail");
        let tasks = dav
            .join("anna@example.test")
            .join("calendars")
            .join("tasks");
        std::fs::create_dir_all(&tasks).unwrap();
        let task = |uid: &str, trigger: &str, status: &str| {
            format!(
                "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTODO\r\nUID:{uid}\r\nSUMMARY:Pay the bill {uid}\r\nDUE;VALUE=DATE:20261122\r\n\
X-RMAIL-STEP;X-DONE=TRUE:Scan it\r\nSTATUS:{status}\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nDESCRIPTION:Reminder\r\n\
TRIGGER;VALUE=DATE-TIME:{trigger}\r\nEND:VALARM\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"
            )
        };
        std::fs::write(
            tasks.join("due.ics"),
            task("due", "20261122T080000Z", "NEEDS-ACTION"),
        )
        .unwrap();
        std::fs::write(
            tasks.join("later.ics"),
            task("later", "20261122T100000Z", "NEEDS-ACTION"),
        )
        .unwrap();
        std::fs::write(
            tasks.join("done.ics"),
            task("done", "20261122T080000Z", "COMPLETED"),
        )
        .unwrap();
        let now = trigger_instant("20261122T080030Z").unwrap();
        assert_eq!(send_due_reminders(&dav, &mail, "mail.example.test", now), 1);
        assert_eq!(
            send_due_reminders(&dav, &mail, "mail.example.test", now),
            0,
            "only once"
        );
        assert!(
            std::fs::read_to_string(tasks.join("due.ics"))
                .unwrap()
                .contains("X-RMAIL-REMINDED:20261122T080000Z")
        );
        let inbox = crate::user_mailbox::user_maildir_path(
            &mail,
            &crate::imap::AuthenticatedUser {
                username: "anna".into(),
                domain: Some("example.test".into()),
            },
        )
        .unwrap();
        // Delivered unread into the inbox itself (cur/ without the Seen flag).
        let delivered: Vec<_> = ["new", "cur"]
            .iter()
            .flat_map(|d| std::fs::read_dir(inbox.join(d)).into_iter().flatten())
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(delivered.len(), 1);
        let name = delivered[0].file_name().to_string_lossy().into_owned();
        let flags = name.split_once(":2,").map_or("", |(_, f)| f);
        assert!(!flags.contains('S'), "unread: {name}");
        let raw = std::fs::read(delivered[0].path()).unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(text.contains("From: To Do <todo@example.test>"));
        assert!(text.contains("Subject: Reminder: Pay the bill due"));
        let body = crate::mime::parts(&raw)[0].text();
        assert!(
            body.contains("Due: 2026-11-22") && body.contains("[x] Scan it"),
            "{body}"
        );
    }

    #[test]
    fn task_edits_keep_other_fields_and_alarms_apart() {
        let ics = concat!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTODO\r\nUID:t1\r\nDTSTAMP:20261101T080000Z\r\n",
            "SUMMARY:Pay the bill\r\nDESCRIPTION:From the phone\r\nX-APPLE-SORT-ORDER:5\r\n",
            "BEGIN:VALARM\r\nACTION:DISPLAY\r\nDESCRIPTION:Old alarm\r\nTRIGGER;VALUE=DATE-TIME:20261120T090000\r\nEND:VALARM\r\n",
            "STATUS:NEEDS-ACTION\r\nEND:VTODO\r\nEND:VCALENDAR\r\n",
        );
        let read = task_json(ics, "t1.ics").unwrap();
        assert_eq!(
            read["notes"], "From the phone",
            "the alarm's DESCRIPTION is not the note"
        );
        assert_eq!(read["reminder"], "2026-11-20T09:00:00");
        let change: TaskChange = serde_json::from_str(
            r#"{"important":true,"list":"Home","my_day":"2026-11-21","steps":[{"text":"Scan, then pay","done":true},{"text":"File it"}],
                "reminder":"2026-11-22T18:30","repeat":"monthly","order":2.5,"due":"2026-11-22","notes":"New note"}"#,
        )
        .unwrap();
        let mut properties = task_properties(&change.extras).unwrap();
        properties.push(("DESCRIPTION", "DESCRIPTION:New note\r\n".to_owned()));
        properties.push(("DUE", "DUE;VALUE=DATE:20261122\r\n".to_owned()));
        properties.extend(status_lines(true));
        let edited = properties
            .iter()
            .fold(ics.to_owned(), |t, (n, l)| with_todo_property(&t, n, l));
        assert!(!edited.contains("Old alarm"));
        assert_eq!(edited.matches("BEGIN:VALARM").count(), 1);
        assert!(
            edited.contains("X-APPLE-SORT-ORDER:5"),
            "other apps' fields stay"
        );
        assert!(edited.find("END:VTODO") > edited.find("TRIGGER;VALUE=DATE-TIME:20261122T183000"));
        let read = task_json(&edited, "t1.ics").unwrap();
        assert_eq!(read["important"], true);
        assert_eq!(read["list"], "Home");
        assert_eq!(read["my_day"], "2026-11-21");
        assert_eq!(read["steps"][0]["text"], "Scan, then pay");
        assert_eq!(read["steps"][0]["done"], true);
        assert_eq!(read["steps"][1]["done"], false);
        assert_eq!(read["reminder"], "2026-11-22T18:30:00");
        assert_eq!(read["repeat"], "monthly");
        assert_eq!(read["order"], 2.5);
        assert_eq!(read["due"], "2026-11-22");
        assert_eq!(read["notes"], "New note");
        assert_eq!(read["completed"], true);
        assert!(read["completed_at"].is_string());
        // Removing fields again.
        let clear: TaskChange = serde_json::from_str(
            r#"{"important":false,"list":"","my_day":"","steps":[],"reminder":"","repeat":"none"}"#,
        )
        .unwrap();
        let cleared = task_properties(&clear.extras)
            .unwrap()
            .iter()
            .fold(edited, |t, (n, l)| with_todo_property(&t, n, l));
        let read = task_json(&cleared, "t1.ics").unwrap();
        assert_eq!(read["important"], false);
        assert_eq!(read["list"], "");
        assert_eq!(read["steps"].as_array().unwrap().len(), 0);
        assert!(read["reminder"].is_null());
        assert_eq!(read["repeat"], "none");
        assert!(!cleared.contains("VALARM"));
        let bad: TaskChange = serde_json::from_str(r#"{"reminder":"2026-13-01T10:00"}"#).unwrap();
        assert!(task_properties(&bad.extras).is_err());
        assert_eq!(task_repeat("FREQ=WEEKLY;INTERVAL=2"), "custom");
    }

    #[test]
    fn non_ascii_times_do_not_panic() {
        assert_eq!(iso("20261201T1€0000"), "20261201T1€0000");
        assert_eq!(iso("20261201T100000Z"), "2026-12-01T10:00:00Z");
        // 16 bytes with `€` across byte 10: slicing `[..10]` used to panic.
        for reminder in ["2026-12-0€T1:0", "2026-12-01T10€Z", "2026-12-01T€:00"] {
            let bad: TaskChange =
                serde_json::from_value(serde_json::json!({ "reminder": reminder })).unwrap();
            assert!(task_properties(&bad.extras).is_err(), "{reminder}");
        }
    }

    #[test]
    fn contact_edits_replace_only_the_changed_fields() {
        let card = concat!(
            "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:c1\r\nN:Weber;Jonas;;;\r\nFN:Jonas Weber\r\n",
            "item1.EMAIL;type=INTERNET;type=WORK:jonas@old.example\r\nitem1.X-ABLabel:work\r\n",
            "TEL;TYPE=CELL:+43 664 1\r\nADR;TYPE=WORK:;;Stadtplatz 4;Wels;;4600;Austria\r\n",
            "PHOTO;ENCODING=b;TYPE=JPEG:AAAA\r\n BBBB\r\nX-CUSTOM:keep me\r\nEND:VCARD\r\n",
        );
        let read = contact_json("c1.vcf", card);
        assert_eq!(read["first"], "Jonas");
        assert_eq!(read["last"], "Weber");
        assert_eq!(read["emails"][0]["value"], "jonas@old.example");
        assert_eq!(read["emails"][0]["type"], "Work");
        assert_eq!(read["phones"][0]["type"], "Mobile");
        assert_eq!(read["address"], "Stadtplatz 4, Wels, 4600, Austria");
        let update: ContactFields = serde_json::from_str(
            r#"{"emails":[{"type":"Home","value":"j@new.example"},{"type":"Work","value":"jonas@work.example"}],
                "title":"Managing Director","birthday":"1979-11-02","note":"Line 1\nLine 2; ok","favorite":true}"#,
        )
        .unwrap();
        let edited = with_properties(card, &contact_properties(&update).unwrap());
        assert!(
            !edited.contains("jonas@old.example"),
            "grouped item1.EMAIL replaced"
        );
        assert!(edited.contains("EMAIL;TYPE=INTERNET,HOME:j@new.example\r\n"));
        assert!(
            edited.contains("PHOTO;ENCODING=b;TYPE=JPEG:AAAA\r\n BBBB\r\n"),
            "photo kept"
        );
        assert!(edited.contains("X-CUSTOM:keep me"));
        assert!(
            edited.contains("TEL;TYPE=CELL:+43 664 1"),
            "phones not sent, not touched"
        );
        let read = contact_json("c1.vcf", &edited);
        assert_eq!(read["title"], "Managing Director");
        assert_eq!(read["birthday"], "1979-11-02");
        assert_eq!(read["note"], "Line 1\nLine 2; ok");
        assert_eq!(read["favorite"], true);
        assert_eq!(read["emails"].as_array().unwrap().len(), 2);
        let bad: ContactFields =
            serde_json::from_str(r#"{"emails":[{"type":"Work","value":"not an address"}]}"#)
                .unwrap();
        assert!(contact_properties(&bad).is_err());
        let bad: ContactFields = serde_json::from_str(r#"{"birthday":"2026-02-30"}"#).unwrap();
        assert!(contact_properties(&bad).is_err());
        assert!(name_properties("", "", "").is_err());
        assert_eq!(
            name_properties("", "", "Acme GmbH").unwrap()[1].1,
            "FN:Acme GmbH\r\n"
        );
    }

    fn change(json: &str) -> EventChange {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn editing_an_event_moves_resizes_and_renames_it() {
        let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:a\r\nSUMMARY:Old\r\n\
DTSTART;TZID=Europe/Vienna:20261118T140000\r\nDTEND;TZID=Europe/Vienna:20261118T150000\r\n\
RRULE:FREQ=WEEKLY\r\nEXDATE;TZID=Europe/Vienna:20261125T140000\r\nLOCATION:Room\r\n\
BEGIN:VALARM\r\nTRIGGER:-PT15M\r\nACTION:DISPLAY\r\nEND:VALARM\r\nEND:VEVENT\r\n\
BEGIN:VEVENT\r\nUID:a\r\nRECURRENCE-ID;TZID=Europe/Vienna:20261202T140000\r\n\
DTSTART;TZID=Europe/Vienna:20261202T160000\r\nDTEND;TZID=Europe/Vienna:20261202T170000\r\n\
SUMMARY:Moved once\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        // A day later and 30 minutes earlier: series, exception and override move together.
        let moved = edited_event(
            ics,
            &change(r#"{"shift_minutes":1410,"summary":"New, title"}"#),
        )
        .unwrap();
        assert!(moved.contains("DTSTART;TZID=Europe/Vienna:20261119T133000\r\n"));
        assert!(moved.contains("DTEND;TZID=Europe/Vienna:20261119T143000\r\n"));
        assert!(moved.contains("EXDATE;TZID=Europe/Vienna:20261126T133000\r\n"));
        assert!(moved.contains("RECURRENCE-ID;TZID=Europe/Vienna:20261203T133000\r\n"));
        assert!(moved.contains("DTSTART;TZID=Europe/Vienna:20261203T153000\r\n"));
        assert!(moved.contains("SUMMARY:New\\, title\r\n"));
        assert!(
            moved.contains("SUMMARY:Moved once\r\n"),
            "the override keeps its own title"
        );
        assert!(moved.contains("TRIGGER:-PT15M\r\n"), "alarms stay");
        // The series end moves along, or the last occurrence falls after it.
        let rule = |rule: &str| ics.replace("RRULE:FREQ=WEEKLY", rule);
        let day_later = change(r#"{"shift_minutes":1410}"#);
        let timed = rule("RRULE:FREQ=WEEKLY;UNTIL=20261216T130000Z");
        let timed = edited_event(&timed, &day_later).unwrap();
        assert!(timed.contains("RRULE:FREQ=WEEKLY;UNTIL=20261217T123000Z\r\n"));
        let dated = edited_event(&rule("RRULE:FREQ=WEEKLY;UNTIL=20261216"), &day_later).unwrap();
        assert!(dated.contains("RRULE:FREQ=WEEKLY;UNTIL=20261217\r\n"));
        // BYDAY would keep the old weekday: only a move within the day or by weeks is taken.
        let weekdays = rule("RRULE:FREQ=WEEKLY;BYDAY=WE");
        assert!(edited_event(&weekdays, &day_later).is_err());
        let hour = edited_event(&weekdays, &change(r#"{"shift_minutes":60}"#)).unwrap();
        assert!(hour.contains("RRULE:FREQ=WEEKLY;BYDAY=WE\r\n"));
        let week_later = change(r#"{"shift_minutes":10080}"#);
        assert!(edited_event(&weekdays, &week_later).is_ok());
        assert!(edited_event(&rule("RRULE:FREQ=MONTHLY;BYDAY=3WE"), &week_later).is_err());
        assert!(edited_event(&rule("RRULE:FREQ=MONTHLY;BYMONTHDAY=18"), &day_later).is_err());
        // Across the end of summer time the UTC end moves by the local day, 25 hours.
        let autumn = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:c\r\nSUMMARY:Late\r\n\
DTSTART;TZID=Europe/Vienna:20261017T140000\r\nRRULE:FREQ=WEEKLY;UNTIL=20261024T120000Z\r\n\
END:VEVENT\r\nEND:VCALENDAR\r\n";
        let autumn = edited_event(autumn, &change(r#"{"shift_minutes":1440}"#)).unwrap();
        assert!(autumn.contains("RRULE:FREQ=WEEKLY;UNTIL=20261025T130000Z\r\n"));
        // Longer by 45 minutes, place removed, notes added.
        let longer = edited_event(
            &moved,
            &change(r#"{"extend_minutes":45,"location":"","description":"Agenda"}"#),
        )
        .unwrap();
        assert!(longer.contains("DTEND;TZID=Europe/Vienna:20261119T151500\r\n"));
        assert!(!longer.contains("LOCATION:"));
        assert!(longer.contains("DESCRIPTION:Agenda\r\nEND:VEVENT"));
        assert!(
            edited_event(&longer, &change(r#"{"extend_minutes":-200}"#)).is_err(),
            "end before start"
        );
        let all_day = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:b\r\nSUMMARY:Trip\r\nDTSTART;VALUE=DATE:20261118\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        assert!(edited_event(all_day, &change(r#"{"shift_minutes":30}"#)).is_err());
        let two_days = edited_event(
            all_day,
            &change(r#"{"shift_minutes":1440,"extend_minutes":1440}"#),
        )
        .unwrap();
        assert!(two_days.contains("DTSTART;VALUE=DATE:20261119\r\n"));
        assert!(two_days.contains("DTEND;VALUE=DATE:20261121\r\n"));
        let meeting = all_day.replace(
            "SUMMARY:Trip",
            "SUMMARY:Trip\r\nORGANIZER:mailto:boss@example.org",
        );
        assert!(edited_event(&meeting, &change(r#"{"summary":"Mine"}"#)).is_err());
    }

    use super::*;

    #[test]
    fn escape_round_trips_through_lines() {
        let value = "C:\\new, a;b\nline";
        let card = format!("BEGIN:VCARD\r\nNOTE:{}\r\nEND:VCARD\r\n", escape(value));
        let note = lines(&card).into_iter().find(|l| l.0 == "NOTE").unwrap();
        assert_eq!(note.2, value);
    }

    #[test]
    fn quoted_colon_in_params_does_not_split_the_value() {
        let ics = "ATTENDEE;CN=\"Smith: Bob\":mailto:x@example.com\r\n";
        assert_eq!(
            raw_lines(ics),
            vec![(
                "ATTENDEE".to_owned(),
                "CN=\"Smith: Bob\"".to_owned(),
                "mailto:x@example.com".to_owned()
            )]
        );
    }

    #[tokio::test]
    async fn anonymous_request_is_refused_before_the_body_is_read() {
        use tower::ServiceExt;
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
                crate::quarantine_store::QuarantineStore::open(&dir.path().join("q"), queue)
                    .unwrap(),
            ),
            crate::smtp_auth::SmtpAuthenticator::new(
                "postgres://u:p@127.0.0.1:1/x",
                crate::smtp_auth::SmtpAuthPolicy::default(),
            )
            .unwrap(),
            crate::submit::default_throttle(),
        ));
        let router = Arc::new(PimState::new(users, dir.path().join("dav"))).router();
        // A body that never arrives: reading it would hang the request.
        let body = axum::body::Body::from_stream(futures_util::stream::pending::<
            Result<axum::body::Bytes, std::io::Error>,
        >());
        let request = axum::http::Request::builder()
            .method("POST")
            .uri("/api/v1/user/contacts/import")
            .header(axum::http::header::CONTENT_TYPE, "application/json")
            .body(body)
            .unwrap();
        let response =
            tokio::time::timeout(std::time::Duration::from_secs(5), router.oneshot(request))
                .await
                .expect("refused without reading the body")
                .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn free_busy_api_checks_and_sharing() {
        use tower::ServiceExt;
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
                crate::quarantine_store::QuarantineStore::open(&dir.path().join("q"), queue)
                    .unwrap(),
            ),
            crate::smtp_auth::SmtpAuthenticator::new(
                "postgres://u:p@127.0.0.1:1/x",
                crate::smtp_auth::SmtpAuthPolicy::default(),
            )
            .unwrap(),
            crate::submit::default_throttle(),
        ));
        let session = users.session_for_test("fb@x.test");
        let router = Arc::new(PimState::new(users, dir.path().join("dav"))).router();
        let call = |method: &str, uri: String, body: &str| {
            let request = axum::http::Request::builder()
                .method(method)
                .uri(uri)
                .header(
                    axum::http::header::AUTHORIZATION,
                    format!("Bearer {session}"),
                )
                .header(axum::http::header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(body.to_owned()))
                .unwrap();
            let router = router.clone();
            async move {
                let response = router.oneshot(request).await.unwrap();
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                    .await
                    .unwrap();
                (
                    status,
                    serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null),
                )
            }
        };
        let fb = |range: &str, who: &str| {
            format!("/api/v1/user/calendar/freebusy?{range}&attendees={who}")
        };
        let day = "from=2026-11-02T00:00:00Z&to=2026-11-03T00:00:00Z";
        // Without a mailbox directory nobody is known, the user included.
        let (status, body) = call("GET", fb(day, "fb@x.test,nobody@y.test"), "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body["attendees"],
            json!([
                {"address": "fb@x.test", "known": false},
                {"address": "nobody@y.test", "known": false},
            ])
        );
        let long = "from=2026-11-01T00:00:00Z&to=2026-12-03T00:00:00Z";
        assert_eq!(
            call("GET", fb(long, "a@x.test"), "").await.0,
            StatusCode::BAD_REQUEST
        );
        let reversed = "from=2026-11-03T00:00:00Z&to=2026-11-02T00:00:00Z";
        assert_eq!(
            call("GET", fb(reversed, "a@x.test"), "").await.0,
            StatusCode::BAD_REQUEST
        );
        let many: Vec<String> = (0..21).map(|i| format!("p{i}@x.test")).collect();
        assert_eq!(
            call("GET", fb(day, &many.join(",")), "").await.0,
            StatusCode::BAD_REQUEST
        );
        // Opt-in to other domains round-trips.
        let sharing = || "/api/v1/user/calendar/freebusy-sharing".to_owned();
        assert_eq!(call("GET", sharing(), "").await.1["other_domains"], false);
        let on = call("PUT", sharing(), r#"{"other_domains":true}"#).await;
        assert_eq!(on.0, StatusCode::NO_CONTENT);
        assert_eq!(call("GET", sharing(), "").await.1["other_domains"], true);
        // Inviting needs the sending services (and a session grant).
        let invite = r#"{"summary":"Plan","start":"2026-11-02T09:00:00Z","end":"2026-11-02T10:00:00Z","attendees":["room@x.test"]}"#;
        let refused = call("POST", "/api/v1/user/calendar/events".into(), invite).await;
        assert_eq!(refused.0, StatusCode::SERVICE_UNAVAILABLE);
        let bad = r#"{"summary":"Plan","start":"2026-11-02T09:00:00Z","attendees":["x@y@z.test"]}"#;
        let bad = call("POST", "/api/v1/user/calendar/events".into(), bad).await;
        assert_eq!(bad.0, StatusCode::BAD_REQUEST);
    }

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
    fn vcard_import_groups_and_mapping() {
        let file = "junk before\nBEGIN:VCARD\nVERSION:3.0\nUID:abc-1\nFN:Ann Lee\nEMAIL:ann@x.test\nEND:VCARD\n\
BEGIN:VCARD\r\nVERSION:3.0\r\nN:Doe;John;;;\r\nTEL:123\r\nEND:VCARD\r\n\
BEGIN:VCARD\r\nVERSION:3.0\r\nUID:../evil\r\nEMAIL:only@x.test\r\nEND:VCARD\r\n\
BEGIN:VCARD\r\nVERSION:3.0\r\nTEL:5\r\nEND:VCARD\r\n";
        let cards = split_vcards(file);
        assert_eq!(cards.len(), 4);
        assert!(cards[0].starts_with("BEGIN:VCARD\r\nVERSION:3.0\r\n"));

        let (uid, text) = import_card(&cards[0]).unwrap();
        assert_eq!((uid.as_str(), text.as_str()), ("abc-1", cards[0].as_str()));
        // Missing FN and UID are added before END:VCARD.
        let (uid, text) = import_card(&cards[1]).unwrap();
        let fields = lines(&text);
        let get = |name: &str| fields.iter().find(|f| f.0 == name).map(|f| f.2.clone());
        assert_eq!(get("FN").as_deref(), Some("John Doe"));
        assert_eq!(get("UID"), Some(uid.clone()));
        assert!(text.ends_with("END:VCARD\r\n"));
        // An unsafe UID never becomes a file name.
        let (uid, text) = import_card(&cards[2]).unwrap();
        assert!(safe_uid(&uid) && !uid.contains('/'));
        assert!(text.contains("FN:only@x.test\r\n"));
        // ... and the stored UID line names the file id, not the unsafe one.
        let uids: Vec<String> = lines(&text)
            .into_iter()
            .filter(|f| f.0 == "UID")
            .map(|f| f.2)
            .collect();
        assert_eq!(uids, vec![uid]);
        // A UID-less card gets the same id on every import (so a re-import
        // finds the existing file); mixed-case END:VCARD still takes the fields.
        let card = "BEGIN:VCARD\r\nVERSION:3.0\r\nN:Doe;Jane;;;\r\nEnd:VCard\r\n";
        let (first, text) = import_card(card).unwrap();
        assert_eq!(import_card(card).unwrap().0, first);
        assert!(safe_uid(&first));
        assert_eq!(
            text,
            format!(
                "BEGIN:VCARD\r\nVERSION:3.0\r\nN:Doe;Jane;;;\r\nFN:Jane Doe\r\nUID:{first}\r\nEnd:VCard\r\n"
            )
        );
        // Neither name nor address: skipped.
        assert!(import_card(&cards[3]).is_none());

        let line = categories_line(&["Team".into(), "team".into(), " Family ".into()]).unwrap();
        assert_eq!(line, "CATEGORIES:Team,Family\r\n");
        assert!(categories_line(&["a,b".into()]).is_none());
        assert_eq!(categories_line(&[]).unwrap(), "");
        let card = "BEGIN:VCARD\r\nFN:A\r\nCATEGORIES:Old,\r\n More\r\nEND:VCARD\r\n";
        let updated = with_property(card, "CATEGORIES", &line);
        assert_eq!(
            updated,
            "BEGIN:VCARD\r\nFN:A\r\nCATEGORIES:Team,Family\r\nEND:VCARD\r\n"
        );
        assert_eq!(groups_of(&updated), vec!["Team", "Family"]);
        // Escaped commas stay inside a group; every CATEGORIES line counts.
        let card = "BEGIN:VCARD\r\nFN:A\r\nCATEGORIES:Smith\\, Inc,Team\r\ncategories:Golf\r\nEND:VCARD\r\n";
        assert_eq!(groups_of(card), vec!["Smith, Inc", "Team", "Golf"]);
        assert_eq!(
            with_property(card, "CATEGORIES", ""),
            "BEGIN:VCARD\r\nFN:A\r\nEND:VCARD\r\n"
        );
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

    const SERIES: &str = "BEGIN:VCALENDAR\r\nBEGIN:VTIMEZONE\r\nTZID:Europe/Vienna\r\n\
BEGIN:STANDARD\r\nDTSTART:19701025T030000\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n\
BEGIN:VEVENT\r\nUID:w\r\nSUMMARY:Standup\r\nDTSTART;TZID=Europe/Vienna:20261102T090000\r\n\
DTEND;TZID=Europe/Vienna:20261102T091500\r\nRRULE:FREQ=WEEKLY;COUNT=3\r\n\
EXDATE;TZID=Europe/Vienna:20261109T090000\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\n\
DESCRIPTION:Reminder\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\nEND:VEVENT\r\n\
BEGIN:VEVENT\r\nUID:w\r\nRECURRENCE-ID;TZID=Europe/Vienna:20261116T090000\r\n\
SUMMARY:Standup (moved)\r\nDTSTART;TZID=Europe/Vienna:20261116T100000\r\n\
DTEND;TZID=Europe/Vienna:20261116T101500\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

    #[test]
    fn reminders_parse_write_and_replace() {
        assert_eq!(trigger_minutes("", "-PT15M"), Some(15));
        assert_eq!(trigger_minutes("", "-P1D"), Some(1440));
        assert_eq!(trigger_minutes("", "PT0S"), Some(0));
        assert_eq!(trigger_minutes("RELATED=START", "-PT1H30M"), Some(90));
        assert_eq!(trigger_minutes("", "-P1W"), Some(10080));
        assert_eq!(trigger_minutes("RELATED=END", "-PT5M"), None);
        assert_eq!(trigger_minutes("VALUE=DATE-TIME", "20261101T000000Z"), None);
        assert_eq!(trigger_minutes("", "PT5M"), None);
        assert_eq!(trigger_minutes("", "-PT5"), None);
        assert_eq!(trigger_minutes("", "garbage"), None);
        assert_eq!(trigger_minutes("", "-P100000W"), Some(100_000 * 10_080));
        assert_eq!(trigger_minutes("", "-P100001W"), None);
        assert_eq!(trigger_minutes("", "-P9999999999999999W"), None);
        for (minutes, trigger) in [(0, "PT0S"), (15, "-PT15M"), (60, "-PT1H"), (1440, "-P1D")] {
            let block = alarm_block(minutes);
            assert!(
                block.contains(&format!("\r\nTRIGGER:{trigger}\r\n")),
                "{block}"
            );
            assert!(block.contains("ACTION:DISPLAY"));
            assert_eq!(trigger_minutes("", trigger), Some(minutes));
        }
        // The alarm's DESCRIPTION is not the event's, and the VTIMEZONE's
        // DTSTART is not the event's start.
        let event = event_json(SERIES, "a", "w.ics").unwrap();
        assert_eq!(event["reminder"], 15);
        assert_eq!(event["description"], "");
        assert_eq!(event["start"], "2026-11-02T09:00:00");
        let changed = with_reminder(SERIES, Some(30)).unwrap();
        let events = vevents(&changed);
        assert_eq!(events.len(), 2);
        for event in &events {
            assert_eq!(event.triggers, vec![(String::new(), "-PT30M".to_owned())]);
        }
        assert!(!changed.contains("-PT15M"));
        assert!(changed.contains("RRULE:FREQ=WEEKLY;COUNT=3\r\n"));
        let removed = with_reminder(&changed, None).unwrap();
        assert!(!removed.contains("VALARM"));
        assert_eq!(
            event_json(&removed, "a", "w.ics").unwrap()["reminder"],
            Value::Null
        );
        assert!(removed.contains("EXDATE;TZID=Europe/Vienna:20261109T090000\r\n"));
        assert!(with_reminder("BEGIN:VCARD\r\nEND:VCARD\r\n", Some(5)).is_none());
    }

    #[test]
    fn rrule_built_from_validated_fields() {
        let rule = |json: Value, params: &str, start: &str| {
            build_rrule(&serde_json::from_value(json).unwrap(), params, start)
        };
        let utc = "20261102T090000Z";
        assert_eq!(rule(json!({"freq": "none"}), "", utc), Ok(None));
        assert_eq!(
            rule(json!({"freq": "weekly"}), "", utc).unwrap().as_deref(),
            Some("FREQ=WEEKLY")
        );
        assert_eq!(
            rule(json!({"freq": "daily", "count": 5}), "", utc)
                .unwrap()
                .as_deref(),
            Some("FREQ=DAILY;COUNT=5")
        );
        // UNTIL has DTSTART's value type: the client's UTC instant for a
        // zoned or UTC start, a date or floating time otherwise.
        let until = json!({"freq": "monthly", "until": "2026-12-31",
            "until_utc": "2026-12-31T08:00:00.000Z"});
        assert_eq!(
            rule(until.clone(), "", utc).unwrap().as_deref(),
            Some("FREQ=MONTHLY;UNTIL=20261231T080000Z")
        );
        assert_eq!(
            rule(until.clone(), ";TZID=Europe/Vienna", "20261102T090000")
                .unwrap()
                .as_deref(),
            Some("FREQ=MONTHLY;UNTIL=20261231T080000Z")
        );
        assert_eq!(
            rule(until.clone(), ";VALUE=DATE", "20261102")
                .unwrap()
                .as_deref(),
            Some("FREQ=MONTHLY;UNTIL=20261231")
        );
        assert_eq!(
            rule(until, "", "20261102T090000").unwrap().as_deref(),
            Some("FREQ=MONTHLY;UNTIL=20261231T235959")
        );
        // A zoned start compares wall-clock dates: Tokyo 08:00 on the 2nd
        // is 23:00 UTC on the 1st, and the 2nd is a valid last day.
        assert!(
            rule(
                json!({"freq": "daily", "until": "2026-11-02", "until_utc": "2026-11-01T23:00:00Z"}),
                ";TZID=Asia/Tokyo",
                "20261102T080000"
            )
            .is_ok()
        );
        for bad in [
            json!({"freq": "yearly", "count": 0}),
            json!({"freq": "yearly", "count": 1001}),
            json!({"freq": "yearly", "count": 2, "until": "2027-01-01", "until_utc": "2027-01-01T09:00:00Z"}),
            json!({"freq": "yearly", "until": "2026-11-01", "until_utc": "2026-11-01T09:00:00Z"}),
            json!({"freq": "yearly", "until": "2026-02-30", "until_utc": "2027-01-01T09:00:00Z"}),
            json!({"freq": "yearly", "until": "+026-11-01"}),
            json!({"freq": "yearly", "until": ""}),
            json!({"freq": "yearly", "until": "2027-01-01;BYDAY=MO"}),
            json!({"freq": "yearly", "until": "2027-01-01"}),
            json!({"freq": "yearly", "until": "2027-01-01", "until_utc": "2027-01-01T09:00:00"}),
            json!({"freq": "yearly", "until": "2027-01-01", "until_utc": "2027-01-01T09:00:00Z;X=1"}),
        ] {
            assert!(rule(bad.clone(), "", utc).is_err(), "{bad}");
        }
        // Only the listed frequencies deserialize.
        assert!(serde_json::from_value::<Repeat>(json!({"freq": "WEEKLY;BYDAY=MO"})).is_err());
        assert_eq!(
            wall_time("2026-11-13T10:00").as_deref(),
            Some("20261113T100000")
        );
        assert_eq!(
            wall_time("2026-11-13T10:00:30").as_deref(),
            Some("20261113T100030")
        );
        assert_eq!(wall_time("2026-11-13T10:00Z"), None);
        assert_eq!(wall_time("2026-11-13T25:00"), None);
        assert!(zone_ok("America/Argentina/Buenos_Aires") && zone_ok("Etc/GMT+5"));
        assert!(
            !zone_ok("Europe/Vienna:X")
                && !zone_ok("a;b")
                && !zone_ok("")
                && !zone_ok(&"a".repeat(65))
        );
    }

    #[test]
    fn zoned_series_keeps_local_time_and_until() {
        // Weekly 10:00 Vienna from November: still 10:00 local after the
        // March change, last occurrence on the until day.
        let (params, start, end) = zoned(
            "Europe/Vienna",
            "2026-11-02T10:00",
            Some("2026-11-02T11:00"),
        )
        .unwrap();
        let repeat: Repeat = serde_json::from_value(json!({"freq": "weekly",
            "until": "2027-04-05", "until_utc": "2027-04-05T08:00:00.000Z"}))
        .unwrap();
        let rule = build_rrule(&repeat, &params, &start).unwrap().unwrap();
        let text = format!(
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:z\r\nSUMMARY:Z\r\nDTSTART{params}:{start}\r\n\
DTEND{params}:{}\r\nRRULE:{rule}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
            end.unwrap()
        );
        let listed = file_events(&text, "a", "z.ics", "2027-03-20", "2027-05-01");
        let starts: Vec<&str> = listed.iter().filter_map(|e| e["start"].as_str()).collect();
        assert_eq!(
            starts,
            [
                "2027-03-22T10:00:00",
                "2027-03-29T10:00:00",
                "2027-04-05T10:00:00"
            ]
        );
        // Los Angeles 18:00 ends at 02:00 UTC the next day: the until day is
        // still listed, the day after is not.
        let la = |until_utc: &str| {
            format!(
                "BEGIN:VEVENT\r\nDTSTART;TZID=America/Los_Angeles:20261228T180000\r\n\
RRULE:FREQ=DAILY;UNTIL={until_utc}\r\nEND:VEVENT\r\n"
            )
        };
        let listed = file_events(
            &la("20270101T020000Z"),
            "a",
            "l.ics",
            "2026-12-30",
            "2027-01-05",
        );
        let last = listed.last().unwrap()["start"].as_str().unwrap().to_owned();
        assert_eq!(last, "2026-12-31T18:00:00");
        assert!(zoned("Europe/Vienna;X", "2026-11-02T10:00", None).is_none());
        assert!(zoned("Europe/Vienna", "2026-11-02T10:00:00Z", None).is_none());
    }

    #[test]
    fn repeat_shown_and_custom_rules_kept() {
        assert_eq!(repeat_json(None), Value::Null);
        assert_eq!(
            repeat_json(Some("FREQ=WEEKLY;COUNT=3")),
            json!({"freq": "weekly", "until": null, "count": 3})
        );
        assert_eq!(
            repeat_json(Some("FREQ=DAILY;INTERVAL=1;UNTIL=20261231T080000Z")),
            json!({"freq": "daily", "until": "2026-12-31T08:00:00Z", "count": null})
        );
        for custom in [
            "FREQ=WEEKLY;BYDAY=MO,WE",
            "FREQ=DAILY;INTERVAL=2",
            "FREQ=HOURLY",
            "FREQ=DAILY;COUNT=3;UNTIL=20261231",
        ] {
            assert_eq!(
                repeat_json(Some(custom)),
                json!({"freq": "custom"}),
                "{custom}"
            );
        }
        // Overrides show the series' repeat.
        let listed = file_events(SERIES, "a", "w.ics", "2026-11-01", "2026-12-01");
        assert!(
            !listed.is_empty() && listed.iter().all(|e| e["repeat"]["count"] == 3),
            "{listed:?}"
        );
        // The iCalendar UID, which an invitation in the mail carries too.
        assert_eq!(listed[0]["ical_uid"], "w");
        assert_eq!(crate::itip::describe(SERIES)["uid"], "w");

        // A custom rule (folded) of the series is replaced before the alarm;
        // the override and EXDATE stay with the same FREQ, the time zone's
        // rule always.
        let text = "BEGIN:VCALENDAR\r\nBEGIN:VTIMEZONE\r\nBEGIN:DAYLIGHT\r\nRRULE:FREQ=YEARLY;BYMONTH=3\r\n\
END:DAYLIGHT\r\nEND:VTIMEZONE\r\nBEGIN:VEVENT\r\nUID:c\r\nDTSTART:20261102T090000Z\r\n\
RRULE:FREQ=WEEKLY;\r\n BYDAY=MO,WE\r\nEXDATE:20261109T090000Z\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT5M\r\nEND:VALARM\r\n\
SUMMARY:after\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:c\r\nRECURRENCE-ID:20261104T090000Z\r\n\
DTSTART:20261104T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let weekly: Repeat = serde_json::from_value(json!({"freq": "weekly", "count": 4})).unwrap();
        let changed = changed_repeat(text, &weekly, None).unwrap();
        assert!(!changed.contains("BYDAY"), "{changed}");
        assert!(changed.contains("RRULE:FREQ=YEARLY;BYMONTH=3\r\n"));
        assert!(
            changed.contains(
                "RRULE:FREQ=WEEKLY;COUNT=4\r\nEXDATE:20261109T090000Z\r\nBEGIN:VALARM\r\n"
            ),
            "{changed}"
        );
        let events = vevents(&changed);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].triggers.len(), 1);
        assert_eq!(events[0].get("SUMMARY").unwrap().2, "after");
        // Another FREQ or none drops the override and the exception dates.
        let daily: Repeat = serde_json::from_value(json!({"freq": "daily"})).unwrap();
        let changed = changed_repeat(text, &daily, None).unwrap();
        assert_eq!(vevents(&changed).len(), 1);
        assert!(!changed.contains("EXDATE") && changed.contains("RRULE:FREQ=DAILY\r\n"));
        let none: Repeat = serde_json::from_value(json!({"freq": "none"})).unwrap();
        let removed = changed_repeat(text, &none, None).unwrap();
        let events = vevents(&removed);
        assert_eq!(events.len(), 1);
        assert!(events[0].get("RRULE").is_none() && events[0].get("EXDATE").is_none());
        assert!(removed.contains("RRULE:FREQ=YEARLY;BYMONTH=3\r\n"));
        assert!(with_rrule("BEGIN:VCARD\r\nEND:VCARD\r\n", None, false, None).is_none());
        // A one-off UTC event that starts repeating moves to the zone.
        let one = "BEGIN:VEVENT\r\nUID:o\r\nDTSTART:20261102T090000Z\r\nDTEND:20261102T100000Z\r\nEND:VEVENT\r\n";
        let zone = zoned(
            "Europe/Vienna",
            "2026-11-02T10:00",
            Some("2026-11-02T11:00"),
        );
        let moved = changed_repeat(one, &weekly, zone.clone()).unwrap();
        // The zone's definition goes before the event, once.
        let (timezone, moved) = moved.split_at(moved.find("BEGIN:VEVENT").unwrap());
        assert!(timezone.starts_with("BEGIN:VTIMEZONE\r\nTZID:Europe/Vienna\r\n"));
        assert!(timezone.contains("RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU"));
        let again = changed_repeat(&format!("{timezone}{one}"), &weekly, zone.clone()).unwrap();
        assert_eq!(again.matches("BEGIN:VTIMEZONE").count(), 1);
        assert_eq!(
            moved,
            "BEGIN:VEVENT\r\nUID:o\r\nDTSTART;TZID=Europe/Vienna:20261102T100000\r\n\
DTEND;TZID=Europe/Vienna:20261102T110000\r\nRRULE:FREQ=WEEKLY;COUNT=4\r\nEND:VEVENT\r\n"
        );
        assert_eq!(
            changed_repeat(
                one,
                &weekly,
                zoned("Europe/Vienna", "2026-11-02T10:00", None)
            ),
            Err("check the end time")
        );
        // Meetings change through their organiser.
        let meeting = one.replace("UID:o\r\n", "UID:o\r\nORGANIZER:mailto:bob@example.org\r\n");
        assert!(
            changed_repeat(&meeting, &weekly, None)
                .unwrap_err()
                .contains("organiser")
        );
        assert_eq!(
            event_json(&meeting, "a", "o.ics").unwrap()["scheduled"],
            true
        );
        assert_eq!(event_json(one, "a", "o.ics").unwrap()["scheduled"], false);
        // Changing only the reminder leaves the custom rule alone.
        let reminded = with_reminder(text, Some(30)).unwrap();
        assert!(reminded.contains(" BYDAY=MO,WE\r\n"));
        // Absent fields keep, null removes the reminder.
        let change: EventChange = serde_json::from_value(json!({"reminder": null})).unwrap();
        assert!(matches!(change.reminder, Some(None)) && change.repeat.is_none());
        let change: EventChange =
            serde_json::from_value(json!({"repeat": {"freq": "none"}})).unwrap();
        assert!(change.reminder.is_none() && change.repeat.is_some());
    }

    #[test]
    fn recurrences_expand_within_range() {
        let m = |v: &str| parse_ics(v).unwrap().0;
        let day = |v: &str| Some(m(v).0);
        let run = |rule: &str, start: &str, excluded: &[&str]| {
            let excluded: Vec<Moment> = excluded.iter().map(|v| m(v)).collect();
            expand(rule, m(start), false, &excluded, None, None)
                .unwrap()
                .into_iter()
                .map(|x| format_ics(x, false))
                .collect::<Vec<_>>()
        };
        // 2026-11-02 is a Monday.
        assert_eq!(
            run("FREQ=DAILY;COUNT=3", "20261101T090000", &[]),
            ["20261101T090000", "20261102T090000", "20261103T090000"]
        );
        assert_eq!(
            run(
                "FREQ=DAILY;INTERVAL=2;UNTIL=20261107T090000Z",
                "20261101T090000",
                &[]
            ),
            [
                "20261101T090000",
                "20261103T090000",
                "20261105T090000",
                "20261107T090000"
            ]
        );
        assert_eq!(
            run("FREQ=WEEKLY;BYDAY=WE,MO;COUNT=4", "20261102T090000", &[]),
            [
                "20261102T090000",
                "20261104T090000",
                "20261109T090000",
                "20261111T090000"
            ]
        );
        // EXDATE removes an occurrence; COUNT still counts it.
        assert_eq!(
            run(
                "FREQ=WEEKLY;BYDAY=MO,WE;COUNT=4",
                "20261102T090000",
                &["20261104T090000"]
            ),
            ["20261102T090000", "20261109T090000", "20261111T090000"]
        );
        assert_eq!(
            run("FREQ=WEEKLY;INTERVAL=2;COUNT=3", "20261102", &["20261116"]),
            ["20261102", "20261130"]
        );
        // Months without a 31st have no occurrence and do not count.
        assert_eq!(
            run("FREQ=MONTHLY;COUNT=4", "20260131", &[]),
            ["20260131", "20260331", "20260531", "20260731"]
        );
        assert_eq!(
            run("FREQ=YEARLY;UNTIL=20320101", "20240229", &[]),
            ["20240229", "20280229"]
        );
        assert_eq!(run("FREQ=DAILY", "20260101", &[]).len(), MAX_OCCURRENCES);
        for unsupported in [
            "FREQ=MONTHLY;BYDAY=2TU",
            "FREQ=MONTHLY;BYSETPOS=1",
            "FREQ=HOURLY",
            "FREQ=WEEKLY;BYDAY=1MO",
        ] {
            assert!(
                expand(unsupported, m("20260101"), false, &[], None, None).is_none(),
                "{unsupported}"
            );
        }
        // Without COUNT, periods long before the range are skipped.
        let late = expand(
            "FREQ=DAILY",
            m("20200101T090000"),
            false,
            &[],
            day("20261110"),
            day("20261112"),
        )
        .unwrap();
        assert!(late.len() <= 5 && late[0].0 <= m("20261110").0, "{late:?}");
        assert_eq!(late.last().unwrap().0, m("20261112").0);

        // A whole file: EXDATE and an override replace their occurrences;
        // events without a rule are listed as before.
        let listed = file_events(SERIES, "a", "w.ics", "2026-11-01", "2026-12-01");
        let starts: Vec<&str> = listed.iter().filter_map(|e| e["start"].as_str()).collect();
        assert_eq!(starts, ["2026-11-02T09:00:00", "2026-11-16T10:00:00"]);
        assert_eq!(listed[0]["end"], "2026-11-02T09:15:00");
        assert_eq!(listed[1]["summary"], "Standup (moved)");
        let utc = SERIES
            .replace(";TZID=Europe/Vienna:20261102T090000", ":20261102T090000Z")
            .replace(";TZID=Europe/Vienna:20261102T091500", ":20261102T091500Z")
            .replace(
                "EXDATE;TZID=Europe/Vienna:20261109T090000",
                "EXDATE;TZID=Europe/Vienna:20261109T100000",
            )
            .replace(
                "RECURRENCE-ID;TZID=Europe/Vienna:20261116T090000",
                "RECURRENCE-ID:20261116T090000Z",
            )
            .replace("COUNT=3", "UNTIL=20261124T000000Z");
        let listed = file_events(&utc, "a", "w.ics", "2026-11-01", "2026-12-01");
        let starts: Vec<&str> = listed.iter().filter_map(|e| e["start"].as_str()).collect();
        assert_eq!(
            starts,
            [
                "2026-11-02T09:00:00Z",
                "2026-11-23T09:00:00Z",
                "2026-11-16T10:00:00"
            ]
        );
        assert_eq!(listed[1]["end"], "2026-11-23T09:15:00Z");
        let single = "BEGIN:VEVENT\r\nDTSTART;VALUE=DATE:20261224\r\nEND:VEVENT\r\n";
        assert_eq!(
            file_events(single, "a", "d.ics", "2026-12-01", "2027-01-01").len(),
            1
        );
    }

    #[test]
    fn reminders_keep_folded_lines_and_other_alarms() {
        let text = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:i\r\nDTSTART:20261102T090000Z\r\n\
DESCRIPTION:Agenda follows\r\n END:VEVENT\r\n\tBEGIN:VALARM\r\n\
BEGIN:VALARM\r\nACTION:EMAIL\r\nSUMMARY:x\r\nTRIGGER:-PT1H\r\nEND:VALARM\r\n\
BEGIN:VALARM\r\nTRIGGER:-PT15M\r\nACTION:DISPLAY\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        // Only the DISPLAY alarm is the reminder.
        assert_eq!(event_json(text, "a", "i.ics").unwrap()["reminder"], 15);
        let changed = with_reminder(text, Some(30)).unwrap();
        assert!(
            changed.contains("DESCRIPTION:Agenda follows\r\n END:VEVENT\r\n\tBEGIN:VALARM\r\nBEGIN:VALARM\r\nACTION:EMAIL\r\n"),
            "{changed}"
        );
        assert!(changed.contains("TRIGGER:-PT1H\r\nEND:VALARM\r\n"));
        assert!(!changed.contains("-PT15M"));
        assert!(
            changed.ends_with("TRIGGER:-PT30M\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")
        );
        let events = vevents(&changed);
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].triggers,
            vec![(String::new(), "-PT30M".to_owned())]
        );
        assert_eq!(
            events[0].get("DESCRIPTION").unwrap().2,
            "Agenda followsEND:VEVENTBEGIN:VALARM"
        );
        let removed = with_reminder(&changed, None).unwrap();
        assert!(removed.contains("ACTION:EMAIL") && !removed.contains("ACTION:DISPLAY"));
    }

    #[test]
    fn recurrences_until_count_wkst_and_weekdays() {
        let m = |v: &str| parse_ics(v).unwrap().0;
        let day = |v: &str| Some(m(v).0);
        let run = |rule: &str, start: &str, utc: bool| {
            expand(rule, m(start), utc, &[], None, None)
                .unwrap()
                .into_iter()
                .map(|x| format_ics(x, false))
                .collect::<Vec<_>>()
        };
        // UNTIL in UTC with DTSTART in a zone east of UTC (Outlook, Apple,
        // Thunderbird) or at the day's end (Google) keeps the last day.
        for until in ["20261123T080000Z", "20261123T225959Z"] {
            let rule = format!("FREQ=WEEKLY;UNTIL={until}");
            assert_eq!(run(&rule, "20261102T090000", false).len(), 4, "{until}");
        }
        // Both in UTC compare times.
        assert_eq!(
            run(
                "FREQ=WEEKLY;UNTIL=20261123T080000Z",
                "20261102T090000Z",
                true
            )
            .len(),
            3
        );
        // RFC 5545: WKST changes which days fall into an INTERVAL=2 week.
        assert_eq!(
            run(
                "FREQ=WEEKLY;INTERVAL=2;COUNT=4;BYDAY=TU,SU;WKST=SU",
                "19970805T090000",
                false
            ),
            [
                "19970805T090000",
                "19970817T090000",
                "19970819T090000",
                "19970831T090000"
            ]
        );
        assert_eq!(
            run(
                "FREQ=WEEKLY;INTERVAL=2;COUNT=4;BYDAY=TU,SU;WKST=MO",
                "19970805T090000",
                false
            ),
            [
                "19970805T090000",
                "19970810T090000",
                "19970819T090000",
                "19970824T090000"
            ]
        );
        // Every weekday (Thunderbird); 2026-11-06 is a Friday.
        assert_eq!(
            run(
                "FREQ=DAILY;BYDAY=MO,TU,WE,TH,FR;COUNT=4",
                "20261106T090000",
                false
            ),
            [
                "20261106T090000",
                "20261109T090000",
                "20261110T090000",
                "20261111T090000"
            ]
        );
        // A COUNT series from long before the range is listed in it.
        let ranged = |rule: &str, start: &str| {
            expand(rule, m(start), false, &[], day("20261101"), day("20261130")).unwrap()
        };
        let daily = ranged("FREQ=DAILY;COUNT=730", "20250601");
        assert_eq!(daily.len(), 31);
        assert_eq!(daily[0].0, m("20261031").0);
        assert!(ranged("FREQ=DAILY;COUNT=10", "20250601").is_empty());
        // ... also beyond 5000 periods when they cannot be skipped.
        let weekdays = ranged("FREQ=DAILY;BYDAY=MO,TU,WE,TH,FR;COUNT=50000", "19900101");
        assert_eq!(weekdays.len(), 21);
        assert_eq!(weekdays[0].0, m("20261102").0);
        // COUNT ends inside the range: 2025-06-01 + 529 days = 2026-11-12.
        assert_eq!(ranged("FREQ=DAILY;COUNT=530", "20250601").len(), 13);
    }

    #[test]
    fn old_events_gain_missing_vtimezones() {
        let old = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:a\r\n\
DTSTART;TZID=Europe/Vienna:20261102T100000\r\nDTEND;TZID=\"America/New_York\":20261102T060000\r\n\
EXDATE;TZID=Europe/Vienna:20261109T100000,20261116T100000\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let fixed = add_missing_vtimezones(old);
        // The series' length is between the real instants: two hours.
        let series = fixed.replace("EXDATE", "RRULE:FREQ=WEEKLY;COUNT=1\r\nX-EXDATE");
        let events = file_events(&series, "a@x.test", "a.ics", "2026-11-01", "2026-11-03");
        assert_eq!(events[0]["end"], "2026-11-02T12:00:00");
        // A series with DURATION only, or all-day without DTEND, has an end.
        for (props, end) in [
            (
                "DTSTART;TZID=Europe/Vienna:20261102T100000\r\nDURATION:PT30M",
                "2026-11-02T10:30:00",
            ),
            ("DTSTART;VALUE=DATE:20261102", "2026-11-03"),
        ] {
            let text = format!(
                "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:d\r\n{props}\r\nRRULE:FREQ=DAILY;COUNT=1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
            );
            let events = file_events(&text, "a@x.test", "d.ics", "2026-11-01", "2026-11-03");
            assert_eq!(events[0]["end"], end, "{props}");
        }
        assert_eq!(fixed.matches("BEGIN:VTIMEZONE").count(), 2);
        assert_eq!(fixed.matches("TZID:Europe/Vienna\r\n").count(), 1);
        assert_eq!(fixed.matches("TZID:America/New_York\r\n").count(), 1);
        // Only the blocks are added, before the event.
        let (head, event) = fixed.split_at(fixed.find("BEGIN:VEVENT").unwrap());
        assert!(head.starts_with("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTIMEZONE\r\n"));
        assert_eq!(event, &old[old.find("BEGIN:VEVENT").unwrap()..]);
        assert_eq!(add_missing_vtimezones(&fixed), fixed);
        // An existing block and an unknown zone are left alone.
        assert_eq!(add_missing_vtimezones(SERIES), SERIES);
        let unknown = old
            .replace("Europe/Vienna", "Mars/Olympus")
            .replace("\"America/New_York\"", "Nowhere");
        assert_eq!(add_missing_vtimezones(&unknown), unknown);
        // A task-only file with LF line ends gets an LF block before the task.
        let task = "BEGIN:VCALENDAR\nBEGIN:VTODO\nUID:t\nDUE;TZID=Europe/Vienna:20261102T100000\nEND:VTODO\nEND:VCALENDAR\n";
        let fixed = add_missing_vtimezones(task);
        assert!(fixed.starts_with("BEGIN:VCALENDAR\nBEGIN:VTIMEZONE\nTZID:Europe/Vienna\n"));
        assert!(!fixed.contains('\r'));
        assert!(fixed.ends_with(&task["BEGIN:VCALENDAR\n".len()..]));
        assert_eq!(add_missing_vtimezones(&fixed), fixed);
    }

    #[test]
    fn parse_ics_rejects_trailing_garbage_and_newlines() {
        assert!(parse_ics("20261113").is_some());
        assert!(parse_ics("20261113T100000").is_some());
        assert!(parse_ics("20261113T100000Z").is_some());
        assert!(parse_ics("20261113T100000FOO").is_none());
        assert!(parse_ics("20261113T100000Z\rSTATUS:NEEDS-ACTION").is_none());
        assert!(parse_ics("20261113T100000\nBAD").is_none());
    }
}
