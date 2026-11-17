//! Calendar scheduling by email: iTIP (RFC 5546) messages carried as iMIP
//! (RFC 6047).
//!
//! - Outgoing: when a mailbox creates, changes or deletes an event it
//!   organises over CalDAV, [`plan`] picks the REQUEST / CANCEL messages for
//!   the attendees and [`compose`] builds the mail. The DAV server sends it
//!   through submission, so sender rules, sending limits, outbound mail flow
//!   rules and DKIM apply as for any other mail of the user.
//! - Incoming: at local delivery [`apply_reply`] copies an attendee's answer
//!   (METHOD:REPLY) into the organiser's event; never for junk.
//! - Invitations (METHOD:REQUEST) stay normal mail; the web client answers
//!   them with [`reply_for`] and files the event with [`file_invite`].
//!
//! shortcut: iMIP only, not RFC 6638 implicit scheduling: there is no
//! schedule inbox/outbox and `calendar-auto-schedule` is not advertised.
//! Clients that send invitations themselves are skipped by User-Agent
//! (`ITIP_CLIENT_AGENTS`, see the DAV server) or per SCHEDULE-AGENT=CLIENT.
//! Attendee-side answers from CalDAV clients are not sent (use the web
//! client's buttons); incoming CANCEL is left to the user. Implement the
//! RFC 6638 outbox if clients need server-side scheduling for both roles.

use std::path::{Path, PathBuf};

use base64::Engine as _;

/// iCalendar text larger than this is not scheduled or read from mail.
pub const MAX_ICS_BYTES: usize = 256 * 1024;
/// Mail larger than this is not searched for a REPLY.
const MAX_MESSAGE_BYTES: usize = 2 * 1024 * 1024;
/// Recipients per scheduling message (submission allows 100).
const MAX_ATTENDEES: usize = 100;
/// Calendar files searched for the event a REPLY answers; each is read up to
/// [`MAX_ICS_BYTES`]. Bounds the work one unauthenticated mail can cause.
const MAX_SCAN_FILES: usize = 2_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Request,
    Cancel,
    Reply,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Request => "REQUEST",
            Self::Cancel => "CANCEL",
            Self::Reply => "REPLY",
        }
    }
}

/// One scheduling mail to send as `organizer`.
#[derive(Debug, PartialEq, Eq)]
pub struct Outgoing {
    pub method: Method,
    pub organizer: String,
    pub recipients: Vec<String>,
    pub ics: String,
}

/// Content lines with continuation lines joined.
fn unfold(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if let Some(rest) = line.strip_prefix([' ', '\t'])
            && let Some(last) = out.last_mut()
        {
            last.push_str(rest);
            continue;
        }
        if !line.is_empty() {
            out.push(line.to_owned());
        }
    }
    out
}

/// `(NAME, params, value)`; the value starts at the first `:` outside quotes.
fn split_line(line: &str) -> (String, &str, &str) {
    let mut quoted = false;
    let mut colon = line.len();
    for (at, c) in line.char_indices() {
        match c {
            '"' => quoted = !quoted,
            ':' if !quoted => {
                colon = at;
                break;
            }
            _ => {}
        }
    }
    let head = &line[..colon];
    let value = line.get(colon + 1..).unwrap_or("");
    let (name, params) = head.split_once(';').unwrap_or((head, ""));
    (name.to_ascii_uppercase(), params, value)
}

/// Raw `KEY=value` parameter segments, split on `;` outside quotes.
fn raw_params(params: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    for c in params.chars() {
        if c == '"' {
            quoted = !quoted;
        }
        if c == ';' && !quoted {
            out.push(std::mem::take(&mut current));
        } else {
            current.push(c);
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

fn param(params: &str, key: &str) -> Option<String> {
    raw_params(params).into_iter().find_map(|segment| {
        let (k, v) = segment.split_once('=')?;
        k.eq_ignore_ascii_case(key)
            .then(|| v.trim_matches('"').to_ascii_uppercase())
    })
}

/// The address of a `mailto:` value, lower case; anything that could break
/// a mail header is refused.
fn mailto(value: &str) -> Option<String> {
    let value = value.trim();
    let address = value
        .get(..7)
        .filter(|scheme| scheme.eq_ignore_ascii_case("mailto:"))
        .map(|_| &value[7..])?
        .to_ascii_lowercase();
    let (local, domain) = address.split_once('@')?;
    (!local.is_empty()
        && domain.contains('.')
        && address.len() <= 254
        && !address
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || "<>(),;:\"[]\\".contains(c)))
    .then_some(address)
}

/// Lines whose innermost component is a VEVENT (alarms excluded).
fn event_lines(lines: &[String]) -> Vec<&str> {
    let mut stack: Vec<String> = Vec::new();
    let mut out = Vec::new();
    for line in lines {
        let (name, _, value) = split_line(line);
        match name.as_str() {
            "BEGIN" => stack.push(value.trim().to_ascii_uppercase()),
            "END" => {
                stack.pop();
            }
            _ if stack.last().map(String::as_str) == Some("VEVENT") => out.push(line.as_str()),
            _ => {}
        }
    }
    out
}

fn event_value(lines: &[String], key: &str) -> Option<String> {
    event_lines(lines).into_iter().find_map(|line| {
        let (name, _, value) = split_line(line);
        (name == key).then(|| value.trim().to_owned())
    })
}

/// Calendar-level METHOD, upper case.
fn method_of(lines: &[String]) -> Option<String> {
    let mut depth = 0usize;
    for line in lines {
        let (name, _, value) = split_line(line);
        match name.as_str() {
            "BEGIN" => depth += 1,
            "END" => depth = depth.saturating_sub(1),
            "METHOD" if depth == 1 => return Some(value.trim().to_ascii_uppercase()),
            _ => {}
        }
    }
    None
}

/// The organiser, unless the client schedules this event itself.
fn organizer(lines: &[String]) -> Option<String> {
    event_lines(lines).into_iter().find_map(|line| {
        let (name, params, value) = split_line(line);
        if name != "ORGANIZER" {
            return None;
        }
        let agent = param(params, "SCHEDULE-AGENT");
        if agent.is_some_and(|a| a != "SERVER") {
            return None;
        }
        mailto(value)
    })
}

/// The ORGANIZER address, whoever schedules the event.
fn organizer_address(lines: &[String]) -> Option<String> {
    event_lines(lines).into_iter().find_map(|line| {
        let (name, _, value) = split_line(line);
        (name == "ORGANIZER").then(|| mailto(value)).flatten()
    })
}

/// Attendees the server schedules, without duplicates.
fn attendees(lines: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in event_lines(lines) {
        let (name, params, value) = split_line(line);
        if name != "ATTENDEE" || param(params, "SCHEDULE-AGENT").is_some_and(|a| a != "SERVER") {
            continue;
        }
        if let Some(address) = mailto(value)
            && !out.contains(&address)
        {
            out.push(address);
        }
    }
    out
}

fn cancelled(lines: &[String]) -> bool {
    event_value(lines, "STATUS").is_some_and(|s| s.eq_ignore_ascii_case("CANCELLED"))
}

/// What attendees see: the event without timestamps, sequence, vendor
/// properties or answers (PARTSTAT), so a client saving an unchanged event
/// again, or an answer coming in, does not mail everyone again.
fn signature(lines: &[String]) -> String {
    let mut parts: Vec<String> = event_lines(lines)
        .into_iter()
        .filter_map(|line| {
            let (name, _, value) = split_line(line);
            match name.as_str() {
                "DTSTAMP" | "LAST-MODIFIED" | "CREATED" | "SEQUENCE" => None,
                n if n.starts_with("X-") => None,
                "ATTENDEE" | "ORGANIZER" => Some(format!("{name}:{}", mailto(value)?)),
                _ => Some(line.to_owned()),
            }
        })
        .collect();
    parts.sort();
    parts.join("\n")
}

/// A one-time event that ended before `today` (`YYYYMMDD`): deleting it is
/// clean-up, not a cancellation.
fn ended_before(lines: &[String], today: &str) -> bool {
    if event_value(lines, "RRULE").is_some() {
        return false;
    }
    event_value(lines, "DTEND")
        .or_else(|| event_value(lines, "DTSTART"))
        .is_some_and(|date| date.get(..8).is_some_and(|d| d < today))
}

/// `YYYYMMDDTHHMMSSZ` for a Unix time.
fn stamp(now: u64) -> String {
    let (year, month, day) = crate::queue_dsn::civil_from_days((now / 86_400) as i64);
    let rem = now % 86_400;
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60
    )
}

/// Lines folded at 75 octets, CRLF terminated.
fn fold_join(lines: &[String]) -> String {
    let mut out = String::new();
    for line in lines {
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
    }
    out
}

/// The scheduling copy of an event: METHOD set, alarms and other components
/// dropped, DTSTAMP now; a CANCEL also gets STATUS:CANCELLED and the next
/// SEQUENCE.
fn itip_ics(lines: &[String], method: Method, now: u64) -> String {
    let mut out: Vec<String> = vec![
        "BEGIN:VCALENDAR".into(),
        "VERSION:2.0".into(),
        "PRODID:-//Rmail//iMIP//EN".into(),
        format!("METHOD:{}", method.as_str()),
    ];
    let cancel = method == Method::Cancel;
    let mut stack: Vec<String> = Vec::new();
    let (mut has_sequence, mut has_status) = (false, false);
    for line in lines {
        let (name, _, value) = split_line(line);
        if name == "BEGIN" {
            stack.push(value.trim().to_ascii_uppercase());
        }
        let keep = stack.len() >= 2
            && matches!(stack[1].as_str(), "VEVENT" | "VTIMEZONE")
            && !stack.iter().any(|c| c == "VALARM");
        let in_event = stack.len() == 2 && stack[1] == "VEVENT";
        if name == "END" {
            stack.pop();
        }
        if !keep {
            continue;
        }
        if in_event {
            match name.as_str() {
                "BEGIN" => (has_sequence, has_status) = (false, false),
                "DTSTAMP" => {
                    out.push(format!("DTSTAMP:{}", stamp(now)));
                    continue;
                }
                "SEQUENCE" if cancel => {
                    has_sequence = true;
                    let next = value.trim().parse::<u32>().unwrap_or(0).saturating_add(1);
                    out.push(format!("SEQUENCE:{next}"));
                    continue;
                }
                "STATUS" if cancel => {
                    has_status = true;
                    out.push("STATUS:CANCELLED".into());
                    continue;
                }
                "END" if cancel => {
                    if !has_sequence {
                        out.push("SEQUENCE:1".into());
                    }
                    if !has_status {
                        out.push("STATUS:CANCELLED".into());
                    }
                }
                _ => {}
            }
        }
        out.push(line.clone());
    }
    out.push("END:VCALENDAR".into());
    fold_join(&out)
}

/// Scheduling mails for an organiser's change of one calendar object: `old`
/// is the stored text before (None when new), `new` after (None when
/// deleted). Only events whose ORGANIZER the signed-in user `owns` are
/// scheduled; attendees the user owns are skipped. An unchanged
/// [`signature`] sends nothing.
pub fn plan(
    old: Option<&str>,
    new: Option<&str>,
    now: u64,
    owns: impl Fn(&str) -> bool,
) -> Vec<Outgoing> {
    let parse = |text: Option<&str>| {
        text.filter(|t| t.len() <= MAX_ICS_BYTES)
            .map(unfold)
            .filter(|lines| method_of(lines).is_none())
    };
    let (old, new) = (parse(old), parse(new));
    let scheduled = |lines: &Option<Vec<String>>| {
        lines
            .as_ref()
            .and_then(|l| organizer(l).filter(|o| owns(o)).map(|o| (l.clone(), o)))
    };
    let recipients = |lines: &[String], organizer: &str| -> Vec<String> {
        attendees(lines)
            .into_iter()
            .filter(|a| a != organizer && !owns(a))
            .take(MAX_ATTENDEES)
            .collect()
    };
    let mut out = Vec::new();
    let mut push = |method: Method, lines: &[String], organizer: &str, to: Vec<String>| {
        if !to.is_empty() {
            out.push(Outgoing {
                method,
                organizer: organizer.to_owned(),
                recipients: to,
                ics: itip_ics(lines, method, now),
            });
        }
    };
    let today = stamp(now);
    match (scheduled(&old), scheduled(&new)) {
        (old, Some((new, organizer))) => {
            if old
                .as_ref()
                .is_some_and(|(old, _)| signature(old) == signature(&new))
            {
                return out;
            }
            // Importing past meetings is not an invitation.
            if old.is_none() && ended_before(&new, &today[..8]) {
                return out;
            }
            let current = recipients(&new, &organizer);
            if cancelled(&new) {
                push(Method::Cancel, &new, &organizer, current);
                return out;
            }
            push(Method::Request, &new, &organizer, current.clone());
            if let Some((old, _)) = old {
                let removed = recipients(&old, &organizer)
                    .into_iter()
                    .filter(|a| !current.contains(a))
                    .collect();
                push(Method::Cancel, &old, &organizer, removed);
            }
        }
        (Some((old, organizer)), None)
            if new.is_none() && !cancelled(&old) && !ended_before(&old, &today[..8]) =>
        {
            let to = recipients(&old, &organizer);
            push(Method::Cancel, &old, &organizer, to);
        }
        _ => {}
    }
    out
}

fn wrap_base64(bytes: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
    let mut out = String::with_capacity(encoded.len() + encoded.len() / 38);
    for chunk in encoded.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push_str("\r\n");
    }
    out
}

/// Unescaped VEVENT value for display.
fn shown(ics: &str, key: &str) -> String {
    crate::pim::lines(ics)
        .into_iter()
        .find(|(name, _, _)| name == key)
        .map(|(_, _, value)| value.chars().filter(|c| !c.is_control()).collect())
        .unwrap_or_default()
}

/// DTSTART for people: `2026-11-19 10:00 UTC`, `2026-11-19 10:00 (Europe/Vienna)`
/// or `2026-11-19` for a whole day; anything else as written.
fn when(ics: &str) -> String {
    let Some((_, params, value)) = crate::pim::lines(ics)
        .into_iter()
        .find(|(name, _, _)| name == "DTSTART")
    else {
        return String::new();
    };
    let value: String = value.chars().filter(|c| !c.is_control()).collect();
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if value.len() < 8 || !value.is_char_boundary(8) || !digits(&value[..8]) {
        return value;
    }
    let (date, rest) = value.split_at(8);
    let day = format!("{}-{}-{}", &date[..4], &date[4..6], &date[6..8]);
    let Some(time) = rest.strip_prefix('T') else {
        return if rest.is_empty() { day } else { value.clone() };
    };
    let (clock, utc) = match time.strip_suffix('Z') {
        Some(clock) => (clock, true),
        None => (time, false),
    };
    if clock.len() != 6 || !digits(clock) {
        return value.clone();
    }
    let zone: Option<String> = params
        .split(';')
        .find_map(|p| p.strip_prefix("TZID="))
        .map(|z| {
            z.trim_matches('"')
                .chars()
                .filter(|c| !c.is_control())
                .collect()
        });
    let suffix = match (utc, zone) {
        (true, _) => " UTC".to_owned(),
        (false, Some(zone)) if !zone.is_empty() => format!(" ({zone})"),
        _ => String::new(),
    };
    format!("{day} {}:{}{suffix}", &clock[..2], &clock[2..4])
}

/// The iMIP mail (RFC 6047): text and `text/calendar; method=...` as
/// alternatives, plus the same calendar as an `.ics` attachment.
pub fn compose(from: &str, to: &[String], method: Method, ics: &str, now: u64) -> Vec<u8> {
    let summary: String = shown(ics, "SUMMARY").chars().take(120).collect();
    let (subject, text) = match method {
        Method::Request => (
            format!("Invitation: {summary}"),
            format!("{from} invites you to \"{summary}\".\r\n"),
        ),
        Method::Cancel => (
            format!("Cancelled: {summary}"),
            format!("{from} cancelled \"{summary}\".\r\n"),
        ),
        Method::Reply => {
            let answer = match crate::pim::lines(ics)
                .into_iter()
                .find(|(name, _, _)| name == "ATTENDEE")
                .and_then(|(_, params, _)| param(&params, "PARTSTAT"))
                .as_deref()
            {
                Some("ACCEPTED") => "Accepted",
                Some("TENTATIVE") => "Tentative",
                _ => "Declined",
            };
            (
                format!("{answer}: {summary}"),
                format!("{from} answered \"{summary}\": {answer}.\r\n"),
            )
        }
    };
    let mut text = text;
    for (label, value) in [("When", when(ics)), ("Where", shown(ics, "LOCATION"))] {
        if !value.is_empty() {
            text.push_str(&format!("{label}: {value}\r\n"));
        }
    }
    let domain = from.rsplit_once('@').map_or("localhost", |(_, d)| d);
    let id = crate::pim::new_uid();
    let (mixed, alternative) = (format!("mixed-{id}"), format!("alt-{id}"));
    let method = method.as_str();
    format!(
        "From: {from}\r\nTo: {to}\r\nSubject: {subject}\r\nDate: {date}\r\n\
Message-ID: <{id}@{domain}>\r\nMIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"{mixed}\"\r\n\r\n\
--{mixed}\r\nContent-Type: multipart/alternative; boundary=\"{alternative}\"\r\n\r\n\
--{alternative}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{text}\
--{alternative}\r\nContent-Type: text/calendar; charset=utf-8; method={method}\r\n\
Content-Transfer-Encoding: base64\r\n\r\n{calendar}\
--{alternative}--\r\n\
--{mixed}\r\nContent-Type: application/ics; name=\"invite.ics\"\r\n\
Content-Disposition: attachment; filename=\"invite.ics\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{calendar}\
--{mixed}--\r\n",
        // One address per line keeps long attendee lists under 998 octets.
        to = to.join(",\r\n "),
        subject = crate::webmail::encode_header(&subject),
        date = crate::queue_dsn::rfc5322_date(now),
        text = wrap_base64(text.as_bytes()),
        calendar = wrap_base64(ics.as_bytes()),
    )
    .into_bytes()
}

/// The text of the first calendar part with `method`, within the size caps.
pub fn calendar_part(message: &[u8], method: Method) -> Option<String> {
    if message.len() > MAX_MESSAGE_BYTES {
        return None;
    }
    crate::mime::parts(message).into_iter().find_map(|part| {
        if !matches!(
            part.media_type.as_str(),
            "text/calendar" | "application/ics"
        ) || part.body.len() > MAX_ICS_BYTES
        {
            return None;
        }
        let text = part.text();
        (method_of(&unfold(&text)).as_deref() == Some(method.as_str())).then_some(text)
    })
}

/// Rewrite the PARTSTAT of the `answers` attendees in every VEVENT whose
/// RECURRENCE-ID `matches`. None when nothing changed.
fn set_partstat(
    text: &str,
    answers: &[(String, String)],
    matches: impl Fn(Option<&str>) -> bool,
    drop_method: bool,
) -> Option<String> {
    let lines = unfold(text);
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut event: Option<Vec<String>> = None;
    let mut depth = 0usize;
    let mut changed = false;
    for line in lines {
        let (name, _, value) = split_line(&line);
        let component = value.trim().to_ascii_uppercase();
        if name == "METHOD" && depth == 1 && drop_method {
            changed = true;
            continue;
        }
        match name.as_str() {
            "BEGIN" => depth += 1,
            "END" => depth = depth.saturating_sub(1),
            _ => {}
        }
        if name == "BEGIN" && component == "VEVENT" && depth == 2 {
            event = Some(vec![line]);
            continue;
        }
        let Some(buffer) = event.as_mut() else {
            out.push(line);
            continue;
        };
        buffer.push(line);
        if !(name == "END" && component == "VEVENT" && depth == 1) {
            continue;
        }
        let buffer = event.take().unwrap_or_default();
        let rid = event_lines(&buffer).into_iter().find_map(|l| {
            let (n, _, v) = split_line(l);
            (n == "RECURRENCE-ID").then(|| v.trim().to_owned())
        });
        let selected = matches(rid.as_deref());
        let mut nested = 0usize;
        for line in buffer {
            let (name, params, value) = split_line(&line);
            match name.as_str() {
                "BEGIN" => nested += 1,
                "END" => nested = nested.saturating_sub(1),
                _ => {}
            }
            let answer = (selected && nested == 1 && name == "ATTENDEE")
                .then(|| mailto(value))
                .flatten()
                .and_then(|a| answers.iter().find(|(who, _)| *who == a));
            match answer {
                Some((_, partstat))
                    if param(params, "PARTSTAT").as_deref() != Some(partstat.as_str()) =>
                {
                    let mut rebuilt = String::from("ATTENDEE");
                    for segment in raw_params(params) {
                        let key = segment.split('=').next().unwrap_or("").to_ascii_uppercase();
                        if key != "PARTSTAT" && key != "SCHEDULE-STATUS" {
                            rebuilt.push(';');
                            rebuilt.push_str(&segment);
                        }
                    }
                    rebuilt.push_str(&format!(";PARTSTAT={partstat}:{value}"));
                    out.push(rebuilt);
                    changed = true;
                }
                _ => out.push(line),
            }
        }
    }
    changed.then(|| fold_join(&out))
}

const PARTSTATS: [&str; 3] = ["ACCEPTED", "TENTATIVE", "DECLINED"];

fn write_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("item");
    let temp = path.with_file_name(format!(".{name}.tmp"));
    std::fs::write(&temp, text)?;
    std::fs::rename(&temp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&temp);
    })
}

/// The file name the server uses for an event UID.
fn file_name(uid: &str) -> String {
    if crate::dav_server::valid_segment(uid) && uid.len() <= 120 {
        format!("{uid}.ics")
    } else {
        use sha2::Digest as _;
        let digest = sha2::Sha256::digest(uid.as_bytes());
        let hex: String = digest.iter().take(16).map(|b| format!("{b:02x}")).collect();
        format!("{hex}.ics")
    }
}

/// At most [`MAX_ICS_BYTES`] of a file, lossy.
fn read_capped(path: &Path) -> Option<String> {
    use std::io::Read as _;
    let file = std::fs::File::open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_ICS_BYTES as u64)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// The owner's calendar file holding the event `uid` (other than `skip`):
/// `<uid>.ics` first, then a bounded scan of every calendar.
fn find_event(dav_root: &Path, owner: &str, uid: &str, skip: Option<&Path>) -> Option<PathBuf> {
    if !crate::dav_server::valid_segment(owner) {
        return None;
    }
    let home = dav_root.join(owner).join("calendars");
    let mut collections: Vec<PathBuf> = std::fs::read_dir(&home)
        .ok()?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .take(100)
        .collect();
    collections.sort();
    let holds = |path: &Path| {
        skip != Some(path)
            && read_capped(path)
                .is_some_and(|text| event_value(&unfold(&text), "UID").as_deref() == Some(uid))
    };
    let named = file_name(uid);
    if let Some(found) = collections
        .iter()
        .map(|dir| dir.join(&named))
        .find(|path| holds(path))
    {
        return Some(found);
    }
    let mut scanned = 0usize;
    for dir in &collections {
        for entry in std::fs::read_dir(dir).ok()?.filter_map(|e| e.ok()) {
            scanned += 1;
            if scanned > MAX_SCAN_FILES {
                return None;
            }
            let path = entry.path();
            let ics = path.extension().is_some_and(|e| e == "ics");
            let hidden = entry.file_name().to_string_lossy().starts_with('.');
            if ics && !hidden && holds(&path) {
                return Some(path);
            }
        }
    }
    None
}

/// Another copy of the event `ics` in `owner`'s calendars than the file
/// `skip`: a client moving an event PUTs the new copy, then DELETEs the old.
pub fn other_copy(dav_root: &Path, owner: &str, ics: &str, skip: &Path) -> Option<String> {
    let uid = event_value(&unfold(ics), "UID")?;
    read_capped(&find_event(dav_root, owner, &uid, Some(skip))?)
}

/// Our own `Authentication-Results: <authserv_id>` says DMARC passed for the
/// From domain (the MX drops incoming copies claiming that id).
fn dmarc_pass(message: &[u8], authserv_id: &str) -> bool {
    let (head, _) = crate::mime::split(message);
    crate::mime::header_fields(head)
        .iter()
        .any(|(name, value)| {
            let mut parts = value.split(';');
            name == "authentication-results"
                && parts
                    .next()
                    .is_some_and(|id| id.trim().eq_ignore_ascii_case(authserv_id))
                && parts.any(|p| p.trim().to_ascii_lowercase().starts_with("dmarc=pass"))
        })
}

/// Apply an attendee's METHOD:REPLY in `message` to `owner`'s event with the
/// same UID. Only the attendee that is the message's `From:` counts, and
/// only when that From is proven: DMARC passed per our own
/// `Authentication-Results` (`authserv_id`), or it is in a domain hosted here
/// (`is_local`; submission enforces From ownership). Without rspamd
/// (`authserv_id` None) the From alone counts. Only events organised by one
/// of `identities` (the owner's addresses) and ATTENDEE lines already in the
/// event change. Returns whether the event was updated. Callers skip junk.
pub fn apply_reply(
    dav_root: &Path,
    owner: &str,
    identities: &[&str],
    authserv_id: Option<&str>,
    is_local: impl Fn(&str) -> bool,
    message: &[u8],
) -> bool {
    let Some(ics) = calendar_part(message, Method::Reply) else {
        return false;
    };
    let lines = unfold(&ics);
    let Some(uid) = event_value(&lines, "UID") else {
        return false;
    };
    let Some(from) = crate::dkim::from_address(message) else {
        return false;
    };
    let answers: Vec<(String, String)> = event_lines(&lines)
        .into_iter()
        .filter_map(|line| {
            let (name, params, value) = split_line(line);
            if name != "ATTENDEE" {
                return None;
            }
            let address = mailto(value)?;
            let partstat = param(params, "PARTSTAT")?;
            (address.eq_ignore_ascii_case(&from)
                && (PARTSTATS.contains(&partstat.as_str()) || partstat == "DELEGATED"))
                .then_some((address, partstat))
        })
        .collect();
    if answers.is_empty() {
        return false;
    }
    // Trust before the calendar scan, so forged mail costs no file reads.
    let local = from
        .rsplit_once('@')
        .is_some_and(|(_, domain)| is_local(domain));
    if authserv_id.is_some_and(|id| !local && !dmarc_pass(message, id)) {
        return false;
    }
    let rid = event_value(&lines, "RECURRENCE-ID");
    let Some(path) = find_event(dav_root, owner, &uid, None) else {
        return false;
    };
    let Ok(text) = std::fs::read_to_string(&path) else {
        return false;
    };
    // Only the owner's own meetings; never one an attendee organises.
    let stored = organizer_address(&unfold(&text));
    if stored.is_none_or(|o| {
        !identities.iter().any(|i| i.eq_ignore_ascii_case(&o))
            || answers.iter().any(|(a, _)| *a == o)
    }) {
        return false;
    }
    match set_partstat(&text, &answers, |r| r == rid.as_deref(), false) {
        Some(updated) => write_atomic(&path, &updated).is_ok(),
        None => false,
    }
}

/// Which of `identities` is invited by the REQUEST `ics`.
pub fn invited_as(ics: &str, identities: &[String]) -> Option<String> {
    attendees(&unfold(ics))
        .into_iter()
        .find(|a| identities.iter().any(|i| i.eq_ignore_ascii_case(a)))
}

/// The attendee's REPLY to the REQUEST `ics` and the organiser to send it
/// to. None for an unknown answer or an invitation without organiser.
pub fn reply_for(ics: &str, attendee: &str, partstat: &str, now: u64) -> Option<(String, String)> {
    if !PARTSTATS.contains(&partstat) {
        return None;
    }
    let lines = unfold(ics);
    let organizer_address = organizer(&lines)?;
    let mut out: Vec<String> = vec![
        "BEGIN:VCALENDAR".into(),
        "VERSION:2.0".into(),
        "PRODID:-//Rmail//iMIP//EN".into(),
        "METHOD:REPLY".into(),
        "BEGIN:VEVENT".into(),
    ];
    // The first (master) event identifies what is answered.
    let mut seen: Vec<String> = Vec::new();
    for line in event_lines(&lines) {
        let (name, _, _) = split_line(line);
        let copy = matches!(
            name.as_str(),
            "UID" | "RECURRENCE-ID" | "SEQUENCE" | "ORGANIZER" | "SUMMARY" | "DTSTART" | "DTEND"
        );
        if copy && !seen.contains(&name) {
            out.push(line.to_owned());
            seen.push(name);
        }
    }
    out.push(format!("DTSTAMP:{}", stamp(now)));
    out.push(format!("ATTENDEE;PARTSTAT={partstat}:mailto:{attendee}"));
    out.push("END:VEVENT".into());
    out.push("END:VCALENDAR".into());
    Some((fold_join(&out), organizer_address))
}

/// Where an answered invitation goes in `owner`'s calendars: the existing
/// copy of the same organiser's event, else `<uid>.ics` in the default
/// calendar. `PermissionDenied` when one of `identities` organises it (later
/// CalDAV edits would mail its attendees as that identity); `AlreadyExists`
/// when the UID is taken by another organiser's event, so a forged
/// invitation can neither overwrite nor (declined) delete it.
pub fn invite_path(
    dav_root: &Path,
    owner: &str,
    ics: &str,
    identities: &[String],
) -> std::io::Result<PathBuf> {
    use std::io::{Error, ErrorKind};
    if !crate::dav_server::valid_segment(owner) {
        return Err(Error::from(ErrorKind::InvalidInput));
    }
    let lines = unfold(ics);
    let (Some(uid), Some(organizer)) = (event_value(&lines, "UID"), organizer_address(&lines))
    else {
        return Err(Error::from(ErrorKind::InvalidInput));
    };
    if identities
        .iter()
        .any(|i| i.eq_ignore_ascii_case(&organizer))
    {
        return Err(Error::from(ErrorKind::PermissionDenied));
    }
    let path = match find_event(dav_root, owner, &uid, None) {
        Some(path) => path,
        None => {
            let path = dav_root
                .join(owner)
                .join("calendars")
                .join("default")
                .join(file_name(&uid));
            // A client-named file of another event under that name.
            return match path.exists() {
                true => Err(Error::from(ErrorKind::AlreadyExists)),
                false => Ok(path),
            };
        }
    };
    let stored = read_capped(&path).and_then(|text| organizer_address(&unfold(&text)));
    match stored.as_deref() == Some(organizer.as_str()) {
        true => Ok(path),
        false => Err(Error::from(ErrorKind::AlreadyExists)),
    }
}

/// File an answered invitation at `path` (from [`invite_path`]) with the
/// attendee's answer; a decline removes the copy.
pub fn file_invite(path: &Path, ics: &str, attendee: &str, partstat: &str) -> std::io::Result<()> {
    if partstat == "DECLINED" {
        return match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let answer = [(attendee.to_ascii_lowercase(), partstat.to_owned())];
    let copy = set_partstat(ics, &answer, |_| true, true).unwrap_or_else(|| ics.to_owned());
    write_atomic(path, &copy)
}

/// What the web client shows for an invitation.
pub fn describe(ics: &str) -> serde_json::Value {
    serde_json::json!({
        "summary": shown(ics, "SUMMARY"),
        "location": shown(ics, "LOCATION"),
        "start": shown(ics, "DTSTART"),
        "end": shown(ics, "DTEND"),
        "organizer": organizer(&unfold(ics)).unwrap_or_default(),
    })
}

/// A part the web client offers to answer (cheap check for the reading pane).
pub fn is_invite(part: &crate::mime::Part) -> bool {
    matches!(
        part.media_type.as_str(),
        "text/calendar" | "application/ics"
    ) && part.body.len() <= MAX_ICS_BYTES
        && method_of(&unfold(&part.text())).as_deref() == Some("REQUEST")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invitation_times_are_readable() {
        let at = |line: &str| {
            when(&format!(
                "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\n{line}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
            ))
        };
        assert_eq!(at("DTSTART:20261119T100000Z"), "2026-11-19 10:00 UTC");
        assert_eq!(
            at("DTSTART;TZID=Europe/Vienna:20261119T100000"),
            "2026-11-19 10:00 (Europe/Vienna)"
        );
        assert_eq!(at("DTSTART;VALUE=DATE:20261119"), "2026-11-19");
        assert_eq!(at("DTSTART:20261119T100000"), "2026-11-19 10:00");
        assert_eq!(at("DTSTART:soon"), "soon");
    }

    const NOW: u64 = 1_800_000_000; // 2027-01-15

    fn event(attendees: &[&str], extra: &str) -> String {
        let mut text = String::from(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\nBEGIN:VEVENT\r\nUID:meet-1\r\n\
DTSTAMP:20270101T000000Z\r\nDTSTART:20270201T100000Z\r\nDTEND:20270201T110000Z\r\n\
SUMMARY:Planning\r\nORGANIZER;CN=Ann:mailto:ann@x.test\r\n",
        );
        for a in attendees {
            text.push_str(&format!(
                "ATTENDEE;CN=\"Doe, J\";PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:{a}\r\n"
            ));
        }
        text.push_str(extra);
        text.push_str(
            "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT5M\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        );
        text
    }

    fn ann(a: &str) -> bool {
        a == "ann@x.test" || a == "boss@x.test"
    }

    #[test]
    fn new_event_invites_every_attendee_but_the_organizer() {
        let text = event(&["bob@y.test", "ann@x.test", "carl@z.test"], "");
        let sent = plan(None, Some(&text), NOW, ann);
        assert_eq!(sent.len(), 1);
        let mail = &sent[0];
        assert_eq!(mail.method, Method::Request);
        assert_eq!(mail.organizer, "ann@x.test");
        assert_eq!(mail.recipients, vec!["bob@y.test", "carl@z.test"]);
        assert!(mail.ics.contains("METHOD:REQUEST\r\n"));
        assert!(mail.ics.contains("UID:meet-1\r\n"));
        assert!(mail.ics.contains("DTSTAMP:20270115T"));
        assert!(!mail.ics.contains("VALARM"), "alarms are private");
        assert!(mail.ics.contains("CN=\"Doe, J\""));
    }

    #[test]
    fn unchanged_or_answer_only_save_sends_nothing() {
        let text = event(&["bob@y.test"], "");
        // Re-PUT with a new DTSTAMP, SEQUENCE and the attendee's answer.
        let saved = text
            .replace("DTSTAMP:20270101T000000Z", "DTSTAMP:20270110T000000Z")
            .replace("PARTSTAT=NEEDS-ACTION", "PARTSTAT=ACCEPTED")
            .replace("SUMMARY:Planning", "SEQUENCE:0\r\nSUMMARY:Planning");
        assert!(plan(Some(&text), Some(&saved), NOW, ann).is_empty());
        let moved = text.replace("DTSTART:20270201T100000Z", "DTSTART:20270201T090000Z");
        assert_eq!(plan(Some(&text), Some(&moved), NOW, ann).len(), 1);
    }

    #[test]
    fn removed_attendee_and_deletion_get_cancel() {
        let before = event(&["bob@y.test", "carl@z.test"], "");
        let after = event(&["bob@y.test"], "");
        let sent = plan(Some(&before), Some(&after), NOW, ann);
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0].method, Method::Request);
        assert_eq!(sent[1].method, Method::Cancel);
        assert_eq!(sent[1].recipients, vec!["carl@z.test"]);
        assert!(sent[1].ics.contains("METHOD:CANCEL\r\n"));
        assert!(sent[1].ics.contains("STATUS:CANCELLED\r\n"));
        assert!(sent[1].ics.contains("SEQUENCE:1\r\n"));

        let deleted = plan(Some(&after), None, NOW, ann);
        assert_eq!(deleted.len(), 1);
        assert_eq!(deleted[0].method, Method::Cancel);
        assert_eq!(deleted[0].recipients, vec!["bob@y.test"]);
        // Deleting a meeting that is over is clean-up.
        assert!(plan(Some(&after), None, NOW + 86_400 * 60, ann).is_empty());
        // Cancelling in the client sends CANCEL once.
        let status = event(&["bob@y.test"], "STATUS:CANCELLED\r\nSEQUENCE:4\r\n");
        let sent = plan(Some(&after), Some(&status), NOW, ann);
        assert_eq!(sent[0].method, Method::Cancel);
        assert!(sent[0].ics.contains("SEQUENCE:5\r\n"));
    }

    #[test]
    fn only_own_server_scheduled_events_are_sent() {
        let text = event(&["bob@y.test"], "");
        // The user is an attendee of someone else's meeting.
        assert!(plan(None, Some(&text), NOW, |a| a == "bob@y.test").is_empty());
        // The client schedules it itself.
        let client = text.replace("ORGANIZER;CN=Ann", "ORGANIZER;SCHEDULE-AGENT=CLIENT;CN=Ann");
        assert!(plan(None, Some(&client), NOW, ann).is_empty());
        let one = text.replace("ATTENDEE;CN", "ATTENDEE;SCHEDULE-AGENT=CLIENT;CN");
        assert!(plan(None, Some(&one), NOW, ann).is_empty());
        // An iTIP message stored as an item is not scheduled again.
        let stored = text.replace("VERSION:2.0", "VERSION:2.0\r\nMETHOD:REQUEST");
        assert!(plan(None, Some(&stored), NOW, ann).is_empty());
        // Header-breaking addresses are dropped.
        let evil = event(&["x@y.test>\r\nBcc: z@q.test"], "");
        assert!(plan(None, Some(&evil), NOW, ann).is_empty());
    }

    #[test]
    fn compose_builds_imip_mail() {
        let text = event(&["bob@y.test"], "");
        let sent = plan(None, Some(&text), NOW, ann);
        let mail = compose(
            "ann@x.test",
            &sent[0].recipients,
            Method::Request,
            &sent[0].ics,
            NOW,
        );
        let parts = crate::mime::parts(&mail);
        assert_eq!(parts.len(), 3);
        assert!(parts[0].text().contains("Planning"));
        assert_eq!(parts[1].media_type, "text/calendar");
        assert!(!parts[1].attachment);
        assert_eq!(parts[1].text(), sent[0].ics);
        assert_eq!(parts[2].filename.as_deref(), Some("invite.ics"));
        let head = String::from_utf8_lossy(crate::mime::split(&mail).0).into_owned();
        assert!(head.starts_with("From: ann@x.test\r\nTo: bob@y.test\r\n"));
        assert!(String::from_utf8_lossy(&mail).contains("method=REQUEST"));
        assert_eq!(
            calendar_part(&mail, Method::Request),
            Some(sent[0].ics.clone())
        );
        assert!(is_invite(&parts[1]));
    }

    fn reply_mail(from: &str, attendee: &str, partstat: &str) -> Vec<u8> {
        let ics = format!(
            "BEGIN:VCALENDAR\r\nMETHOD:REPLY\r\nBEGIN:VEVENT\r\nUID:meet-1\r\n\
ORGANIZER:mailto:ann@x.test\r\nATTENDEE;PARTSTAT={partstat}:mailto:{attendee}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        );
        compose(from, &["ann@x.test".into()], Method::Reply, &ics, NOW)
    }

    /// `apply_reply` for Ann's mailbox, without rspamd (From alone counts).
    fn answer(root: &Path, message: &[u8]) -> bool {
        apply_reply(
            root,
            "ann@x.test",
            &["ann@x.test"],
            None,
            |_| false,
            message,
        )
    }

    #[test]
    fn reply_updates_partstat_only_from_the_attendee() {
        let dir = tempfile::tempdir().unwrap();
        let cal = dir.path().join("ann@x.test/calendars/work");
        std::fs::create_dir_all(&cal).unwrap();
        // Stored under a client-chosen name, found by scanning.
        let path = cal.join("ABC-123.ics");
        std::fs::write(&path, event(&["bob@y.test", "carl@z.test"], "")).unwrap();

        // Someone else claiming to be Bob: refused.
        let forged = reply_mail("mallory@evil.test", "bob@y.test", "ACCEPTED");
        assert!(!answer(dir.path(), &forged));
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains("PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:bob")
        );

        let good = reply_mail("bob@y.test", "bob@y.test", "ACCEPTED");
        assert!(answer(dir.path(), &good));
        let text = std::fs::read_to_string(&path).unwrap();
        let lines = unfold(&text);
        let bob = event_lines(&lines)
            .into_iter()
            .find(|l| l.contains("bob@y.test"))
            .unwrap()
            .to_owned();
        assert_eq!(
            bob,
            "ATTENDEE;CN=\"Doe, J\";RSVP=TRUE;PARTSTAT=ACCEPTED:mailto:bob@y.test"
        );
        assert!(text.contains("PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:carl@z.test"));
        assert!(text.contains("BEGIN:VALARM"), "the rest of the event stays");
        // The same answer again changes nothing.
        assert!(!answer(dir.path(), &good));
        // Not an attendee of this event.
        let stranger = reply_mail("dave@q.test", "dave@q.test", "ACCEPTED");
        assert!(!answer(dir.path(), &stranger));
        // An answer is not a scheduling change for the organizer.
        let before = event(&["bob@y.test", "carl@z.test"], "");
        assert!(plan(Some(&before), Some(&text), NOW, ann).is_empty());
    }

    #[test]
    fn reply_needs_dmarc_or_a_local_sender_and_an_own_event() {
        let dir = tempfile::tempdir().unwrap();
        let cal = dir.path().join("ann@x.test/calendars/default");
        std::fs::create_dir_all(&cal).unwrap();
        let path = cal.join("meet-1.ics");
        std::fs::write(&path, event(&["bob@y.test", "lu@x.test"], "")).unwrap();
        let with_rspamd = |message: &[u8]| {
            apply_reply(
                dir.path(),
                "ann@x.test",
                &["ann@x.test"],
                Some("mx.x.test"),
                |domain| domain == "x.test",
                message,
            )
        };
        let unproven = reply_mail("bob@y.test", "bob@y.test", "ACCEPTED");
        assert!(!with_rspamd(&unproven), "a From alone is forgeable");
        let foreign = [
            b"Authentication-Results: other.test; dmarc=pass\r\n".as_slice(),
            &unproven,
        ]
        .concat();
        assert!(!with_rspamd(&foreign), "only our own results count");
        let failed = [
            b"Authentication-Results: mx.x.test;\r\n\tspf=pass;\r\n\tdmarc=fail\r\n".as_slice(),
            &unproven,
        ]
        .concat();
        assert!(!with_rspamd(&failed));
        let proven = [
            b"Authentication-Results: MX.x.test;\r\n\tspf=pass;\r\n\tdkim=pass;\r\n\tdmarc=pass\r\n"
                .as_slice(),
            &unproven,
        ]
        .concat();
        assert!(with_rspamd(&proven));
        // A sender in a domain hosted here: submission checked the From.
        assert!(with_rspamd(&reply_mail(
            "lu@x.test",
            "lu@x.test",
            "TENTATIVE"
        )));

        // An event Ann was merely invited to: nobody else may change it.
        let invited = event(&["bob@y.test"], "").replace("ann@x.test", "zed@q.test");
        std::fs::write(&path, invited).unwrap();
        let reply = reply_mail("bob@y.test", "bob@y.test", "DECLINED");
        assert!(!answer(dir.path(), &reply));
        // An alias she organises as counts as hers.
        assert!(apply_reply(
            dir.path(),
            "ann@x.test",
            &["ann@x.test", "zed@q.test"],
            None,
            |_| false,
            &reply
        ));
    }

    #[test]
    fn event_scan_is_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("ann@x.test/calendars");
        let (first, second) = (home.join("a-first"), home.join("b-second"));
        std::fs::create_dir_all(&first).unwrap();
        std::fs::create_dir_all(&second).unwrap();
        for n in 0..MAX_SCAN_FILES {
            std::fs::write(first.join(format!("{n}.ics")), "BEGIN:VCALENDAR\r\n").unwrap();
        }
        std::fs::write(second.join("x.ics"), event(&["bob@y.test"], "")).unwrap();
        assert_eq!(find_event(dir.path(), "ann@x.test", "meet-1", None), None);
        // `<uid>.ics` is still found at once.
        std::fs::write(second.join("meet-1.ics"), event(&["bob@y.test"], "")).unwrap();
        assert!(find_event(dir.path(), "ann@x.test", "meet-1", None).is_some());
        // Reads stop at the size cap.
        let big = first.join("big.ics");
        std::fs::write(&big, "x".repeat(MAX_ICS_BYTES * 2)).unwrap();
        assert_eq!(read_capped(&big).unwrap().len(), MAX_ICS_BYTES);
    }

    #[test]
    fn past_events_send_no_invitation() {
        let old = event(&["bob@y.test"], "")
            .replace("20270201T100000Z", "20260201T100000Z")
            .replace("20270201T110000Z", "20260201T110000Z");
        assert!(plan(None, Some(&old), NOW, ann).is_empty());
        let repeating = old.replace("SUMMARY:", "RRULE:FREQ=WEEKLY\r\nSUMMARY:");
        assert_eq!(plan(None, Some(&repeating), NOW, ann).len(), 1);
    }

    #[test]
    fn long_headers_are_folded() {
        let attendees: Vec<String> = (0..100)
            .map(|n| format!("attendee-number-{n}@some-long-domain.example"))
            .collect();
        let summary = "Überprüfung-".repeat(10);
        let text = event(&[], "").replace("SUMMARY:Planning", &format!("SUMMARY:{summary}"));
        let mail = compose("ann@x.test", &attendees, Method::Request, &text, NOW);
        let head = String::from_utf8_lossy(crate::mime::split(&mail).0).into_owned();
        assert!(head.split("\r\n").all(|line| line.len() <= 998), "{head}");
        let fields = crate::mime::header_fields(head.as_bytes());
        let to = crate::mime::header(&fields, "to").unwrap();
        assert_eq!(to.split(',').count(), 100);
        let subject = crate::mime::header(&fields, "subject").unwrap();
        assert!(subject.split(' ').all(|word| word.len() <= 75), "{subject}");
        assert_eq!(
            crate::mime::decode_words(subject),
            format!(
                "Invitation: {}",
                summary.chars().take(120).collect::<String>()
            )
        );
    }

    #[test]
    fn webmail_answer_builds_reply_and_files_the_event() {
        let invite =
            event(&["me@home.test"], "").replace("VERSION:2.0", "VERSION:2.0\r\nMETHOD:REQUEST");
        let me = invited_as(&invite, &["Me@home.test".into()]).unwrap();
        assert_eq!(me, "me@home.test");
        assert!(reply_for(&invite, &me, "MAYBE", NOW).is_none());
        let (reply, to) = reply_for(&invite, &me, "TENTATIVE", NOW).unwrap();
        assert_eq!(to, "ann@x.test");
        assert!(reply.contains("METHOD:REPLY\r\n"));
        assert!(reply.contains("ATTENDEE;PARTSTAT=TENTATIVE:mailto:me@home.test\r\n"));
        assert!(reply.contains("UID:meet-1\r\n"));
        let mail = compose(&me, &[to], Method::Reply, &reply, NOW);
        assert!(String::from_utf8_lossy(&mail).contains("method=REPLY"));

        let dir = tempfile::tempdir().unwrap();
        let ids = vec![me.clone()];
        let path = invite_path(dir.path(), "me@home.test", &invite, &ids).unwrap();
        file_invite(&path, &invite, &me, "ACCEPTED").unwrap();
        assert_eq!(
            path,
            dir.path().join("me@home.test/calendars/default/meet-1.ics")
        );
        let stored = std::fs::read_to_string(&path).unwrap();
        assert!(!stored.contains("METHOD:"), "a stored object has no METHOD");
        assert!(stored.contains("PARTSTAT=ACCEPTED:mailto:me@home.test"));
        // Answering again reuses the copy of the same organiser's event.
        assert_eq!(
            invite_path(dir.path(), "me@home.test", &invite, &ids).unwrap(),
            path
        );
        file_invite(&path, &invite, &me, "DECLINED").unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn forged_invitations_cannot_touch_own_events() {
        let dir = tempfile::tempdir().unwrap();
        let cal = dir.path().join("ann@x.test/calendars/work");
        std::fs::create_dir_all(&cal).unwrap();
        let own = cal.join("mine.ics");
        std::fs::write(&own, event(&["bob@y.test"], "")).unwrap();
        let ids = vec!["ann@x.test".to_owned(), "boss@x.test".to_owned()];
        // Claims to come from Ann herself: answering would make the server
        // mail its attendees as Ann later.
        let as_ann = event(&["boss@x.test", "victim@q.test"], "")
            .replace("VERSION:2.0", "VERSION:2.0\r\nMETHOD:REQUEST");
        let refused = invite_path(dir.path(), "ann@x.test", &as_ann, &ids).unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
        // Another organiser reusing the UID of Ann's meeting.
        let reused = as_ann.replace(
            "ORGANIZER;CN=Ann:mailto:ann@x.test",
            "ORGANIZER:mailto:eve@q.test",
        );
        let refused = invite_path(dir.path(), "ann@x.test", &reused, &ids).unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::AlreadyExists);
        assert!(own.exists());
    }

    #[test]
    fn folding_round_trips() {
        let long = format!("SUMMARY:{}", "ü".repeat(60));
        let folded = fold_join(std::slice::from_ref(&long));
        assert!(folded.split("\r\n").all(|l| l.len() <= 75));
        assert_eq!(unfold(&folded), vec![long]);
    }
}
