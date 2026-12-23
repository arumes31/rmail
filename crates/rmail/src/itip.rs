//! Calendar scheduling by email: iTIP (RFC 5546) messages carried as iMIP
//! (RFC 6047).
//!
//! - Outgoing: when a mailbox creates, changes or deletes an event it
//!   organises over CalDAV, [`plan`] picks the REQUEST / CANCEL messages for
//!   the attendees and [`compose`] builds the mail. When it changes its own
//!   ATTENDEE PARTSTAT of someone else's event, or deletes such an event it
//!   had not declined, [`plan`] picks a REPLY to the organiser, sent as the
//!   attendee (not for an ATTENDEE with SCHEDULE-AGENT=CLIENT or NONE).
//!   The DAV server sends it through submission, so sender rules,
//!   sending limits, outbound mail flow rules and DKIM apply as for any other
//!   mail of the user.
//! - Incoming: at local delivery [`apply_reply`] copies an attendee's answer
//!   (METHOD:REPLY) into the organiser's event, and [`apply_update`] applies
//!   an organiser's CANCEL or updated REQUEST to the recipient's existing
//!   copy; never for junk. The DAV server derives ETags, CTag and sync token
//!   from file contents, so clients see these writes on their next sync.
//! - New invitations (METHOD:REQUEST) stay normal mail; the web client
//!   answers them with [`reply_for`] and files the event with [`file_invite`].
//! - Resource mailboxes answer at submission ([`crate::resources`]); local
//!   delivery never applies iTIP to their calendars.
//!
//! shortcut: iMIP only, not RFC 6638 implicit scheduling: there is no
//! schedule inbox/outbox and `calendar-auto-schedule` is not advertised
//! (the principal has only `calendar-user-address-set`). Advertising it
//! makes Thunderbird, Evolution and eM Client stop mailing invitations and
//! answers themselves, and RFC 6638 then also requires Schedule-Tag (with
//! If-Schedule-Tag-Match merging), incoming invitations delivered into the
//! attendee's calendar and inbox, an outbox and SCHEDULE-STATUS; implement
//! all of that together or not at all. Clients that send invitations themselves
//! are skipped by User-Agent (`ITIP_CLIENT_AGENTS`, see the DAV server) or
//! per SCHEDULE-AGENT=CLIENT.
//! Answers to single instances travel both ways (a REPLY with
//! RECURRENCE-ID; the organiser's copy gets an override for it). An
//! updated REQUEST for the whole series replaces the copy whole (only the
//! recipient's master alarms stay; per-instance answers go); one for a
//! single instance replaces or adds that override. A RANGE=THISANDFUTURE
//! CANCEL ends the series before the instance (RRULE UNTIL, or COUNT
//! lowered to the instances before it for a rule simple enough to count).
//! An update from an organiser on this server counts
//! only when that organiser's own calendar here matches it (an alias or a
//! calendar kept elsewhere is refused; a CANCEL for an event no longer
//! there needs mail submitted here or DMARC pass, and rspamd). Implement
//! the RFC 6638 outbox if clients need full server-side scheduling.

use std::path::{Path, PathBuf};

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

/// One scheduling mail to send as `from`: the organiser, or the attendee
/// for a REPLY.
#[derive(Debug, PartialEq, Eq)]
pub struct Outgoing {
    pub method: Method,
    pub from: String,
    pub recipients: Vec<String>,
    pub ics: String,
}

/// Content lines with continuation lines joined.
pub(crate) fn unfold(text: &str) -> Vec<String> {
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
pub(crate) fn split_line(line: &str) -> (String, &str, &str) {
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

/// Whether `stack` ends in a VEVENT that sits only inside VCALENDARs: an
/// event smuggled into a VTIMEZONE or another component is not one.
fn in_vevent(stack: &[String]) -> bool {
    matches!(stack.split_last(), Some((last, rest))
        if last == "VEVENT" && rest.iter().all(|c| c == "VCALENDAR"))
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
            _ if in_vevent(&stack) => out.push(line.as_str()),
            _ => {}
        }
    }
    out
}

/// The lines of each VEVENT (alarms excluded).
fn vevents(lines: &[String]) -> Vec<Vec<&str>> {
    let mut events: Vec<Vec<&str>> = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    for line in lines {
        let (name, _, value) = split_line(line);
        match name.as_str() {
            "BEGIN" => {
                stack.push(value.trim().to_ascii_uppercase());
                if in_vevent(&stack) {
                    events.push(Vec::new());
                }
            }
            "END" => {
                stack.pop();
            }
            _ if in_vevent(&stack) => {
                if let Some(event) = events.last_mut() {
                    event.push(line.as_str());
                }
            }
            _ => {}
        }
    }
    events
}

/// Lines of the master VEVENT (no RECURRENCE-ID), else of the first VEVENT
/// (alarms excluded).
fn master_lines(lines: &[String]) -> Vec<&str> {
    let events = vevents(lines);
    let master = events
        .iter()
        .position(|e| !e.iter().any(|l| split_line(l).0 == "RECURRENCE-ID"))
        .unwrap_or(0);
    events.into_iter().nth(master).unwrap_or_default()
}

/// A value of the master VEVENT (see [`master_lines`]).
pub(crate) fn event_value(lines: &[String], key: &str) -> Option<String> {
    master_lines(lines).into_iter().find_map(|line| {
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

/// The ORGANIZER address, whoever schedules the event: that of the VEVENTs
/// with the master's UID (the event [`event_value`] names; another event's
/// organiser must not pass for this one's). None when they disagree.
pub(crate) fn organizer_address(lines: &[String]) -> Option<String> {
    let value = |event: &[&str], key: &str| {
        event.iter().find_map(|line| {
            let (name, _, value) = split_line(line);
            (name == key).then(|| value.trim().to_owned())
        })
    };
    let events = vevents(lines);
    let uid = event_value(lines, "UID");
    let mut organizer: Option<String> = None;
    for line in events.iter().filter(|e| value(e, "UID") == uid).flatten() {
        let (name, _, value) = split_line(line);
        if name == "ORGANIZER" {
            let address = mailto(value)?;
            if organizer.as_ref().is_some_and(|o| *o != address) {
                return None;
            }
            organizer = Some(address);
        }
    }
    organizer
}

/// Attendees the server schedules, without duplicates.
pub(crate) fn attendees(lines: &[String]) -> Vec<String> {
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

/// An event that ended before `today` (`YYYYMMDD`): deleting it is clean-up,
/// not a cancellation. Conservative, errs toward "not ended": every VEVENT
/// (master and overrides) must be over. An event's instances start at
/// DTSTART, up to its RRULE UNTIL (a series with COUNT or neither never
/// ends) and at each RDATE, and run to the day of their DTEND or DURATION
/// (rounded up to days); an RDATE PERIOD runs to its own end or duration. A
/// floating or TZID value may be up to 14 h off the UTC `today`, so such an
/// event gets one more day; UTC and DATE values compare exactly. Whatever
/// cannot be read counts as not ended.
fn ended_before(lines: &[String], today: &str) -> bool {
    use jiff::civil::Date;
    fn day(value: &str) -> Option<Date> {
        Date::strptime("%Y%m%d", value.trim().get(..8)?).ok()
    }
    fn zoned(value: &str) -> i64 {
        let value = value.trim();
        i64::from(value.len() > 8 && !value.ends_with('Z'))
    }
    fn plus(date: Date, days: i64) -> Option<Date> {
        date.checked_add(jiff::Span::new().try_days(days).ok()?)
            .ok()
    }
    fn days_of(duration: &str) -> Option<i64> {
        let secs = crate::freebusy::duration_secs(duration)?;
        Some((secs.max(0) as u64).div_ceil(86_400) as i64)
    }
    let last_day = |event: &[&str]| -> Option<Date> {
        let get = |key: &str| {
            event.iter().find_map(|l| {
                let (name, _, value) = split_line(l);
                (name == key).then(|| value.trim().to_owned())
            })
        };
        let start_value = get("DTSTART")?;
        let start = day(&start_value)?;
        let (length, end_value) = match (get("DTEND"), get("DURATION")) {
            (Some(end), _) => ((day(&end)? - start).get_days().max(0).into(), end),
            (None, Some(d)) => (days_of(&d)?, start_value.clone()),
            (None, None) => (0, start_value.clone()),
        };
        let margin = zoned(&start_value).max(zoned(&end_value));
        let mut last = plus(start, length + margin)?;
        if let Some(rule) = get("RRULE") {
            let until = rule_until(&rule)?;
            last = last.max(plus(day(until)?, length + margin.max(zoned(until)))?);
        }
        for line in event {
            let (name, _, value) = split_line(line);
            if name != "RDATE" {
                continue;
            }
            for one in value.split(',') {
                let (from, to) = one.split_once('/').unwrap_or((one, ""));
                let margin = margin.max(zoned(from));
                let end = match to.trim() {
                    "" => plus(day(from)?, length + margin)?,
                    to if to.trim_start_matches(['+', '-']).starts_with('P') => {
                        plus(day(from)?, days_of(to)? + margin)?
                    }
                    to => plus(day(to)?, margin.max(zoned(to)))?,
                };
                last = last.max(end);
            }
        }
        Some(last)
    };
    let (Some(today), events) = (day(today), vevents(lines)) else {
        return false;
    };
    !events.is_empty()
        && events
            .iter()
            .all(|event| last_day(event).is_some_and(|last| last < today))
}

/// `YYYYMMDDTHHMMSSZ` for a Unix time.
/// DTSTAMP for an object written now (required in VEVENT and VTODO).
pub(crate) fn stamp_now() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    stamp(now)
}

fn stamp(now: u64) -> String {
    let (year, month, day) = crate::util::civil_from_days((now / 86_400) as i64);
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
        // The event itself, and time zones with only their own observances.
        let keep = match stack.get(1).map(String::as_str) {
            Some("VEVENT") => !stack[2..].iter().any(|c| c == "VALARM" || c == "VEVENT"),
            Some("VTIMEZONE") => {
                stack.len() == 2
                    || (stack.len() == 3 && matches!(stack[2].as_str(), "STANDARD" | "DAYLIGHT"))
            }
            _ => false,
        };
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

/// The user's own answer to someone else's server-scheduled meeting:
/// (organiser, attendee address, PARTSTAT).
fn own_answer(lines: &[String], owns: impl Fn(&str) -> bool) -> Option<(String, String, String)> {
    let organizer = organizer(lines).filter(|o| !owns(o))?;
    master_lines(lines).into_iter().find_map(|line| {
        let (name, params, value) = split_line(line);
        if name != "ATTENDEE" || param(params, "SCHEDULE-AGENT").is_some_and(|a| a != "SERVER") {
            return None;
        }
        let address = mailto(value).filter(|a| owns(a))?;
        let partstat = param(params, "PARTSTAT").unwrap_or_else(|| "NEEDS-ACTION".into());
        Some((organizer.clone(), address, partstat))
    })
}

/// Scheduling mails for a change of one calendar object: `old` is the stored
/// text before (None when new), `new` after (None when deleted). Events
/// whose ORGANIZER the signed-in user `owns` get REQUEST / CANCEL for the
/// attendees (attendees the user owns are skipped; an unchanged
/// [`signature`] sends nothing). Someone else's event gets a REPLY when the
/// user's own PARTSTAT changed (also for a meeting already over: a late
/// answer is harmless, a lost one is not), or DECLINED when it is deleted
/// before it ended and was neither declined nor cancelled; an instance it
/// answers or deletes (EXDATE) gets an instance REPLY. An ATTENDEE or ORGANIZER with SCHEDULE-AGENT other than SERVER
/// sends nothing (the client schedules it).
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
                from: organizer.to_owned(),
                recipients: to,
                ics: itip_ics(lines, method, now),
            });
        }
    };
    let today = stamp(now);
    if scheduled(&old).is_none() && scheduled(&new).is_none() {
        let answer =
            |lines: &Option<Vec<String>>| lines.as_ref().and_then(|l| own_answer(l, &owns));
        let (before, after) = (answer(&old), answer(&new));
        let reply = match (&old, &new) {
            (_, Some(lines)) => after
                .clone()
                .filter(|(_, _, p)| before.as_ref().is_some_and(|(_, _, b)| b != p))
                .map(|answer| (lines, answer)),
            (Some(lines), None) => before
                .clone()
                .filter(|(_, _, p)| {
                    p != "DECLINED" && !cancelled(lines) && !ended_before(lines, &today[..8])
                })
                .map(|(organizer, me, _)| (lines, (organizer, me, "DECLINED".to_owned()))),
            _ => None,
        };
        // Only while the user's own ATTENDEE is still scheduled by the server.
        let deleted = match (&old, &new, &before, &after) {
            (Some(old), Some(new), Some(was), Some(_)) => {
                deleted_instances(old, new, was, now, &owns)
            }
            _ => Vec::new(),
        };
        let Some((lines, (organizer, me, partstat))) = reply else {
            // Answers to single instances: an override whose own answer is
            // not what it was (its old override, else the old master's).
            let (Some(old), Some(new), Some((_, _, was))) = (&old, &new, &before) else {
                return Vec::new();
            };
            let old = split_events(old);
            return split_events(new)
                .into_iter()
                .filter(|(rid, _)| rid.is_some())
                .filter_map(|(rid, calendar)| {
                    let (organizer, me, partstat) = own_answer(&calendar, &owns)?;
                    let before = old
                        .iter()
                        .find(|(r, _)| *r == rid)
                        .and_then(|(_, c)| own_answer(c, &owns))
                        .map_or(was.clone(), |(_, _, p)| p);
                    (before != partstat).then_some(())?;
                    let (ics, _) = reply_lines(&calendar, new, &me, &partstat, now)?;
                    Some(Outgoing {
                        method: Method::Reply,
                        from: me,
                        recipients: vec![organizer],
                        ics,
                    })
                })
                .chain(deleted)
                .take(MAX_ATTENDEES)
                .collect();
        };
        return reply_lines(lines, lines, &me, &partstat, now)
            .map(|(ics, _)| Outgoing {
                method: Method::Reply,
                from: me,
                recipients: vec![organizer],
                ics,
            })
            .into_iter()
            .chain(deleted)
            .take(MAX_ATTENDEES)
            .collect();
    }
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

/// DECLINED replies for the future instances of someone else's series the
/// attendee deleted: EXDATE values (as instants) new in `new`, each named in
/// DTSTART's form. A stored override (dropped along with it: still one
/// answer) answers with its own state; otherwise the instance must be one
/// [`with_instance`] can make from the old master, whose answer `was` is.
fn deleted_instances(
    old: &[String],
    new: &[String],
    was: &(String, String, String),
    now: u64,
    owns: impl Fn(&str) -> bool,
) -> Vec<Outgoing> {
    let Some((start_params, start)) = prop(old, "DTSTART").filter(|_| !cancelled(new)) else {
        return Vec::new();
    };
    let zone = param(start_params, "TZID");
    let exdates = |lines: &[String]| -> Vec<jiff::Timestamp> {
        master_lines(lines)
            .into_iter()
            .filter_map(|l| {
                let (name, params, value) = split_line(l);
                (name == "EXDATE").then_some((params, value))
            })
            .flat_map(|(params, value)| {
                value
                    .split(',')
                    .filter_map(|v| instant_of(params, v.trim(), zone.as_deref()))
                    .collect::<Vec<_>>()
            })
            .collect()
    };
    // A set: both lists can hold tens of thousands of values.
    let excluded: std::collections::BTreeSet<_> = exdates(old).into_iter().collect();
    let now_at = jiff::Timestamp::from_second(now as i64).ok();
    let mut todo: Vec<jiff::Timestamp> = Vec::new();
    for at in exdates(new) {
        if todo.len() == MAX_ATTENDEES {
            break;
        }
        if now_at.is_some_and(|now| at > now) && !excluded.contains(&at) && !todo.contains(&at) {
            todo.push(at);
        }
    }
    let old_text = fold_join(old);
    let mut out = Vec::new();
    for at in todo {
        let rid = match () {
            _ if start.len() == 8 => at.strftime("%Y%m%d").to_string(),
            _ if start.ends_with('Z') => crate::ical_tz::utc_value(at),
            _ => match crate::ical_tz::local_value(at, zone.as_deref()) {
                Some(rid) => rid,
                None => continue,
            },
        };
        let (organizer, me, partstat, calendar) = match instance(old, start_params, &rid) {
            Some(calendar) if !cancelled(&calendar) => match own_answer(&calendar, &owns) {
                Some((organizer, me, partstat)) => (organizer, me, partstat, calendar),
                None => continue,
            },
            Some(_) => continue,
            None => {
                let rid_line = match start_params {
                    "" => format!("RECURRENCE-ID:{rid}"),
                    p => format!("RECURRENCE-ID;{p}:{rid}"),
                };
                let made = with_instance(&old_text, &rid_line)
                    .and_then(|text| instance(&unfold(&text), start_params, &rid));
                let Some(calendar) = made else { continue };
                let (organizer, me, partstat) = was.clone();
                (organizer, me, partstat, calendar)
            }
        };
        if partstat == "DECLINED" {
            continue;
        }
        if let Some((ics, _)) = reply_lines(&calendar, old, &me, "DECLINED", now) {
            out.push(Outgoing {
                method: Method::Reply,
                from: me,
                recipients: vec![organizer],
                ics,
            });
        }
    }
    out
}

/// The master VEVENT's lines, for the flat display scan.
fn master_text(ics: &str) -> String {
    master_lines(&unfold(ics)).join(
        "
",
    )
}

/// Unescaped VEVENT value for display.
pub(crate) fn shown(ics: &str, key: &str) -> String {
    crate::pim::lines(&master_text(ics))
        .into_iter()
        .find(|(name, _, _)| name == key)
        .map(|(_, _, value)| value.chars().filter(|c| !c.is_control()).collect())
        .unwrap_or_default()
}

/// DTSTART for people: `2026-11-19 10:00 UTC`, `2026-11-19 10:00 (Europe/Vienna)`
/// or `2026-11-19` for a whole day; anything else as written.
pub(crate) fn when(ics: &str) -> String {
    let Some((_, params, value)) = crate::pim::lines(&master_text(ics))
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
        text = crate::webmail::base64_lines(text.as_bytes()),
        calendar = crate::webmail::base64_lines(ics.as_bytes()),
    )
    .into_bytes()
}

/// The text of the first calendar part with `method`, within the size caps.
pub fn calendar_part(message: &[u8], method: Method) -> Option<String> {
    // Byte scan first: most mail has no calendar part, so skip the MIME parse.
    let has = |needle: &[u8]| {
        message
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
    };
    if message.len() > MAX_MESSAGE_BYTES || !(has(b"text/calendar") || has(b"application/ics")) {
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
    set_partstat_stamped(text, answers, matches, drop_method, None)
}

fn set_partstat_stamped(
    text: &str,
    answers: &[(String, String)],
    matches: impl Fn(Option<&str>) -> bool,
    drop_method: bool,
    stamp: Option<&str>,
) -> Option<String> {
    let mut changed = false;
    let lines: Vec<String> = unfold(text)
        .into_iter()
        .filter(|line| {
            let dropped = drop_method && split_line(line).0 == "METHOD";
            changed |= dropped;
            !dropped
        })
        .collect();
    let out = map_events(lines, |rid, buffer| {
        let selected = matches(rid);
        let mut out = Vec::with_capacity(buffer.len());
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
                    if param(params, "PARTSTAT").as_deref() != Some(partstat.as_str())
                        || (stamp.is_some()
                            && param(params, "X-RMAIL-REPLY").as_deref() != stamp) =>
                {
                    let mut rebuilt = String::from("ATTENDEE");
                    for segment in raw_params(params) {
                        let key = segment.split('=').next().unwrap_or("").to_ascii_uppercase();
                        if key != "PARTSTAT" && key != "SCHEDULE-STATUS" && key != "X-RMAIL-REPLY" {
                            rebuilt.push(';');
                            rebuilt.push_str(&segment);
                        }
                    }
                    rebuilt.push_str(&format!(";PARTSTAT={partstat}"));
                    if let Some(stamp) = stamp {
                        rebuilt.push_str(&format!(";X-RMAIL-REPLY={stamp}"));
                    }
                    rebuilt.push(':');
                    rebuilt.push_str(value);
                    out.push(rebuilt);
                    changed = true;
                }
                _ => out.push(line),
            }
        }
        out
    });
    changed.then(|| fold_join(&out))
}

fn parse_reply_stamp(raw: &str) -> (u32, &str) {
    match raw.split_once('.') {
        Some((seq, dt)) => (seq.parse::<u32>().unwrap_or(0), dt),
        None => (raw.parse::<u32>().unwrap_or(0), ""),
    }
}

fn reply_is_older(
    stored_lines: &[String],
    rid: Option<&str>,
    attendee: &str,
    seq: u32,
    dtstamp: &str,
) -> bool {
    let mut in_event = false;
    let mut nested = 0usize;
    let mut event_rid: Option<String> = None;
    let mut found_stamp: Option<String> = None;
    for line in stored_lines {
        let (name, params, value) = split_line(line);
        match (name.as_str(), value.trim().to_ascii_uppercase().as_str()) {
            ("BEGIN", "VEVENT") => {
                in_event = true;
                nested = 1;
                event_rid = None;
                found_stamp = None;
            }
            ("BEGIN", _) if in_event => nested += 1,
            ("END", "VEVENT") if in_event => {
                if event_rid.as_deref() == rid
                    && let Some(prev) = found_stamp
                {
                    return (seq, dtstamp) < parse_reply_stamp(&prev);
                }
                in_event = false;
                nested = 0;
            }
            ("END", _) if in_event => nested = nested.saturating_sub(1),
            ("RECURRENCE-ID", _) if in_event && nested == 1 => {
                event_rid = Some(value.trim().to_owned());
            }
            ("ATTENDEE", _)
                if in_event && nested == 1 && mailto(value).as_deref() == Some(attendee) =>
            {
                found_stamp = param(params, "X-RMAIL-REPLY");
            }
            _ => {}
        }
    }
    false
}

/// `lines` with every top-level VEVENT replaced by `edit(RECURRENCE-ID, event)`.
fn map_events(
    lines: Vec<String>,
    mut edit: impl FnMut(Option<&str>, Vec<String>) -> Vec<String>,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut event: Option<Vec<String>> = None;
    let mut depth = 0usize;
    let mut in_calendar = false;
    for line in lines {
        let (name, _, value) = split_line(&line);
        let vevent = value.trim().eq_ignore_ascii_case("VEVENT");
        match name.as_str() {
            "BEGIN" => depth += 1,
            "END" => depth = depth.saturating_sub(1),
            _ => {}
        }
        if name == "BEGIN" && depth == 1 {
            in_calendar = value.trim().eq_ignore_ascii_case("VCALENDAR");
        }
        if name == "BEGIN" && vevent && depth == 2 && in_calendar {
            event = Some(vec![line]);
            continue;
        }
        let Some(buffer) = event.as_mut() else {
            out.push(line);
            continue;
        };
        buffer.push(line);
        if name == "END" && vevent && depth == 1 {
            let buffer = event.take().unwrap_or_default();
            let rid = event_lines(&buffer).into_iter().find_map(|l| {
                let (n, _, v) = split_line(l);
                (n == "RECURRENCE-ID").then(|| v.trim().to_owned())
            });
            out.extend(edit(rid.as_deref(), buffer));
        }
    }
    out.extend(event.unwrap_or_default());
    out
}

/// The event's SEQUENCE, 0 when absent.
fn sequence(lines: &[String]) -> u32 {
    event_value(lines, "SEQUENCE")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

const PARTSTATS: [&str; 3] = ["ACCEPTED", "TENTATIVE", "DECLINED"];

/// The DAV server's atomic write (unique temp names, as its PUT uses).
fn write_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    match (path.parent(), path.file_name().and_then(|n| n.to_str())) {
        // The shared collection caps: refuse growth past them.
        (Some(_), Some(_)) if !crate::dav_server::fits(path, text.len()) => {
            Err(std::io::Error::other("calendar over its limits"))
        }
        (Some(dir), Some(name)) => crate::dav_server::write_atomic(dir, name, text.as_bytes()),
        _ => Err(std::io::ErrorKind::InvalidInput.into()),
    }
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
    scan_event(dav_root, owner, uid, skip).ok().flatten()
}

/// [`find_event`] that tells "not there" (`Ok(None)`) from a scan that hit
/// [`MAX_SCAN_FILES`] or could not read a directory (`Err`).
fn scan_event(
    dav_root: &Path,
    owner: &str,
    uid: &str,
    skip: Option<&Path>,
) -> Result<Option<PathBuf>, ()> {
    if !crate::dav_server::valid_segment(owner) {
        return Err(());
    }
    let home = dav_root.join(owner).join("calendars");
    let read = match std::fs::read_dir(&home) {
        Ok(read) => read,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    };
    let mut collections: Vec<PathBuf> = read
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
        return Ok(Some(found));
    }
    let mut scanned = 0usize;
    for dir in &collections {
        for entry in std::fs::read_dir(dir).map_err(|_| ())? {
            let entry = entry.map_err(|_| ())?;
            scanned += 1;
            if scanned > MAX_SCAN_FILES {
                return Err(());
            }
            let path = entry.path();
            let ics = path.extension().is_some_and(|e| e == "ics");
            let hidden = entry.file_name().to_string_lossy().starts_with('.');
            if ics && !hidden && holds(&path) {
                return Ok(Some(path));
            }
        }
    }
    Ok(None)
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
    own_results(message, authserv_id, |p| p.starts_with("dmarc=pass"))
}

/// The message carries our own `Authentication-Results` with a result part
/// (lower case) that `ok` accepts. With rspamd the MX puts one on every
/// message it accepts (a scan failure refuses the mail), so mail without one
/// did not come in over the MX.
pub(crate) fn own_results(message: &[u8], authserv_id: &str, ok: impl Fn(&str) -> bool) -> bool {
    own_result_parts(message, authserv_id).any(|parts| parts.iter().any(|p| ok(p)))
}

/// The result parts (trimmed, lower case) of each of our own
/// `Authentication-Results: <authserv_id>` fields; other ids are ignored.
fn own_result_parts(message: &[u8], authserv_id: &str) -> impl Iterator<Item = Vec<String>> {
    let (head, _) = crate::mime::split(message);
    let authserv_id = authserv_id.to_owned();
    crate::mime::header_fields(head)
        .into_iter()
        .filter_map(move |(name, value)| {
            let mut parts = value.split(';');
            (name == "authentication-results"
                && parts
                    .next()
                    .is_some_and(|id| id.trim().eq_ignore_ascii_case(&authserv_id)))
            .then(|| parts.map(|p| p.trim().to_ascii_lowercase()).collect())
        })
}

/// SPF, DKIM and DMARC results (`pass`, `fail`, ...; `None` when the method
/// is not named) from our own `Authentication-Results`, or `None` when the
/// message carries none. A DKIM pass from any signature wins.
pub(crate) fn own_auth(message: &[u8], authserv_id: &str) -> Option<[Option<String>; 3]> {
    let mut found = None;
    for parts in own_result_parts(message, authserv_id) {
        let results: &mut [Option<String>; 3] = found.get_or_insert_default();
        for part in parts {
            let Some((method, rest)) = part.split_once('=') else {
                continue;
            };
            let Some(slot) = ["spf", "dkim", "dmarc"]
                .iter()
                .position(|m| *m == method.trim())
            else {
                continue;
            };
            let result: String = rest
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric())
                .take(16)
                .collect();
            if results[slot].is_none() || result == "pass" {
                results[slot] = Some(result);
            }
        }
    }
    found
}

/// `mail` is older than `stored`: a lower SEQUENCE, or the same one with an
/// older DTSTAMP.
fn older(mail: &[String], stored: &[String]) -> bool {
    let (seq, stored_seq) = (sequence(mail), sequence(stored));
    seq < stored_seq
        || (seq == stored_seq && event_value(mail, "DTSTAMP") < event_value(stored, "DTSTAMP"))
}

/// An EXDATE among `lines` excludes the instance `rid`.
fn excludes<'a>(lines: impl IntoIterator<Item = &'a str>, rid: &str) -> bool {
    lines.into_iter().any(|l| {
        let (name, _, value) = split_line(l);
        name == "EXDATE" && value.split(',').any(|v| v.trim() == rid)
    })
}

/// The RECURRENCE-ID line of the master VEVENT: a whole-series message has
/// none, an instance-only one names its instance.
fn rid_line(lines: &[String]) -> Option<&str> {
    master_lines(lines)
        .into_iter()
        .find(|l| split_line(l).0 == "RECURRENCE-ID")
}

/// Each VEVENT of `lines` as a calendar of its own, with its RECURRENCE-ID
/// value; an instance without ORGANIZER gets the master's.
fn split_events(lines: &[String]) -> Vec<(Option<String>, Vec<String>)> {
    let organizer_line = master_lines(lines)
        .into_iter()
        .find(|l| split_line(l).0 == "ORGANIZER")
        .map(str::to_owned);
    let mut out = Vec::new();
    map_events(lines.to_vec(), |rid, event| {
        let mut calendar = vec!["BEGIN:VCALENDAR".to_owned()];
        calendar.extend(event.iter().cloned());
        if organizer_address(&calendar).is_none()
            && let Some(line) = &organizer_line
        {
            calendar.insert(2, line.clone());
        }
        calendar.push("END:VCALENDAR".into());
        out.push((rid.map(str::to_owned), calendar));
        event
    });
    out
}

/// The RECURRENCE-ID value of the stored override for instance `rid`
/// (`params` its parameters): the same value, or the same instant with the
/// master's zone for local values.
fn stored_rid(lines: &[String], params: &str, rid: &str) -> Option<String> {
    let zone = prop(lines, "DTSTART").and_then(|(p, _)| param(p, "TZID"));
    let target = instant_of(params, rid, zone.as_deref());
    split_events(lines).into_iter().find_map(|(r, calendar)| {
        r?;
        let (p, value) = prop(&calendar, "RECURRENCE-ID")?;
        let same = value == rid
            || target.is_some_and(|t| instant_of(p, &value, zone.as_deref()) == Some(t));
        same.then_some(value)
    })
}

/// The VEVENT of instance `rid` (see [`stored_rid`]) as a calendar of its own.
fn instance(lines: &[String], params: &str, rid: &str) -> Option<Vec<String>> {
    let stored = stored_rid(lines, params, rid)?;
    split_events(lines)
        .into_iter()
        .find_map(|(r, calendar)| (r.as_deref() == Some(stored.as_str())).then_some(calendar))
}

/// The UNTIL of an RRULE value.
fn rule_until(rule: &str) -> Option<&str> {
    rule.split(';').find_map(|p| {
        let (key, value) = p.split_once('=')?;
        key.trim()
            .eq_ignore_ascii_case("UNTIL")
            .then_some(value.trim())
    })
}

/// An UNTIL as an instant (local values in `zone`); a DATE: its last second.
fn until_instant(until: &str, zone: Option<&str>) -> Option<jiff::Timestamp> {
    let zone = zone.filter(|_| !until.ends_with('Z'));
    match until.len() {
        8 => {
            let next = crate::ical_tz::instant(&crate::ical_tz::shift_date(until, 1)?, zone)?;
            next.checked_sub(jiff::SignedDuration::from_secs(1)).ok()
        }
        _ => crate::ical_tz::instant(until, zone),
    }
}

/// For a COUNT rule: (instances starting before `cut`, COUNT). DTSTART is
/// the first; EXDATEs still count (RFC 5545), RDATEs do not. None for a
/// rule this cannot count exactly.
/// shortcut: only HOURLY (no BY*), DAILY/WEEKLY/MONTHLY/YEARLY with
/// INTERVAL, WKST, BYMONTHDAY, (weekly) plain and (monthly) ordinal BYDAY,
/// cut within ~100 years; expand other BY* parts if clients send them.
fn count_before(
    rule: &str,
    start_params: &str,
    start: &str,
    cut: jiff::Timestamp,
) -> Option<(u32, u32)> {
    if let Some(found) = count_before_simple(rule, start_params, start, cut) {
        return Some(found);
    }
    let count = rule.split(';').find_map(|p| {
        let (k, v) = p.split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case("COUNT")
            .then(|| v.trim().parse::<u32>().ok())
            .flatten()
    })?;
    let (start_moment, start_utc) = crate::pim::parse_ics(start)?;
    let expanded = crate::pim::expand(rule, start_moment, start_utc, &[], None, None)?;
    if expanded.len() >= crate::pim::MAX_OCCURRENCES && count > crate::pim::MAX_OCCURRENCES as u32 {
        return None;
    }
    let mut before = 0u32;
    for at in expanded.into_iter().take(count as usize) {
        let value = crate::pim::format_ics(at, start_utc);
        if instant_of(start_params, &value, None)? >= cut {
            break;
        }
        before += 1;
    }
    Some((before, count))
}

fn count_before_simple(
    rule: &str,
    start_params: &str,
    start: &str,
    cut: jiff::Timestamp,
) -> Option<(u32, u32)> {
    const WEEK: [&str; 7] = ["MO", "TU", "WE", "TH", "FR", "SA", "SU"];
    let (mut freq, mut count, mut interval) = (String::new(), None, 1i64);
    let (mut days, mut monthdays, mut wkst) = (None, None, "MO".to_owned());
    for part in rule.split(';') {
        let (k, v) = part.split_once('=')?;
        let v = v.trim().to_ascii_uppercase();
        match k.trim().to_ascii_uppercase().as_str() {
            "FREQ" => freq = v,
            "COUNT" => count = Some(v.parse::<u32>().ok()?),
            // Bounded so `12 * interval` cannot overflow (as in pim.rs).
            "INTERVAL" => interval = v.parse().ok().filter(|i| (1..=1000).contains(i))?,
            "WKST" => wkst = v,
            "BYDAY" => days = Some(v),
            "BYMONTHDAY" => monthdays = Some(v),
            _ => return None,
        }
    }
    let count = count?;
    if freq == "HOURLY" {
        if days.is_some() || monthdays.is_some() || start.len() < 15 {
            return None;
        }
        // Wall-clock hours in DTSTART's zone; a time the zone skips (DST)
        // is no instance and does not count (RFC 5545 3.3.10).
        let zone = param(start_params, "TZID").filter(|_| !start.ends_with('Z'));
        let local = start.trim_end_matches('Z');
        let mut before = 0u32;
        // shortcut: ~11 years of hours at most; longer cuts are refused.
        for n in 0..100_000i64 {
            if before == count {
                return Some((before, count));
            }
            let value = crate::ical_tz::shift_local(local, n * interval * 3600)?;
            let at = crate::ical_tz::instant(&value, zone.as_deref())?;
            if n > 0 && zone.is_some() && crate::ical_tz::local_value(at, zone.as_deref())? != value
            {
                continue;
            }
            if at >= cut {
                return Some((before, count));
            }
            before += 1;
        }
        return None;
    }
    let first = jiff::civil::Date::strptime("%Y%m%d", start.get(..8)?).ok()?;
    let time = start.get(8..)?;
    let pos = |code: &str| WEEK.iter().position(|w| *w == code);
    let day_pos = |d: jiff::civil::Date| d.weekday().to_monday_zero_offset() as usize;
    let monthdays: Option<Vec<i8>> = match monthdays {
        Some(list) => Some(
            list.split(',')
                .map(|v| {
                    v.trim()
                        .parse::<i8>()
                        .ok()
                        .filter(|&d| d != 0 && (-31..=31).contains(&d))
                })
                .collect::<Option<_>>()?,
        ),
        None => None,
    };
    let ord_byday: Option<Vec<(Option<i8>, usize)>> = match days.as_deref() {
        Some(list) if freq == "MONTHLY" => Some(
            list.split(',')
                .map(|tok| {
                    let tok = tok.trim();
                    let split = tok
                        .find(|c: char| c.is_ascii_alphabetic())
                        .unwrap_or(tok.len());
                    let ord = if split == 0 {
                        None
                    } else {
                        let n = tok[..split].parse::<i8>().ok()?;
                        if n == 0 || !(-5..=5).contains(&n) {
                            return None;
                        }
                        Some(n)
                    };
                    Some((ord, pos(&tok[split..])?))
                })
                .collect::<Option<_>>()?,
        ),
        _ => None,
    };
    let days: Vec<usize> = match (freq.as_str(), days.as_deref(), &monthdays, &ord_byday) {
        ("WEEKLY", None, Some(_), _) => return None,
        ("DAILY" | "WEEKLY" | "MONTHLY" | "YEARLY", None, _, _) => vec![day_pos(first)],
        ("WEEKLY", Some(d), None, None) => {
            d.split(',').map(|c| pos(c.trim())).collect::<Option<_>>()?
        }
        ("MONTHLY", Some(_), None, Some(_)) => Vec::new(),
        _ => return None,
    };
    // Days from the week start (WKST) to DTSTART: weeks are counted from there.
    let lead = ((day_pos(first) + 7 - pos(&wkst)?) % 7) as i64;
    let (mut before, mut date) = (0u32, first);
    for n in 0..36_600i64 {
        if before == count {
            return Some((before, count));
        }
        let months =
            i64::from(date.year() - first.year()) * 12 + i64::from(date.month() - first.month());
        let fits_monthday = |d: jiff::civil::Date, list: &[i8]| {
            let dim = d.days_in_month();
            list.iter().any(|&md| {
                let target = if md > 0 { md } else { dim + 1 + md };
                d.day() == target
            })
        };
        let fits_ord_byday = |d: jiff::civil::Date, list: &[(Option<i8>, usize)]| {
            let wd = day_pos(d);
            let dim = d.days_in_month();
            let from_start = ((d.day() - 1) / 7) + 1;
            let from_end = -(((dim - d.day()) / 7) + 1);
            list.iter()
                .any(|&(ord, w)| w == wd && ord.is_none_or(|o| o == from_start || o == from_end))
        };
        let fits = n == 0
            || match freq.as_str() {
                "DAILY" => {
                    n % interval == 0 && monthdays.as_ref().is_none_or(|md| fits_monthday(date, md))
                }
                "WEEKLY" => days.contains(&day_pos(date)) && (n + lead) / 7 % interval == 0,
                "MONTHLY" => {
                    months % interval == 0
                        && match (&monthdays, &ord_byday) {
                            (Some(md), _) => fits_monthday(date, md),
                            (_, Some(ob)) => fits_ord_byday(date, ob),
                            _ => date.day() == first.day(),
                        }
                }
                _ => {
                    months % (12 * interval) == 0
                        && match &monthdays {
                            Some(md) => fits_monthday(date, md),
                            None => date.day() == first.day(),
                        }
                }
            };
        if fits {
            let value = format!("{}{time}", date.strftime("%Y%m%d"));
            if instant_of(start_params, &value, None)? >= cut {
                return Some((before, count));
            }
            before += 1;
        }
        date = date.tomorrow().ok()?;
    }
    None
}

/// A RECURRENCE-ID value `rid` can be an instance of the master's `rule`
/// starting `start`: the same time of day, and for a simple weekly /
/// monthly / yearly rule the same weekday (or one of BYDAY) / day / date.
/// Other BY* rules are not expanded.
pub(crate) fn fits_rule(rule: &str, start: &str, rid: &str) -> bool {
    let value = |key: &str| {
        rule.split(';').find_map(|p| {
            let (k, v) = p.split_once('=')?;
            k.trim()
                .eq_ignore_ascii_case(key)
                .then(|| v.trim().to_ascii_uppercase())
        })
    };
    let by = rule.split(';').any(|p| {
        let k = p
            .split('=')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase();
        k.starts_with("BY") && k != "BYDAY"
    });
    // From where the time must match DTSTART's: all of it, or the minutes
    // and seconds of an hourly rule, the seconds of a minutely one.
    let freq = value("FREQ");
    let varies = |unit: &str, by: &str| freq.as_deref() == Some(unit) || value(by).is_some();
    let fixed_from = match () {
        _ if varies("SECONDLY", "BYSECOND") => None,
        _ if varies("MINUTELY", "BYMINUTE") => Some(13),
        _ if varies("HOURLY", "BYHOUR") => Some(11),
        _ => Some(8),
    };
    if fixed_from.is_some_and(|at| rid.get(at..) != start.get(at..)) {
        return false;
    }
    let weekday = crate::ical_tz::weekday(rid);
    match value("FREQ").as_deref() {
        Some("WEEKLY") if !by => match value("BYDAY") {
            Some(days) => weekday.is_some_and(|d| days.split(',').any(|x| x.trim().ends_with(d))),
            None => weekday.is_some() && weekday == crate::ical_tz::weekday(start),
        },
        Some("MONTHLY") if !by && value("BYDAY").is_none() => rid.get(6..8) == start.get(6..8),
        Some("YEARLY") if !by && value("BYDAY").is_none() => rid.get(4..8) == start.get(4..8),
        _ => true,
    }
}

/// The first `name` line among an event's own (not alarm) lines.
fn prop<'a>(lines: &'a [String], name: &str) -> Option<(&'a str, String)> {
    master_lines(lines).into_iter().find_map(|l| {
        let (n, params, value) = split_line(l);
        (n == name).then(|| (params, value.trim().to_owned()))
    })
}

/// The instant of a DTSTART / RECURRENCE-ID style value; a local value
/// without TZID takes `zone` (the master's).
fn instant_of(params: &str, value: &str, zone: Option<&str>) -> Option<jiff::Timestamp> {
    let tzid = param(params, "TZID");
    crate::ical_tz::instant(value, tzid.as_deref().or(zone))
}

/// `text` with an override for the instance named by `rid_line` (the
/// REPLY's RECURRENCE-ID), copied from the master with that start and the
/// master's length, when the series has no such override yet. None when
/// the instance cannot be one of the series (other value type, before the
/// start, excluded) or there is no series.
fn with_instance(text: &str, rid_line: &str) -> Option<String> {
    // Bounds what answers from one attendee can add to the file.
    if text.len() > MAX_ICS_BYTES / 2 {
        return None;
    }
    let lines = unfold(text);
    let (_, params, rid) = split_line(rid_line);
    let rid = rid.trim();
    if param(params, "RANGE").is_some() || instance(&lines, params, rid).is_some() {
        return None;
    }
    let rule = prop(&lines, "RRULE").map(|(_, rule)| rule);
    let (start_params, start) = prop(&lines, "DTSTART")?;
    let zone = param(start_params, "TZID");
    // The override takes the master's parameters, so the reply's zone (if
    // any) must be the master's.
    let rid_zone = param(params, "TZID");
    let begins = instant_of(start_params, &start, None)?;
    let at = instant_of(params, rid, zone.as_deref())?;
    let rid = if start.len() > 8
        && !start.ends_with('Z')
        && (rid.ends_with('Z') || (rid_zone.is_some() && rid_zone != zone))
    {
        crate::ical_tz::local_value(at, zone.as_deref())?
    } else {
        rid.to_owned()
    };
    let rid = rid.as_str();
    let same_type = start.len() == rid.len() && start.ends_with('Z') == rid.ends_with('Z');
    let listed = master_lines(&lines).into_iter().any(|l| {
        let (name, _, value) = split_line(l);
        name == "RDATE" && value.split(',').any(|v| v.trim() == rid)
    });
    let in_series = listed
        || match &rule {
            Some(rule) => {
                fits_rule(rule, &start, rid)
                    && rule_until(rule)
                        .and_then(|u| until_instant(u, zone.as_deref()))
                        .is_none_or(|until| at <= until)
            }
            None => false,
        };
    if !same_type || !in_series || at < begins || excludes(master_lines(&lines), rid) {
        return None;
    }
    let tail = match start_params {
        "" => format!(":{rid}"),
        p => format!(";{p}:{rid}"),
    };
    let rid_line = format!("RECURRENCE-ID{tail}");
    // The master's DURATION, else a DTEND the master's length after the start.
    let length = match prop(&lines, "DURATION") {
        Some((_, duration)) => Some(format!("DURATION:{duration}")),
        // An end that cannot be computed refuses the instance.
        None => match prop(&lines, "DTEND") {
            None => None,
            Some((end_params, end)) => Some({
                let seconds = instant_of(end_params, &end, zone.as_deref())?
                    .duration_since(begins)
                    .as_secs();
                let end = match () {
                    _ if rid.len() == 8 => crate::ical_tz::shift_date(rid, seconds / 86_400)?,
                    _ if rid.ends_with('Z') => crate::ical_tz::utc_value(
                        at.checked_add(jiff::SignedDuration::from_secs(seconds))
                            .ok()?,
                    ),
                    _ => crate::ical_tz::shift_local(rid, seconds)?,
                };
                let params = tail.rsplit_once(':').map_or("", |(p, _)| p);
                format!("DTEND{params}:{end}")
            }),
        },
    };
    let start_line = format!("DTSTART{tail}");
    let mut done = false;
    let out = map_events(lines, |r, event| {
        if r.is_some() || done {
            return event;
        }
        done = true;
        let mut copy = Vec::with_capacity(event.len() + 2);
        let mut nested = 0usize;
        for line in &event {
            let name = split_line(line).0;
            match name.as_str() {
                "BEGIN" => nested += 1,
                "END" => nested = nested.saturating_sub(1),
                _ => {}
            }
            let series = matches!(
                name.as_str(),
                "RRULE" | "RDATE" | "EXDATE" | "DTSTART" | "DTEND" | "DURATION"
            );
            if !(nested == 1 && series) {
                copy.push(line.clone());
            }
            if nested == 1 && name == "BEGIN" {
                copy.push(rid_line.clone());
                copy.push(start_line.clone());
                copy.extend(length.iter().cloned());
            }
        }
        let mut both = event;
        both.extend(copy);
        both
    });
    let out = fold_join(&out);
    (out.len() <= MAX_ICS_BYTES).then_some(out)
}

/// `stored` with a RANGE=THISANDFUTURE CANCEL `mail` applied: the series
/// ends before the named instance (RRULE UNTIL in DTSTART's value type),
/// later overrides and RDATEs go, and the master takes the mail's SEQUENCE
/// and DTSTAMP. A COUNT rule keeps COUNT, lowered to the instances before
/// the cut ([`count_before`]). From the first instance on, the whole event
/// is cancelled. None for a COUNT rule that cannot be counted or values
/// that cannot be read.
fn cut_series(stored: Vec<String>, mail: &[String]) -> Option<Vec<String>> {
    let (_, params, rid) = split_line(rid_line(mail)?);
    let rid = rid.trim().to_owned();
    let (start_params, start) = prop(&stored, "DTSTART")?;
    let zone = param(start_params, "TZID");
    let cut = instant_of(params, &rid, zone.as_deref())?;
    if cut <= instant_of(start_params, &start, None)? {
        let whole: Vec<String> = mail
            .iter()
            .filter(|l| split_line(l).0 != "RECURRENCE-ID")
            .cloned()
            .collect();
        return Some(cancel_copy(stored, &whole));
    }
    let rule = prop(&stored, "RRULE").map(|(_, rule)| rule);
    let parts: Vec<&str> = rule
        .as_deref()
        .map_or(Vec::new(), |r| r.split(';').collect());
    let key = |p: &&str| p.split('=').next().unwrap_or("").to_ascii_uppercase();
    let counted = match parts.iter().any(|p| key(p) == "COUNT") {
        true => Some(count_before(rule.as_deref()?, start_params, &start, cut)?),
        false => None,
    };
    let earlier = rule
        .as_deref()
        .and_then(rule_until)
        .and_then(|old| until_instant(old, zone.as_deref()))
        .is_some_and(|old| old < cut)
        || counted.is_some_and(|(before, count)| before >= count);
    let rule = match (rule.as_deref(), earlier, counted) {
        (None, ..) => None,
        (Some(rule), true, _) => Some(rule.to_owned()),
        (Some(_), false, Some((before, _))) => Some(
            parts
                .iter()
                .map(|p| match key(p) == "COUNT" {
                    true => format!("COUNT={before}"),
                    false => (*p).to_owned(),
                })
                .collect::<Vec<_>>()
                .join(";"),
        ),
        (Some(_), false, None) => {
            let until = match start.len() {
                8 => crate::ical_tz::shift_date(rid.get(..8)?, -1)?,
                _ if start.ends_with('Z') || zone.is_some() => {
                    crate::ical_tz::utc_value(cut - jiff::SignedDuration::from_secs(1))
                }
                _ => crate::ical_tz::shift_local(&rid, -1)?,
            };
            let mut kept: Vec<&str> = parts
                .iter()
                .copied()
                .filter(|p| key(p) != "UNTIL")
                .collect();
            let until = format!("UNTIL={until}");
            kept.push(&until);
            Some(kept.join(";"))
        }
    };
    // Never lower: the check before compared the mail with the master.
    let seq = sequence(mail).max(sequence(&stored));
    let mut stamps = vec![format!("SEQUENCE:{seq}")];
    stamps.extend(event_value(mail, "DTSTAMP").map(|s| format!("DTSTAMP:{s}")));
    let later = |params: &str, value: &str| {
        instant_of(
            params,
            value.split('/').next().unwrap_or(value),
            zone.as_deref(),
        )
        .is_none_or(|at| at >= cut)
    };
    Some(map_events(stored, |r, event| {
        if r.is_some() {
            let rid_params = event_lines(&event)
                .into_iter()
                .find(|l| split_line(l).0 == "RECURRENCE-ID")
                .map(|l| split_line(l).1.to_owned())
                .unwrap_or_default();
            return match later(&rid_params, r.unwrap_or_default()) {
                true => Vec::new(),
                false => event,
            };
        }
        let mut out = Vec::with_capacity(event.len() + 2);
        let mut nested = 0usize;
        for line in event {
            let (name, params, value) = split_line(&line);
            match name.as_str() {
                "BEGIN" => nested += 1,
                "END" => nested = nested.saturating_sub(1),
                _ => {}
            }
            let own = nested == 1 && name != "BEGIN";
            match name.as_str() {
                "RRULE" | "SEQUENCE" if own => {}
                "DTSTAMP" if own && stamps.len() > 1 => {}
                "RDATE" if own => {
                    let kept: Vec<&str> = value.split(',').filter(|v| !later(params, v)).collect();
                    let params = if params.is_empty() {
                        String::new()
                    } else {
                        format!(";{params}")
                    };
                    if !kept.is_empty() {
                        out.push(format!("RDATE{params}:{}", kept.join(",")));
                    }
                }
                _ => out.push(line),
            }
        }
        // Properties go before sub-components (alarms) and END:VEVENT.
        let at = out
            .iter()
            .skip(1)
            .position(|l| split_line(l).0 == "BEGIN")
            .map_or(out.len() - 1, |p| p + 1);
        let added: Vec<String> = rule
            .iter()
            .map(|r| format!("RRULE:{r}"))
            .chain(stamps.iter().cloned())
            .collect();
        out.splice(at..at, added);
        out
    }))
}

/// Apply an attendee's METHOD:REPLY in `message` to `owner`'s event with the
/// same UID. Only the attendee that is the message's `From:` counts, and
/// only when that From is proven (see [`proven_from`]). Only events organised by one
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
    // Trust before the calendar scan, so forged mail costs no file reads.
    let Some(from) = proven_from(message, authserv_id, is_local) else {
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
    let rid = event_value(&lines, "RECURRENCE-ID");
    let Some(path) = find_event(dav_root, owner, &uid, None) else {
        return false;
    };
    let _lock = path
        .parent()
        .and_then(|dir| crate::dav_server::lock_collection(dir).ok());
    let Ok(text) = std::fs::read_to_string(&path) else {
        return false;
    };
    let stored_lines = unfold(&text);
    // Reject replies for an older event SEQUENCE.
    let reply_seq = sequence(&lines);
    if reply_seq < sequence(&stored_lines) {
        return false;
    }
    // Only the owner's own meetings; never one an attendee organises.
    let stored = organizer_address(&stored_lines);
    if stored.is_none_or(|o| {
        !identities.iter().any(|i| i.eq_ignore_ascii_case(&o))
            || answers.iter().any(|(a, _)| *a == o)
    }) {
        return false;
    }
    // An answer for one instance gets an override when there is none yet.
    let text = rid_line(&lines)
        .and_then(|line| with_instance(&text, line))
        .unwrap_or(text);
    // The stored override may name the instance in another form.
    let rid = rid_line(&lines)
        .and_then(|l| {
            let (_, params, value) = split_line(l);
            stored_rid(&unfold(&text), params, value.trim())
        })
        .or(rid);
    let reply_dtstamp: String = event_value(&lines, "DTSTAMP")
        .unwrap_or_default()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(20)
        .collect::<String>()
        .to_ascii_uppercase();
    let stamp = (reply_seq > 0 || !reply_dtstamp.is_empty())
        .then(|| format!("{reply_seq}.{reply_dtstamp}"));
    let stored_lines = unfold(&text);
    let fresh_answers: Vec<(String, String)> = answers
        .into_iter()
        .filter(|(attendee, _)| {
            !reply_is_older(
                &stored_lines,
                rid.as_deref(),
                attendee,
                reply_seq,
                &reply_dtstamp,
            )
        })
        .collect();
    if fresh_answers.is_empty() {
        return false;
    }
    match set_partstat_stamped(
        &text,
        &fresh_answers,
        |r| r == rid.as_deref(),
        false,
        stamp.as_deref(),
    ) {
        Some(updated) => write_atomic(&path, &updated).is_ok(),
        None => false,
    }
}

/// The message's From, when proven: DMARC passed per our own
/// `Authentication-Results` (`authserv_id`), or the From is in a domain
/// hosted here (`is_local`) and the mail carries no results of ours. MX and
/// LMTP stamp our results on everything they accept (forged copies are
/// stripped), so none means it came through submission, which checks the
/// From unless strict-from is disabled for the account (an admin choice to
/// let it send as anyone, so it is trusted here too); a hosted From over the
/// MX is just a claim. Without an authserv-id nothing can be told apart, so
/// nothing is proven.
pub(crate) fn proven_from(
    message: &[u8],
    authserv_id: Option<&str>,
    is_local: impl Fn(&str) -> bool,
) -> Option<String> {
    let id = authserv_id?;
    // One From only: DMARC may have judged another one than the first.
    if crate::dkim::from_count(message) != 1 {
        return None;
    }
    let from = crate::dkim::from_address(message)?;
    let local = from
        .rsplit_once('@')
        .is_some_and(|(_, domain)| is_local(domain));
    let submitted = local && !own_results(message, id, |_| true);
    (submitted || dmarc_pass(message, id)).then_some(from)
}

/// Apply an organiser's METHOD:CANCEL or updated METHOD:REQUEST in `message`
/// to `owner`'s existing copy of the event (same UID). The From is proven
/// by the organiser's own calendar here when `organiser_home` maps it to a
/// local mailbox (see [`organiser_confirms`]; a hosted From alone is not
/// enough, as the queue does not record whether mail came through
/// submission), else by DMARC passed per our own `Authentication-Results`
/// (`authserv_id`; none refuses). The From must be the
/// ORGANIZER of both the mail and the stored copy and not an address the
/// owner `owns`, the copy must invite one the owner owns, and the mail must
/// not be older (SEQUENCE, then DTSTAMP). CANCEL marks the copy (or, with
/// RECURRENCE-ID, that instance) cancelled; REQUEST replaces the copy,
/// keeping the owner's PARTSTAT unless the time or recurrence changed (then
/// NEEDS-ACTION). New invitations stay mail. Returns whether the copy
/// changed. Callers skip junk.
pub fn apply_update(
    dav_root: &Path,
    owner: &str,
    owns: impl Fn(&str) -> bool,
    organiser_home: impl Fn(&str) -> Option<String>,
    authserv_id: Option<&str>,
    message: &[u8],
    now: u64,
) -> bool {
    let Some((method, ics)) = [Method::Cancel, Method::Request]
        .into_iter()
        .find_map(|m| calendar_part(message, m).map(|ics| (m, ics)))
    else {
        return false;
    };
    let lines = unfold(&ics);
    let (Some(uid), Some(organizer)) = (event_value(&lines, "UID"), organizer_address(&lines))
    else {
        return false;
    };
    // Trust before the calendar scan, so forged mail costs no file reads.
    if crate::dkim::from_count(message) != 1
        || crate::dkim::from_address(message).as_deref() != Some(organizer.as_str())
        || owns(&organizer)
    {
        return false;
    }
    // A DTSTAMP more than a day ahead would make every later mail "older".
    let ahead = now + 86_400;
    if event_lines(&lines).into_iter().any(|l| {
        let (name, _, value) = split_line(l);
        name == "DTSTAMP" && value.trim() > stamp(ahead).as_str()
    }) {
        return false;
    }
    let dmarc = authserv_id.is_some_and(|id| dmarc_pass(message, id));
    let home = organiser_home(&organizer);
    if home.is_none() && !dmarc {
        return false;
    }
    let Some(path) = find_event(dav_root, owner, &uid, None) else {
        return false;
    };
    let _col_lock = path
        .parent()
        .filter(|dir| dir.is_dir())
        .and_then(|dir| crate::dav_server::lock_collection(dir).ok());
    let Ok(text) = std::fs::read_to_string(&path) else {
        return false;
    };
    let stored = unfold(&text);
    // The owner's answers in the copy: (attendee, PARTSTAT).
    let own: Vec<(String, String)> = event_lines(&stored)
        .into_iter()
        .filter_map(|line| {
            let (name, params, value) = split_line(line);
            let address = (name == "ATTENDEE").then(|| mailto(value)).flatten()?;
            let partstat = param(params, "PARTSTAT").unwrap_or_else(|| "NEEDS-ACTION".into());
            owns(&address).then_some((address, partstat))
        })
        .collect();
    // A local organiser without the event: only mail that came through
    // submission (no MX results of ours) or passed DMARC.
    let absent_ok = authserv_id.is_some_and(|id| dmarc || !own_results(message, id, |_| true));
    // An instance-only mail is checked against that instance's override.
    // (A RANGE cancel is compared with the master, which it restamps.)
    let rid = rid_line(&lines).map(|l| split_line(l).2.trim().to_owned());
    let base = rid_line(&lines).and_then(|l| {
        let (_, params, value) = split_line(l);
        instance(&stored, params, value.trim())
    });
    let range = method == Method::Cancel
        && rid_line(&lines).is_some_and(|l| param(split_line(l).1, "RANGE").is_some());
    let compared = match range {
        true => &stored,
        false => base.as_deref().unwrap_or(&stored),
    };
    if own.is_empty()
        || older(&lines, compared)
        || organizer_address(&stored).as_deref() != Some(organizer.as_str())
        || home.is_some_and(|home| {
            !organiser_confirms(
                dav_root, &home, method, &uid, &organizer, &lines, &owns, absent_ok,
            )
        })
    {
        return false;
    }
    let updated = match method {
        Method::Cancel => match rid_line(&lines).and_then(|l| param(split_line(l).1, "RANGE")) {
            None => fold_join(&cancel_copy(stored, &lines)),
            Some(range) if range == "THISANDFUTURE" => match cut_series(stored, &lines) {
                Some(cut) => fold_join(&cut),
                None => return false,
            },
            Some(_) => return false,
        },
        _ => {
            let lines = only_event(lines, &uid);
            let mut events = 0;
            let lines = map_events(lines, |_, event| {
                events += 1;
                event
            });
            let overrides = event_lines(&lines)
                .into_iter()
                .filter(|l| split_line(l).0 == "RECURRENCE-ID")
                .count();
            // Values and TZID, so re-serialised parameters are no change.
            let timing = |lines: &[String]| {
                ["DTSTART", "DTEND", "DURATION", "RRULE"].map(|key| {
                    master_lines(lines).into_iter().find_map(|l| {
                        let (name, params, value) = split_line(l);
                        (name == key).then(|| (param(params, "TZID"), value.trim().to_owned()))
                    })
                })
            };
            if overrides >= events {
                // shortcut: one instance per mail; several are left to the user.
                let (Some(rid), 1) = (rid.as_deref(), events) else {
                    return false;
                };
                return match update_instance(stored, lines, rid, base, &owns, timing) {
                    Some(updated) => updated != text && write_atomic(&path, &updated).is_ok(),
                    None => false,
                };
            }
            let moved = timing(&lines) != timing(&stored);
            let answers: Vec<(String, String)> = own
                .into_iter()
                .map(|(address, partstat)| match moved {
                    true => (address, "NEEDS-ACTION".to_owned()),
                    false => (address, partstat),
                })
                .collect();
            // The organiser's alarms are theirs; the recipient keeps their own.
            let mut alarms = Vec::new();
            map_events(stored, |rid, event| {
                if rid.is_none() {
                    alarms = split_alarms(event.clone()).1;
                }
                event
            });
            let lines = map_events(lines, |rid, event| {
                let mut event = split_alarms(event).0;
                if rid.is_none() {
                    let end = event.pop();
                    event.extend(alarms.iter().cloned());
                    event.extend(end);
                }
                event
            });
            let kept = fold_join(&lines);
            set_partstat(&kept, &answers, |_| true, true).unwrap_or(kept)
        }
    };
    updated != text && write_atomic(&path, &updated).is_ok()
}

/// `stored` with the instance-only REQUEST `mail` (one VEVENT, instance
/// `rid`) as that instance's override, replacing the old one (`base`) or
/// added after the master. The recipient keeps their answer and alarms of
/// that instance (else of the master) unless its time changed (then
/// NEEDS-ACTION). None when there is no master to add it to.
fn update_instance<T: PartialEq>(
    stored: Vec<String>,
    mail: Vec<String>,
    rid: &str,
    base: Option<Vec<String>>,
    owns: impl Fn(&str) -> bool,
    timing: impl Fn(&[String]) -> T,
) -> Option<String> {
    let moved = match &base {
        Some(old) => timing(&mail) != timing(old),
        None => {
            let rid_tz = rid_line(&mail).and_then(|l| param(split_line(l).1, "TZID"));
            prop(&mail, "DTSTART").map(|(p, v)| (param(p, "TZID"), v))
                != Some((rid_tz, rid.to_owned()))
        }
    };
    let reference = base.clone().or_else(|| {
        split_events(&stored)
            .into_iter()
            .find_map(|(r, calendar)| r.is_none().then_some(calendar))
    })?;
    let answers: Vec<(String, String)> = master_lines(&reference)
        .into_iter()
        .filter_map(|line| {
            let (name, params, value) = split_line(line);
            let address = (name == "ATTENDEE").then(|| mailto(value)).flatten()?;
            let partstat = match moved {
                true => "NEEDS-ACTION".to_owned(),
                false => param(params, "PARTSTAT").unwrap_or_else(|| "NEEDS-ACTION".into()),
            };
            owns(&address).then_some((address, partstat))
        })
        .collect();
    let alarms = split_alarms(reference).1;
    let mut event = Vec::new();
    map_events(mail, |_, e| {
        if event.is_empty() {
            event = split_alarms(e.clone()).0;
        }
        e
    });
    let end = event.pop();
    event.extend(alarms);
    event.extend(end);
    // The stored override may name the instance in another form.
    let old_rid = base
        .as_ref()
        .and_then(|b| prop(b, "RECURRENCE-ID").map(|(_, v)| v));
    let mut placed = false;
    let merged = map_events(stored, |r, current| {
        let replace = old_rid.is_some() && r == old_rid.as_deref();
        let add = r.is_none() && base.is_none();
        if placed || !(replace || add) {
            return current;
        }
        placed = true;
        let mut out = if add { current } else { Vec::new() };
        out.extend(event.iter().cloned());
        out
    });
    if !placed {
        return None;
    }
    let kept = fold_join(&merged);
    Some(set_partstat(&kept, &answers, |r| r == Some(rid), false).unwrap_or(kept))
}

/// An event's lines without its VALARM blocks, and those blocks.
fn split_alarms(event: Vec<String>) -> (Vec<String>, Vec<String>) {
    let (mut rest, mut alarms) = (Vec::new(), Vec::new());
    let mut in_alarm = false;
    for line in event {
        let (name, _, value) = split_line(&line);
        let alarm = value.trim().eq_ignore_ascii_case("VALARM");
        in_alarm |= name == "BEGIN" && alarm;
        let ends = name == "END" && alarm;
        if in_alarm {
            alarms.push(line);
        } else {
            rest.push(line);
        }
        in_alarm &= !ends;
    }
    (rest, alarms)
}

/// The local organiser's own calendar (`home`, which a forger cannot write)
/// agrees with the mail: for a REQUEST its event `uid` has the same
/// SEQUENCE and [`signature`] (an instance-only mail: that instance's
/// override); for a CANCEL the event is cancelled, no longer invites the
/// recipient (`owns`), excludes / cancels the instance the mail names, or
/// (RANGE=THISANDFUTURE) its series ends before it. An event not there confirms a CANCEL only when
/// `absent_ok`; a scan that could not finish confirms nothing.
#[allow(clippy::too_many_arguments)]
fn organiser_confirms(
    dav_root: &Path,
    home: &str,
    method: Method,
    uid: &str,
    organizer: &str,
    mail: &[String],
    owns: impl Fn(&str) -> bool,
    absent_ok: bool,
) -> bool {
    if !dav_root.join(home).join("calendars").is_dir() {
        return false;
    }
    let Ok(found) = scan_event(dav_root, home, uid, None) else {
        return false;
    };
    let theirs = match found {
        Some(path) => match read_capped(&path) {
            Some(text) => Some(unfold(&text)),
            None => return false,
        },
        None => None,
    }
    .filter(|t| organizer_address(t).as_deref() == Some(organizer));
    let rid_line = rid_line(mail).map(|l| {
        let (_, params, value) = split_line(l);
        (params.to_owned(), value.trim().to_owned())
    });
    if method == Method::Request {
        // An instance-only mail matches that instance's override.
        let theirs = match (theirs, &rid_line) {
            (Some(t), Some((params, rid))) => instance(&t, params, rid),
            (theirs, _) => theirs,
        };
        return theirs
            .is_some_and(|t| sequence(&t) == sequence(mail) && signature(&t) == signature(mail));
    }
    let Some(theirs) = theirs else {
        return absent_ok;
    };
    // A RANGE mail rewrites the master: never at a SEQUENCE above theirs.
    let range = rid_line
        .as_ref()
        .is_some_and(|(params, _)| param(params, "RANGE").is_some());
    if range && sequence(&theirs) < sequence(mail) {
        return false;
    }
    // A whole-event CANCEL restamps the master too; ours sends theirs + 1.
    if rid_line.is_none() && sequence(mail) > sequence(&theirs).saturating_add(1) {
        return false;
    }
    if cancelled(&theirs) || !attendees(&theirs).iter().any(|a| owns(a)) {
        return true;
    }
    let Some((rid_params, rid)) = rid_line else {
        return false;
    };
    // This and future: their series now ends (UNTIL) before the instance,
    // at a SEQUENCE not below the mail's, with no RDATE or override left on
    // or after it.
    let zone = prop(&theirs, "DTSTART").and_then(|(p, _)| param(p, "TZID"));
    let cut = instant_of(&rid_params, &rid, zone.as_deref());
    let later = |params: &str, value: &str| {
        let value = value.split('/').next().unwrap_or(value);
        instant_of(params, value, zone.as_deref())
            .zip(cut)
            .is_none_or(|(at, cut)| at >= cut)
    };
    let left_after = event_lines(&theirs).into_iter().any(|l| {
        let (name, params, value) = split_line(l);
        match name.as_str() {
            "RDATE" => value.split(',').any(|v| later(params, v)),
            "RECURRENCE-ID" => later(params, value.trim()),
            _ => false,
        }
    });
    if range {
        let start = prop(&theirs, "DTSTART");
        // The COUNT walk only runs when UNTIL does not already prove the cut.
        return !left_after
            && prop(&theirs, "RRULE").is_some_and(|(_, rule)| {
                rule_until(&rule)
                    .and_then(|u| until_instant(u, zone.as_deref()))
                    .zip(cut)
                    .is_some_and(|(until, cut)| until < cut)
                    || start
                        .as_ref()
                        .zip(cut)
                        .and_then(|((params, start), cut)| count_before(&rule, params, start, cut))
                        .is_some_and(|(before, count)| before >= count)
            });
    }
    let mut instance_cancelled = false;
    let excluded = excludes(master_lines(&theirs), &rid);
    map_events(theirs, |r, event| {
        instance_cancelled |= r == Some(rid.as_str()) && cancelled(&event);
        event
    });
    excluded || instance_cancelled
}

/// `component` without nested components it may not hold: a VTIMEZONE keeps
/// only its STANDARD/DAYLIGHT observances, an event no VEVENT or VTIMEZONE.
fn without_smuggled(component: Vec<String>) -> Vec<String> {
    let kind = component
        .first()
        .map(|l| split_line(l).2.trim().to_ascii_uppercase())
        .unwrap_or_default();
    let (mut out, mut depth, mut skip) = (Vec::with_capacity(component.len()), 0usize, 0usize);
    for line in component {
        let (name, _, value) = split_line(&line);
        if name == "BEGIN" {
            depth += 1;
            let sub = value.trim().to_ascii_uppercase();
            let allowed = match kind.as_str() {
                "VTIMEZONE" => depth == 2 && matches!(sub.as_str(), "STANDARD" | "DAYLIGHT"),
                _ => !matches!(sub.as_str(), "VEVENT" | "VTIMEZONE"),
            };
            if skip == 0 && depth >= 2 && !allowed {
                skip = depth;
            }
        }
        let hidden = skip > 0;
        if name == "END" {
            if skip == depth {
                skip = 0;
            }
            depth = depth.saturating_sub(1);
        }
        if !hidden {
            out.push(line);
        }
    }
    out
}

/// The calendar with only its VTIMEZONEs and the VEVENTs of `uid`.
fn only_event(lines: Vec<String>, uid: &str) -> Vec<String> {
    let mut out = Vec::with_capacity(lines.len());
    let mut component: Vec<String> = Vec::new();
    let mut depth = 0usize;
    for line in lines {
        let name = split_line(&line).0;
        if name == "BEGIN" {
            depth += 1;
        }
        match depth {
            0 | 1 => out.push(line),
            _ => component.push(line),
        }
        if name == "END" {
            depth = depth.saturating_sub(1);
            if depth == 1 && !component.is_empty() {
                let kind = split_line(&component[0]).2.trim().to_ascii_uppercase();
                let keep = kind == "VTIMEZONE"
                    || (kind == "VEVENT" && event_value(&component, "UID").as_deref() == Some(uid));
                if keep {
                    out.extend(without_smuggled(std::mem::take(&mut component)));
                }
                component.clear();
            }
        }
    }
    out
}

/// `stored` with the CANCEL `mail` applied: the whole event (its master
/// then takes the mail's SEQUENCE and DTSTAMP, so older invitations and
/// updates cannot revive it), the overridden instance it names, or else an
/// EXDATE for that instance on the master.
fn cancel_copy(stored: Vec<String>, mail: &[String]) -> Vec<String> {
    let rid_line = rid_line(mail);
    let rid = rid_line.and_then(|l| {
        let (_, params, value) = split_line(l);
        let raw = value.trim();
        stored_rid(&stored, params, raw).or_else(|| Some(raw.to_owned()))
    });
    let overridden = rid.as_deref().is_some_and(|rid| {
        event_lines(&stored).into_iter().any(|l| {
            let (name, _, value) = split_line(l);
            name == "RECURRENCE-ID" && value.trim() == rid
        })
    });
    // Same parameters (TZID, VALUE) and value as the RECURRENCE-ID.
    let exdate = rid_line
        .and_then(|line| line.get("RECURRENCE-ID".len()..))
        .map(|rest| format!("EXDATE{rest}"));
    let mut stamps = vec![format!("SEQUENCE:{}", sequence(mail))];
    stamps.extend(event_value(mail, "DTSTAMP").map(|s| format!("DTSTAMP:{s}")));
    map_events(stored, |r, mut event| {
        let added: Vec<String> = match &rid {
            Some(rid) if !overridden => exdate
                .clone()
                .filter(|_| r.is_none() && !excludes(event.iter().map(String::as_str), rid))
                .into_iter()
                .collect(),
            Some(rid) if r != Some(rid.as_str()) => Vec::new(),
            _ => {
                // The whole event: its master also takes the new SEQUENCE.
                let master = rid.is_none() && r.is_none();
                let mut nested = 0usize;
                event.retain(|line| {
                    let name = split_line(line).0;
                    match name.as_str() {
                        "BEGIN" => nested += 1,
                        "END" => nested = nested.saturating_sub(1),
                        _ => {}
                    }
                    // DTSTAMP only when the mail brings one (it is required).
                    let restamped =
                        master && (name == "SEQUENCE" || (name == "DTSTAMP" && stamps.len() > 1));
                    !(nested == 1 && (name == "STATUS" || restamped))
                });
                let mut added = vec!["STATUS:CANCELLED".to_owned()];
                if master {
                    added.extend(stamps.iter().cloned());
                }
                added
            }
        };
        // Properties go before sub-components (alarms) and END:VEVENT.
        let at = event
            .iter()
            .skip(1)
            .position(|l| split_line(l).0 == "BEGIN")
            .map_or(event.len() - 1, |p| p + 1);
        for (offset, line) in added.into_iter().enumerate() {
            event.insert(at + offset, line);
        }
        event
    })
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
    let lines = unfold(ics);
    reply_lines(&lines, &lines, attendee, partstat, now)
}

/// The VTIMEZONE block of `tzid` in `lines`, verbatim, when it holds only
/// zone rules: a crafted block must not relay an event (UID, ATTENDEE...)
/// into our REPLY.
fn vtimezone_block<'a>(lines: &'a [String], tzid: &str) -> Option<&'a [String]> {
    let mut start = None;
    for (at, line) in lines.iter().enumerate() {
        let (name, _, value) = split_line(line);
        let vtimezone = value.trim().eq_ignore_ascii_case("VTIMEZONE");
        match name.as_str() {
            "BEGIN" if vtimezone => start = Some(at),
            "END" if vtimezone => {
                let Some(begin) = start.take() else { continue };
                let block = &lines[begin..=at];
                let inner = &block[1..block.len() - 1];
                let rules_only = inner.iter().all(|l| {
                    let (n, _, v) = split_line(l);
                    match n.as_str() {
                        "BEGIN" | "END" => {
                            let v = v.trim();
                            v.eq_ignore_ascii_case("STANDARD") || v.eq_ignore_ascii_case("DAYLIGHT")
                        }
                        n => {
                            n.starts_with("X-")
                                || matches!(
                                    n,
                                    "TZID"
                                        | "TZOFFSETFROM"
                                        | "TZOFFSETTO"
                                        | "TZNAME"
                                        | "DTSTART"
                                        | "RRULE"
                                        | "RDATE"
                                        | "COMMENT"
                                        | "TZURL"
                                        | "LAST-MODIFIED"
                                )
                        }
                    }
                });
                let named = inner.iter().any(|l| {
                    let (n, _, v) = split_line(l);
                    n == "TZID" && crate::pim::unescape(v.trim()) == tzid
                });
                if rules_only && named {
                    return Some(block);
                }
            }
            _ => {}
        }
    }
    None
}

/// `zones_from` is the whole calendar, for its VTIMEZONE blocks.
fn reply_lines(
    lines: &[String],
    zones_from: &[String],
    attendee: &str,
    partstat: &str,
    now: u64,
) -> Option<(String, String)> {
    if !PARTSTATS.contains(&partstat) {
        return None;
    }
    let organizer_address = organizer(lines)?;
    let mut out: Vec<String> = vec![
        "BEGIN:VCALENDAR".into(),
        "VERSION:2.0".into(),
        "PRODID:-//Rmail//iMIP//EN".into(),
        "METHOD:REPLY".into(),
        "BEGIN:VEVENT".into(),
    ];
    // The first (master) event identifies what is answered.
    let mut seen: Vec<String> = Vec::new();
    for line in master_lines(lines) {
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
    // A TZID needs its VTIMEZONE (RFC 5545 3.2.19), before the event.
    let mut zones: Vec<(String, String)> = Vec::new();
    for line in &out {
        let (_, params, value) = split_line(line);
        let tzid = raw_params(params).into_iter().find_map(|p| {
            let (k, v) = p.split_once('=')?;
            k.eq_ignore_ascii_case("TZID")
                .then(|| v.trim_matches('"').to_owned())
        });
        if let Some(tzid) = tzid.filter(|t| !zones.iter().any(|(z, _)| z == t)) {
            zones.push((tzid, value.trim().to_owned()));
        }
    }
    // The sender's own block first: it covers names the tz database lacks.
    let blocks: Vec<String> = zones
        .iter()
        .filter_map(|(tzid, value)| {
            if let Some(block) = vtimezone_block(zones_from, tzid) {
                return Some(block.join("\r\n"));
            }
            let at = crate::ical_tz::instant(value, Some(tzid))?;
            crate::ical_tz::vtimezone(tzid, at)
        })
        .flat_map(|block| {
            block
                .split("\r\n")
                .filter(|l| !l.is_empty())
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect();
    let at = out.iter().position(|l| l == "BEGIN:VEVENT").unwrap_or(4);
    out.splice(at..at, blocks);
    Some((fold_join(&out), organizer_address))
}

/// Where an answered invitation goes in `owner`'s calendars: the existing
/// copy of the same organiser's event, else `<uid>.ics` in the default
/// calendar. `PermissionDenied` when one of `identities` organises it (later
/// CalDAV edits would mail its attendees as that identity); `AlreadyExists`
/// when the UID is taken by another organiser's event, so a forged
/// invitation can neither overwrite nor (declined) delete it; `InvalidData`
/// when the copy is newer (SEQUENCE, then DTSTAMP; answering an old mail would revert
/// the update).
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
    let path = match scan_event(dav_root, owner, &uid, None) {
        Ok(Some(path)) => path,
        Ok(None) => {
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
        Err(()) => return Err(Error::other("calendar scan limit reached")),
    };
    let stored = read_capped(&path)
        .map(|text| unfold(&text))
        .unwrap_or_default();
    if organizer_address(&stored).as_deref() != Some(organizer.as_str()) {
        return Err(Error::from(ErrorKind::AlreadyExists));
    }
    // SEQUENCE only: calendar apps rewrite DTSTAMP whenever they save the copy.
    match sequence(&stored) > sequence(&lines) {
        true => Err(Error::from(ErrorKind::InvalidData)),
        false => Ok(path),
    }
}

/// File an answered invitation at `path` (from [`invite_path`]) with the
/// attendee's answer; a decline removes the copy.
pub fn file_invite(path: &Path, ics: &str, attendee: &str, partstat: &str) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
        let _lock = crate::dav_server::lock_collection(dir)?;
        return file_invite_unlocked(path, ics, attendee, partstat);
    }
    file_invite_unlocked(path, ics, attendee, partstat)
}

/// Like [`file_invite`], for callers that already hold `lock_collection` on `path.parent()`.
pub(crate) fn file_invite_unlocked(
    path: &Path,
    ics: &str,
    attendee: &str,
    partstat: &str,
) -> std::io::Result<()> {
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

/// Apply the organiser's CANCEL `ics` to the copy at `path` (from
/// [`invite_path`]): the whole event removes the copy, an instance
/// (RECURRENCE-ID) is marked cancelled in it.
pub fn cancel_at(path: &Path, ics: &str) -> std::io::Result<()> {
    if let Some(dir) = path.parent()
        && dir.is_dir()
    {
        let _lock = crate::dav_server::lock_collection(dir)?;
        return cancel_at_unlocked(path, ics);
    }
    cancel_at_unlocked(path, ics)
}

/// Like [`cancel_at`], for callers that already hold `lock_collection` on `path.parent()`.
pub(crate) fn cancel_at_unlocked(path: &Path, ics: &str) -> std::io::Result<()> {
    let mail = unfold(ics);
    let Some(rid) = rid_line(&mail) else {
        return match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
    };
    let Some(stored) = read_capped(path) else {
        return Ok(());
    };
    let stored_lines = unfold(&stored);
    let this_and_future =
        param(split_line(rid).1, "RANGE").is_some_and(|r| r.eq_ignore_ascii_case("THISANDFUTURE"));
    let updated = if this_and_future {
        cut_series(stored_lines.clone(), &mail).unwrap_or_else(|| cancel_copy(stored_lines, &mail))
    } else {
        cancel_copy(stored_lines, &mail)
    };
    write_atomic(path, &fold_join(&updated))
}

/// What the web client shows for an invitation.
pub fn describe(ics: &str) -> serde_json::Value {
    serde_json::json!({
        "summary": shown(ics, "SUMMARY"),
        "location": shown(ics, "LOCATION"),
        "start": shown(ics, "DTSTART"),
        "end": shown(ics, "DTEND"),
        "organizer": organizer(&unfold(ics)).unwrap_or_default(),
        "uid": shown(ics, "UID"),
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
    fn cut_series_counts_bymonthday_and_ordinal_byday() {
        let cut = instant_of("", "20270315T090000Z", None).unwrap();
        assert_eq!(
            count_before(
                "FREQ=MONTHLY;BYMONTHDAY=15;COUNT=6",
                "",
                "20270115T090000Z",
                cut
            ),
            Some((2, 6))
        );
        let cut_ord = instant_of("", "20270301T090000Z", None).unwrap();
        assert_eq!(
            count_before(
                "FREQ=MONTHLY;BYDAY=1MO;COUNT=5",
                "",
                "20270104T090000Z",
                cut_ord
            ),
            Some((2, 5))
        );
        // Last Friday: 29 Jan, 26 Feb, 26 Mar 2027 before the 30th.
        let cut_last = instant_of("", "20270330T000000Z", None).unwrap();
        assert_eq!(
            count_before(
                "FREQ=MONTHLY;BYDAY=-1FR;COUNT=4",
                "",
                "20270129T090000Z",
                cut_last
            ),
            Some((3, 4))
        );
        // Daily limited to the 1st and 15th: 1 Feb, 15 Feb, 1 Mar.
        assert_eq!(
            count_before(
                "FREQ=DAILY;BYMONTHDAY=1,15;COUNT=6",
                "",
                "20270201T100000Z",
                cut
            ),
            Some((3, 6))
        );
        // BYMONTHDAY is not allowed in a weekly rule (RFC 5545): not counted.
        assert_eq!(
            count_before(
                "FREQ=WEEKLY;BYMONTHDAY=1;COUNT=3",
                "",
                "20270201T100000Z",
                cut
            ),
            None
        );
    }

    #[test]
    fn cut_series_counts_hourly() {
        let utc = |v: &str| instant_of("", v, None).unwrap();
        // Every two hours from 10:00: 10, 12, 14 before 15:00.
        assert_eq!(
            count_before(
                "FREQ=HOURLY;INTERVAL=2;COUNT=10",
                "",
                "20270201T100000Z",
                utc("20270201T150000Z")
            ),
            Some((3, 10))
        );
        // A series already over before the cut keeps its COUNT.
        assert_eq!(
            count_before(
                "FREQ=HOURLY;COUNT=2",
                "",
                "20270201T100000Z",
                utc("20270301T000000Z")
            ),
            Some((2, 2))
        );
        // Vienna skips 02:00 on 28 Mar 2027: 00, 01, 03 before 04:00 local.
        let zone = ";TZID=Europe/Vienna";
        assert_eq!(
            count_before(
                "FREQ=HOURLY;COUNT=10",
                zone,
                "20270328T000000",
                instant_of(zone, "20270328T040000", None).unwrap()
            ),
            Some((3, 10))
        );
        // Other BY* parts in an hourly rule are not counted.
        assert_eq!(
            count_before(
                "FREQ=HOURLY;BYHOUR=9,10;COUNT=4",
                "",
                "20270201T090000Z",
                utc("20270203T000000Z")
            ),
            None
        );
    }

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
        assert_eq!(mail.from, "ann@x.test");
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

    /// Our MX's results for a sender that passed DMARC.
    fn dmarc_passed(message: &[u8]) -> Vec<u8> {
        [
            b"Authentication-Results: mx.x.test; dmarc=pass\r\n".as_slice(),
            message,
        ]
        .concat()
    }

    /// `apply_reply` for Ann's mailbox, the From proven by DMARC.
    fn answer(root: &Path, message: &[u8]) -> bool {
        apply_reply(
            root,
            "ann@x.test",
            &["ann@x.test"],
            Some("mx.x.test"),
            |_| false,
            &dmarc_passed(message),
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
        // A second From: DMARC may have passed for that one.
        let two = [b"From: bob@y.test\r\n".as_slice(), &proven].concat();
        assert!(!with_rspamd(&two));
        assert!(with_rspamd(&proven));
        // A sender in a domain hosted here: submission checked the From.
        let local = reply_mail("lu@x.test", "lu@x.test", "TENTATIVE");
        // Over the MX (our results on it) a hosted From is only a claim.
        let over_mx = [
            b"Authentication-Results: mx.x.test; none\r\n".as_slice(),
            &local,
        ]
        .concat();
        assert!(!with_rspamd(&over_mx));
        // Without an authserv-id nothing is proven.
        let no_id =
            |m: &[u8]| apply_reply(dir.path(), "ann@x.test", &["ann@x.test"], None, |_| true, m);
        assert!(!no_id(&local));
        assert!(with_rspamd(&local));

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
            Some("mx.x.test"),
            |_| false,
            &dmarc_passed(&reply)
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
        assert!(scan_event(dir.path(), "ann@x.test", "meet-1", None).is_err());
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
    fn ended_counts_rdate_and_duration() {
        let at = |props: &str, today: &str| {
            let text = format!(
                "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:x\r\n{props}END:VEVENT\r\nEND:VCALENDAR\r\n"
            );
            ended_before(&unfold(&text), today)
        };
        let ended = |props: &str| at(props, "20270115");
        // A floating or zoned meeting gets a day of margin; UTC and DATE
        // values from yesterday are over (importing them invites no one).
        let floating = "DTSTART:20270114T230000\r\nDTEND:20270114T233000\r\n";
        assert!(!at(floating, "20270115") && at(floating, "20270116"));
        assert!(!ended(
            "DTSTART;TZID=America/New_York:20270114T230000\r\n\
DTEND;TZID=America/New_York:20270114T233000\r\n"
        ));
        assert!(ended("DTSTART;VALUE=DATE:20270114\r\n"));
        // DTSTART is always an instance, even after UNTIL; `until=` parses too.
        assert!(!at(
            "DTSTART:20270301T100000Z\r\nRRULE:FREQ=WEEKLY;UNTIL=20270101T000000Z\r\n",
            "20270116"
        ));
        let lower = "DTSTART:20270101T100000Z\r\nRRULE:FREQ=WEEKLY;until=20270122T100000Z\r\n";
        assert!(!ended(lower) && at(lower, "20270123"));
        // An RDATE PERIOD runs to its own end, or its start plus its duration.
        let single = "DTSTART:20270101T100000Z\r\nDTEND:20270101T110000Z\r\n";
        assert!(!ended(&format!(
            "{single}RDATE;VALUE=PERIOD:20270110T100000Z/P10D\r\n"
        )));
        assert!(!ended(&format!(
            "{single}RDATE;VALUE=PERIOD:20270110T100000Z/20270120T000000Z\r\n"
        )));
        assert!(ended(&format!(
            "{single}RDATE;VALUE=PERIOD:20270105T100000Z/20270106T000000Z\r\n"
        )));
        // Every VEVENT counts: an override moved past the series' UNTIL, or
        // an object holding only an override.
        let series = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:x\r\nDTSTART:20270101T100000Z\r\n\
DTEND:20270101T110000Z\r\nRRULE:FREQ=WEEKLY;UNTIL=20270108T100000Z\r\nEND:VEVENT\r\n";
        let moved = format!(
            "{series}BEGIN:VEVENT\r\nUID:x\r\nRECURRENCE-ID:20270108T100000Z\r\n\
DTSTART:20270125T100000Z\r\nDTEND:20270125T110000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        );
        assert!(!ended_before(&unfold(&moved), "20270116"));
        assert!(ended_before(
            &unfold(&format!("{series}END:VCALENDAR\r\n")),
            "20270116"
        ));
        let only = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:x\r\nRECURRENCE-ID:20270108T100000Z\r\n\
DTSTART:20270108T100000Z\r\nDTEND:20270108T110000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        assert!(ended_before(&unfold(only), "20270116"));
        assert!(ended(
            "DTSTART:20270114T100000Z\r\nDTEND:20270114T110000Z\r\n"
        ));
        assert!(!ended(
            "DTSTART:20270114T100000Z\r\nDTEND:20270115T110000Z\r\n"
        ));
        // DURATION past midnight, rounded up to days; unreadable is not over.
        assert!(!ended("DTSTART:20270114T230000Z\r\nDURATION:PT2H\r\n"));
        assert!(ended("DTSTART:20270113T230000Z\r\nDURATION:PT2H\r\n"));
        assert!(!ended("DTSTART:20270113T230000Z\r\nDURATION:soon\r\n"));
        // A later RDATE (plain or PERIOD) keeps a series or a single event going.
        let until = "DTSTART:20270101T100000Z\r\nDTEND:20270101T110000Z\r\n\
RRULE:FREQ=WEEKLY;UNTIL=20270108T100000Z\r\n";
        assert!(ended(until));
        assert!(!ended(&format!("{until}RDATE:20270122T100000Z\r\n")));
        assert!(!ended(&format!(
            "{until}RDATE;VALUE=PERIOD:20270110T100000Z/PT1H,20270122T100000Z/PT1H\r\n"
        )));
        assert!(ended(&format!("{until}RDATE:20270110T100000Z\r\n")));
        assert!(!ended(
            "DTSTART:20270101T100000Z\r\nRDATE:20270120T100000Z\r\n"
        ));
        // COUNT or no end: never over.
        assert!(!ended(
            "DTSTART:20200101T100000Z\r\nRRULE:FREQ=WEEKLY;COUNT=2\r\n"
        ));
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
        // Another event's organiser does not pass for this one's, whichever
        // comes first; an event whose VEVENTs (or one VEVENT's lines) name
        // two organisers has none.
        let second = |lines: &str| {
            let first =
                format!("BEGIN:VEVENT\r\n{lines}\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:meet-1");
            unfold(&reused.replacen("BEGIN:VEVENT\r\nUID:meet-1", &first, 1))
        };
        let other =
            second("UID:other\r\nRECURRENCE-ID:20270201T100000Z\r\nORGANIZER:mailto:ann@x.test");
        assert_eq!(organizer_address(&other).as_deref(), Some("eve@q.test"));
        let two =
            second("UID:meet-1\r\nRECURRENCE-ID:20270201T100000Z\r\nORGANIZER:mailto:ann@x.test");
        assert_eq!(organizer_address(&two), None);
        let twice = reused.replacen(
            "ORGANIZER:mailto:eve@q.test",
            "ORGANIZER:mailto:eve@q.test\r\nORGANIZER:mailto:ann@x.test",
            1,
        );
        assert_ne!(twice, reused);
        assert_eq!(organizer_address(&unfold(&twice)), None);
    }

    fn bob(a: &str) -> bool {
        a == "bob@y.test"
    }

    #[test]
    fn attendee_answer_from_a_client_replies_as_the_attendee() {
        let invited = event(&["bob@y.test", "carl@z.test"], "");
        let accepted = invited.replacen("PARTSTAT=NEEDS-ACTION", "PARTSTAT=ACCEPTED", 1);
        let sent = plan(Some(&invited), Some(&accepted), NOW, bob);
        assert_eq!(sent.len(), 1);
        let reply = &sent[0];
        assert_eq!(reply.method, Method::Reply);
        assert_eq!(reply.from, "bob@y.test");
        assert_eq!(reply.recipients, vec!["ann@x.test"]);
        assert!(reply.ics.contains("METHOD:REPLY\r\n"));
        assert!(
            reply
                .ics
                .contains("ATTENDEE;PARTSTAT=ACCEPTED:mailto:bob@y.test\r\n")
        );
        // Nothing changed for Bob: re-saving, another attendee's answer, a
        // new copy (filed answer) or a client that schedules itself.
        let resaved = accepted.replace("DTSTAMP:20270101T000000Z", "DTSTAMP:20270110T000000Z");
        assert!(plan(Some(&accepted), Some(&resaved), NOW, bob).is_empty());
        let carl = invited.replace("NEEDS-ACTION;RSVP=TRUE:mailto:carl", "ACCEPTED:mailto:carl");
        assert!(plan(Some(&invited), Some(&carl), NOW, bob).is_empty());
        assert!(plan(None, Some(&accepted), NOW, bob).is_empty());
        let client =
            |t: &str| t.replace("ORGANIZER;CN=Ann", "ORGANIZER;SCHEDULE-AGENT=CLIENT;CN=Ann");
        assert!(plan(Some(&client(&invited)), Some(&client(&accepted)), NOW, bob).is_empty());
        // Bob's own ATTENDEE scheduled by the client, or by no one.
        for agent in ["CLIENT", "NONE"] {
            let own = |t: &str| {
                t.replace(
                    "ATTENDEE;CN=\"Doe, J\";PARTSTAT",
                    &format!("ATTENDEE;SCHEDULE-AGENT={agent};CN=\"Doe, J\";PARTSTAT"),
                )
            };
            assert!(plan(Some(&own(&invited)), Some(&own(&accepted)), NOW, bob).is_empty());
            assert!(plan(Some(&own(&accepted)), None, NOW, bob).is_empty());
        }
        // A late answer to a meeting that is already over still goes out.
        assert_eq!(
            plan(Some(&invited), Some(&accepted), NOW + 86_400 * 60, bob).len(),
            1
        );
    }

    #[test]
    fn attendee_deleting_a_meeting_declines_it() {
        let accepted =
            event(&["bob@y.test"], "").replace("PARTSTAT=NEEDS-ACTION", "PARTSTAT=ACCEPTED");
        let sent = plan(Some(&accepted), None, NOW, bob);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].method, Method::Reply);
        assert_eq!(sent[0].from, "bob@y.test");
        assert!(
            sent[0]
                .ics
                .contains("ATTENDEE;PARTSTAT=DECLINED:mailto:bob@y.test")
        );
        // Already declined, cancelled by the organiser, or over: clean-up.
        let declined = accepted.replace("PARTSTAT=ACCEPTED", "PARTSTAT=DECLINED");
        assert!(plan(Some(&declined), None, NOW, bob).is_empty());
        let cancelled = event(&["bob@y.test"], "STATUS:CANCELLED\r\n");
        assert!(plan(Some(&cancelled), None, NOW, bob).is_empty());
        assert!(plan(Some(&accepted), None, NOW + 86_400 * 60, bob).is_empty());
    }

    /// An organiser's mail to Bob that our MX proved (DMARC pass).
    fn organiser_mail(from: &str, method: Method, ics: &str) -> Vec<u8> {
        let ics = ics.replace(
            "VERSION:2.0",
            &format!("VERSION:2.0\r\nMETHOD:{}", method.as_str()),
        );
        let mail = compose(from, &["bob@y.test".into()], method, &ics, NOW);
        [
            b"Authentication-Results: mx.y.test; dmarc=pass\r\n".as_slice(),
            &mail,
        ]
        .concat()
    }

    /// Bob's addresses: his mailbox and an alias he may send as.
    fn bob_owns(a: &str) -> bool {
        a == "bob@y.test" || a == "team@y.test"
    }

    /// `apply_update` for Bob's mailbox with rspamd.
    fn update(root: &Path, message: &[u8]) -> bool {
        apply_update(
            root,
            "bob@y.test",
            bob_owns,
            |_| None,
            Some("mx.y.test"),
            message,
            NOW,
        )
    }

    fn bob_calendar() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let cal = dir.path().join("bob@y.test/calendars/default");
        std::fs::create_dir_all(&cal).unwrap();
        (dir, cal.join("meet-1.ics"))
    }

    #[test]
    fn organiser_update_needs_proof_and_the_organisers_copy() {
        let (dir, path) = bob_calendar();
        let stored = event(&["bob@y.test"], "SEQUENCE:1\r\n")
            .replace("PARTSTAT=NEEDS-ACTION", "PARTSTAT=ACCEPTED");
        std::fs::write(&path, &stored).unwrap();
        let renamed = |seq: u32| {
            event(&["bob@y.test"], &format!("SEQUENCE:{seq}\r\n"))
                .replace("SUMMARY:Planning", "SUMMARY:Planning v2")
        };
        let request = organiser_mail("ann@x.test", Method::Request, &renamed(2));
        // Without rspamd or without our DMARC pass nothing proves an
        // organiser from outside.
        assert!(!apply_update(
            dir.path(),
            "bob@y.test",
            bob_owns,
            |_| None,
            None,
            &request,
            NOW
        ));
        let plain = compose(
            "ann@x.test",
            &["bob@y.test".into()],
            Method::Request,
            &renamed(2).replace("VERSION:2.0", "VERSION:2.0\r\nMETHOD:REQUEST"),
            NOW,
        );
        assert!(!update(dir.path(), &plain));
        // Forged From, older SEQUENCE, same SEQUENCE with an older DTSTAMP,
        // another organiser: ignored.
        let forged = organiser_mail("mallory@q.test", Method::Request, &renamed(2));
        assert!(!update(dir.path(), &forged));
        let old = organiser_mail("ann@x.test", Method::Request, &renamed(0));
        assert!(!update(dir.path(), &old));
        let stale = renamed(1).replace("DTSTAMP:20270101T000000Z", "DTSTAMP:20261201T000000Z");
        assert!(!update(
            dir.path(),
            &organiser_mail("ann@x.test", Method::Request, &stale)
        ));
        let eve = renamed(2).replace("ann@x.test", "eve@q.test");
        assert!(!update(
            dir.path(),
            &organiser_mail("eve@q.test", Method::Request, &eve)
        ));
        // A second From: DMARC may have passed for that one.
        let two = [b"From: ann@x.test\r\n".as_slice(), &request].concat();
        assert!(!update(dir.path(), &two));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), stored);

        // Bob's own meeting (as his alias), e.g. his REQUEST back via a list.
        let own = event(&["carl@z.test"], "SEQUENCE:1\r\n").replace("ann@x.test", "team@y.test");
        std::fs::write(&path, &own).unwrap();
        let mine = renamed(2).replace("ann@x.test", "team@y.test");
        assert!(!update(
            dir.path(),
            &organiser_mail("team@y.test", Method::Request, &mine)
        ));
        // A copy that does not invite Bob.
        let not_invited = event(&["carl@z.test"], "SEQUENCE:1\r\n");
        std::fs::write(&path, &not_invited).unwrap();
        assert!(!update(dir.path(), &request));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), not_invited);
    }

    #[test]
    fn organiser_update_replaces_the_copy_keeping_the_answer() {
        let (dir, path) = bob_calendar();
        let stored = event(&["bob@y.test"], "SEQUENCE:1\r\n")
            .replace("PARTSTAT=NEEDS-ACTION", "PARTSTAT=ACCEPTED")
            .replace("TRIGGER:-PT5M", "TRIGGER:-PT30M");
        std::fs::write(&path, &stored).unwrap();
        let read = || std::fs::read_to_string(&path).unwrap();
        let renamed = |seq: u32| {
            event(&["bob@y.test"], &format!("SEQUENCE:{seq}\r\n"))
                .replace("SUMMARY:Planning", "SUMMARY:Planning v2")
        };

        // A new title keeps Bob's answer; other components are not filed.
        let extra = renamed(2).replace(
            "END:VCALENDAR",
            "BEGIN:VTODO\r\nUID:todo-1\r\nEND:VTODO\r\nBEGIN:VEVENT\r\nUID:other\r\n\
SUMMARY:Other\r\nEND:VEVENT\r\nEND:VCALENDAR",
        );
        let request = organiser_mail("ann@x.test", Method::Request, &extra);
        assert!(update(dir.path(), &request));
        let text = read();
        assert!(text.contains("SUMMARY:Planning v2"));
        assert!(
            text.contains("PARTSTAT=ACCEPTED:mailto:bob@y.test"),
            "{text}"
        );
        assert!(!text.contains("METHOD:"));
        assert!(
            !text.contains("VTODO") && !text.contains("UID:other"),
            "{text}"
        );
        // Bob's reminder stays, Ann's is not his.
        assert!(
            text.contains("TRIGGER:-PT30M") && !text.contains("TRIGGER:-PT5M"),
            "{text}"
        );
        // The same update again changes nothing.
        assert!(!update(dir.path(), &request));
        // Re-serialised parameters are not a new time.
        let same_time = renamed(3).replace("DTSTART:", "DTSTART;VALUE=DATE-TIME:");
        assert!(update(
            dir.path(),
            &organiser_mail("ann@x.test", Method::Request, &same_time)
        ));
        assert!(read().contains("PARTSTAT=ACCEPTED:mailto:bob@y.test"));
        // A new time asks again.
        let moved = renamed(4).replace("DTSTART:20270201T100000Z", "DTSTART:20270201T090000Z");
        assert!(update(
            dir.path(),
            &organiser_mail("ann@x.test", Method::Request, &moved)
        ));
        let text = read();
        assert!(
            text.contains("PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:bob@y.test"),
            "{text}"
        );
        assert!(!text.contains("PARTSTAT=ACCEPTED"));

        // CANCEL marks the copy cancelled.
        let cancel = event(&["bob@y.test"], "SEQUENCE:5\r\nSTATUS:CANCELLED\r\n");
        assert!(update(
            dir.path(),
            &organiser_mail("ann@x.test", Method::Cancel, &cancel)
        ));
        assert_eq!(read().matches("STATUS:CANCELLED").count(), 1);
        // An invitation without a copy stays mail.
        let other = renamed(6).replace("UID:meet-1", "UID:meet-2");
        assert!(!update(
            dir.path(),
            &organiser_mail("ann@x.test", Method::Request, &other)
        ));
        assert!(!path.with_file_name("meet-2.ics").exists());
    }

    #[test]
    fn local_organiser_is_proven_by_its_own_calendar() {
        let (dir, path) = bob_calendar();
        let ann_cal = dir.path().join("ann@x.test/calendars/work");
        std::fs::create_dir_all(&ann_cal).unwrap();
        let ann_path = ann_cal.join("meet-1.ics");
        let stored = event(&["bob@y.test"], "SEQUENCE:1\r\n");
        std::fs::write(&path, &stored).unwrap();
        std::fs::write(&ann_path, &stored).unwrap();
        // Ann is a mailbox here: her calendar decides, not DMARC.
        let apply = |authserv: Option<&str>, message: &[u8]| {
            apply_update(
                dir.path(),
                "bob@y.test",
                bob_owns,
                |from| (from == "ann@x.test").then(|| from.to_owned()),
                authserv,
                message,
                NOW,
            )
        };
        let local = |message: &[u8]| apply(Some("mx.y.test"), message);
        // Submitted here: no MX results of ours.
        let mail = |method: Method, ics: &str| {
            let ics = ics.replace(
                "VERSION:2.0",
                &format!("VERSION:2.0\r\nMETHOD:{}", method.as_str()),
            );
            compose("ann@x.test", &["bob@y.test".into()], method, &ics, NOW)
        };
        // In over the MX without DMARC pass.
        let via_mx = |message: Vec<u8>| {
            [
                b"Authentication-Results: mx.y.test; dmarc=fail\r\n".as_slice(),
                &message,
            ]
            .concat()
        };
        let renamed = event(&["bob@y.test"], "SEQUENCE:2\r\n")
            .replace("SUMMARY:Planning", "SUMMARY:Planning v2");
        // Forged: Ann's calendar still has the old version.
        assert!(!local(&mail(Method::Request, &renamed)));
        let cancel = event(&["bob@y.test"], "SEQUENCE:2\r\nSTATUS:CANCELLED\r\n");
        assert!(
            !local(&mail(Method::Cancel, &cancel)),
            "Ann still invites Bob"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), stored);
        // Genuine: Ann saved the change (alarms and DTSTAMP may differ), also
        // without rspamd.
        std::fs::write(
            &ann_path,
            renamed.replace("DTSTAMP:20270101T000000Z", "DTSTAMP:20270102T000000Z"),
        )
        .unwrap();
        assert!(apply(None, &mail(Method::Request, &renamed)));
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains("SUMMARY:Planning v2")
        );

        // Ann's calendar cannot be scanned to the end: nothing is proven.
        let cancel = event(&["bob@y.test"], "SEQUENCE:3\r\nSTATUS:CANCELLED\r\n");
        std::fs::remove_file(&ann_path).unwrap();
        for n in 0..=MAX_SCAN_FILES {
            std::fs::write(ann_cal.join(format!("{n}.ics")), "BEGIN:VCALENDAR\r\n").unwrap();
        }
        assert!(!local(&mail(Method::Cancel, &cancel)));
        for n in 0..=MAX_SCAN_FILES {
            std::fs::remove_file(ann_cal.join(format!("{n}.ics"))).unwrap();
        }
        // Ann deleted the meeting: a CANCEL counts when submitted here, not
        // from the MX without DMARC, and never without rspamd.
        assert!(!local(&via_mx(mail(Method::Cancel, &cancel))));
        assert!(!apply(None, &mail(Method::Cancel, &cancel)));
        assert!(local(&mail(Method::Cancel, &cancel)));
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains("STATUS:CANCELLED")
        );
    }

    #[test]
    fn instance_cancel_excludes_or_cancels_the_override() {
        let (dir, path) = bob_calendar();
        let series = event(&["bob@y.test"], "RRULE:FREQ=WEEKLY\r\n");
        let cancel = |rid: &str| {
            let ics = format!(
                "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:meet-1\r\n{rid}\r\n\
SEQUENCE:1\r\nORGANIZER:mailto:ann@x.test\r\nSTATUS:CANCELLED\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
            );
            organiser_mail("ann@x.test", Method::Cancel, &ics)
        };
        let one = cancel("RECURRENCE-ID:20270208T100000Z");

        std::fs::write(&path, &series).unwrap();
        assert!(update(dir.path(), &one));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            text.contains("\r\nEXDATE:20270208T100000Z\r\nBEGIN:VALARM"),
            "{text}"
        );
        assert!(!text.contains("STATUS:CANCELLED"));
        // The same instance again adds no second EXDATE.
        assert!(!update(dir.path(), &one));
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.matches("EXDATE").count(), 1);

        let with_override = series.replace(
            "END:VCALENDAR",
            "BEGIN:VEVENT\r\nUID:meet-1\r\nRECURRENCE-ID:20270208T100000Z\r\n\
DTSTART:20270208T120000Z\r\nORGANIZER:mailto:ann@x.test\r\nEND:VEVENT\r\nEND:VCALENDAR",
        );
        std::fs::write(&path, &with_override).unwrap();
        assert!(update(dir.path(), &one));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("EXDATE"));
        let at = text.find("STATUS:CANCELLED").unwrap();
        assert!(
            at > text.find("RECURRENCE-ID").unwrap(),
            "only the override"
        );
        assert_eq!(text.matches("STATUS:CANCELLED").count(), 1);
    }

    #[test]
    fn this_and_future_cancel_cuts_the_series() {
        let (dir, path) = bob_calendar();
        let moved = |rid: &str| {
            format!(
                "BEGIN:VEVENT\r\nUID:meet-1\r\nRECURRENCE-ID:{rid}\r\nDTSTART:{rid}\r\n\
ORGANIZER:mailto:ann@x.test\r\nATTENDEE:mailto:bob@y.test\r\nEND:VEVENT\r\n"
            )
        };
        let series = |rule: &str| {
            event(
                &["bob@y.test"],
                &format!("RRULE:{rule}\r\nRDATE:20270210T100000Z,20270301T100000Z\r\n"),
            )
            .replace(
                "END:VCALENDAR",
                &format!(
                    "{}{}END:VCALENDAR",
                    moved("20270208T100000Z"),
                    moved("20270222T100000Z")
                ),
            )
        };
        let future = |rid: &str| {
            let ics = format!(
                "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:meet-1\r\n\
RECURRENCE-ID;RANGE=THISANDFUTURE:{rid}\r\nSEQUENCE:1\r\nDTSTAMP:20270102T000000Z\r\n\
ORGANIZER:mailto:ann@x.test\r\nSTATUS:CANCELLED\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
            );
            organiser_mail("ann@x.test", Method::Cancel, &ics)
        };
        std::fs::write(&path, series("FREQ=WEEKLY")).unwrap();
        assert!(update(dir.path(), &future("20270215T100000Z")));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            text.contains("\r\nRRULE:FREQ=WEEKLY;UNTIL=20270215T095959Z\r\n"),
            "{text}"
        );
        assert!(text.contains("RDATE:20270210T100000Z\r\n"), "{text}");
        assert!(text.contains("RECURRENCE-ID:20270208T100000Z"));
        assert!(!text.contains("20270222T100000Z") && !text.contains("STATUS:CANCELLED"));
        assert!(
            text.contains("SEQUENCE:1\r\nDTSTAMP:20270102T000000Z\r\nBEGIN:VALARM"),
            "{text}"
        );
        // The same mail again changes nothing.
        assert!(!update(dir.path(), &future("20270215T100000Z")));
        // A COUNT rule keeps the instances before the cut; from the first
        // instance on, all.
        std::fs::write(&path, series("FREQ=WEEKLY;COUNT=9")).unwrap();
        assert!(update(dir.path(), &future("20270215T100000Z")));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("\r\nRRULE:FREQ=WEEKLY;COUNT=2\r\n"), "{text}");
        assert!(!text.contains("20270222T100000Z") && !text.contains("20270301T100000Z"));
        std::fs::write(&path, series("FREQ=WEEKLY;COUNT=9")).unwrap();
        assert!(update(dir.path(), &future("20270201T100000Z")));
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.matches("STATUS:CANCELLED").count(), 3, "{text}");
        // A zoned series ends at the UTC instant before the local instance.
        let zoned = unfold(
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:z\r\nDTSTART;TZID=Europe/Vienna:20270201T100000\r\n\
RRULE:FREQ=WEEKLY;UNTIL=20280101T000000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        );
        let mail = unfold(
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:z\r\n\
RECURRENCE-ID;TZID=Europe/Vienna;RANGE=THISANDFUTURE:20270405T100000\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        );
        let cut = fold_join(&cut_series(zoned, &mail).unwrap());
        assert!(
            cut.contains("RRULE:FREQ=WEEKLY;UNTIL=20270405T075959Z\r\n"),
            "{cut}"
        );
    }

    #[test]
    fn this_and_future_cut_lowers_count() {
        let cut = |rule: &str, rid: &str| {
            let stored = unfold(&event(&["bob@y.test"], &format!("RRULE:{rule}\r\n")));
            let mail = unfold(&format!(
                "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:meet-1\r\n\
RECURRENCE-ID;RANGE=THISANDFUTURE:{rid}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
            ));
            cut_series(stored, &mail).map(|c| fold_join(&c))
        };
        let rule = |text: Option<String>| {
            let text = text.unwrap();
            let at = text.find("RRULE:").unwrap();
            text[at..at + text[at..].find("\r\n").unwrap()].to_owned()
        };
        // Weekly Mon/Wed from Mon 1 Feb: 1, 3, 8, 10 Feb before the 15th.
        assert_eq!(
            rule(cut("FREQ=WEEKLY;BYDAY=MO,WE;COUNT=10", "20270215T100000Z")),
            "RRULE:FREQ=WEEKLY;BYDAY=MO,WE;COUNT=4"
        );
        // Fortnightly from a week starting Sunday: 1 Feb (Mon), then 14 and 15 Feb.
        assert_eq!(
            rule(cut(
                "FREQ=WEEKLY;INTERVAL=2;WKST=SU;BYDAY=SU,MO;COUNT=9",
                "20270228T100000Z"
            )),
            "RRULE:FREQ=WEEKLY;INTERVAL=2;WKST=SU;BYDAY=SU,MO;COUNT=3"
        );
        // Every third day: 1, 4, 7 Feb; the cut instance itself is not kept.
        assert_eq!(
            rule(cut("FREQ=DAILY;INTERVAL=3;COUNT=20", "20270210T100000Z")),
            "RRULE:FREQ=DAILY;INTERVAL=3;COUNT=3"
        );
        // Monthly on the 31st skips short months (they generate nothing).
        let stored = |rule: &str| {
            event(&["bob@y.test"], &format!("RRULE:{rule}\r\n")).replace("20270201T", "20270131T")
        };
        let mail = unfold(
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:meet-1\r\n\
RECURRENCE-ID;RANGE=THISANDFUTURE:20270531T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        );
        assert_eq!(
            rule(cut_series(unfold(&stored("FREQ=MONTHLY;COUNT=6")), &mail).map(|c| fold_join(&c))),
            "RRULE:FREQ=MONTHLY;COUNT=2"
        );
        // A series already over before the cut stays as it is.
        assert_eq!(
            rule(cut("FREQ=DAILY;COUNT=2", "20270215T100000Z")),
            "RRULE:FREQ=DAILY;COUNT=2"
        );
        // DocDR-E: BYMONTHDAY and ordinal BYDAY are counted accurately.
        assert_eq!(
            rule(cut(
                "FREQ=MONTHLY;BYMONTHDAY=1,15;COUNT=5",
                "20270315T100000Z"
            )),
            "RRULE:FREQ=MONTHLY;BYMONTHDAY=1,15;COUNT=3"
        );
        assert_eq!(
            rule(cut("FREQ=MONTHLY;BYDAY=1MO;COUNT=5", "20270315T100000Z")),
            "RRULE:FREQ=MONTHLY;BYDAY=1MO;COUNT=2"
        );
        assert_eq!(
            rule(cut("FREQ=HOURLY;INTERVAL=2;COUNT=10", "20270201T150000Z")),
            "RRULE:FREQ=HOURLY;INTERVAL=2;COUNT=3"
        );
        // An hourly series without COUNT ends a second before the cut.
        assert_eq!(
            rule(cut("FREQ=HOURLY", "20270201T130000Z")),
            "RRULE:FREQ=HOURLY;UNTIL=20270201T125959Z"
        );
        // A rule this still cannot count is refused.
        assert!(cut("FREQ=YEARLY;BYSETPOS=-1;COUNT=5", "20270315T100000Z").is_none());
        // A huge INTERVAL is refused, not an overflow.
        assert!(
            cut(
                "FREQ=YEARLY;INTERVAL=4611686018427387904;COUNT=5",
                "20270315T100000Z"
            )
            .is_none()
        );
        // A floating series cut by a UTC instance still lowers COUNT.
        let floating = unfold(
            &event(&["bob@y.test"], "RRULE:FREQ=DAILY;COUNT=9\r\n")
                .replace("DTSTART:20270201T100000Z", "DTSTART:20270201T100000"),
        );
        let mail = unfold(
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:meet-1\r\n\
RECURRENCE-ID;RANGE=THISANDFUTURE:20270204T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        );
        assert_eq!(
            rule(cut_series(floating, &mail).map(|c| fold_join(&c))),
            "RRULE:FREQ=DAILY;COUNT=3"
        );
    }

    #[test]
    fn instance_request_adds_then_replaces_one_override() {
        let (dir, path) = bob_calendar();
        let stored = event(&["bob@y.test"], "SEQUENCE:1\r\nRRULE:FREQ=WEEKLY\r\n")
            .replace("PARTSTAT=NEEDS-ACTION", "PARTSTAT=ACCEPTED");
        std::fs::write(&path, &stored).unwrap();
        let instance = |seq: u32, start: &str| {
            let ics = format!(
                "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:meet-1\r\n\
RECURRENCE-ID:20270208T100000Z\r\nSEQUENCE:{seq}\r\nDTSTAMP:20270102T000000Z\r\n\
DTSTART:{start}\r\nSUMMARY:Planning (room 2)\r\nORGANIZER:mailto:ann@x.test\r\n\
ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:bob@y.test\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\n\
TRIGGER:-PT1H\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
            );
            organiser_mail("ann@x.test", Method::Request, &ics)
        };
        // Same time: Bob's answer and alarm carry over to the new override.
        assert!(update(dir.path(), &instance(1, "20270208T100000Z")));
        let text = std::fs::read_to_string(&path).unwrap();
        let (master, added) = text.split_at(text.find("RECURRENCE-ID").unwrap());
        assert!(master.contains("RRULE:FREQ=WEEKLY") && master.contains("PARTSTAT=ACCEPTED"));
        assert!(added.contains("SUMMARY:Planning (room 2)"), "{text}");
        assert!(
            added.contains("PARTSTAT=ACCEPTED:mailto:bob@y.test"),
            "{text}"
        );
        assert!(
            added.contains("TRIGGER:-PT5M") && !text.contains("TRIGGER:-PT1H"),
            "{text}"
        );
        assert!(!text.contains("METHOD"));
        // Moved: the override is replaced and asks Bob again.
        assert!(update(dir.path(), &instance(2, "20270208T120000Z")));
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.matches("RECURRENCE-ID").count(), 1, "{text}");
        let (master, added) = text.split_at(text.find("RECURRENCE-ID").unwrap());
        assert!(master.contains("PARTSTAT=ACCEPTED"));
        assert!(added.contains("DTSTART:20270208T120000Z"));
        assert!(
            added.contains("PARTSTAT=NEEDS-ACTION:mailto:bob@y.test"),
            "{text}"
        );
        // An older instance mail is ignored.
        assert!(!update(dir.path(), &instance(1, "20270208T100000Z")));
    }

    #[test]
    fn instance_reply_only_for_real_instances() {
        let series = |rule: &str| event(&["bob@y.test"], &format!("RRULE:{rule}\r\n"));
        let rid = |value: &str| format!("RECURRENCE-ID:{value}");
        // Monday 10:00 UTC weekly until 1 March.
        let text = series("FREQ=WEEKLY;UNTIL=20270301T100000Z");
        assert!(with_instance(&text, &rid("20270208T100000Z")).is_some());
        // Other time, other weekday, after UNTIL, other form, far future.
        for value in [
            "20270208T033300Z",
            "20270209T100000Z",
            "20270308T100000Z",
            "20270208T100000",
        ] {
            assert!(with_instance(&text, &rid(value)).is_none(), "{value}");
        }
        // An end past the last representable instant: refused, no panic.
        let late = series("FREQ=DAILY")
            .replace("DTSTART:20270201T100000Z", "DTSTART:20270201T215959Z")
            .replace("DTEND:20270201T110000Z", "DTEND:20270202T060000Z");
        assert!(with_instance(&late, &rid("99991230T215959Z")).is_none());
        // A zoned series: the override takes the master's TZID; another zone is refused.
        let zoned = text
            .replace(
                "DTSTART:20270201T100000Z",
                "DTSTART;TZID=Europe/Vienna:20270201T100000",
            )
            .replace(
                "DTEND:20270201T110000Z",
                "DTEND;TZID=Europe/Vienna:20270201T110000",
            );
        let added = with_instance(&zoned, "RECURRENCE-ID:20270208T100000").unwrap();
        assert!(
            added.contains("RECURRENCE-ID;TZID=Europe/Vienna:20270208T100000\r\n"),
            "{added}"
        );
        assert!(
            added.contains("DTEND;TZID=Europe/Vienna:20270208T110000\r\n"),
            "{added}"
        );
        assert!(with_instance(&zoned, "RECURRENCE-ID;TZID=Asia/Tokyo:20270208T100000").is_none());
        // The same instance in another form is the existing override.
        assert!(with_instance(&added, "RECURRENCE-ID:20270208T090000Z").is_none());
        // A big file gets no more overrides.
        let big = text.replace(
            "SUMMARY:Planning",
            &format!("SUMMARY:{}", "x".repeat(MAX_ICS_BYTES)),
        );
        assert!(with_instance(&big, &rid("20270208T100000Z")).is_none());
        // A REPLY in a zone carries the zone's VTIMEZONE.
        let zoned = unfold(&zoned);
        let (reply, _) = reply_lines(&zoned, &zoned, "bob@y.test", "ACCEPTED", NOW).unwrap();
        assert!(reply.find("BEGIN:VTIMEZONE").unwrap() < reply.find("BEGIN:VEVENT").unwrap());
        // Outlook's zone names: its own block is copied, else one is made
        // under the same name; an unknown name without block gets none.
        let windows = text
            .replace(
                "DTSTART:20270201T100000Z",
                "DTSTART;TZID=W. Europe Standard Time:20270201T100000",
            )
            .replace(
                "BEGIN:VCALENDAR\r\n",
                "BEGIN:VCALENDAR\r\nBEGIN:VTIMEZONE\r\nTZID:W. Europe Standard Time\r\n\
BEGIN:STANDARD\r\nDTSTART:16010101T030000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\n\
X-OUTLOOK:1\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n",
            );
        let reply_of = |ics: &str| {
            let lines = unfold(ics);
            reply_lines(&lines, &lines, "bob@y.test", "ACCEPTED", NOW)
                .unwrap()
                .0
        };
        let copied = reply_of(&windows);
        assert!(
            copied.contains("TZID:W. Europe Standard Time\r\n"),
            "{copied}"
        );
        assert!(copied.contains("X-OUTLOOK:1\r\n"), "{copied}");
        assert_eq!(copied.matches("BEGIN:VTIMEZONE").count(), 1, "{copied}");
        let bare = windows.replace("TZID:W. Europe Standard Time\r\n", "TZID:Other\r\n");
        let made = reply_of(&bare);
        assert!(made.contains("TZID:W. Europe Standard Time\r\n"), "{made}");
        assert!(made.contains("TZNAME:CEST\r\n"), "{made}");
        assert!(!made.contains("X-OUTLOOK"), "{made}");
        let unknown = reply_of(&bare.replace("W. Europe Standard Time", "Mars Standard Time"));
        assert!(!unknown.contains("VTIMEZONE"), "{unknown}");
        // A block hiding an event is not relayed: the generated one is used.
        let smuggled = windows.replace(
            "BEGIN:STANDARD\r\n",
            // (an override, so the invite's own master stays meet-1)
            "BEGIN:VEVENT\r\nUID:other\r\nRECURRENCE-ID:20270208T100000Z\r\nEND:VEVENT\r\n\
BEGIN:STANDARD\r\n",
        );
        let safe = reply_of(&smuggled);
        assert!(
            !safe.contains("UID:other") && !safe.contains("X-OUTLOOK"),
            "{safe}"
        );
        assert!(safe.contains("TZID:W. Europe Standard Time\r\n"), "{safe}");
        let attendee = windows.replace("X-OUTLOOK:1\r\n", "ATTENDEE:mailto:eve@z.test\r\n");
        assert!(!reply_of(&attendee).contains("eve@z.test"));
        // Escaped display-name TZIDs match their block; a stray END is skipped.
        let named = windows
            .replace("TZID=W. Europe Standard Time", "TZID=\"Amsterdam, Berlin\"")
            .replace("TZID:W. Europe Standard Time", "TZID:Amsterdam\\, Berlin")
            .replace(
                "BEGIN:VCALENDAR\r\n",
                "BEGIN:VCALENDAR\r\nEND:VTIMEZONE\r\n",
            );
        let copied = reply_of(&named);
        assert!(copied.contains("X-OUTLOOK:1\r\n"), "{copied}");
        // Mozilla-prefixed names get a block under the same name.
        let mozilla = bare.replace(
            "W. Europe Standard Time",
            "/mozilla.org/20050126_1/Europe/Vienna",
        );
        let made = reply_of(&mozilla);
        assert!(
            made.contains("TZID:/mozilla.org/20050126_1/Europe/Vienna\r\n"),
            "{made}"
        );
        assert!(made.contains("TZNAME:CEST\r\n"), "{made}");
        // Instances of a Windows-zoned series are found in either form.
        let series = text
            .replace(
                "DTSTART:20270201T100000Z",
                "DTSTART;TZID=W. Europe Standard Time:20270201T100000",
            )
            .replace(
                "DTEND:20270201T110000Z",
                "DTEND;TZID=W. Europe Standard Time:20270201T110000",
            );
        let added = with_instance(&series, "RECURRENCE-ID:20270208T100000").unwrap();
        assert!(
            added.contains("RECURRENCE-ID;TZID=W. Europe Standard Time:20270208T100000\r\n"),
            "{added}"
        );
        assert!(with_instance(&added, "RECURRENCE-ID:20270208T090000Z").is_none());
        let lines = unfold(&added);
        assert_eq!(
            stored_rid(&lines, "", "20270208T090000Z").as_deref(),
            Some("20270208T100000")
        );
    }

    #[test]
    fn this_and_future_needs_the_organisers_own_cut() {
        let dir = tempfile::tempdir().unwrap();
        let cal = dir.path().join("ann@x.test/calendars/default");
        std::fs::create_dir_all(&cal).unwrap();
        let mail = |seq: u32| {
            unfold(&format!(
                "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:meet-1\r\n\
RECURRENCE-ID;RANGE=THISANDFUTURE:20270405T100000Z\r\nSEQUENCE:{seq}\r\n\
ORGANIZER:mailto:ann@x.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
            ))
        };
        let confirms = |seq: u32| {
            organiser_confirms(
                dir.path(),
                "ann@x.test",
                Method::Cancel,
                "meet-1",
                "ann@x.test",
                &mail(seq),
                bob_owns,
                false,
            )
        };
        let theirs = |extra: &str| {
            event(
                &["bob@y.test"],
                &format!("SEQUENCE:2\r\nRRULE:FREQ=WEEKLY;UNTIL=20270331T000000Z\r\n{extra}"),
            )
        };
        std::fs::write(cal.join("meet-1.ics"), theirs("")).unwrap();
        assert!(confirms(2));
        // A COUNT series of nine Mondays ends on 29 March; ten reach 5 April.
        let counted = |count: u32| {
            event(
                &["bob@y.test"],
                &format!(
                    "SEQUENCE:2\r\nRRULE:FREQ=WEEKLY;COUNT={count}\r\nEXDATE:20270208T100000Z\r\n"
                ),
            )
        };
        std::fs::write(cal.join("meet-1.ics"), counted(9)).unwrap();
        assert!(confirms(2));
        std::fs::write(cal.join("meet-1.ics"), counted(10)).unwrap();
        assert!(!confirms(2));
        std::fs::write(cal.join("meet-1.ics"), theirs("")).unwrap();
        // A higher SEQUENCE than Ann's own, or a later date left: forged.
        assert!(!confirms(3));
        std::fs::write(cal.join("meet-1.ics"), theirs("RDATE:20270412T100000Z\r\n")).unwrap();
        assert!(!confirms(2));
        // An excluded instance or a cancelled / no longer inviting event is
        // no proof for a RANGE mail with a higher SEQUENCE; the exclusion
        // alone proves no series cut.
        std::fs::write(
            cal.join("meet-1.ics"),
            theirs("EXDATE:20270405T100000Z\r\n"),
        )
        .unwrap();
        assert!(!confirms(3));
        let open_ended = event(
            &["bob@y.test"],
            "SEQUENCE:2\r\nRRULE:FREQ=WEEKLY\r\nEXDATE:20270405T100000Z\r\n",
        );
        std::fs::write(cal.join("meet-1.ics"), &open_ended).unwrap();
        assert!(!confirms(2));
        let dropped = open_ended.replace("ATTENDEE", "X-ATTENDEE");
        std::fs::write(cal.join("meet-1.ics"), &dropped).unwrap();
        assert!(confirms(2) && !confirms(3));
        // An all-day series ending 31 March is cut at 1 April.
        let day = event(
            &["bob@y.test"],
            "SEQUENCE:2\r\nRRULE:FREQ=DAILY;UNTIL=20270331\r\n",
        )
        .replace("DTSTART:20270201T100000Z", "DTSTART;VALUE=DATE:20270201")
        .replace("DTEND:20270201T110000Z", "DTEND;VALUE=DATE:20270202");
        std::fs::write(cal.join("meet-1.ics"), &day).unwrap();
        let all_day = unfold(
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:meet-1\r\n\
RECURRENCE-ID;VALUE=DATE;RANGE=THISANDFUTURE:20270401\r\nSEQUENCE:2\r\n\
ORGANIZER:mailto:ann@x.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        );
        assert!(organiser_confirms(
            dir.path(),
            "ann@x.test",
            Method::Cancel,
            "meet-1",
            "ann@x.test",
            &all_day,
            bob_owns,
            false,
        ));
        // ...and takes no REPLY for 1 April; an RDATE instance at another time does.
        assert!(with_instance(&day, "RECURRENCE-ID;VALUE=DATE:20270401").is_none());
        assert!(with_instance(&day, "RECURRENCE-ID;VALUE=DATE:20270331").is_some());
        let extra = event(
            &["bob@y.test"],
            "RRULE:FREQ=WEEKLY\r\nRDATE:20270210T150000Z\r\n",
        );
        assert!(with_instance(&extra, "RECURRENCE-ID:20270210T150000Z").is_some());
        let hourly = event(&["bob@y.test"], "RRULE:FREQ=HOURLY\r\n");
        assert!(with_instance(&hourly, "RECURRENCE-ID:20270201T130000Z").is_some());
        assert!(with_instance(&hourly, "RECURRENCE-ID:20270201T131733Z").is_none());
        // A DTSTAMP more than a day ahead is refused outright.
        let (bob, path) = bob_calendar();
        std::fs::write(&path, event(&["bob@y.test"], "SEQUENCE:1\r\n")).unwrap();
        let ahead = event(&["bob@y.test"], "SEQUENCE:2\r\nSUMMARY:Moved\r\n")
            .replace("DTSTAMP:20270101T000000Z", "DTSTAMP:99991231T235959Z");
        assert!(!update(
            bob.path(),
            &organiser_mail("ann@x.test", Method::Request, &ahead)
        ));
        // The cut never lowers the stored SEQUENCE.
        let stored = unfold(&event(
            &["bob@y.test"],
            "SEQUENCE:5\r\nRRULE:FREQ=WEEKLY\r\n",
        ));
        let cut = fold_join(&cut_series(stored, &mail(1)).unwrap());
        assert!(
            cut.contains("SEQUENCE:5\r\n") && !cut.contains("SEQUENCE:1\r\n"),
            "{cut}"
        );
    }

    #[test]
    fn instance_answers_go_both_ways() {
        // Bob declines one instance in his calendar app: a REPLY for it.
        let old = event(&["bob@y.test"], "RRULE:FREQ=WEEKLY\r\n")
            .replace("PARTSTAT=NEEDS-ACTION", "PARTSTAT=ACCEPTED");
        let new = old.replace(
            "END:VCALENDAR",
            "BEGIN:VEVENT\r\nUID:meet-1\r\nRECURRENCE-ID:20270208T100000Z\r\n\
DTSTART:20270208T100000Z\r\nATTENDEE;PARTSTAT=DECLINED:mailto:bob@y.test\r\nEND:VEVENT\r\nEND:VCALENDAR",
        );
        let sent = plan(Some(&old), Some(&new), NOW, bob_owns);
        assert_eq!(sent.len(), 1);
        assert_eq!(
            (sent[0].method, sent[0].recipients.as_slice()),
            (Method::Reply, ["ann@x.test".to_owned()].as_slice())
        );
        assert!(
            sent[0].ics.contains("RECURRENCE-ID:20270208T100000Z"),
            "{}",
            sent[0].ics
        );
        assert!(sent[0].ics.contains("PARTSTAT=DECLINED:mailto:bob@y.test"));
        assert!(plan(Some(&new), Some(&new), NOW, bob_owns).is_empty());

        // Ann's copy gets an override for that instance with Bob's answer.
        let dir = tempfile::tempdir().unwrap();
        let cal = dir.path().join("ann@x.test/calendars/work");
        std::fs::create_dir_all(&cal).unwrap();
        std::fs::write(
            cal.join("meet-1.ics"),
            event(&["bob@y.test"], "RRULE:FREQ=WEEKLY\r\n"),
        )
        .unwrap();
        let reply = sent[0].ics.replace("\r\n ", "");
        let message = compose(
            "bob@y.test",
            &["ann@x.test".into()],
            Method::Reply,
            &reply,
            NOW,
        );
        assert!(answer(dir.path(), &message));
        let text = std::fs::read_to_string(cal.join("meet-1.ics")).unwrap();
        let (master, added) = text.split_at(text.find("RECURRENCE-ID").unwrap());
        assert!(master.contains("PARTSTAT=NEEDS-ACTION") && master.contains("RRULE"));
        assert!(
            added.contains("DTSTART:20270208T100000Z\r\nDTEND:20270208T110000Z"),
            "{text}"
        );
        assert!(
            added.contains("PARTSTAT=DECLINED") && !added.contains("RRULE"),
            "{text}"
        );
        // The same answer again changes nothing.
        assert!(!answer(dir.path(), &message));
    }

    #[test]
    fn deleting_an_instance_declines_it() {
        let series = |extra: &str| {
            event(&["bob@y.test"], &format!("RRULE:FREQ=WEEKLY\r\n{extra}"))
                .replace("PARTSTAT=NEEDS-ACTION", "PARTSTAT=ACCEPTED")
        };
        let old = series("");
        let new = series("EXDATE:20270208T100000Z\r\n");
        let sent = plan(Some(&old), Some(&new), NOW, bob_owns);
        assert_eq!(sent.len(), 1);
        assert_eq!(
            (sent[0].method, sent[0].recipients.as_slice()),
            (Method::Reply, ["ann@x.test".to_owned()].as_slice())
        );
        let ics = sent[0].ics.replace("\r\n ", "");
        assert!(ics.contains("RECURRENCE-ID:20270208T100000Z"), "{ics}");
        assert!(ics.contains("ATTENDEE;PARTSTAT=DECLINED:mailto:bob@y.test"));
        // Unchanged EXDATE, a past instance, no instance of the series.
        assert!(plan(Some(&new), Some(&new), NOW, bob_owns).is_empty());
        assert!(plan(Some(&old), Some(&new), 1_810_000_000, bob_owns).is_empty());
        let tuesday = series("EXDATE:20270209T100000Z\r\n");
        assert!(plan(Some(&old), Some(&tuesday), NOW, bob_owns).is_empty());
        // The organiser's own edit sends no reply.
        assert!(
            plan(Some(&old), Some(&new), NOW, ann)
                .iter()
                .all(|m| m.method != Method::Reply)
        );
        // A cancelled series sends nothing.
        let cancelled = new.replace("SUMMARY:", "STATUS:CANCELLED\r\nSUMMARY:");
        assert!(plan(Some(&old), Some(&cancelled), NOW, bob_owns).is_empty());

        // An override dropped with its EXDATE: one decline; none when that
        // instance was declined already.
        let with_override = |partstat: &str| {
            old.replace(
                "END:VCALENDAR",
                &format!(
                    "BEGIN:VEVENT\r\nUID:meet-1\r\nRECURRENCE-ID:20270208T100000Z\r\n\
DTSTART:20270208T120000Z\r\nORGANIZER:mailto:ann@x.test\r\n\
ATTENDEE;PARTSTAT={partstat}:mailto:bob@y.test\r\nEND:VEVENT\r\nEND:VCALENDAR"
                ),
            )
        };
        let sent = plan(Some(&with_override("ACCEPTED")), Some(&new), NOW, bob_owns);
        assert_eq!(sent.len(), 1);
        assert!(sent[0].ics.contains("RECURRENCE-ID:20270208T100000Z"));
        assert!(plan(Some(&with_override("DECLINED")), Some(&new), NOW, bob_owns).is_empty());
        // An instance the organiser cancelled: deleting it is clean-up.
        let cancelled_one = with_override("ACCEPTED").replace(
            "DTSTART:20270208T120000Z",
            "DTSTART:20270208T120000Z\r\nSTATUS:CANCELLED",
        );
        assert!(plan(Some(&cancelled_one), Some(&new), NOW, bob_owns).is_empty());
        // Bob's ATTENDEE handed to the client (or no one) in the same save.
        for agent in ["CLIENT", "NONE"] {
            let handed = new.replace(
                "ATTENDEE;CN=",
                &format!("ATTENDEE;SCHEDULE-AGENT={agent};CN="),
            );
            assert!(plan(Some(&old), Some(&handed), NOW, bob_owns).is_empty());
        }

        // Duplicates answer once; a master answer changed in the same save
        // still declines the instance.
        let two = series("EXDATE:20270208T100000Z,20270215T100000Z\r\nEXDATE:20270208T100000Z\r\n");
        assert_eq!(plan(Some(&old), Some(&two), NOW, bob_owns).len(), 2);
        let tentative = new.replace("PARTSTAT=ACCEPTED", "PARTSTAT=TENTATIVE");
        let sent = plan(Some(&old), Some(&tentative), NOW, bob_owns);
        assert_eq!(sent.len(), 2);
        assert!(sent[1].ics.contains("RECURRENCE-ID:20270208T100000Z"));
    }

    #[test]
    fn deleted_instances_are_named_like_the_series_start() {
        let zoned = |extra: &str| {
            event(&["bob@y.test"], &format!("RRULE:FREQ=WEEKLY\r\n{extra}")).replace(
                "DTSTART:20270201T100000Z\r\nDTEND:20270201T110000Z",
                "DTSTART;TZID=Europe/Vienna:20270201T100000\r\nDTEND;TZID=Europe/Vienna:20270201T110000",
            )
        };
        let old = zoned("");
        for exdate in [
            "EXDATE;TZID=Europe/Vienna:20270208T100000\r\n",
            "EXDATE:20270208T090000Z\r\n",
        ] {
            let sent = plan(Some(&old), Some(&zoned(exdate)), NOW, bob_owns);
            assert_eq!(sent.len(), 1, "{exdate}");
            let ics = sent[0].ics.replace("\r\n ", "");
            assert!(
                ics.contains("RECURRENCE-ID;TZID=Europe/Vienna:20270208T100000\r\n"),
                "{ics}"
            );
        }
        // The same instant excluded before, written differently: not new.
        let before = zoned("EXDATE:20270215T090000Z\r\n");
        let after = zoned("EXDATE;TZID=Europe/Vienna:20270215T100000\r\n");
        assert!(plan(Some(&before), Some(&after), NOW, bob_owns).is_empty());

        let dated = |extra: &str| {
            event(&["bob@y.test"], &format!("RRULE:FREQ=WEEKLY\r\n{extra}")).replace(
                "DTSTART:20270201T100000Z\r\nDTEND:20270201T110000Z",
                "DTSTART;VALUE=DATE:20270201\r\nDTEND;VALUE=DATE:20270202",
            )
        };
        let sent = plan(
            Some(&dated("")),
            Some(&dated("EXDATE;VALUE=DATE:20270208\r\n")),
            NOW,
            bob_owns,
        );
        assert_eq!(sent.len(), 1);
        assert!(
            sent[0]
                .ics
                .contains("RECURRENCE-ID;VALUE=DATE:20270208\r\n")
        );
    }

    #[test]
    fn series_cancel_with_an_override_cancels_all_and_sticks() {
        let (dir, path) = bob_calendar();
        let series = |seq: u32, extra: &str| {
            let moved = format!(
                "BEGIN:VEVENT\r\nUID:meet-1\r\nRECURRENCE-ID:20270208T100000Z\r\nSEQUENCE:{seq}\r\n\
DTSTART:20270208T120000Z\r\nORGANIZER:mailto:ann@x.test\r\nATTENDEE:mailto:bob@y.test\r\n\
END:VEVENT\r\nEND:VCALENDAR"
            );
            event(
                &["bob@y.test"],
                &format!("SEQUENCE:{seq}\r\nRRULE:FREQ=WEEKLY\r\n{extra}"),
            )
            .replace("END:VCALENDAR", &moved)
        };
        let stored = series(1, "");
        std::fs::write(&path, &stored).unwrap();
        // The server's own CANCEL keeps the master and its overrides.
        let cancel = series(2, "STATUS:CANCELLED\r\n");
        assert!(update(
            dir.path(),
            &organiser_mail("ann@x.test", Method::Cancel, &cancel)
        ));
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.matches("STATUS:CANCELLED").count(), 2, "{text}");
        let lines = unfold(&text);
        assert_eq!(
            sequence(&lines),
            2,
            "the master takes the CANCEL's SEQUENCE"
        );
        // A late REQUEST, or answering the old invitation, does not revive it.
        let late = organiser_mail("ann@x.test", Method::Request, &stored);
        assert!(!update(dir.path(), &late));
        let invite = stored.replace("VERSION:2.0", "VERSION:2.0\r\nMETHOD:REQUEST");
        let ids = vec!["bob@y.test".to_owned()];
        let refused = invite_path(dir.path(), "bob@y.test", &invite, &ids).unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn calendar_writes_use_unique_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("e.ics");
        // A DAV PUT's old-style temp name is not touched.
        std::fs::write(dir.path().join(".e.ics.tmp"), "other writer").unwrap();
        write_atomic(&path, "x").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "x");
        assert_eq!(
            std::fs::read_to_string(dir.path().join(".e.ics.tmp")).unwrap(),
            "other writer"
        );
    }

    #[test]
    fn overrides_do_not_leak_into_series_answers() {
        let override_ = "BEGIN:VEVENT\r\nUID:meet-1\r\nRECURRENCE-ID:20270208T100000Z\r\n\
DTSTART:20270208T120000Z\r\nSTATUS:CANCELLED\r\nORGANIZER:mailto:ann@x.test\r\n\
ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:bob@y.test\r\nEND:VEVENT\r\nEND:VCALENDAR";
        let series = event(&["bob@y.test"], "RRULE:FREQ=WEEKLY\r\n")
            .replace("PARTSTAT=NEEDS-ACTION", "PARTSTAT=ACCEPTED")
            .replace("END:VCALENDAR", override_);
        // The series REPLY names no instance.
        let (reply, _) = reply_for(&series, "bob@y.test", "ACCEPTED", NOW).unwrap();
        assert!(!reply.contains("RECURRENCE-ID"), "{reply}");
        // A cancelled instance is not a cancelled series: deleting declines.
        let sent = plan(Some(&series), None, NOW, bob);
        assert_eq!(sent.len(), 1);
        assert!(!sent[0].ics.contains("RECURRENCE-ID"));
    }

    #[test]
    fn series_that_ended_are_clean_up() {
        let ended = event(
            &["bob@y.test"],
            "RRULE:FREQ=WEEKLY;UNTIL=20261201T000000Z\r\n",
        )
        .replace("20270201T1", "20261102T1");
        assert!(plan(Some(&ended), None, NOW, bob).is_empty());
        assert!(plan(Some(&ended), None, NOW, ann).is_empty());
        let running = event(
            &["bob@y.test"],
            "RRULE:FREQ=WEEKLY;UNTIL=20271201T000000Z\r\n",
        );
        assert_eq!(plan(Some(&running), None, NOW, bob).len(), 1);
        assert_eq!(plan(Some(&running), None, NOW, ann).len(), 1);
    }

    #[test]
    fn answering_an_old_invitation_does_not_revert_an_update() {
        let (dir, path) = bob_calendar();
        std::fs::write(&path, event(&["bob@y.test"], "SEQUENCE:3\r\n")).unwrap();
        let ids = vec!["bob@y.test".to_owned()];
        let invite = |seq: u32| {
            event(&["bob@y.test"], &format!("SEQUENCE:{seq}\r\n"))
                .replace("VERSION:2.0", "VERSION:2.0\r\nMETHOD:REQUEST")
        };
        let refused = invite_path(dir.path(), "bob@y.test", &invite(2), &ids).unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(
            invite_path(dir.path(), "bob@y.test", &invite(3), &ids).unwrap(),
            path
        );
    }

    #[test]
    fn folding_round_trips() {
        let long = format!("SUMMARY:{}", "ü".repeat(60));
        let folded = fold_join(std::slice::from_ref(&long));
        assert!(folded.split("\r\n").all(|l| l.len() <= 75));
        assert_eq!(unfold(&folded), vec![long]);
    }

    #[test]
    fn events_hidden_in_other_components_are_ignored() {
        let lines = unfold(
            "BEGIN:VCALENDAR\r\nBEGIN:VTIMEZONE\r\nTZID:X\r\nBEGIN:VEVENT\r\nUID:smuggled\r\n\
ATTENDEE:mailto:eve@z.test\r\nEND:VEVENT\r\nBEGIN:STANDARD\r\nTZOFFSETTO:+0100\r\nEND:STANDARD\r\n\
END:VTIMEZONE\r\nBEGIN:VEVENT\r\nUID:real\r\nBEGIN:VEVENT\r\nUID:inner\r\nEND:VEVENT\r\n\
END:VEVENT\r\nEND:VCALENDAR\r\n",
        );
        assert_eq!(event_value(&lines, "UID").as_deref(), Some("real"));
        assert_eq!(event_lines(&lines), vec!["UID:real"]);
        let ics = itip_ics(&lines, Method::Request, NOW);
        assert!(ics.contains("UID:real") && ics.contains("TZOFFSETTO:+0100"));
        assert!(!ics.contains("smuggled") && !ics.contains("inner") && !ics.contains("eve@"));
        let kept = only_event(lines, "real").join(
            "
",
        );
        assert!(kept.contains("TZOFFSETTO:+0100") && kept.contains("UID:real"));
        assert!(!kept.contains("smuggled") && !kept.contains("inner"));
        // Display reads the event, not the time zone's observances before it.
        let zoned = "BEGIN:VCALENDAR
BEGIN:VTIMEZONE
TZID:Europe/Vienna
BEGIN:STANDARD
DTSTART:19701025T030000
END:STANDARD
END:VTIMEZONE
BEGIN:VEVENT
UID:z
SUMMARY:Lunch
DTSTART;TZID=Europe/Vienna:20270201T120000
END:VEVENT
END:VCALENDAR
";
        assert_eq!(when(zoned), "2027-02-01 12:00 (Europe/Vienna)");
        assert_eq!(shown(zoned, "SUMMARY"), "Lunch");
    }

    #[test]
    fn apply_reply_ignores_stale_attendee_reply() {
        let dir = tempfile::tempdir().unwrap();
        let cal = dir.path().join("ann@x.test/calendars/default");
        std::fs::create_dir_all(&cal).unwrap();
        let path = cal.join("meet-1.ics");
        std::fs::write(&path, event(&["bob@y.test"], "")).unwrap();
        let stamped_reply = |partstat: &str, dtstamp: &str| {
            let ics = format!(
                "BEGIN:VCALENDAR\r\nMETHOD:REPLY\r\nBEGIN:VEVENT\r\nUID:meet-1\r\n\
DTSTAMP:{dtstamp}\r\nORGANIZER:mailto:ann@x.test\r\nATTENDEE;PARTSTAT={partstat}:mailto:bob@y.test\r\n\
END:VEVENT\r\nEND:VCALENDAR\r\n"
            );
            compose(
                "bob@y.test",
                &["ann@x.test".into()],
                Method::Reply,
                &ics,
                NOW,
            )
        };
        let newer = stamped_reply("DECLINED", "20270102T120000Z");
        let older = stamped_reply("ACCEPTED", "20270102T110000Z");
        assert!(answer(dir.path(), &newer));
        assert!(!answer(dir.path(), &older));
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains("PARTSTAT=DECLINED")
        );
    }
}
