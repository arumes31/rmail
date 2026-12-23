//! Free/busy: when a mailbox's calendars are taken, without any detail of
//! the events (only time ranges, BUSY or BUSY-TENTATIVE).
//!
//! - Users see the free/busy of mailboxes in their own domain (resources
//!   included). A mailbox of another domain on this server shows its
//!   free/busy only after its owner opted in (webmail calendar setting,
//!   the marker file [`OPT_IN_FILE`] in its DAV home). Anything else (no such
//!   mailbox, an alias, a mailbox elsewhere, not opted in) is "unknown",
//!   all through one code path, so the answer never tells them apart.
//! - Events marked TRANSPARENT or CANCELLED do not count; TENTATIVE ones are
//!   BUSY-TENTATIVE. Recurring events are expanded within the range as the
//!   web calendar expands them ([`crate::pim::expand`]).
//!
//! A series [`crate::pim::expand`] cannot expand (BYMONTHDAY, BYSETPOS,
//! monthly or yearly BYDAY, RDATE, any other rule part) counts as BUSY from
//! its first instance to the end of the asked range: free/busy over-reports
//! such series rather than miss an instance, so a resource is never booked
//! over one ([`unsupported_recurrence`] lets bookings refuse them).

use std::path::Path;

use jiff::Timestamp;

/// Marker in `<dav-root>/<owner>/`: other domains on this server may see
/// the owner's free/busy.
pub const OPT_IN_FILE: &str = ".freebusy-other-domains";
/// Most busy periods one mailbox reports for one query.
pub const MAX_PERIODS: usize = 2000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Busy {
    pub start: Timestamp,
    pub end: Timestamp,
    pub tentative: bool,
}

/// A property's TZID parameter, case kept (custom VTIMEZONE ids).
pub(crate) fn tzid_param(params: &str) -> Option<&str> {
    params.split(';').find_map(|p| {
        let (k, v) = p.split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case("TZID")
            .then(|| v.trim().trim_matches('"'))
    })
}

fn tzid(params: &str) -> Option<&str> {
    tzid_param(params)
}

/// Convert an `EXDATE` or `RECURRENCE-ID` value (with its own `TZID` or `Z`)
/// into the master event's `Moment` coordinate system.
pub(crate) fn normalize_master_moment(
    text: &str,
    params: &str,
    value: &str,
    master_utc: bool,
    master_zone: Option<&jiff::tz::TimeZone>,
) -> Option<crate::pim::Moment> {
    let (m, m_utc) = crate::pim::parse_ics(value)?;
    if m.1.is_none() {
        return Some(m);
    }
    if m_utc == master_utc && (master_utc || tzid_param(params).is_none()) {
        return Some(m);
    }
    let ts = zoned_instant_for(text, params, value)?;
    let formatted = if master_utc {
        crate::ical_tz::utc_value(ts)
    } else if let Some(tz) = master_zone {
        crate::ical_tz::local_in(ts, tz)
    } else {
        return Some(m);
    };
    crate::pim::parse_ics(&formatted).map(|(moment, _)| moment)
}

/// An iCalendar DURATION (`PT1H30M`, `P1D`, `-P1W`) in seconds.
pub(crate) fn duration_secs(value: &str) -> Option<i64> {
    let value = value.trim();
    let (sign, rest) = match value.strip_prefix('-') {
        Some(rest) => (-1, rest),
        None => (1, value.strip_prefix('+').unwrap_or(value)),
    };
    let rest = rest.strip_prefix('P')?;
    let (mut total, mut number, mut time) = (0i64, String::new(), false);
    for c in rest.chars() {
        match c {
            '0'..='9' => number.push(c),
            'T' if number.is_empty() => time = true,
            _ => {
                let n: i64 = number.parse().ok()?;
                number.clear();
                let unit = match (c, time) {
                    ('W', false) => 7 * 86_400,
                    ('D', false) => 86_400,
                    ('H', true) => 3_600,
                    ('M', true) => 60,
                    ('S', true) => 1,
                    _ => return None,
                };
                total = total.checked_add(n.checked_mul(unit)?)?;
            }
        }
    }
    number.is_empty().then_some(sign * total)
}

/// Most days a series is expanded back from the range start to catch long
/// occurrences still running in it (a century).
const MAX_SLACK_DAYS: i64 = 36_525;

/// Busy periods of calendar texts and what limited them.
#[derive(Debug, Default)]
pub struct Scan {
    pub busy: Vec<Busy>,
    /// Something was cut (a series at its occurrence cap, more periods
    /// than [`MAX_PERIODS`], texts left unread): not proof of free time.
    pub capped: bool,
    /// A series [`crate::pim::expand`] cannot expand (counted as busy from
    /// its first instance to the range end).
    pub unsupported: bool,
    /// A series without COUNT or UNTIL.
    pub open_ended: bool,
}

/// How a scan counts events: `Display` skips TRANSPARENT ones (free time
/// for people); `Booking` counts them, as a booking always occupies a resource.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Display,
    Booking,
}

/// One calendar file's periods within `from`..`to`, clipped to it, into
/// `scan`; events with UID `skip_uid` do not count.
fn scan_file(
    scan: &mut Scan,
    text: &str,
    from: Timestamp,
    to: Timestamp,
    skip_uid: Option<&str>,
    mode: Mode,
) {
    use crate::pim::parse_ics;
    let events = crate::pim::vevents(text);
    let overrides: Vec<(Option<String>, String, String)> = events
        .iter()
        .filter_map(|e| {
            let uid = e.get("UID").map(|(_, _, v)| v.trim().to_owned());
            let (_, params, value) = e.get("RECURRENCE-ID")?;
            Some((uid, params.clone(), value.clone()))
        })
        .collect();
    let day = |at: Timestamp, days: i64| {
        let date = at.to_zoned_datetime(jiff::tz::TimeZone::UTC).date();
        time::Date::from_calendar_date(
            i32::from(date.year()),
            time::Month::try_from(u8::try_from(date.month()).ok()?).ok()?,
            u8::try_from(date.day()).ok()?,
        )
        .ok()?
        .checked_add(time::Duration::days(days))
    };
    for event in &events {
        let value = |name: &str| {
            event
                .get(name)
                .map(|(_, _, v)| v.trim().to_ascii_uppercase())
        };
        if skip_uid.is_some_and(|uid| event.get("UID").is_some_and(|(_, _, v)| v.trim() == uid))
            || value("STATUS").as_deref() == Some("CANCELLED")
            || (mode == Mode::Display && value("TRANSP").as_deref() == Some("TRANSPARENT"))
        {
            continue;
        }
        let Some((_, params, start_value)) = event.get("DTSTART") else {
            continue;
        };
        let Some((start, utc)) = parse_ics(start_value) else {
            continue;
        };
        let zone = start_zone(text, params, utc, start);
        let instant = |moment| moment_instant(moment, utc, zone.as_ref());
        let Some(length) = event_length(text, event) else {
            continue;
        };
        let master = event.get("RECURRENCE-ID").is_none();
        let rule = event.get("RRULE").filter(|_| master);
        let tentative = value("STATUS").as_deref() == Some("TENTATIVE");
        if let Some((_, _, rule)) = rule {
            let bounded = rule.split(';').any(|part| {
                part.split_once('=').is_some_and(|(k, _)| {
                    ["COUNT", "UNTIL"].contains(&k.trim().to_ascii_uppercase().as_str())
                })
            });
            scan.open_ended |= !bounded;
        }
        if master
            && (event.get("RDATE").is_some() || rule.is_some_and(|(_, _, r)| !rule_supported(r)))
        {
            scan.unsupported = true;
            // Conservative: busy from the first instance on.
            if let Some(s) = instant(start).filter(|s| *s < to) {
                scan.busy.push(Busy {
                    start: s.max(from),
                    end: to,
                    tentative,
                });
            }
            continue;
        }
        let starts = match rule {
            Some((_, _, rule)) => {
                let event_uid = event.get("UID").map(|(_, _, v)| v.trim());
                let mut excluded: Vec<crate::pim::Moment> = overrides
                    .iter()
                    .filter(|(uid, _, _)| uid.as_deref() == event_uid)
                    .filter_map(|(_, p, v)| {
                        normalize_master_moment(text, p, v, utc, zone.as_ref())
                            .or_else(|| parse_ics(v).map(|(m, _)| m))
                    })
                    .collect();
                for (_, p, list) in event.props.iter().filter(|(n, _, _)| n == "EXDATE") {
                    excluded.extend(list.split(',').filter_map(|v| {
                        normalize_master_moment(text, p, v, utc, zone.as_ref())
                            .or_else(|| parse_ics(v).map(|(m, _)| m))
                    }));
                }
                // A day of slack each side for the zone, more for long events.
                // (Capped: a DURATION may be any number of days.)
                let before = 1 + length.duration().whole_days().min(MAX_SLACK_DAYS);
                let starts =
                    crate::pim::expand(rule, start, utc, &excluded, day(from, -before), day(to, 1))
                        .unwrap_or_else(|| vec![start]);
                scan.capped |= starts.len() >= crate::pim::MAX_OCCURRENCES;
                starts
            }
            None => vec![start],
        };
        for at in starts {
            let (Some(s), Some(e)) = (instant(at), length.end(at, instant)) else {
                continue;
            };
            if e > from && s < to {
                scan.busy.push(Busy {
                    start: s.max(from),
                    end: e.min(to),
                    tentative,
                });
            }
        }
    }
}

/// Whether [`crate::pim::expand`] can expand `rule`.
fn rule_supported(rule: &str) -> bool {
    let day = time::Date::from_calendar_date(2000, time::Month::January, 3).ok();
    day.is_some_and(|d| crate::pim::expand(rule, (d, None), false, &[], None, Some(d)).is_some())
}

/// The start of the series (or single event) in `text`, the first VEVENT
/// without RECURRENCE-ID.
pub fn first_start(text: &str) -> Option<Timestamp> {
    let events = crate::pim::vevents(text);
    let event = events.iter().find(|e| e.get("RECURRENCE-ID").is_none())?;
    let (_, params, value) = event.get("DTSTART")?;
    zoned_instant(text, tzid(params), value)
}

/// Resolve an iCalendar timestamp with optional `TZID=` in `params` against `text`.
pub(crate) fn zoned_instant_for(text: &str, params: &str, value: &str) -> Option<Timestamp> {
    zoned_instant(text, tzid(params), value)
}

/// A DATE / DATE-TIME value of calendar file `text` as an instant in the
/// zone `zone` names; an unknown zone, a date and a floating time read as UTC
/// (as [`scan_file`] reads them).
fn zoned_instant(text: &str, zone: Option<&str>, value: &str) -> Option<Timestamp> {
    let value = value.trim();
    match zone
        .filter(|_| !value.ends_with('Z') && value.len() > 8)
        .and_then(|id| crate::ical_tz::file_zone(text, id))
    {
        Some(tz) => crate::ical_tz::instant_in(value, &tz),
        None => crate::ical_tz::instant(value, None),
    }
}

/// The zone of an event starting at `start` (DTSTART params `params`), none
/// for dates, UTC and floating times.
fn start_zone(
    text: &str,
    params: &str,
    utc: bool,
    start: crate::pim::Moment,
) -> Option<jiff::tz::TimeZone> {
    tzid(params)
        .filter(|_| !utc && start.1.is_some())
        .and_then(|id| crate::ical_tz::file_zone(text, id))
}

/// A start moment of an event as an instant: wall-clock in `zone` (dates,
/// floating: UTC).
fn moment_instant(
    moment: crate::pim::Moment,
    utc: bool,
    zone: Option<&jiff::tz::TimeZone>,
) -> Option<Timestamp> {
    let value = crate::pim::format_ics(moment, utc);
    match zone {
        Some(tz) => crate::ical_tz::instant_in(&value, tz),
        None => crate::ical_tz::instant(&value, None),
    }
}

/// How long each occurrence of an event lasts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Length {
    /// Wall-clock time in the start's zone: a series keeps its clock times
    /// across DST.
    Wall(time::Duration),
    /// Real elapsed time: a DTEND in another zone than DTSTART, or less than
    /// whole days after a DATE start.
    Elapsed(time::Duration),
}

impl Length {
    pub(crate) fn duration(self) -> time::Duration {
        match self {
            Self::Wall(d) | Self::Elapsed(d) => d,
        }
    }

    /// The end of the occurrence starting at `at`; `instant` reads a start
    /// moment in the event's zone.
    fn end(
        self,
        at: crate::pim::Moment,
        instant: impl Fn(crate::pim::Moment) -> Option<Timestamp>,
    ) -> Option<Timestamp> {
        match self {
            Self::Wall(d) => crate::pim::shift(at, d).and_then(instant),
            Self::Elapsed(d) => instant(at)?
                .checked_add(jiff::SignedDuration::from_secs(d.whole_seconds()))
                .ok(),
        }
    }

    /// The end of the occurrence of `event` starting at `at`, as an
    /// iCalendar value in the start's zone (`utc`: in UTC with `Z`).
    pub(crate) fn end_value(
        self,
        text: &str,
        event: &crate::pim::Vevent,
        at: crate::pim::Moment,
        utc: bool,
    ) -> Option<String> {
        if let Self::Wall(d) = self {
            return crate::pim::shift(at, d).map(|end| crate::pim::format_ics(end, utc));
        }
        let zone = event
            .get("DTSTART")
            .and_then(|(_, params, _)| start_zone(text, params, utc, at));
        let end = self.end(at, |m| moment_instant(m, utc, zone.as_ref()))?;
        Some(match (utc, &zone) {
            (true, _) => crate::ical_tz::utc_value(end),
            (false, Some(tz)) => crate::ical_tz::local_in(end, tz),
            (false, None) => crate::ical_tz::local_in(end, &jiff::tz::TimeZone::UTC),
        })
    }
}

/// How long `event` of calendar file `text` lasts (RFC 5545 3.6.1): DTEND −
/// DTSTART, else DURATION, else a day for a date; `None` when not positive.
/// DTEND − DTSTART is wall-clock time when both are in the same zone, else
/// the time between the two real instants (Vienna 10:00 → New York 06:00 is
/// two hours); a floating end or start takes the other's zone.
pub(crate) fn event_length(text: &str, event: &crate::pim::Vevent) -> Option<Length> {
    use crate::pim::{at_time, parse_ics};
    let (_, start_params, start_value) = event.get("DTSTART")?;
    let (start, start_utc) = parse_ics(start_value)?;
    let length = match (event.get("DTEND"), event.get("DURATION")) {
        (Some((_, end_params, end_value)), _) => {
            let (end, end_utc) = parse_ics(end_value)?;
            let start_tz = tzid(start_params)
                .or(tzid(end_params))
                .filter(|_| !start_utc);
            let end_tz = tzid(end_params).or(tzid(start_params)).filter(|_| !end_utc);
            let same_zone = start_utc == end_utc
                && match (start_tz, end_tz) {
                    (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                    (a, b) => a.is_none() && b.is_none(),
                };
            if same_zone {
                Length::Wall(at_time(end) - at_time(start))
            } else {
                let s = zoned_instant(text, start_tz, start_value)?;
                let e = zoned_instant(text, end_tz, end_value)?;
                Length::Elapsed(time::Duration::seconds(e.as_second() - s.as_second()))
            }
        }
        (None, Some((_, _, d))) => Length::Wall(time::Duration::seconds(duration_secs(d)?)),
        (None, None) if start.1.is_none() => Length::Wall(time::Duration::days(1)),
        (None, None) => return None,
    };
    // A date start with part of a day: real time from midnight, never a
    // zero-length period.
    let length = match length {
        Length::Wall(d) if start.1.is_none() && d.whole_seconds() % 86_400 != 0 => {
            Length::Elapsed(d)
        }
        other => other,
    };
    length.duration().is_positive().then_some(length)
}

/// Sorted, with overlapping periods of the same kind merged; capped at
/// [`MAX_PERIODS`] (true when cut).
fn merged(mut busy: Vec<Busy>) -> (Vec<Busy>, bool) {
    busy.sort_by_key(|b| (b.tentative, b.start, b.end));
    let mut out: Vec<Busy> = Vec::new();
    for b in busy {
        match out.last_mut() {
            Some(last) if last.tentative == b.tentative && b.start <= last.end => {
                last.end = last.end.max(b.end)
            }
            _ => out.push(b),
        }
    }
    out.sort_by_key(|b| (b.start, b.end));
    let cut = out.len() > MAX_PERIODS;
    out.truncate(MAX_PERIODS);
    (out, cut)
}

/// The periods of calendar texts, merged.
pub fn scan<'a>(
    texts: impl IntoIterator<Item = &'a str>,
    from: Timestamp,
    to: Timestamp,
    skip_uid: Option<&str>,
    mode: Mode,
) -> Scan {
    let mut scan = Scan::default();
    for text in texts {
        if scan.busy.len() > 4 * MAX_PERIODS {
            // Unread texts: whatever is left is unknown.
            scan.capped = true;
            break;
        }
        scan_file(&mut scan, text, from, to, skip_uid, mode);
    }
    let (busy, cut) = merged(std::mem::take(&mut scan.busy));
    scan.busy = busy;
    scan.capped |= cut;
    scan
}

/// The busy periods of calendar texts as people see them, merged.
pub fn texts_busy<'a>(
    texts: impl IntoIterator<Item = &'a str>,
    from: Timestamp,
    to: Timestamp,
    skip_uid: Option<&str>,
) -> Vec<Busy> {
    scan(texts, from, to, skip_uid, Mode::Display).busy
}

/// [`scan`] of all of `owner`'s calendars (not the To Do list), or `None`
/// when one is over the read limits. `owner` must be a checked address (it
/// becomes a path segment).
pub fn owner_scan(
    dav_root: &Path,
    owner: &str,
    from: Timestamp,
    to: Timestamp,
    skip_uid: Option<&str>,
    mode: Mode,
) -> Option<Scan> {
    if !crate::dav_server::valid_segment(owner) {
        return None;
    }
    let home = dav_root.join(owner).join("calendars");
    let mut texts = Vec::new();
    let mut dirs_capped = false;
    if let Ok(read) = std::fs::read_dir(&home) {
        let mut dirs = Vec::new();
        for entry in read.filter_map(|e| e.ok()) {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if name == "tasks" || name.starts_with('.') || !crate::dav_server::valid_segment(&name)
            {
                continue;
            }
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            if dirs.len() == 100 {
                dirs_capped = true;
                break;
            }
            dirs.push(path);
        }
        for dir in dirs {
            for (_, text) in crate::pim::files(&dir, ".ics")? {
                texts.push(text);
            }
        }
    }
    let mut out = scan(texts.iter().map(String::as_str), from, to, skip_uid, mode);
    out.capped |= dirs_capped;
    Some(out)
}

/// The busy periods of all of `owner`'s calendars as people see them.
pub fn owner_busy(
    dav_root: &Path,
    owner: &str,
    from: Timestamp,
    to: Timestamp,
    skip_uid: Option<&str>,
) -> Option<Vec<Busy>> {
    owner_scan(dav_root, owner, from, to, skip_uid, Mode::Display).map(|s| s.busy)
}

pub fn opted_in(dav_root: &Path, owner: &str) -> bool {
    crate::dav_server::valid_segment(owner) && dav_root.join(owner).join(OPT_IN_FILE).is_file()
}

/// Turn sharing with other domains on or off for `owner`.
pub fn set_opt_in(dav_root: &Path, owner: &str, on: bool) -> std::io::Result<()> {
    if !crate::dav_server::valid_segment(owner) {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let path = dav_root.join(owner).join(OPT_IN_FILE);
    if on {
        std::fs::create_dir_all(dav_root.join(owner))?;
        std::fs::write(path, b"1")
    } else {
        match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

fn domain(address: &str) -> &str {
    address.rsplit_once('@').map_or("", |(_, d)| d)
}

pub fn same_domain(a: &str, b: &str) -> bool {
    !domain(a).is_empty() && domain(a).eq_ignore_ascii_case(domain(b))
}

/// What `viewer` may know of `target`'s free/busy; `None` is "unknown".
/// `mailbox` maps an address to the mailbox it names here (lower case),
/// none for unknown addresses and aliases.
pub fn lookup(
    dav_root: &Path,
    viewer: &str,
    target: &str,
    mailbox: impl Fn(&str) -> Option<String>,
    from: Timestamp,
    to: Timestamp,
) -> Option<Vec<Busy>> {
    let address = mailbox(target.trim())?;
    if !same_domain(viewer, &address) && !opted_in(dav_root, &address) {
        return None;
    }
    owner_busy(dav_root, &address, from, to, None)
}

/// A VFREEBUSY (RFC 5545 3.6.4) answer for `from`..`to`.
pub fn vfreebusy(busy: &[Busy], from: Timestamp, to: Timestamp, now: Timestamp) -> String {
    use crate::ical_tz::utc_value;
    let mut out = format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Rmail//Free-Busy//EN\r\nBEGIN:VFREEBUSY\r\n\
DTSTAMP:{}\r\nDTSTART:{}\r\nDTEND:{}\r\n",
        utc_value(now),
        utc_value(from),
        utc_value(to)
    );
    for b in busy {
        out.push_str(&format!(
            "FREEBUSY;FBTYPE={}:{}/{}\r\n",
            if b.tentative {
                "BUSY-TENTATIVE"
            } else {
                "BUSY"
            },
            utc_value(b.start),
            utc_value(b.end)
        ));
    }
    out.push_str("END:VFREEBUSY\r\nEND:VCALENDAR\r\n");
    out
}

/// Free/busy queries per user and minute (the webmail invite dialog asks
/// once per change of time or attendees).
const RATE_PER_MINUTE: u32 = 30;

static RATE: std::sync::Mutex<Vec<(String, std::time::Instant, u32)>> =
    std::sync::Mutex::new(Vec::new());

/// Whether `user` may run another free/busy query now.
pub fn rate_ok(user: &str, now: std::time::Instant) -> bool {
    let mut rate = RATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let window = std::time::Duration::from_secs(60);
    rate.retain(|(_, since, _)| now.duration_since(*since) < window);
    match rate.iter_mut().find(|(u, _, _)| u == user) {
        Some((_, _, count)) if *count >= RATE_PER_MINUTE => false,
        Some((_, _, count)) => {
            *count += 1;
            true
        }
        None => {
            rate.push((user.to_owned(), now, 1));
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(value: &str) -> Timestamp {
        crate::ical_tz::instant(value, None).unwrap()
    }

    fn cal(events: &str) -> String {
        format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\n{events}END:VCALENDAR\r\n")
    }

    fn periods(busy: &[Busy]) -> Vec<(String, String, bool)> {
        busy.iter()
            .map(|b| {
                (
                    crate::ical_tz::utc_value(b.start),
                    crate::ical_tz::utc_value(b.end),
                    b.tentative,
                )
            })
            .collect()
    }

    #[test]
    fn durations() {
        assert_eq!(duration_secs("PT1H30M"), Some(5400));
        assert_eq!(duration_secs("P1W"), Some(7 * 86_400));
        assert_eq!(duration_secs("P1DT2H"), Some(93_600));
        assert_eq!(duration_secs("-PT15M"), Some(-900));
        assert_eq!(duration_secs("PT"), Some(0));
        assert_eq!(duration_secs("P1H"), None);
        assert_eq!(duration_secs("1H"), None);
    }

    #[test]
    fn busy_kinds_and_exclusions() {
        let text = cal(
            "BEGIN:VEVENT\r\nUID:a\r\nSUMMARY:Secret\r\nDTSTART:20261201T090000Z\r\nDTEND:20261201T100000Z\r\nEND:VEVENT\r\n\
BEGIN:VEVENT\r\nUID:b\r\nSTATUS:TENTATIVE\r\nDTSTART:20261201T110000Z\r\nDURATION:PT30M\r\nEND:VEVENT\r\n\
BEGIN:VEVENT\r\nUID:c\r\nTRANSP:TRANSPARENT\r\nDTSTART:20261201T120000Z\r\nDTEND:20261201T130000Z\r\nEND:VEVENT\r\n\
BEGIN:VEVENT\r\nUID:d\r\nSTATUS:CANCELLED\r\nDTSTART:20261201T140000Z\r\nDTEND:20261201T150000Z\r\nEND:VEVENT\r\n\
BEGIN:VEVENT\r\nUID:e\r\nDTSTART:20261201T160000Z\r\nEND:VEVENT\r\n",
        );
        let busy = texts_busy(
            [text.as_str()],
            at("20261201T000000Z"),
            at("20261202T000000Z"),
            None,
        );
        assert_eq!(
            periods(&busy),
            [
                ("20261201T090000Z".into(), "20261201T100000Z".into(), false),
                ("20261201T110000Z".into(), "20261201T113000Z".into(), true),
            ]
        );
        // The VFREEBUSY carries times only, never a title.
        let fb = vfreebusy(
            &busy,
            at("20261201T000000Z"),
            at("20261202T000000Z"),
            at("20261130T000000Z"),
        );
        assert!(fb.contains("FREEBUSY;FBTYPE=BUSY:20261201T090000Z/20261201T100000Z\r\n"));
        assert!(
            fb.contains("FREEBUSY;FBTYPE=BUSY-TENTATIVE:20261201T110000Z/20261201T113000Z\r\n")
        );
        assert!(!fb.contains("Secret") && !fb.contains("UID"));
        // The skipped UID (the booking being changed) does not count.
        let skipped = texts_busy(
            [text.as_str()],
            at("20261201T000000Z"),
            at("20261202T000000Z"),
            Some("a"),
        );
        assert_eq!(skipped.len(), 1);
    }

    #[test]
    fn zones_all_day_and_clipping() {
        let text = cal(
            "BEGIN:VEVENT\r\nUID:z\r\nDTSTART;TZID=Europe/Vienna:20260701T100000\r\nDTEND;TZID=Europe/Vienna:20260701T110000\r\nEND:VEVENT\r\n\
BEGIN:VEVENT\r\nUID:d\r\nDTSTART;VALUE=DATE:20260702\r\nEND:VEVENT\r\n",
        );
        let busy = texts_busy(
            [text.as_str()],
            at("20260701T000000Z"),
            at("20260702T120000Z"),
            None,
        );
        assert_eq!(
            periods(&busy),
            [
                ("20260701T080000Z".into(), "20260701T090000Z".into(), false),
                // The all-day event, clipped at the range end.
                ("20260702T000000Z".into(), "20260702T120000Z".into(), false),
            ]
        );
    }

    #[test]
    fn an_end_in_another_zone_is_a_real_instant() {
        // Vienna 10:00 (09:00Z) to New York 06:00 (11:00Z): two hours.
        let text = cal(
            "BEGIN:VEVENT\r\nUID:a\r\nDTSTART;TZID=Europe/Vienna:20261102T100000\r\nDTEND;TZID=\"America/New_York\":20261102T060000\r\nEND:VEVENT\r\n",
        );
        let busy = texts_busy(
            [text.as_str()],
            at("20261102T000000Z"),
            at("20261103T000000Z"),
            None,
        );
        assert_eq!(
            periods(&busy),
            [("20261102T090000Z".into(), "20261102T110000Z".into(), false)]
        );
        let one = |event: &str, from: &str, to: &str| {
            let text = cal(&format!("BEGIN:VEVENT\r\nUID:a\r\n{event}END:VEVENT\r\n"));
            periods(&texts_busy([text.as_str()], at(from), at(to), None))
        };
        // An unknown end zone reads as UTC: the event never vanishes.
        assert_eq!(
            one(
                "DTSTART;TZID=Europe/Vienna:20261102T100000\r\nDTEND;TZID=Mars/Olympus:20261102T120000\r\n",
                "20261102T000000Z",
                "20261103T000000Z"
            ),
            [("20261102T090000Z".into(), "20261102T120000Z".into(), false)]
        );
        // A floating end takes the start's zone; TZIDs compare without case.
        for end in [
            "DTEND:20261102T110000",
            "DTEND;TZID=EUROPE/VIENNA:20261102T110000",
        ] {
            assert_eq!(
                one(
                    &format!("DTSTART;TZID=Europe/Vienna:20261102T100000\r\n{end}\r\n"),
                    "20261102T000000Z",
                    "20261103T000000Z"
                ),
                [("20261102T090000Z".into(), "20261102T100000Z".into(), false)],
                "{end}"
            );
        }
        // Across the DST change (Vienna, 25 Oct 03:00 -> 02:00) the real three
        // hours count, not 01:30 + 3 h on the wall clock.
        assert_eq!(
            one(
                "DTSTART;TZID=Europe/Vienna:20261025T013000\r\nDTEND;TZID=America/New_York:20261024T223000\r\n",
                "20261024T000000Z",
                "20261026T000000Z"
            ),
            [("20261024T233000Z".into(), "20261025T023000Z".into(), false)]
        );
        // A date with two hours: from midnight, not a zero-length period.
        assert_eq!(
            one(
                "DTSTART;VALUE=DATE:20261103\r\nDURATION:PT2H\r\n",
                "20261103T000000Z",
                "20261104T000000Z"
            ),
            [("20261103T000000Z".into(), "20261103T020000Z".into(), false)]
        );
    }

    #[test]
    fn recurrence_is_expanded_in_the_range_only() {
        let text = cal(
            "BEGIN:VEVENT\r\nUID:s\r\nDTSTART;TZID=Europe/Vienna:20260105T090000\r\nDTEND;TZID=Europe/Vienna:20260105T100000\r\n\
RRULE:FREQ=WEEKLY;BYDAY=MO,WE\r\nEXDATE;TZID=Europe/Vienna:20260706T090000\r\nEND:VEVENT\r\n\
BEGIN:VEVENT\r\nUID:s\r\nRECURRENCE-ID;TZID=Europe/Vienna:20260708T090000\r\nDTSTART;TZID=Europe/Vienna:20260708T140000\r\n\
DTEND;TZID=Europe/Vienna:20260708T150000\r\nEND:VEVENT\r\n\
BEGIN:VEVENT\r\nUID:s\r\nRECURRENCE-ID;TZID=Europe/Vienna:20260713T090000\r\nSTATUS:CANCELLED\r\n\
DTSTART;TZID=Europe/Vienna:20260713T090000\r\nDTEND;TZID=Europe/Vienna:20260713T100000\r\nEND:VEVENT\r\n",
        );
        // Summer time: 09:00 in Vienna is 07:00 UTC.
        let busy = texts_busy(
            [text.as_str()],
            at("20260706T000000Z"),
            at("20260716T000000Z"),
            None,
        );
        assert_eq!(
            periods(&busy),
            [
                // Monday 6th excluded; Wednesday 8th moved to the afternoon.
                ("20260708T120000Z".into(), "20260708T130000Z".into(), false),
                // Monday 13th cancelled.
                ("20260715T070000Z".into(), "20260715T080000Z".into(), false),
            ]
        );
        // Winter time: 08:00 UTC.
        let winter = texts_busy(
            [text.as_str()],
            at("20260105T000000Z"),
            at("20260106T000000Z"),
            None,
        );
        assert_eq!(
            periods(&winter),
            [("20260105T080000Z".into(), "20260105T090000Z".into(), false)]
        );
    }

    #[test]
    fn unsupported_series_count_as_busy_from_their_start() {
        let text = cal("BEGIN:VEVENT
UID:m
DTSTART:20261110T090000Z
DTEND:20261110T100000Z
RRULE:FREQ=MONTHLY;BYMONTHDAY=10,20
END:VEVENT
");
        let is_unsupported = |t: &str| {
            scan(
                [t],
                at("20000101T000000Z"),
                at("20000102T000000Z"),
                None,
                Mode::Booking,
            )
            .unsupported
        };
        assert!(is_unsupported(&text));
        let busy = texts_busy(
            [text.as_str()],
            at("20261101T000000Z"),
            at("20261201T000000Z"),
            None,
        );
        assert_eq!(
            periods(&busy),
            [("20261110T090000Z".into(), "20261201T000000Z".into(), false)]
        );
        for supported in [
            "RRULE:FREQ=WEEKLY;BYDAY=MO,WE;COUNT=4",
            "RRULE:FREQ=DAILY;INTERVAL=2",
        ] {
            let text = cal(&format!(
                "BEGIN:VEVENT
UID:s
DTSTART:20261110T090000Z
DTEND:20261110T100000Z
{supported}
END:VEVENT
"
            ));
            assert!(!is_unsupported(&text), "{supported}");
        }
        for unsupported in [
            "RDATE:20261201T090000Z",
            "RRULE:FREQ=YEARLY;BYDAY=1SU;BYMONTH=3",
            "RRULE:FREQ=MONTHLY;BYSETPOS=-1;BYDAY=FR",
        ] {
            let text = cal(&format!(
                "BEGIN:VEVENT
UID:s
DTSTART:20261110T090000Z
DTEND:20261110T100000Z
{unsupported}
END:VEVENT
"
            ));
            assert!(is_unsupported(&text), "{unsupported}");
        }
    }

    #[test]
    fn endless_series_are_capped() {
        let text = cal(
            "BEGIN:VEVENT\r\nUID:x\r\nDTSTART:20200101T000000Z\r\nDTEND:20200101T000100Z\r\nRRULE:FREQ=DAILY\r\nEND:VEVENT\r\n\
BEGIN:VEVENT\r\nUID:y\r\nDTSTART:20200101T000200Z\r\nDTEND:20200101T000300Z\r\nRRULE:FREQ=DAILY\r\nEND:VEVENT\r\n\
BEGIN:VEVENT\r\nUID:z\r\nDTSTART:20200101T000400Z\r\nDTEND:20200101T000500Z\r\nRRULE:FREQ=DAILY\r\nEND:VEVENT\r\n\
BEGIN:VEVENT\r\nUID:w\r\nDTSTART:20200101T000600Z\r\nDTEND:20200101T000700Z\r\nRRULE:FREQ=DAILY\r\nEND:VEVENT\r\n\
BEGIN:VEVENT\r\nUID:v\r\nDTSTART:20200101T000800Z\r\nDTEND:20200101T000900Z\r\nRRULE:FREQ=DAILY\r\nEND:VEVENT\r\n",
        );
        let busy = texts_busy(
            [text.as_str()],
            at("20260101T000000Z"),
            at("20290101T000000Z"),
            None,
        );
        assert!(busy.len() <= MAX_PERIODS);
        assert!(!busy.is_empty());
    }

    #[test]
    fn decades_long_blocks_stay_busy() {
        let text = cal(
            "BEGIN:VEVENT\r\nUID:x\r\nDTSTART;VALUE=DATE:19990101\r\nDTEND;VALUE=DATE:21000101\r\nEND:VEVENT\r\n",
        );
        let (from, to) = (at("20260101T000000Z"), at("20260201T000000Z"));
        let busy = texts_busy([text.as_str()], from, to, None);
        assert_eq!(busy.len(), 1);
        assert_eq!((busy[0].start, busy[0].end), (from, to));
    }

    #[test]
    fn absurd_durations_are_skipped() {
        let text = cal(
            "BEGIN:VEVENT\r\nUID:x\r\nDTSTART:20260101T000000Z\r\nDURATION:P106751991167300D\r\nRRULE:FREQ=DAILY;COUNT=2\r\nEND:VEVENT\r\n",
        );
        let busy = texts_busy(
            [text.as_str()],
            at("20260101T000000Z"),
            at("20260201T000000Z"),
            None,
        );
        assert!(busy.is_empty());
    }

    #[test]
    fn overlapping_periods_merge() {
        let b = |s: &str, e: &str, tentative| Busy {
            start: at(s),
            end: at(e),
            tentative,
        };
        let (out, _) = merged(vec![
            b("20260101T100000Z", "20260101T110000Z", false),
            b("20260101T103000Z", "20260101T120000Z", false),
            b("20260101T090000Z", "20260101T093000Z", true),
        ]);
        assert_eq!(
            periods(&out),
            [
                ("20260101T090000Z".into(), "20260101T093000Z".into(), true),
                ("20260101T100000Z".into(), "20260101T120000Z".into(), false),
            ]
        );
    }

    #[test]
    fn visibility_needs_the_domain_or_an_opt_in() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let event = cal(
            "BEGIN:VEVENT\r\nUID:a\r\nDTSTART:20261201T090000Z\r\nDTEND:20261201T100000Z\r\nEND:VEVENT\r\n",
        );
        for owner in ["bob@x.test", "carl@y.test"] {
            let cal_dir = root.join(owner).join("calendars/default");
            std::fs::create_dir_all(&cal_dir).unwrap();
            std::fs::write(cal_dir.join("a.ics"), &event).unwrap();
        }
        let mailboxes = |a: &str| {
            let a = a.to_ascii_lowercase();
            ["bob@x.test", "carl@y.test", "dora@y.test"]
                .contains(&a.as_str())
                .then_some(a)
        };
        let (from, to) = (at("20261201T000000Z"), at("20261202T000000Z"));
        let ask = |target: &str| lookup(root, "ann@x.test", target, mailboxes, from, to);
        assert_eq!(ask("BOB@x.test").map(|b| b.len()), Some(1), "same domain");
        // Other domain, not opted in: exactly like an unknown address.
        assert_eq!(ask("carl@y.test"), None);
        assert_eq!(ask("dora@y.test"), None);
        assert_eq!(ask("nobody@y.test"), None);
        assert_eq!(ask("someone@elsewhere.test"), None);
        set_opt_in(root, "carl@y.test", true).unwrap();
        assert_eq!(ask("carl@y.test").map(|b| b.len()), Some(1), "opted in");
        // A same-domain mailbox without calendars is free, not unknown.
        assert_eq!(
            lookup(root, "eve@y.test", "dora@y.test", mailboxes, from, to),
            Some(Vec::new())
        );
        set_opt_in(root, "carl@y.test", false).unwrap();
        assert_eq!(ask("carl@y.test"), None);
        set_opt_in(root, "carl@y.test", false).unwrap();
        assert!(set_opt_in(root, "../x", true).is_err());
    }

    #[test]
    fn queries_are_rate_limited_per_user() {
        let now = std::time::Instant::now();
        for _ in 0..RATE_PER_MINUTE {
            assert!(rate_ok("rate@x.test", now));
        }
        assert!(!rate_ok("rate@x.test", now));
        assert!(rate_ok("other-rate@x.test", now));
        assert!(rate_ok(
            "rate@x.test",
            now + std::time::Duration::from_secs(61)
        ));
    }
}
