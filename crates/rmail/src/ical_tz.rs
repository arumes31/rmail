//! iCalendar time values in IANA zones (bundled tz database): instants of
//! DATE / local / UTC values and VTIMEZONE blocks.

use jiff::{
    SignedDuration, Timestamp, ToSpan,
    civil::{Date, DateTime, Weekday},
    tz::{Offset, TimeZone},
};

const LOCAL: &str = "%Y%m%dT%H%M%S";

/// Windows zone names (Outlook, Exchange) and their IANA zones: the CLDR
/// windowsZones "001" mappings of the zones in common use.
/// shortcut: rarer Windows zones are missing; the sender's own VTIMEZONE
/// still covers them in replies, add rows when a client sends one bare.
const WINDOWS: &[(&str, &str)] = &[
    ("Dateline Standard Time", "Etc/GMT+12"),
    ("UTC", "Etc/UTC"),
    ("Samoa Standard Time", "Pacific/Apia"),
    ("Hawaiian Standard Time", "Pacific/Honolulu"),
    ("Alaskan Standard Time", "America/Anchorage"),
    ("Pacific Standard Time", "America/Los_Angeles"),
    ("Pacific Standard Time (Mexico)", "America/Tijuana"),
    ("US Mountain Standard Time", "America/Phoenix"),
    ("Mountain Standard Time", "America/Denver"),
    ("Mountain Standard Time (Mexico)", "America/Mazatlan"),
    ("Central Standard Time", "America/Chicago"),
    ("Central Standard Time (Mexico)", "America/Mexico_City"),
    ("Canada Central Standard Time", "America/Regina"),
    ("Central America Standard Time", "America/Guatemala"),
    ("Eastern Standard Time", "America/New_York"),
    ("US Eastern Standard Time", "America/Indiana/Indianapolis"),
    ("SA Pacific Standard Time", "America/Bogota"),
    ("Venezuela Standard Time", "America/Caracas"),
    ("Atlantic Standard Time", "America/Halifax"),
    ("SA Western Standard Time", "America/La_Paz"),
    ("Pacific SA Standard Time", "America/Santiago"),
    ("Newfoundland Standard Time", "America/St_Johns"),
    ("E. South America Standard Time", "America/Sao_Paulo"),
    ("Argentina Standard Time", "America/Argentina/Buenos_Aires"),
    ("SA Eastern Standard Time", "America/Cayenne"),
    ("Azores Standard Time", "Atlantic/Azores"),
    ("Cape Verde Standard Time", "Atlantic/Cape_Verde"),
    ("GMT Standard Time", "Europe/London"),
    ("Greenwich Standard Time", "Atlantic/Reykjavik"),
    ("Morocco Standard Time", "Africa/Casablanca"),
    ("W. Europe Standard Time", "Europe/Berlin"),
    ("Central Europe Standard Time", "Europe/Budapest"),
    ("Romance Standard Time", "Europe/Paris"),
    ("Central European Standard Time", "Europe/Warsaw"),
    ("W. Central Africa Standard Time", "Africa/Lagos"),
    ("GTB Standard Time", "Europe/Bucharest"),
    ("E. Europe Standard Time", "Europe/Chisinau"),
    ("FLE Standard Time", "Europe/Kiev"),
    ("Kaliningrad Standard Time", "Europe/Kaliningrad"),
    ("Turkey Standard Time", "Europe/Istanbul"),
    ("Belarus Standard Time", "Europe/Minsk"),
    ("Russian Standard Time", "Europe/Moscow"),
    ("Volgograd Standard Time", "Europe/Volgograd"),
    ("Astrakhan Standard Time", "Europe/Astrakhan"),
    ("Saratov Standard Time", "Europe/Saratov"),
    ("Russia Time Zone 3", "Europe/Samara"),
    ("Egypt Standard Time", "Africa/Cairo"),
    ("South Africa Standard Time", "Africa/Johannesburg"),
    ("E. Africa Standard Time", "Africa/Nairobi"),
    ("Israel Standard Time", "Asia/Jerusalem"),
    ("Jordan Standard Time", "Asia/Amman"),
    ("Middle East Standard Time", "Asia/Beirut"),
    ("Arabic Standard Time", "Asia/Baghdad"),
    ("Arab Standard Time", "Asia/Riyadh"),
    ("Iran Standard Time", "Asia/Tehran"),
    ("Arabian Standard Time", "Asia/Dubai"),
    ("Azerbaijan Standard Time", "Asia/Baku"),
    ("Georgian Standard Time", "Asia/Tbilisi"),
    ("Caucasus Standard Time", "Asia/Yerevan"),
    ("Afghanistan Standard Time", "Asia/Kabul"),
    ("West Asia Standard Time", "Asia/Tashkent"),
    ("Ekaterinburg Standard Time", "Asia/Yekaterinburg"),
    ("Pakistan Standard Time", "Asia/Karachi"),
    ("India Standard Time", "Asia/Kolkata"),
    ("Sri Lanka Standard Time", "Asia/Colombo"),
    ("Nepal Standard Time", "Asia/Kathmandu"),
    ("Central Asia Standard Time", "Asia/Bishkek"),
    ("Bangladesh Standard Time", "Asia/Dhaka"),
    ("Myanmar Standard Time", "Asia/Yangon"),
    ("SE Asia Standard Time", "Asia/Bangkok"),
    ("N. Central Asia Standard Time", "Asia/Novosibirsk"),
    ("North Asia Standard Time", "Asia/Krasnoyarsk"),
    ("China Standard Time", "Asia/Shanghai"),
    ("North Asia East Standard Time", "Asia/Irkutsk"),
    ("Singapore Standard Time", "Asia/Singapore"),
    ("W. Australia Standard Time", "Australia/Perth"),
    ("Taipei Standard Time", "Asia/Taipei"),
    ("Ulaanbaatar Standard Time", "Asia/Ulaanbaatar"),
    ("Tokyo Standard Time", "Asia/Tokyo"),
    ("Korea Standard Time", "Asia/Seoul"),
    ("Yakutsk Standard Time", "Asia/Yakutsk"),
    ("Cen. Australia Standard Time", "Australia/Adelaide"),
    ("AUS Central Standard Time", "Australia/Darwin"),
    ("E. Australia Standard Time", "Australia/Brisbane"),
    ("AUS Eastern Standard Time", "Australia/Sydney"),
    ("West Pacific Standard Time", "Pacific/Port_Moresby"),
    ("Tasmania Standard Time", "Australia/Hobart"),
    ("Vladivostok Standard Time", "Asia/Vladivostok"),
    ("Magadan Standard Time", "Asia/Magadan"),
    ("New Zealand Standard Time", "Pacific/Auckland"),
    ("Fiji Standard Time", "Pacific/Fiji"),
    ("Tonga Standard Time", "Pacific/Tongatapu"),
];

/// The zone named `name`, when the tz database knows it: also Windows names
/// and prefixed ones (`/Europe/Vienna`, `/mozilla.org/20050126_1/Europe/Vienna`).
pub fn zone(name: &str) -> Option<TimeZone> {
    if let Ok(tz) = TimeZone::get(name) {
        return Some(tz);
    }
    if let Some(rest) = name.strip_prefix('/') {
        return std::iter::once(rest)
            .chain(rest.match_indices('/').map(|(at, _)| &rest[at + 1..]))
            .find_map(|tail| TimeZone::get(tail).ok());
    }
    let (_, iana) = WINDOWS
        .iter()
        .find(|(windows, _)| windows.eq_ignore_ascii_case(name.trim()))?;
    TimeZone::get(iana).ok()
}

/// A DATE (`20261102`) or DATE-TIME (`20261102T090000[Z]`) value as an
/// instant. Local values are in `tzid`, else (floating, dates) in UTC.
pub fn instant(value: &str, tzid: Option<&str>) -> Option<Timestamp> {
    let value = value.trim();
    if let Some(utc) = value.strip_suffix('Z') {
        return DateTime::strptime(LOCAL, utc)
            .ok()?
            .to_zoned_datetime(TimeZone::UTC)
            .ok()
            .map(|z| z.timestamp());
    }
    let civil = match value.len() {
        8 => Date::strptime("%Y%m%d", value).ok()?.at(0, 0, 0, 0),
        _ => DateTime::strptime(LOCAL, value).ok()?,
    };
    let tz = match tzid {
        Some(name) => zone(name)?,
        None => TimeZone::UTC,
    };
    civil.to_zoned_datetime(tz).ok().map(|z| z.timestamp())
}

/// `20261102T090000Z`.
pub fn utc_value(at: Timestamp) -> String {
    at.strftime("%Y%m%dT%H%M%SZ").to_string()
}

/// `20261102T090000`: `at` local in `tzid`, else (floating) in UTC.
pub fn local_value(at: Timestamp, tzid: Option<&str>) -> Option<String> {
    let tz = match tzid {
        Some(name) => zone(name)?,
        None => TimeZone::UTC,
    };
    Some(at.to_zoned_datetime(tz).strftime(LOCAL).to_string())
}

/// A local DATE-TIME (`20261102T090000`) in `tz` as an instant.
pub fn instant_in(value: &str, tz: &TimeZone) -> Option<Timestamp> {
    let civil = DateTime::strptime(LOCAL, value.trim()).ok()?;
    civil
        .to_zoned_datetime(tz.clone())
        .ok()
        .map(|z| z.timestamp())
}

/// `at` as a local DATE-TIME (`20261102T090000`) in `tz`.
pub fn local_in(at: Timestamp, tz: &TimeZone) -> String {
    at.to_zoned_datetime(tz.clone()).strftime(LOCAL).to_string()
}

/// A local value `20261102T090000` moved by `seconds`.
pub fn shift_local(value: &str, seconds: i64) -> Option<String> {
    let civil = DateTime::strptime(LOCAL, value.trim()).ok()?;
    Some(
        civil
            .checked_add(SignedDuration::from_secs(seconds))
            .ok()?
            .strftime(LOCAL)
            .to_string(),
    )
}

/// A DATE value `20261102` moved by `days`.
pub fn shift_date(value: &str, days: i64) -> Option<String> {
    let date = Date::strptime("%Y%m%d", value.trim()).ok()?;
    Some(
        date.checked_add(days.days())
            .ok()?
            .strftime("%Y%m%d")
            .to_string(),
    )
}

fn offset_value(offset: Offset) -> String {
    let s = offset.seconds();
    let (sign, s) = if s < 0 { ('-', -s) } else { ('+', s) };
    match s % 60 {
        0 => format!("{sign}{:02}{:02}", s / 3600, s / 60 % 60),
        sec => format!("{sign}{:02}{:02}{sec:02}", s / 3600, s / 60 % 60),
    }
}

/// The weekday (`MO`..`SU`) of a DATE or DATE-TIME value.
pub fn weekday(value: &str) -> Option<&'static str> {
    let date = Date::strptime("%Y%m%d", value.get(..8)?).ok()?;
    Some(weekday_code(date.weekday()))
}

fn weekday_code(day: Weekday) -> &'static str {
    ["MO", "TU", "WE", "TH", "FR", "SA", "SU"][usize::from(day.to_monday_zero_offset() as u8)]
}

/// One observance start: (DAYLIGHT?, from, to, name, local start).
type Change = (bool, Offset, Offset, String, DateTime);

/// The yearly rule of a change: (month, nth weekday from the start, or -1
/// in the month's last week, weekday, wall time).
fn rule(start: DateTime) -> (i8, i8, Weekday, jiff::civil::Time) {
    let day = start.day();
    let nth = if day > start.date().days_in_month() - 7 {
        -1
    } else {
        (day - 1) / 7 + 1
    };
    (start.month(), nth, start.weekday(), start.time())
}

/// The VTIMEZONE block for `name`, with the rules in force around `at`:
/// a yearly STANDARD/DAYLIGHT pair when the next year repeats them, else
/// one observance per change for the following years.
/// shortcut: a rule the tz database ends later (a country dropping DST) is
/// written as lasting; the event's own DTSTART keeps the right instant.
pub fn vtimezone(name: &str, at: Timestamp) -> Option<String> {
    let tz = zone(name)?;
    let from = at.checked_sub(SignedDuration::from_hours(24 * 366)).ok()?;
    let until = at
        .checked_add(SignedDuration::from_hours(24 * 366 * 20))
        .ok()?;
    let changes: Vec<Change> = tz
        .following(from)
        .take_while(|t| t.timestamp() < until)
        .take(60)
        .map(|t| {
            let before = tz.to_offset(t.timestamp() - SignedDuration::from_secs(1));
            let local = before.to_datetime(t.timestamp());
            (
                t.dst().is_dst(),
                before,
                t.offset(),
                t.abbreviation().to_owned(),
                local,
            )
        })
        .collect();
    let block = |c: &Change, rrule: Option<String>| {
        let (dst, from, to, abbr, start) = c;
        let kind = if *dst { "DAYLIGHT" } else { "STANDARD" };
        let rrule = rrule.map(|r| format!("RRULE:{r}\r\n")).unwrap_or_default();
        format!(
            "BEGIN:{kind}\r\nTZOFFSETFROM:{}\r\nTZOFFSETTO:{}\r\nTZNAME:{abbr}\r\nDTSTART:{}\r\n{rrule}END:{kind}\r\n",
            offset_value(*from),
            offset_value(*to),
            start.strftime(LOCAL)
        )
    };
    let body = if changes.is_empty() {
        let offset = tz.to_offset(at);
        let abbr = tz.to_offset_info(at).abbreviation().to_owned();
        let start = DateTime::constant(1970, 1, 1, 0, 0, 0, 0);
        block(&(false, offset, offset, abbr, start), None)
    } else if changes.len() >= 4
        && (0..changes.len() - 2).all(|i| {
            let (a, b) = (&changes[i], &changes[i + 2]);
            a.0 == b.0
                && a.1 == b.1
                && a.2 == b.2
                && rule(a.4) == rule(b.4)
                && b.4.year() == a.4.year() + 1
        })
    {
        changes[..2]
            .iter()
            .map(|c| {
                let (month, nth, day, _) = rule(c.4);
                block(
                    c,
                    Some(format!(
                        "FREQ=YEARLY;BYMONTH={month};BYDAY={nth}{}",
                        weekday_code(day)
                    )),
                )
            })
            .collect()
    } else {
        changes.iter().map(|c| block(c, None)).collect()
    };
    Some(format!(
        "BEGIN:VTIMEZONE\r\nTZID:{name}\r\n{body}END:VTIMEZONE\r\n"
    ))
}

/// The zone a calendar's TZID names: a tz database (or Windows) name, else
/// the calendar's own VTIMEZONE with that TZID, read as a yearly rule.
/// shortcut: a VTIMEZONE whose newest STANDARD/DAYLIGHT rules are not
/// BYMONTH + nth/last BYDAY gives None (times then read as UTC).
pub fn file_zone(text: &str, tzid: &str) -> Option<TimeZone> {
    if let Some(tz) = zone(tzid) {
        return Some(tz);
    }
    // (DAYLIGHT?, DTSTART, TZOFFSETTO, RRULE) of each observance.
    let mut observances: Vec<(bool, String, String, String)> = Vec::new();
    let (mut inside, mut current) = (false, None);
    for line in crate::itip::unfold(text) {
        let (head, value) = line.split_once(':').unwrap_or((line.as_str(), ""));
        let name = head.split(';').next().unwrap_or("").to_ascii_uppercase();
        match (name.as_str(), value.to_ascii_uppercase().as_str()) {
            ("BEGIN", "VTIMEZONE") => inside = false,
            ("TZID", _) if current.is_none() => {
                let trimmed = value.trim();
                inside = trimmed == tzid || crate::pim::unescape(trimmed) == tzid;
            }
            ("END", "VTIMEZONE") if inside => break,
            ("BEGIN", kind @ ("STANDARD" | "DAYLIGHT")) if inside => {
                current = Some((
                    kind == "DAYLIGHT",
                    String::new(),
                    String::new(),
                    String::new(),
                ));
            }
            ("END", "STANDARD" | "DAYLIGHT") => observances.extend(current.take()),
            ("DTSTART", _) => current
                .iter_mut()
                .for_each(|c| c.1 = value.trim().to_owned()),
            ("TZOFFSETTO", _) => current
                .iter_mut()
                .for_each(|c| c.2 = value.trim().to_owned()),
            ("RRULE", _) => current
                .iter_mut()
                .for_each(|c| c.3 = value.to_ascii_uppercase()),
            _ => {}
        }
    }
    let newest = |daylight: bool| {
        observances
            .iter()
            .filter(|o| o.0 == daylight)
            .max_by(|a, b| a.1.cmp(&b.1))
    };
    let offset = |value: &str| {
        let (sign, digits) = match value.split_at_checked(1)? {
            ("-", rest) => (-1, rest),
            ("+", rest) => (1, rest),
            _ => return None,
        };
        let num = |r: std::ops::Range<usize>| digits.get(r)?.parse::<i32>().ok();
        let seconds = num(0..2)? * 3600 + num(2..4)? * 60 + num(4..6).unwrap_or(0);
        Some(sign * seconds)
    };
    let standard = newest(false)?;
    let std_offset = offset(&standard.2)?;
    let Some(daylight) = newest(true).filter(|d| !standard.3.is_empty() && !d.3.is_empty()) else {
        return Offset::from_seconds(std_offset).ok().map(TimeZone::fixed);
    };
    // POSIX `Mm.w.d/time`: the change's month, week (5 = last), weekday, wall time.
    let posix_rule = |(_, start, _, rule): &(bool, String, String, String)| {
        let part = |key: &str| {
            rule.split(';').find_map(|p| {
                p.split_once('=')
                    .filter(|(k, _)| *k == key)
                    .map(|(_, v)| v.to_owned())
            })
        };
        let month: u8 = part("BYMONTH")?.parse().ok()?;
        let by_day = part("BYDAY")?;
        let (nth, day) = by_day.split_at_checked(by_day.len().checked_sub(2)?)?;
        let week = match nth.trim_start_matches('+') {
            "-1" => 5,
            n => n.parse::<u8>().ok().filter(|n| (1..=4).contains(n))?,
        };
        let day = ["SU", "MO", "TU", "WE", "TH", "FR", "SA"]
            .iter()
            .position(|d| *d == day)?;
        // Digits only: the fixed slices below must fall on char boundaries.
        let time = start
            .get(9..15)
            .filter(|t| t.bytes().all(|b| b.is_ascii_digit()))?;
        Some(format!(
            "M{month}.{week}.{day}/{}:{}:{}",
            &time[..2],
            &time[2..4],
            &time[4..]
        ))
    };
    let posix_offset = |seconds: i32| {
        let s = -seconds;
        let sign = if s < 0 { "-" } else { "" };
        let s = s.abs();
        format!("{sign}{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
    };
    let posix = format!(
        "STD{}DST{},{},{}",
        posix_offset(std_offset),
        posix_offset(offset(&daylight.2)?),
        posix_rule(daylight)?,
        posix_rule(standard)?
    );
    TimeZone::posix(&posix).ok()
}

/// Byte ranges of a TIME_ZONE_INFORMATION's names (StandardName, DaylightName).
const NAMES: [std::ops::Range<usize>; 2] = [4..68, 88..152];

/// The ActiveSync TimeZone (TIME_ZONE_INFORMATION, MS-ASDTYPE 2.6.4) of
/// `tz` with the rules in force in the year from `at`: the bias, and the
/// yearly standard/daylight changes when there are two of them.
pub fn eas_timezone(tz: &TimeZone, at: Timestamp) -> [u8; 172] {
    let mut out = [0u8; 172];
    let year = SignedDuration::from_hours(24 * 366);
    let changes: Vec<_> = tz
        .following(at)
        .take_while(|t| at.checked_add(year).is_ok_and(|end| t.timestamp() < end))
        .take(2)
        .collect();
    let minutes = |offset: Offset| offset.seconds() / 60;
    let mut bias = -minutes(tz.to_offset(at));
    if let [a, b] = &changes[..]
        && a.dst().is_dst() != b.dst().is_dst()
    {
        let (daylight, standard) = if a.dst().is_dst() { (a, b) } else { (b, a) };
        bias = -minutes(standard.offset());
        let dst_bias = -(minutes(daylight.offset()) - minutes(standard.offset()));
        out[168..172].copy_from_slice(&dst_bias.to_le_bytes());
        for (change, at) in [(standard, 68), (daylight, 152)] {
            let before = tz.to_offset(change.timestamp() - SignedDuration::from_secs(1));
            let (month, nth, day, time) = rule(before.to_datetime(change.timestamp()));
            let week = if nth < 0 { 5 } else { nth };
            let fields = [
                0,
                i16::from(month),
                i16::from(day.to_sunday_zero_offset()),
                i16::from(week),
                i16::from(time.hour()),
                i16::from(time.minute()),
                i16::from(time.second()),
                0,
            ];
            for (i, field) in fields.iter().enumerate() {
                out[at + 2 * i..at + 2 * i + 2].copy_from_slice(&field.to_le_bytes());
            }
        }
    }
    out[..4].copy_from_slice(&bias.to_le_bytes());
    // The Windows name where there is one (Outlook shows it), else the IANA one.
    let iana = tz.iana_name().unwrap_or("");
    let name = WINDOWS
        .iter()
        .find(|(_, i)| *i == iana)
        .map_or(iana, |(windows, _)| windows);
    let units: Vec<u16> = name.encode_utf16().take(31).collect();
    for range in NAMES {
        for (i, unit) in units.iter().enumerate() {
            out[range.start + 2 * i..range.start + 2 * i + 2].copy_from_slice(&unit.to_le_bytes());
        }
    }
    out
}

/// The IANA zone of a phone's ActiveSync TimeZone around `at`: by its
/// StandardName, else the zone in common use with the same bias and rules,
/// else a whole-hour fixed offset. None for UTC and unknown rules.
pub fn zone_of_eas(blob: &[u8], at: Timestamp) -> Option<String> {
    if blob.len() != 172 {
        return None;
    }
    let units: Vec<u16> = blob[NAMES[0].clone()]
        .chunks(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|u| *u != 0)
        .collect();
    let name = String::from_utf16_lossy(&units);
    // The name counts when the blob agrees on bias and on having DST
    // (tzdb also has fixed-offset names such as `EST`).
    let agrees = |tz: &TimeZone| {
        let own = eas_timezone(tz, at);
        own[..4] == blob[..4] && (own[154] == 0) == (blob[154] == 0)
    };
    if let Some(iana) = zone(name.trim())
        .filter(agrees)
        .and_then(|tz| tz.iana_name().map(str::to_owned))
    {
        return Some(iana).filter(|z| z != "Etc/UTC" && z != "UTC");
    }
    // Bias, dates (their wYear left out) and biases: the rules without names.
    let rules = |b: &[u8]| {
        let mut r = b.to_vec();
        for range in [NAMES[0].clone(), NAMES[1].clone(), 68..70, 152..154] {
            r[range].fill(0);
        }
        r
    };
    let wanted = rules(blob);
    if wanted.iter().all(|b| *b == 0) {
        return None;
    }
    if let Some((_, iana)) = WINDOWS.iter().find(|(_, iana)| {
        TimeZone::get(iana).is_ok_and(|tz| rules(&eas_timezone(&tz, at)) == wanted)
    }) {
        return Some((*iana).to_owned());
    }
    let bias = i32::from_le_bytes(blob[..4].try_into().ok()?);
    let no_dst = blob[154..156] == [0, 0];
    (no_dst && bias % 60 == 0 && bias != 0).then(|| format!("Etc/GMT{:+}", bias / 60))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eas_timezones_both_ways() {
        let winter = instant("20261102T090000Z", None).unwrap();
        let vienna = eas_timezone(&zone("Europe/Vienna").unwrap(), winter);
        assert_eq!(i32::from_le_bytes(vienna[..4].try_into().unwrap()), -60);
        assert_eq!(i32::from_le_bytes(vienna[168..].try_into().unwrap()), -60);
        // Last Sunday of October at 03:00, of March at 02:00.
        assert_eq!(&vienna[70..80], &[10, 0, 0, 0, 5, 0, 3, 0, 0, 0]);
        assert_eq!(&vienna[154..164], &[3, 0, 0, 0, 5, 0, 2, 0, 0, 0]);
        assert_eq!(
            zone_of_eas(&vienna, winter).as_deref(),
            Some("Europe/Vienna")
        );
        // Without the name: found by its rules (the first such zone).
        let mut bare = vienna;
        bare[4..68].fill(0);
        bare[88..152].fill(0);
        assert_eq!(zone_of_eas(&bare, winter).as_deref(), Some("Europe/Berlin"));
        let la = eas_timezone(&zone("America/Los_Angeles").unwrap(), winter);
        assert_eq!(i32::from_le_bytes(la[..4].try_into().unwrap()), 480);
        assert_eq!(
            zone_of_eas(&la, winter).as_deref(),
            Some("America/Los_Angeles")
        );
        // A name the rules contradict (fixed-offset `EST`) is not taken.
        let mut misnamed = la;
        misnamed[4..68].fill(0);
        for (i, unit) in "EST".encode_utf16().enumerate() {
            misnamed[4 + 2 * i..6 + 2 * i].copy_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(
            zone_of_eas(&misnamed, winter).as_deref(),
            Some("America/Los_Angeles")
        );
        let tokyo = eas_timezone(&zone("Asia/Tokyo").unwrap(), winter);
        assert_eq!(i32::from_le_bytes(tokyo[..4].try_into().unwrap()), -540);
        assert!(tokyo[68..88].iter().all(|b| *b == 0));
        assert_eq!(zone_of_eas(&[0; 172], winter), None);
        assert_eq!(zone_of_eas(&[0; 10], winter), None);
        let mut fixed = [0u8; 172];
        fixed[..4].copy_from_slice(&120i32.to_le_bytes());
        assert_eq!(zone_of_eas(&fixed, winter).as_deref(), Some("Etc/GMT+2"));
    }

    #[test]
    fn zones_from_vtimezone_blocks() {
        let at = instant("20261102T090000Z", None).unwrap();
        let block = vtimezone("Europe/Vienna", at)
            .unwrap()
            .replace("TZID:Europe/Vienna", "TZID:Custom Zone");
        let text = format!("BEGIN:VCALENDAR\r\n{block}END:VCALENDAR\r\n");
        let tz = file_zone(&text, "Custom Zone").unwrap();
        let summer = DateTime::constant(2026, 7, 2, 9, 0, 0, 0)
            .to_zoned_datetime(tz.clone())
            .unwrap();
        assert_eq!(utc_value(summer.timestamp()), "20260702T070000Z");
        let winter = DateTime::constant(2026, 11, 2, 9, 0, 0, 0)
            .to_zoned_datetime(tz)
            .unwrap();
        assert_eq!(utc_value(winter.timestamp()), "20261102T080000Z");
        let tokyo = vtimezone("Asia/Tokyo", at)
            .unwrap()
            .replace("TZID:Asia/Tokyo", "TZID:Japan Time");
        let tz = file_zone(&tokyo, "Japan Time").unwrap();
        assert_eq!(tz.to_offset(at).seconds(), 9 * 3600);
        assert!(file_zone(&text, "Other Zone").is_none());
        assert!(file_zone("", "Europe/Vienna").is_some());
        // A change time that is not six digits: no zone, no panic.
        let odd = text.replacen("T030000", "T0\u{e9}000", 1);
        assert_ne!(odd, text);
        assert!(file_zone(&odd, "Custom Zone").is_none());
    }

    #[test]
    fn instants_in_zones() {
        let vienna = instant("20261102T090000", Some("Europe/Vienna")).unwrap();
        assert_eq!(utc_value(vienna), "20261102T080000Z");
        let summer = instant("20260702T090000", Some("Europe/Vienna")).unwrap();
        assert_eq!(utc_value(summer), "20260702T070000Z");
        assert_eq!(
            utc_value(instant("20261102T090000Z", None).unwrap()),
            "20261102T090000Z"
        );
        assert_eq!(
            utc_value(instant("20261102", None).unwrap()),
            "20261102T000000Z"
        );
        assert!(instant("20261102T090000", Some("Mars/Base")).is_none());
        for name in [
            "W. Europe Standard Time",
            "/Europe/Vienna",
            "/mozilla.org/20050126_1/Europe/Vienna",
        ] {
            assert_eq!(
                utc_value(instant("20261102T090000", Some(name)).unwrap()),
                "20261102T080000Z"
            );
        }
        assert!(WINDOWS.iter().all(|(_, iana)| TimeZone::get(iana).is_ok()));
        assert!(zone("Mars Standard Time").is_none() && zone("/Mars/Base").is_none());
        assert_eq!(
            shift_local("20261102T000000", -1).unwrap(),
            "20261101T235959"
        );
        assert_eq!(shift_date("20260301", -1).unwrap(), "20260228");
    }

    #[test]
    fn yearly_rules_and_fixed_zones() {
        let at = instant("20261102T090000Z", None).unwrap();
        let vienna = vtimezone("Europe/Vienna", at).unwrap();
        assert!(
            vienna.starts_with("BEGIN:VTIMEZONE\r\nTZID:Europe/Vienna\r\n"),
            "{vienna}"
        );
        assert!(
            vienna.contains(
                "BEGIN:DAYLIGHT\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0200\r\nTZNAME:CEST\r\n"
            ),
            "{vienna}"
        );
        assert!(
            vienna.contains("RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU\r\n"),
            "{vienna}"
        );
        assert!(
            vienna.contains("RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU\r\n"),
            "{vienna}"
        );
        assert_eq!(vienna.matches("BEGIN:").count(), 3, "{vienna}");
        let la = vtimezone("America/Los_Angeles", at).unwrap();
        assert!(la.contains("BYMONTH=3;BYDAY=2SU"), "{la}");
        assert!(la.contains("BYMONTH=11;BYDAY=1SU"), "{la}");
        let tokyo = vtimezone("Asia/Tokyo", at).unwrap();
        assert!(
            tokyo.contains("TZOFFSETFROM:+0900\r\nTZOFFSETTO:+0900\r\n"),
            "{tokyo}"
        );
        assert!(!tokyo.contains("RRULE"), "{tokyo}");
        assert!(vtimezone("Mars/Base", at).is_none());
        // "Sunday on or after the 2nd" is no nth-weekday rule: dated changes.
        let santiago = vtimezone("America/Santiago", at).unwrap();
        assert!(!santiago.contains("RRULE"), "{santiago}");
        assert_eq!(weekday("20261102T090000"), Some("MO"));
    }

    #[test]
    fn file_zone_matches_escaped_tzid() {
        let cal = "BEGIN:VCALENDAR\r\nBEGIN:VTIMEZONE\r\n\
TZID:Amsterdam\\, Berlin\r\nBEGIN:STANDARD\r\nDTSTART:19701025T030000\r\n\
TZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\nEND:VCALENDAR\r\n";
        let tz = file_zone(cal, "Amsterdam, Berlin").expect("escaped TZID matches");
        assert_eq!(tz.to_offset(Timestamp::UNIX_EPOCH).seconds(), 3600);
    }
}
