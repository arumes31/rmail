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
            .to_zoned(TimeZone::UTC)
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
    civil.to_zoned(tz).ok().map(|z| z.timestamp())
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
    Some(at.to_zoned(tz).strftime(LOCAL).to_string())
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
