//! Resource mailboxes (rooms, cars, projectors) that book themselves.
//!
//! An admin flags a mailbox as a resource (`rmail.mailbox_resources`, kind
//! room or equipment, optional capacity). When an iMIP REQUEST that invites
//! a resource is sent, [`book_submitted`] answers for it: a free slot (every
//! instance of the request checked against every booking over the request's
//! whole span) is filed in the resource's calendar and REPLYs ACCEPTED; a
//! conflict REPLYs DECLINED with a COMMENT naming the conflicting time only.
//! An updated REQUEST moves the booking (or declines and removes it), a
//! CANCEL removes it (one instance: marks it cancelled).
//!
//! Never double-booked: a booking occupies the resource whatever its TRANSP;
//! a request is declined when the check cannot be complete: no time to book
//! (no end, zero length, nothing ahead), an open-ended series (no COUNT or
//! UNTIL), one reaching past [`MAX_SPAN_DAYS`] or over the occurrence cap,
//! recurrence [`crate::freebusy`] cannot expand, or a resource calendar so
//! full its periods were cut. Check and write hold an exclusive flock on
//! `<dav-root>/<resource>/.booking.lock`, also across instances sharing
//! the data directory.
//!
//! Trust: only mail sent by an authenticated mailbox of the resource's
//! domain that organises the event (the ORGANIZER is that mailbox or one of
//! its send-as aliases) books. The identity is the submission grant, never
//! a header: immediate sends book in submission, scheduled sends (webmail
//! "Send later" and the undo-send hold) when the queue releases them, from
//! the job's owner that submission recorded, so a send cancelled before its
//! time books nothing. Mail from outside (or any other inbound mail) to a
//! resource is just delivered to its mailbox and changes nothing: local
//! delivery skips the iTIP processing for resources (`maildir_sink`).
//!
//! shortcut: mail held by an outbound quarantine rule books when submitted,
//! not when released. A REQUEST that carries only single instances
//! (RECURRENCE-ID, no series) is left as mail; the organiser's client sends
//! the whole series again.

use std::path::Path;

use crate::freebusy::{Mode, Scan};

const UNSUPPORTED: &str = "Recurrence rule not supported by automatic booking; please book single occurrences or contact the resource manager";
const OPEN_ENDED: &str = "Open-ended series not supported by automatic booking; please give the series an end or contact the resource manager";
const TOO_LONG: &str = "Series too long for automatic booking; please book a shorter series or contact the resource manager";
const NO_TIME: &str = "Nothing to book: the event has no end or lies in the past";
const TOO_FULL: &str =
    "Too many bookings in this period to check; please contact the resource manager";

/// How far past its start a requested series may reach.
pub const MAX_SPAN_DAYS: i64 = 5 * 366;

/// One answer of a resource: `reply` is the iMIP REPLY mail from
/// `resource` to `organizer`.
#[derive(Debug)]
pub struct Booking {
    pub resource: String,
    pub organizer: String,
    pub reply: Vec<u8>,
}

fn domain(address: &str) -> &str {
    address.rsplit_once('@').map_or("", |(_, d)| d)
}

/// The resource's booking lock (exclusive flock, released on drop), shared
/// by every process using `dav_root`.
fn lock(dav_root: &Path, resource: &str) -> std::io::Result<std::fs::File> {
    let home = dav_root.join(resource);
    std::fs::create_dir_all(&home)?;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(home.join(".booking.lock"))?;
    file.lock()?;
    Ok(file)
}

/// Bookings for `message`, sent by the authenticated mailbox `account`
/// (`owns` tells its send-as addresses) to `recipients`; `is_resource`
/// tells resource mailboxes.
pub fn book_submitted(
    dav_root: &Path,
    account: &str,
    owns: impl Fn(&str) -> bool,
    recipients: &[String],
    is_resource: impl Fn(&str) -> bool,
    message: &[u8],
    now: u64,
) -> Vec<Booking> {
    use crate::itip::Method;
    let Some((method, ics)) = [Method::Request, Method::Cancel]
        .into_iter()
        .find_map(|m| Some((m, crate::itip::calendar_part(message, m)?)))
    else {
        return Vec::new();
    };
    let lines = crate::itip::unfold(&ics);
    let Some(organizer) = crate::itip::organizer_address(&lines) else {
        return Vec::new();
    };
    if !(organizer.eq_ignore_ascii_case(account) || owns(&organizer)) {
        return Vec::new();
    }
    let attendees = crate::itip::attendees(&lines);
    let mut out = Vec::new();
    for recipient in recipients {
        let resource = recipient.trim().to_ascii_lowercase();
        if !attendees.contains(&resource)
            || resource == organizer
            || !domain(&resource).eq_ignore_ascii_case(domain(account))
            || !crate::dav_server::valid_segment(&resource)
            || !is_resource(&resource)
        {
            continue;
        }
        let Ok(_lock) = lock(dav_root, &resource) else {
            eprintln!("rmail: resource {resource}: booking lock unavailable");
            continue;
        };
        let answer = match method {
            Method::Request => request(dav_root, &resource, &ics, now),
            _ => {
                cancel(dav_root, &resource, &ics);
                None
            }
        };
        if let Some((partstat, comment)) = answer
            && let Some((mut reply, to)) = crate::itip::reply_for(&ics, &resource, partstat, now)
        {
            if let Some(comment) = comment {
                let line = format!("COMMENT:{}\r\nEND:VEVENT", crate::pim::escape(&comment));
                reply = reply.replacen("END:VEVENT", &line, 1);
            }
            let mail = crate::itip::compose(
                &resource,
                std::slice::from_ref(&to),
                Method::Reply,
                &reply,
                now,
            );
            out.push(Booking {
                resource,
                organizer: to,
                reply: mail,
            });
        }
    }
    out
}

/// Why `wanted` (the request's periods) cannot be booked unchecked.
fn incomplete(wanted: &Scan) -> Option<&'static str> {
    if wanted.unsupported {
        Some(UNSUPPORTED)
    } else if wanted.open_ended {
        Some(OPEN_ENDED)
    } else if wanted.capped {
        Some(TOO_LONG)
    } else if wanted.busy.is_empty() {
        Some(NO_TIME)
    } else {
        None
    }
}

/// The booking answer for a REQUEST: ACCEPTED (filed), or DECLINED with
/// the reason; none when the resource does not answer (an instance-only
/// REQUEST, another organiser's UID, an older update, unreadable calendars).
/// Callers hold the resource's [`lock`].
fn request(
    dav_root: &Path,
    resource: &str,
    ics: &str,
    now: u64,
) -> Option<(&'static str, Option<String>)> {
    if crate::pim::vevents(ics)
        .iter()
        .all(|e| e.get("RECURRENCE-ID").is_some())
    {
        return None;
    }
    let uid = crate::itip::event_value(&crate::itip::unfold(ics), "UID")?;
    let path = crate::itip::invite_path(dav_root, resource, ics, &[resource.to_owned()]).ok()?;
    let col_dir = path.parent()?;
    std::fs::create_dir_all(col_dir).ok()?;
    let _col_lock = crate::dav_server::lock_collection(col_dir).ok()?;
    let decline = |reason: String| {
        // A booking moved onto a time it cannot have is given up.
        crate::itip::file_invite_unlocked(&path, ics, resource, "DECLINED").ok()?;
        Some(("DECLINED", Some(reason)))
    };
    let from = jiff::Timestamp::from_second(i64::try_from(now).ok()?).ok()?;
    let span = jiff::SignedDuration::from_hours(24 * MAX_SPAN_DAYS);
    let anchor = crate::freebusy::first_start(ics).map_or(from, |start| start.max(from));
    let to = anchor.checked_add(span).ok()?;
    let mut wanted = crate::freebusy::scan([ics], from, to, None, Mode::Booking);
    // Instances after the span: the series reaches too far (also catch
    // INTERVAL>=2 yearly rules and far-future overrides via UNTIL/DTSTART).
    let beyond = to
        .checked_add(jiff::SignedDuration::from_hours(24 * 366))
        .ok()?;
    let reaches_beyond = !crate::freebusy::scan([ics], to, beyond, None, Mode::Booking)
        .busy
        .is_empty()
        || crate::pim::vevents(ics).iter().any(|event| {
            let start_after = event
                .get("DTSTART")
                .and_then(|(_, params, value)| {
                    crate::freebusy::zoned_instant_for(ics, params, value)
                })
                .is_some_and(|t| t >= to);
            let until_after = event
                .get("RRULE")
                .and_then(|(_, _, rule)| {
                    rule.split(';').find_map(|p| {
                        let (k, v) = p.split_once('=')?;
                        k.trim().eq_ignore_ascii_case("UNTIL").then_some(v.trim())
                    })
                })
                .and_then(|until| crate::freebusy::zoned_instant_for(ics, "", until))
                .is_some_and(|t| t >= to);
            let count_after = event
                .get("RRULE")
                .filter(|(_, _, rule)| {
                    rule.split(';').any(|p| {
                        p.split_once('=')
                            .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("COUNT"))
                    })
                })
                .is_some_and(|(_, _, rule)| {
                    let Some((_, params, start_val)) = event.get("DTSTART") else {
                        return false;
                    };
                    let Some((start, utc)) = crate::pim::parse_ics(start_val) else {
                        return false;
                    };
                    match crate::pim::expand(rule, start, utc, &[], None, None) {
                        Some(starts) => {
                            starts.len() >= crate::pim::MAX_OCCURRENCES
                                || starts.last().is_some_and(|&at| {
                                    crate::freebusy::zoned_instant_for(
                                        ics,
                                        params,
                                        &crate::pim::format_ics(at, utc),
                                    )
                                    .is_some_and(|t| t >= to)
                                })
                        }
                        None => false,
                    }
                });
            start_after || until_after || count_after
        });
    wanted.capped |= reaches_beyond;
    if let Some(reason) = incomplete(&wanted) {
        return decline(reason.to_owned());
    }
    // Existing bookings over the requested span (a day around it, so the
    // comment shows the whole booking in the way).
    let day = jiff::SignedDuration::from_hours(24);
    let first = wanted
        .busy
        .iter()
        .map(|b| b.start)
        .min()?
        .checked_sub(day)
        .ok()?;
    let last = wanted
        .busy
        .iter()
        .map(|b| b.end)
        .max()?
        .checked_add(day)
        .ok()?;
    let taken = match crate::freebusy::owner_scan(
        dav_root,
        resource,
        first,
        last,
        Some(&uid),
        Mode::Booking,
    ) {
        Some(taken) => taken,
        None => {
            if path.exists() {
                return None;
            }
            return decline(TOO_FULL.to_owned());
        }
    };
    if taken.capped {
        // Keep an existing valid booking on edits when the calendar is too full to recheck.
        if path.exists() {
            return None;
        }
        return decline(TOO_FULL.to_owned());
    }
    let conflict = wanted.busy.iter().find_map(|w| {
        taken
            .busy
            .iter()
            .find(|t| t.start < w.end && w.start < t.end)
            .copied()
    });
    match conflict {
        None => {
            crate::itip::file_invite_unlocked(&path, ics, resource, "ACCEPTED").ok()?;
            Some(("ACCEPTED", None))
        }
        Some(taken) => {
            let at = |t: jiff::Timestamp| t.strftime("%Y-%m-%d %H:%M UTC").to_string();
            decline(format!(
                "Already booked from {} to {}",
                at(taken.start),
                at(taken.end)
            ))
        }
    }
}

/// Callers hold the resource's [`lock`].
fn cancel(dav_root: &Path, resource: &str, ics: &str) {
    // Only the organiser's own booking (invite_path checks the ORGANIZER).
    if let Ok(path) = crate::itip::invite_path(dav_root, resource, ics, &[resource.to_owned()])
        && path.exists()
    {
        let _col_lock = path
            .parent()
            .and_then(|dir| crate::dav_server::lock_collection(dir).ok());
        if let Err(error) = crate::itip::cancel_at_unlocked(&path, ics) {
            eprintln!("rmail: resource {resource}: cancel not applied: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_793_000_000; // 2026-10-26

    #[test]
    fn count_bounded_multi_year_series_reaching_past_horizon_is_declined() {
        let root = tempfile::tempdir().unwrap();
        let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\n\
UID:yearly-count\r\nSEQUENCE:1\r\nDTSTAMP:20261026T000000Z\r\n\
DTSTART:20261102T090000Z\r\nDTEND:20261102T100000Z\r\n\
RRULE:FREQ=YEARLY;INTERVAL=4;COUNT=3\r\n\
ORGANIZER:mailto:alice@example.test\r\n\
ATTENDEE;CUTYPE=ROOM:mailto:room@example.test\r\n\
END:VEVENT\r\nEND:VCALENDAR\r\n";
        let mail = crate::itip::compose(
            "alice@example.test",
            &["room@example.test".to_owned()],
            crate::itip::Method::Request,
            ics,
            NOW,
        );
        let replies = book_submitted(
            root.path(),
            "alice@example.test",
            |_| false,
            &["room@example.test".to_owned()],
            |r| r == "room@example.test",
            &mail,
            NOW,
        );
        assert_eq!(replies.len(), 1);
        let text = String::from_utf8_lossy(&replies[0].reply);
        assert!(text.contains("Subject: Declined:"), "{text}");
        let cal = crate::itip::calendar_part(&replies[0].reply, crate::itip::Method::Reply)
            .expect("reply calendar part");
        assert!(cal.contains("PARTSTAT=DECLINED"), "{cal}");
    }

    fn request_mail(uid: &str, organizer: &str, start: &str, end: &str, seq: u32) -> Vec<u8> {
        invite(uid, organizer, start, end, seq, "REQUEST", "")
    }

    fn invite(
        uid: &str,
        organizer: &str,
        start: &str,
        end: &str,
        seq: u32,
        method: &str,
        extra: &str,
    ) -> Vec<u8> {
        let ics = format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:{method}\r\nBEGIN:VEVENT\r\nUID:{uid}\r\n\
SEQUENCE:{seq}\r\nDTSTAMP:20261020T000000Z\r\nSUMMARY:Board meeting\r\nDTSTART:{start}\r\nDTEND:{end}\r\n{extra}\
ORGANIZER:mailto:{organizer}\r\nATTENDEE;CUTYPE=ROOM;RSVP=TRUE:mailto:room@x.test\r\n\
ATTENDEE:mailto:bob@x.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        );
        let method = match method {
            "CANCEL" => crate::itip::Method::Cancel,
            _ => crate::itip::Method::Request,
        };
        crate::itip::compose(
            organizer,
            &["room@x.test".to_owned(), "bob@x.test".to_owned()],
            method,
            &ics,
            NOW,
        )
    }

    fn book(root: &Path, account: &str, message: &[u8]) -> Vec<Booking> {
        book_submitted(
            root,
            account,
            |a| a == "team@x.test" && account == "ann@x.test",
            &["room@x.test".to_owned(), "bob@x.test".to_owned()],
            |a| a == "room@x.test",
            message,
            NOW,
        )
    }

    fn reply_text(booking: &Booking) -> String {
        crate::itip::calendar_part(&booking.reply, crate::itip::Method::Reply).unwrap()
    }

    fn stored(root: &Path) -> Vec<String> {
        let dir = root.join("room@x.test/calendars/default");
        crate::pim::files(&dir, ".ics")
            .unwrap_or_default()
            .into_iter()
            .map(|(_, text)| text)
            .collect()
    }

    #[test]
    fn free_slots_are_accepted_and_conflicts_declined() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let first = request_mail(
            "m1",
            "ann@x.test",
            "20261102T090000Z",
            "20261102T100000Z",
            0,
        );
        let booked = book(root, "ann@x.test", &first);
        assert_eq!(booked.len(), 1, "only the resource answers");
        assert_eq!(booked[0].resource, "room@x.test");
        assert_eq!(booked[0].organizer, "ann@x.test");
        let reply = reply_text(&booked[0]);
        assert!(reply.contains("ATTENDEE;PARTSTAT=ACCEPTED:mailto:room@x.test"));
        let copies = stored(root);
        assert_eq!(copies.len(), 1);
        assert!(copies[0].contains("PARTSTAT=ACCEPTED"));

        // Another organiser of the domain, overlapping: declined, with the
        // time of the booking but never its title.
        let second = request_mail(
            "m2",
            "bob@x.test",
            "20261102T093000Z",
            "20261102T110000Z",
            0,
        );
        let declined = book(root, "bob@x.test", &second);
        let reply = reply_text(&declined[0]);
        assert!(reply.contains("PARTSTAT=DECLINED"), "{reply}");
        assert!(
            reply.contains(
                "COMMENT:Already booked from 2026-11-02 09:00 UTC to 2026-11-02 10:00 UTC"
            )
        );
        assert_eq!(stored(root).len(), 1);
        assert!(!reply.to_ascii_lowercase().contains("ann@"), "{reply}");

        // The same meeting sent again (a resend) stays accepted.
        assert!(reply_text(&book(root, "ann@x.test", &first)[0]).contains("PARTSTAT=ACCEPTED"));
    }

    #[test]
    fn updates_move_and_cancels_remove_the_booking() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        book(
            root,
            "ann@x.test",
            &request_mail(
                "m1",
                "ann@x.test",
                "20261102T090000Z",
                "20261102T100000Z",
                0,
            ),
        );
        book(
            root,
            "bob@x.test",
            &request_mail(
                "m2",
                "bob@x.test",
                "20261102T120000Z",
                "20261102T130000Z",
                0,
            ),
        );
        // Moved to a free slot: accepted, the copy follows.
        let moved = request_mail(
            "m1",
            "ann@x.test",
            "20261102T140000Z",
            "20261102T150000Z",
            1,
        );
        assert!(reply_text(&book(root, "ann@x.test", &moved)[0]).contains("PARTSTAT=ACCEPTED"));
        assert!(
            stored(root)
                .iter()
                .any(|c| c.contains("DTSTART:20261102T140000Z"))
        );
        // Moved onto bob's booking: declined and the old booking is gone.
        let clash = request_mail(
            "m1",
            "ann@x.test",
            "20261102T123000Z",
            "20261102T133000Z",
            2,
        );
        assert!(reply_text(&book(root, "ann@x.test", &clash)[0]).contains("PARTSTAT=DECLINED"));
        assert_eq!(stored(root).len(), 1);
        // A CANCEL by someone else's account changes nothing; bob's removes it.
        let cancel = invite(
            "m2",
            "bob@x.test",
            "20261102T120000Z",
            "20261102T130000Z",
            1,
            "CANCEL",
            "",
        );
        assert!(book(root, "ann@x.test", &cancel).is_empty());
        assert_eq!(stored(root).len(), 1);
        assert!(
            book(root, "bob@x.test", &cancel).is_empty(),
            "no reply to a cancel"
        );
        assert!(stored(root).is_empty());
    }

    #[test]
    fn only_the_authenticated_organiser_of_the_domain_books() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mail = request_mail(
            "m1",
            "ann@x.test",
            "20261102T090000Z",
            "20261102T100000Z",
            0,
        );
        // bob submits a REQUEST naming ann as organiser: no booking.
        assert!(book(root, "bob@x.test", &mail).is_empty());
        // Another domain's mailbox organising: no booking.
        let outside = request_mail(
            "m3",
            "eve@y.test",
            "20261102T090000Z",
            "20261102T100000Z",
            0,
        );
        assert!(book(root, "eve@y.test", &outside).is_empty());
        assert!(stored(root).is_empty());
        // A send-as alias of the account books for it.
        let alias = request_mail(
            "m4",
            "team@x.test",
            "20261102T090000Z",
            "20261102T100000Z",
            0,
        );
        let booked = book(root, "ann@x.test", &alias);
        assert_eq!(booked[0].organizer, "team@x.test");
        // A forged REQUEST cannot take over the UID of another organiser's booking.
        let hijack = request_mail(
            "m4",
            "bob@x.test",
            "20261103T090000Z",
            "20261103T100000Z",
            5,
        );
        assert!(book(root, "bob@x.test", &hijack).is_empty());
        assert!(stored(root)[0].contains("ORGANIZER:mailto:team@x.test"));
    }

    #[test]
    fn unsupported_recurrence_is_never_booked_over() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let monthly = invite(
            "u1",
            "ann@x.test",
            "20261102T090000Z",
            "20261102T100000Z",
            0,
            "REQUEST",
            "RRULE:FREQ=MONTHLY;BYDAY=1MO
",
        );
        let reply = reply_text(&book(root, "ann@x.test", &monthly)[0]);
        assert!(reply.contains("PARTSTAT=DECLINED"), "{reply}");
        assert!(
            reply.contains("COMMENT:Recurrence rule not supported by automatic booking"),
            "{reply}"
        );
        assert!(stored(root).is_empty());
        // A booking already there with RDATE blocks everything after its start.
        let cal = root.join("room@x.test/calendars/default");
        std::fs::create_dir_all(&cal).unwrap();
        std::fs::write(
            cal.join("old.ics"),
            "BEGIN:VCALENDAR
BEGIN:VEVENT
UID:old
DTSTART:20261102T090000Z
DTEND:20261102T100000Z
RDATE:20261215T090000Z
ORGANIZER:mailto:bob@x.test
END:VEVENT
END:VCALENDAR
",
        )
        .unwrap();
        let later = request_mail(
            "u2",
            "ann@x.test",
            "20261210T090000Z",
            "20261210T100000Z",
            0,
        );
        assert!(reply_text(&book(root, "ann@x.test", &later)[0]).contains("PARTSTAT=DECLINED"));
        let before = request_mail(
            "u3",
            "ann@x.test",
            "20261101T090000Z",
            "20261101T100000Z",
            0,
        );
        assert!(reply_text(&book(root, "ann@x.test", &before)[0]).contains("PARTSTAT=ACCEPTED"));
    }

    fn reply_of(root: &Path, account: &str, message: &[u8]) -> String {
        reply_text(&book(root, account, message)[0])
    }

    #[test]
    fn every_booking_occupies_the_resource() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        // TRANSPARENT ("show as free") still books and blocks.
        let free = invite(
            "t1",
            "ann@x.test",
            "20261102T090000Z",
            "20261102T100000Z",
            0,
            "REQUEST",
            "TRANSP:TRANSPARENT\r\n",
        );
        assert!(reply_of(root, "ann@x.test", &free).contains("PARTSTAT=ACCEPTED"));
        let over = request_mail(
            "t2",
            "bob@x.test",
            "20261102T093000Z",
            "20261102T094500Z",
            0,
        );
        assert!(reply_of(root, "bob@x.test", &over).contains("PARTSTAT=DECLINED"));
        // An all-day date without DTEND takes the day.
        let day = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:d1\r\n\
DTSTAMP:20261020T000000Z\r\nDTSTART;VALUE=DATE:20261110\r\nTRANSP:TRANSPARENT\r\n\
ORGANIZER:mailto:ann@x.test\r\nATTENDEE:mailto:room@x.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let to = ["room@x.test".to_owned()];
        let day = crate::itip::compose("ann@x.test", &to, crate::itip::Method::Request, day, NOW);
        assert!(reply_of(root, "ann@x.test", &day).contains("PARTSTAT=ACCEPTED"));
        let noon = request_mail(
            "t3",
            "bob@x.test",
            "20261110T120000Z",
            "20261110T130000Z",
            0,
        );
        assert!(reply_of(root, "bob@x.test", &noon).contains("PARTSTAT=DECLINED"));
        // No end (a moment), or wholly in the past: nothing to book, declined.
        for (uid, start, end) in [
            ("t4", "20261103T090000Z", "20261103T090000Z"),
            ("t5", "20201103T090000Z", "20201103T100000Z"),
        ] {
            let reply = reply_of(
                root,
                "ann@x.test",
                &request_mail(uid, "ann@x.test", start, end, 0),
            );
            assert!(
                reply.contains("PARTSTAT=DECLINED") && reply.contains("COMMENT:Nothing to book"),
                "{reply}"
            );
        }
    }

    #[test]
    fn long_and_open_series_are_declined() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let cases = [
            ("o1", "RRULE:FREQ=WEEKLY\r\n", "COMMENT:Open-ended series"),
            (
                "o2",
                "RRULE:FREQ=YEARLY;UNTIL=20400101T000000Z\r\n",
                "COMMENT:Series too long",
            ),
            (
                "o3",
                "RRULE:FREQ=DAILY;COUNT=900\r\n",
                "COMMENT:Series too long",
            ),
        ];
        for (uid, rule, comment) in cases {
            let mail = invite(
                uid,
                "ann@x.test",
                "20261102T090000Z",
                "20261102T100000Z",
                0,
                "REQUEST",
                rule,
            );
            let reply = reply_of(root, "ann@x.test", &mail);
            assert!(reply.contains(comment));
        }
        assert!(stored(root).is_empty());
        // A bounded series is checked over all its instances: the last one clashes.
        let late = request_mail(
            "b1",
            "bob@x.test",
            "20290101T090000Z",
            "20290101T100000Z",
            0,
        );
        assert!(reply_of(root, "bob@x.test", &late).contains("PARTSTAT=ACCEPTED"));
        let series = invite(
            "s2",
            "ann@x.test",
            "20261102T090000Z",
            "20261102T100000Z",
            0,
            "REQUEST",
            "RRULE:FREQ=MONTHLY;UNTIL=20290201T000000Z\r\n",
        );
        // 2029-01-02 is a monthly instance; the booking is on 2029-01-01: no clash.
        assert!(reply_of(root, "ann@x.test", &series).contains("PARTSTAT=ACCEPTED"));
        // Daily until 2029-01-01: only its last instance meets bob's booking.
        let daily = invite(
            "s4",
            "ann@x.test",
            "20281203T090000Z",
            "20281203T100000Z",
            0,
            "REQUEST",
            "RRULE:FREQ=DAILY;UNTIL=20290102T000000Z\r\n",
        );
        assert!(
            reply_of(root, "ann@x.test", &daily)
                .contains("COMMENT:Already booked from 2029-01-01 09:00 UTC")
        );
    }

    #[test]
    fn existing_bookings_are_read_over_the_request_only() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let cal = root.join("room@x.test/calendars/default");
        std::fs::create_dir_all(&cal).unwrap();
        // Booked every morning for years (written by an admin's client).
        std::fs::write(
            cal.join("daily.ics"),
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:daily\r\nDTSTART:20261101T080000Z\r\n\
DTEND:20261101T083000Z\r\nRRULE:FREQ=DAILY;UNTIL=20300101T000000Z\r\nORGANIZER:mailto:bob@x.test\r\n\
END:VEVENT\r\nEND:VCALENDAR\r\n",
        )
        .unwrap();
        let free = request_mail(
            "r1",
            "ann@x.test",
            "20290601T090000Z",
            "20290601T100000Z",
            0,
        );
        assert!(reply_of(root, "ann@x.test", &free).contains("PARTSTAT=ACCEPTED"));
        let clash = request_mail(
            "r2",
            "ann@x.test",
            "20290602T081500Z",
            "20290602T090000Z",
            0,
        );
        assert!(
            reply_of(root, "ann@x.test", &clash)
                .contains("COMMENT:Already booked from 2029-06-02 08:00 UTC")
        );
        // A request over years of those mornings cannot all be read: declined.
        let long = invite(
            "r3",
            "ann@x.test",
            "20261103T120000Z",
            "20261103T130000Z",
            0,
            "REQUEST",
            "RRULE:FREQ=WEEKLY;COUNT=200\r\n",
        );
        assert!(reply_of(root, "ann@x.test", &long).contains("COMMENT:Too many bookings"));
    }

    #[test]
    fn the_booking_lock_is_exclusive_across_handles() {
        let dir = tempfile::tempdir().unwrap();
        let held = lock(dir.path(), "room@x.test").unwrap();
        let other = std::fs::File::open(dir.path().join("room@x.test/.booking.lock")).unwrap();
        assert!(other.try_lock().is_err(), "a second handle must wait");
        drop(held);
        assert!(other.try_lock().is_ok());
    }

    #[test]
    fn far_future_bookings_are_checked_too() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        // Two years ahead, past the horizon from now.
        let first = request_mail(
            "f1",
            "ann@x.test",
            "20281102T090000Z",
            "20281102T100000Z",
            0,
        );
        assert!(reply_text(&book(root, "ann@x.test", &first)[0]).contains("PARTSTAT=ACCEPTED"));
        let second = request_mail(
            "f2",
            "bob@x.test",
            "20281102T093000Z",
            "20281102T103000Z",
            0,
        );
        assert!(reply_text(&book(root, "bob@x.test", &second)[0]).contains("PARTSTAT=DECLINED"));
    }

    #[test]
    fn a_web_calendar_meeting_books_the_room() {
        // The shape `pim::create_event` writes for a meeting with a room.
        let event = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Rmail//Web//EN\r\nBEGIN:VEVENT\r\n\
UID:w1\r\nDTSTAMP:20261020T000000Z\r\nSUMMARY:Plan\r\nDTSTART:20261102T090000Z\r\nDTEND:20261102T100000Z\r\n\
ORGANIZER:mailto:ann@x.test\r\n\
ATTENDEE;CUTYPE=ROOM;ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:room@x.test\r\n\
END:VEVENT\r\nEND:VCALENDAR\r\n";
        let mails = crate::itip::plan(None, Some(event), NOW, |a| a == "ann@x.test");
        assert_eq!(mails.len(), 1);
        assert_eq!(mails[0].recipients, ["room@x.test"]);
        let message = crate::itip::compose(
            &mails[0].from,
            &mails[0].recipients,
            mails[0].method,
            &mails[0].ics,
            NOW,
        );
        let dir = tempfile::tempdir().unwrap();
        let booked = book(dir.path(), "ann@x.test", &message);
        assert!(reply_text(&booked[0]).contains("PARTSTAT=ACCEPTED"));
    }

    #[test]
    fn instance_only_requests_and_series() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let instance = invite(
            "m5",
            "ann@x.test",
            "20261102T090000Z",
            "20261102T100000Z",
            0,
            "REQUEST",
            "RECURRENCE-ID:20261102T090000Z\r\n",
        );
        assert!(book(root, "ann@x.test", &instance).is_empty());
        // A weekly series clashing with a later single booking is declined.
        book(
            root,
            "bob@x.test",
            &request_mail(
                "b1",
                "bob@x.test",
                "20261116T090000Z",
                "20261116T093000Z",
                0,
            ),
        );
        let series = invite(
            "s1",
            "ann@x.test",
            "20261102T090000Z",
            "20261102T100000Z",
            0,
            "REQUEST",
            "RRULE:FREQ=WEEKLY;COUNT=4\r\n",
        );
        let reply = reply_text(&book(root, "ann@x.test", &series)[0]);
        assert!(
            reply.contains("COMMENT:Already booked from 2026-11-16 09:00 UTC"),
            "{reply}"
        );
    }
}
