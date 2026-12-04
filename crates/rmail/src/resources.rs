//! Resource mailboxes (rooms, cars, projectors) that book themselves.
//!
//! An admin flags a mailbox as a resource (`rmail.mailbox_resources`, kind
//! room or equipment, optional capacity). When submission queues an iMIP
//! REQUEST that invites a resource, [`book_submitted`] answers for it:
//! the slot free (its own calendars, from now to [`HORIZON_DAYS`] after the
//! event starts) files
//! the event in the resource's calendar and REPLYs ACCEPTED; a conflict
//! REPLYs DECLINED with a COMMENT naming the conflicting time only. An
//! updated REQUEST moves the booking (or declines and removes it), a CANCEL
//! removes it (one instance: marks it cancelled).
//!
//! Trust: only mail submitted by an authenticated mailbox of the resource's
//! domain that organises the event (the ORGANIZER is that mailbox or one of
//! its send-as aliases) books. The identity is the submission grant, never
//! a header, so mail from outside (or any other inbound mail) to a resource
//! is just delivered to its mailbox and changes nothing: local delivery
//! skips the iTIP processing for resources (`maildir_sink`).
//!
//! shortcut: a REQUEST or CANCEL is read once per submission, so mail held
//! by an outbound quarantine rule books when submitted, not when released.
//! A REQUEST that carries only single instances (RECURRENCE-ID, no series)
//! is left as mail; the organiser's client sends the whole series again.

use std::path::Path;

/// The decline comment for a series the conflict check cannot expand.
const UNSUPPORTED: &str = "Recurrence rule not supported by automatic booking; please book single occurrences or contact the resource manager";

/// How far ahead a REQUEST is checked for conflicts.
pub const HORIZON_DAYS: i64 = 366;

/// One answer of a resource: `reply` is the iMIP REPLY mail from
/// `resource` to `organizer`.
#[derive(Debug)]
pub struct Booking {
    pub resource: String,
    pub organizer: String,
    pub reply: Vec<u8>,
}

/// Serializes conflict check and write of all bookings in this process.
static BOOKINGS: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn domain(address: &str) -> &str {
    address.rsplit_once('@').map_or("", |(_, d)| d)
}

/// Bookings for `message`, which submission just queued for the
/// authenticated mailbox `account` (`owns` tells its send-as addresses) to
/// `recipients`; `is_resource` tells resource mailboxes.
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

/// The booking answer for a REQUEST: ACCEPTED (filed), or DECLINED with
/// the conflict; none when the resource does not answer (an instance-only
/// REQUEST, another organiser's UID, an older update, unreadable calendars).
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
    // Never checked against only part of its instances: no double booking.
    if crate::freebusy::unsupported_recurrence(ics) {
        let _guard = BOOKINGS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let path =
            crate::itip::invite_path(dav_root, resource, ics, &[resource.to_owned()]).ok()?;
        crate::itip::file_invite(&path, ics, resource, "DECLINED").ok()?;
        return Some(("DECLINED", Some(UNSUPPORTED.to_owned())));
    }
    let from = jiff::Timestamp::from_second(i64::try_from(now).ok()?).ok()?;
    // From the later of now and the event's start, so a far-off one is checked too.
    let anchor = crate::freebusy::first_start(ics).map_or(from, |start| start.max(from));
    let to = anchor
        .checked_add(jiff::SignedDuration::from_hours(24 * HORIZON_DAYS))
        .ok()?;
    let _guard = BOOKINGS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let path = crate::itip::invite_path(dav_root, resource, ics, &[resource.to_owned()]).ok()?;
    let wanted = crate::freebusy::texts_busy([ics], from, to, None);
    let taken = crate::freebusy::owner_busy(dav_root, resource, from, to, Some(&uid))?;
    // Free/busy lists are capped: a cut list cannot prove the slot free.
    if wanted.len() >= crate::freebusy::MAX_PERIODS || taken.len() >= crate::freebusy::MAX_PERIODS {
        crate::itip::file_invite(&path, ics, resource, "DECLINED").ok()?;
        let comment = "Too many bookings in this period to check".to_owned();
        return Some(("DECLINED", Some(comment)));
    }
    let conflict = wanted.iter().find_map(|w| {
        taken
            .iter()
            .find(|t| t.start < w.end && w.start < t.end)
            .copied()
    });
    match conflict {
        None => {
            crate::itip::file_invite(&path, ics, resource, "ACCEPTED").ok()?;
            Some(("ACCEPTED", None))
        }
        Some(taken) => {
            // A booking moved onto a taken slot is given up.
            crate::itip::file_invite(&path, ics, resource, "DECLINED").ok()?;
            let at = |t: jiff::Timestamp| t.strftime("%Y-%m-%d %H:%M UTC").to_string();
            Some((
                "DECLINED",
                Some(format!(
                    "Already booked from {} to {}",
                    at(taken.start),
                    at(taken.end)
                )),
            ))
        }
    }
}

fn cancel(dav_root: &Path, resource: &str, ics: &str) {
    let _guard = BOOKINGS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // Only the organiser's own booking (invite_path checks the ORGANIZER).
    if let Ok(path) = crate::itip::invite_path(dav_root, resource, ics, &[resource.to_owned()])
        && path.exists()
        && let Err(error) = crate::itip::cancel_at(&path, ics)
    {
        eprintln!("rmail: resource {resource}: cancel not applied: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_793_000_000; // 2026-10-26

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
