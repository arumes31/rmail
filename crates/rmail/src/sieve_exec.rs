//! Bounded execution of validated Sieve scripts (the RFC 5228 core).
//!
//! [`crate::sieve`] parses and validates a script but never runs it. This module
//! evaluates the parsed [`Script`] against one message and returns the ordered
//! actions plus the implicit-keep decision from RFC 5228 §2.10.2. It performs no
//! I/O and does not touch a mailbox.
//!
//! Supported actions: `if`/`elsif`/`else`, `stop`, `keep`, `discard`,
//! `fileinto`, `redirect` and `reject`. Supported tests: `true`, `false`,
//! `allof`, `anyof`, `not`, `exists`, `header`, `address`, `envelope`,
//! `size`, `body` (`:raw` and `:text`, over the first 512 KiB of text) and
//! `currentdate` (with `:value` relations, for timed out-of-office replies).
//! Everything else (including `:regex`, other `:count`/`:value` relations,
//! `i;ascii-numeric` and the extension actions) is reported as
//! [`EvalError::Unsupported`] so a caller can refuse the script instead of
//! silently dropping its effect.

use std::borrow::Cow;
use std::fmt;

use crate::sieve::{AddressPart, Command, Comparator, MatchOptions, MatchType, Script, Test};

pub const MAX_HEADER_BYTES: usize = 1024 * 1024;
pub const MAX_HEADERS: usize = 1000;
pub const MAX_HEADER_VALUE_BYTES: usize = 64 * 1024;
pub const MAX_DEPTH: usize = 16;
pub const MAX_ADDRESSES_PER_VALUE: usize = 256;
/// Per-message matcher work (headers scanned, characters folded, searched or
/// stepped by `:matches`): a hostile script cannot spend more than a fraction
/// of a second on one delivery, while ordinary rules on a maximum-size header
/// block (1 MiB) stay far below it.
pub const MAX_WORK: u64 = 1 << 28;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Keep,
    Discard,
    FileInto {
        mailbox: String,
        copy: bool,
    },
    Redirect {
        address: String,
        copy: bool,
    },
    Reject {
        reason: String,
    },
    /// RFC 5230 auto-reply; delivery decides whether one is actually sent.
    Vacation {
        reason: String,
        subject: Option<String>,
        days: u64,
        handle: Option<String>,
        from: Option<String>,
        addresses: Vec<String>,
    },
}

impl Action {
    /// Whether the action itself suppresses the implicit keep.
    fn suppresses_keep(&self) -> bool {
        match self {
            Self::Keep | Self::Discard => true,
            Self::FileInto { copy, .. } | Self::Redirect { copy, .. } => !copy,
            Self::Reject { .. } => true,
            Self::Vacation { .. } => false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub actions: Vec<Action>,
    /// RFC 5228 §2.10.2: deliver to INBOX when no action suppressed it.
    pub implicit_keep: bool,
    /// The script did not finish ([`MAX_WORK`]): the keep is the default
    /// delivery, not the script's decision.
    pub unfinished: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvalError {
    Unsupported,
    TooLarge,
    InvalidScript,
    /// [`MAX_WORK`] ran out; `execute` turns this into a plain implicit keep.
    WorkBudget,
}

impl fmt::Display for EvalError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Unsupported => "sieve construct is not supported",
            Self::TooLarge => "sieve evaluation exceeds its bounds",
            Self::InvalidScript => "sieve script cannot be evaluated",
            Self::WorkBudget => "sieve evaluation exceeds its work budget",
        })
    }
}

impl std::error::Error for EvalError {}

/// The bounded facts a script may test.
pub struct MessageView<'a> {
    raw: &'a [u8],
    /// The message's readable text, extracted when a `body` test first asks.
    text: std::cell::OnceCell<String>,
    /// `text` in lower case, folded once for every case-insensitive test.
    folded: std::cell::OnceCell<String>,
    headers: Vec<(String, String)>,
    pub size: u64,
    pub envelope_from: Option<&'a str>,
    pub envelope_to: &'a str,
}

impl<'a> MessageView<'a> {
    /// Split the header block from `raw` and unfold continuation lines.
    pub fn new(
        raw: &'a [u8],
        envelope_from: Option<&'a str>,
        envelope_to: &'a str,
    ) -> Result<Self, EvalError> {
        // Headers beyond the bounds are cut, not fatal: an error here would
        // let a sender switch the recipient's script off with a long header.
        let head = crate::mime::split(raw).0;
        let head = &head[..head.len().min(MAX_HEADER_BYTES)];
        // Malformed bytes or lines are skipped, not fatal: a defer would only retry until bounce.
        let text = String::from_utf8_lossy(head);
        let mut headers: Vec<(String, String)> = Vec::new();
        for line in text.split('\n') {
            let line = line.strip_suffix('\r').unwrap_or(line);
            if line.is_empty() {
                break; // An LF blank line before a later CRLF one still ends the head.
            }
            if line.starts_with([' ', '\t']) {
                // Folded lines count toward the same per-field cap.
                if let Some((_, value)) = headers.last_mut()
                    && value.len() < MAX_HEADER_VALUE_BYTES
                {
                    value.push(' ');
                    value.push_str(line.trim());
                    *value = truncate_to(std::mem::take(value), MAX_HEADER_VALUE_BYTES);
                }
                continue;
            }
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let name = name.trim();
            if name.is_empty() || !name.bytes().all(|byte| byte.is_ascii_graphic()) {
                continue;
            }
            if headers.len() >= MAX_HEADERS {
                break;
            }
            let value = truncate_to(value.trim().to_owned(), MAX_HEADER_VALUE_BYTES);
            headers.push((name.to_ascii_lowercase(), value));
        }
        Ok(Self {
            raw,
            text: std::cell::OnceCell::new(),
            folded: std::cell::OnceCell::new(),
            headers,
            size: raw.len() as u64,
            envelope_from,
            envelope_to,
        })
    }

    /// Each lookup scans every header, so it is charged one unit per header.
    fn values<'m>(
        &'m self,
        name: &str,
        work: &mut u64,
    ) -> Result<impl Iterator<Item = &'m str> + use<'m, 'a>, EvalError> {
        charge(work, self.headers.len().max(1))?;
        let name = name.to_ascii_lowercase();
        Ok(self
            .headers
            .iter()
            .filter(move |(known, _)| *known == name)
            .map(|(_, value)| value.as_str()))
    }
}

/// Most text a `body` test searches.
pub const MAX_BODY_TEXT: usize = 512 * 1024;

impl MessageView<'_> {
    /// Text of the plain and HTML parts (tags dropped), bounded.
    fn body_text(&self) -> &str {
        self.text.get_or_init(|| {
            let mut out = String::new();
            for part in crate::mime::parts(self.raw) {
                if part.attachment || out.len() >= MAX_BODY_TEXT {
                    continue;
                }
                let text = match part.media_type.as_str() {
                    "text/plain" => part.text(),
                    // Stripping drops most of the markup: four times the bound is ample.
                    "text/html" => html_text(&truncate_to(part.text(), 4 * MAX_BODY_TEXT)),
                    _ => continue,
                };
                out.push_str(&text);
                out.push('\n');
            }
            truncate_to(out, MAX_BODY_TEXT)
        })
    }

    /// The undecoded body, bounded.
    /// [`Self::body_text`] case-folded; the fold is charged only once.
    fn folded_body_text(&self, work: &mut u64) -> Result<&str, EvalError> {
        if let Some(folded) = self.folded.get() {
            return Ok(folded);
        }
        let text = self.body_text();
        charge(work, text.len())?;
        Ok(self.folded.get_or_init(|| text.to_ascii_lowercase()))
    }

    fn raw_body(&self) -> String {
        let body = crate::mime::split(self.raw).1;
        truncate_to(
            String::from_utf8_lossy(&body[..body.len().min(MAX_BODY_TEXT)]).into_owned(),
            MAX_BODY_TEXT,
        )
    }
}

fn truncate_to(mut text: String, max: usize) -> String {
    if text.len() > max {
        let mut end = max;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

/// Byte offset of ASCII `needle` in `haystack`, ignoring ASCII case, without
/// copying the haystack (a copy per tag made stripping quadratic).
fn find_ci(haystack: &str, needle: &str) -> Option<usize> {
    haystack
        .as_bytes()
        .windows(needle.len())
        .position(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
}

/// Visible text of HTML on one line: tags, scripts and styles dropped,
/// common entities decoded, runs of whitespace collapsed to one space.
pub(crate) fn html_text(html: &str) -> String {
    html_lines(html)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Visible text of HTML with its line structure: like [`html_text`], but
/// `<br>` and block tags (p, div, li, tr, h1-h6, blockquote) break lines.
/// Each line is trimmed with its spaces collapsed; blank lines collapse to
/// one, and none lead or trail.
pub(crate) fn html_lines(html: &str) -> String {
    const BLOCKS: [&str; 12] = [
        "br",
        "p",
        "div",
        "li",
        "tr",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "blockquote",
    ];
    let mut out = String::with_capacity(html.len() / 2);
    // Source line ends (also `&#10;`) are spaces in HTML; only tags break lines.
    let text = |out: &mut String, text: &str| {
        out.extend(
            crate::antispam::mime::decode_entities(text)
                .chars()
                .map(|c| if c == '\r' || c == '\n' { ' ' } else { c }),
        );
    };
    let mut rest = html;
    while let Some(start) = rest.find('<') {
        text(&mut out, &rest[..start]);
        let tag = &rest[start..];
        let lower: String = tag.chars().take(8).collect::<String>().to_ascii_lowercase();
        let skip_to = if lower.starts_with("<script") {
            find_ci(tag, "</script").map(|i| i + 8)
        } else if lower.starts_with("<style") {
            find_ci(tag, "</style").map(|i| i + 7)
        } else {
            Some(0)
        };
        let after = skip_to.and_then(|i| tag[i..].find('>').map(|j| i + j + 1));
        match after {
            Some(end) => {
                let name: String = tag[1..]
                    .trim_start_matches('/')
                    .chars()
                    .take_while(char::is_ascii_alphanumeric)
                    .collect::<String>()
                    .to_ascii_lowercase();
                out.push(if BLOCKS.contains(&name.as_str()) {
                    '\n'
                } else {
                    ' '
                });
                rest = &tag[end..];
            }
            None => {
                rest = "";
            }
        }
    }
    text(&mut out, rest);
    let mut lines: Vec<String> = Vec::new();
    for line in out.split('\n') {
        let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
        let blank_before = lines.last().is_none_or(String::is_empty);
        if !line.is_empty() || !blank_before {
            lines.push(line);
        }
    }
    while lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }
    lines.join("\n")
}

/// Reject a script that uses a construct this interpreter cannot execute.
pub fn check_supported(script: &Script) -> Result<(), EvalError> {
    check_commands(script.commands(), 0)
}

/// `depth` counts blocks and tests together, as [`run`] and [`evaluate`] do:
/// a script that passes here cannot fail on depth at delivery.
fn check_commands(commands: &[Command], depth: usize) -> Result<(), EvalError> {
    if depth > MAX_DEPTH {
        return Err(EvalError::TooLarge);
    }
    for command in commands {
        match command {
            Command::Require { .. }
            | Command::Stop { .. }
            | Command::Keep { .. }
            | Command::Discard { .. }
            | Command::FileInto { .. }
            | Command::Reject { .. } => {}
            // An address the queue would refuse defers every message forever.
            Command::Redirect { address, .. }
                if crate::queue_spool::valid_recipient(address.trim()) => {}
            // A MIME reason (:mime) is not supported; plain-text replies are.
            Command::Vacation(vacation) if !vacation.mime => {}
            Command::If {
                arms, otherwise, ..
            } => {
                for arm in arms {
                    check_test(&arm.test, depth)?;
                    check_commands(&arm.block, depth + 1)?;
                }
                if let Some(block) = otherwise {
                    check_commands(block, depth + 1)?;
                }
            }
            _ => return Err(EvalError::Unsupported),
        }
    }
    Ok(())
}

/// Every `fileinto` target of a script, in any branch (names are constant:
/// [`check_supported`] refuses `set`, so no variable can name a folder).
pub fn fileinto_targets(script: &Script) -> Vec<String> {
    fn walk(commands: &[Command], out: &mut Vec<String>) {
        for command in commands {
            match command {
                Command::FileInto { mailbox, .. } => out.push(mailbox.trim().to_owned()),
                Command::If {
                    arms, otherwise, ..
                } => {
                    for arm in arms {
                        walk(&arm.block, out);
                    }
                    walk(otherwise.as_deref().unwrap_or_default(), out);
                }
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    walk(script.commands(), &mut out);
    out
}

fn check_test(test: &Test, depth: usize) -> Result<(), EvalError> {
    if depth > MAX_DEPTH {
        return Err(EvalError::TooLarge);
    }
    match test {
        Test::True { .. } | Test::False { .. } => Ok(()),
        Test::AllOf { tests, .. } | Test::AnyOf { tests, .. } => {
            for test in tests {
                check_test(test, depth + 1)?;
            }
            Ok(())
        }
        Test::Not { test, .. } => check_test(test, depth + 1),
        Test::Exists { .. } | Test::Size { .. } => Ok(()),
        Test::Header { options, .. }
        | Test::Address { options, .. }
        | Test::Envelope { options, .. } => check_options(options),
        Test::Body {
            options, transform, ..
        } => match transform {
            crate::sieve::BodyTransform::Content(_) => Err(EvalError::Unsupported),
            _ => check_options(options),
        },
        Test::CurrentDate {
            options,
            part,
            zone,
            ..
        } => {
            check_date_options(options)?;
            current_part(*part, *zone, 0).map(|_| ())
        }
        _ => Err(EvalError::Unsupported),
    }
}

/// `currentdate` takes `:value` relations (out-of-office windows) besides
/// the plain match types; `:count` and numeric comparison stay unsupported.
fn check_date_options(options: &MatchOptions) -> Result<(), EvalError> {
    let value_relation = options
        .relation
        .is_none_or(|r| r.kind == crate::sieve::RelationKind::Value);
    if !value_relation
        || options.comparator == Comparator::AsciiNumeric
        || options.match_type == MatchType::Regex
    {
        return Err(EvalError::Unsupported);
    }
    Ok(())
}

/// The server's UTC offset at `now` in minutes: the IANA zone in `TZ`
/// (`Europe/Vienna` or `:Europe/Vienna`), else UTC (containers usually run
/// in UTC and /etc/localtime is not read).
fn local_offset_minutes(now: u64) -> i64 {
    zone_offset_minutes(std::env::var("TZ").ok().as_deref(), now)
}

fn zone_offset_minutes(name: Option<&str>, now: u64) -> i64 {
    name.and_then(|name| crate::ical_tz::zone(name.trim().trim_start_matches(':')))
        .and_then(|tz| {
            let at = jiff::Timestamp::from_second(i64::try_from(now).ok()?).ok()?;
            Some(i64::from(tz.to_offset(at).seconds()) / 60)
        })
        .unwrap_or(0)
}

/// The RFC 5260 date part of `now` (Unix seconds) in `zone`; without
/// `:zone`, in the server's zone ([`local_offset_minutes`]). Scripts written
/// by rmail always name `:zone "+0000"`.
fn current_part(
    part: crate::sieve::DatePart,
    zone: crate::sieve::ZoneSpec,
    now: u64,
) -> Result<String, EvalError> {
    use crate::sieve::{DatePart, ZoneSpec};
    let offset = match zone {
        ZoneSpec::Fixed { offset_minutes } => i64::from(offset_minutes),
        ZoneSpec::Local | ZoneSpec::Original => local_offset_minutes(now),
    };
    let secs = now as i64 + offset * 60;
    let days = secs.div_euclid(86_400);
    let time = secs.rem_euclid(86_400);
    let (y, m, d) = crate::util::civil_from_days(days);
    let (h, min, s) = (time / 3600, time / 60 % 60, time % 60);
    let sign = if offset < 0 { '-' } else { '+' };
    let (oh, om) = (offset.abs() / 60, offset.abs() % 60);
    Ok(match part {
        DatePart::Year => format!("{y:04}"),
        DatePart::Month => format!("{m:02}"),
        DatePart::Day => format!("{d:02}"),
        DatePart::Date => format!("{y:04}-{m:02}-{d:02}"),
        DatePart::Hour => format!("{h:02}"),
        DatePart::Minute => format!("{min:02}"),
        DatePart::Second => format!("{s:02}"),
        DatePart::Time => format!("{h:02}:{min:02}:{s:02}"),
        DatePart::Iso8601 => {
            format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}{sign}{oh:02}:{om:02}")
        }
        DatePart::Zone => format!("{sign}{oh:02}{om:02}"),
        DatePart::Weekday => (days + 4).rem_euclid(7).to_string(),
        DatePart::Julian | DatePart::Std11 => return Err(EvalError::Unsupported),
    })
}

/// `:value` relation of `value` to `key` (both case-folded as the comparator says).
fn relation_holds(value: &str, key: &str, op: crate::sieve::RelationOp) -> bool {
    use crate::sieve::RelationOp;
    let order = value.cmp(key);
    match op {
        RelationOp::Gt => order.is_gt(),
        RelationOp::Ge => order.is_ge(),
        RelationOp::Lt => order.is_lt(),
        RelationOp::Le => order.is_le(),
        RelationOp::Eq => order.is_eq(),
        RelationOp::Ne => order.is_ne(),
    }
}

fn check_options(options: &MatchOptions) -> Result<(), EvalError> {
    // `:index` / `:last` (RFC 5260) parse, but evaluation would ignore them.
    if options.relation.is_some()
        || options.comparator == Comparator::AsciiNumeric
        || options.index.is_some()
        || options.last
    {
        return Err(EvalError::Unsupported);
    }
    if options.match_type == MatchType::Regex {
        return Err(EvalError::Unsupported);
    }
    Ok(())
}

/// Evaluate `script` against `message`.
pub fn execute(script: &Script, message: &MessageView<'_>) -> Result<Outcome, EvalError> {
    check_supported(script)?;
    let mut state = State {
        work: MAX_WORK,
        ..State::default()
    };
    match run(script.commands(), message, &mut state, 0) {
        Err(EvalError::WorkBudget) => {
            // Deliver to INBOX rather than defer: a retry would burn the same CPU.
            eprintln!(
                "sieve: work budget exhausted for {}, implicit keep",
                message.envelope_to
            );
            return Ok(Outcome {
                actions: Vec::new(),
                implicit_keep: true,
                unfinished: true,
            });
        }
        result => result?,
    }
    Ok(Outcome {
        implicit_keep: !state.suppressed,
        actions: state.actions,
        unfinished: false,
    })
}

#[derive(Default)]
struct State {
    actions: Vec<Action>,
    suppressed: bool,
    stopped: bool,
    work: u64,
}

fn run(
    commands: &[Command],
    message: &MessageView<'_>,
    state: &mut State,
    depth: usize,
) -> Result<(), EvalError> {
    if depth > MAX_DEPTH {
        return Err(EvalError::TooLarge);
    }
    for command in commands {
        if state.stopped {
            return Ok(());
        }
        match command {
            Command::Require { .. } => {}
            Command::If {
                arms, otherwise, ..
            } => {
                let mut matched = false;
                for arm in arms {
                    if evaluate(&arm.test, message, depth, &mut state.work)? {
                        run(&arm.block, message, state, depth + 1)?;
                        matched = true;
                        break;
                    }
                }
                if !matched && let Some(block) = otherwise {
                    run(block, message, state, depth + 1)?;
                }
            }
            Command::Stop { .. } => state.stopped = true,
            Command::Keep { .. } => push(state, Action::Keep),
            Command::Discard { .. } => push(state, Action::Discard),
            Command::FileInto { copy, mailbox, .. } => push(
                state,
                Action::FileInto {
                    mailbox: mailbox.clone(),
                    copy: *copy,
                },
            ),
            Command::Redirect { copy, address, .. } => push(
                state,
                Action::Redirect {
                    address: address.clone(),
                    copy: *copy,
                },
            ),
            Command::Reject { reason, .. } => push(
                state,
                Action::Reject {
                    reason: reason.clone(),
                },
            ),
            Command::Vacation(vacation) => push(
                state,
                Action::Vacation {
                    reason: vacation.reason.clone(),
                    subject: vacation.subject.clone(),
                    // RFC 5230 4.1: at least one day, default seven.
                    days: vacation.days.unwrap_or(7).clamp(1, 365),
                    handle: vacation.handle.clone(),
                    from: vacation.from.clone(),
                    addresses: vacation.addresses.clone().unwrap_or_default(),
                },
            ),
            _ => return Err(EvalError::Unsupported),
        }
    }
    Ok(())
}

fn push(state: &mut State, action: Action) {
    if action.suppresses_keep() {
        state.suppressed = true;
    }
    state.actions.push(action);
}

fn evaluate(
    test: &Test,
    message: &MessageView<'_>,
    depth: usize,
    work: &mut u64,
) -> Result<bool, EvalError> {
    if depth > MAX_DEPTH {
        return Err(EvalError::TooLarge);
    }
    match test {
        Test::True { .. } => Ok(true),
        Test::False { .. } => Ok(false),
        Test::AllOf { tests, .. } => {
            for test in tests {
                if !evaluate(test, message, depth + 1, work)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        Test::AnyOf { tests, .. } => {
            for test in tests {
                if evaluate(test, message, depth + 1, work)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        Test::Not { test, .. } => Ok(!evaluate(test, message, depth + 1, work)?),
        Test::Exists { headers, .. } => {
            for name in headers {
                if message.values(name, work)?.next().is_none() {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        Test::Header {
            options,
            headers,
            keys,
            ..
        } => {
            check_options(options)?;
            for name in headers {
                for value in message.values(name, work)? {
                    if any_key(value, keys, options, work)? {
                        return Ok(true);
                    }
                }
            }
            Ok(false)
        }
        Test::Address {
            options,
            headers,
            keys,
            ..
        } => {
            check_options(options)?;
            for name in headers {
                for value in message.values(name, work)? {
                    charge(work, value.len())?;
                    for address in extract_addresses(value)? {
                        let selected = address_part(&address, options.address_part);
                        if any_key(selected, keys, options, work)? {
                            return Ok(true);
                        }
                    }
                }
            }
            Ok(false)
        }
        Test::Envelope {
            options,
            parts,
            keys,
            ..
        } => {
            check_options(options)?;
            for part in parts {
                let value = match part.to_ascii_lowercase().as_str() {
                    "from" => message.envelope_from.unwrap_or(""),
                    "to" => message.envelope_to,
                    _ => return Err(EvalError::Unsupported),
                };
                for address in extract_addresses(value)? {
                    let selected = address_part(&address, options.address_part);
                    if any_key(selected, keys, options, work)? {
                        return Ok(true);
                    }
                }
            }
            Ok(false)
        }
        Test::Size { over, limit, .. } => Ok(if *over {
            message.size > *limit
        } else {
            message.size < *limit
        }),
        Test::Body {
            options,
            transform,
            keys,
            ..
        } => {
            check_options(options)?;
            match transform {
                crate::sieve::BodyTransform::Raw => {
                    any_key(&message.raw_body(), keys, options, work)
                }
                crate::sieve::BodyTransform::Text
                    if options.comparator == Comparator::AsciiCasemap =>
                {
                    any_folded(message.folded_body_text(work)?, keys, options, work)
                }
                crate::sieve::BodyTransform::Text => {
                    any_key(message.body_text(), keys, options, work)
                }
                crate::sieve::BodyTransform::Content(_) => Err(EvalError::Unsupported),
            }
        }
        Test::CurrentDate {
            options,
            zone,
            part,
            keys,
            ..
        } => {
            check_date_options(options)?;
            let value = current_part(*part, *zone, crate::util::unix_now())?;
            match options.relation {
                Some(relation) => {
                    let value = casefold(&value, options);
                    Ok(keys
                        .iter()
                        .any(|key| relation_holds(&value, &casefold(key, options), relation.op)))
                }
                None => any_key(&value, keys, options, work),
            }
        }
        _ => Err(EvalError::Unsupported),
    }
}

fn address_part(address: &str, part: AddressPart) -> &str {
    let at = address.rfind('@');
    match (part, at) {
        (AddressPart::LocalPart, Some(index)) => &address[..index],
        (AddressPart::Domain, Some(index)) => &address[index + 1..],
        _ => address,
    }
}

/// The addr-spec of each mailbox in `value`: display names, quoted strings and
/// comments are never read as the address.
fn extract_addresses(value: &str) -> Result<Vec<String>, EvalError> {
    let mut out = Vec::new();
    for item in crate::imap_mime::split_addresses(value) {
        let Some(address) = crate::dkim::addr_spec(&item) else {
            continue;
        };
        let Some((local, domain)) = address.rsplit_once('@') else {
            continue;
        };
        let local = local.trim().trim_matches('"');
        let domain = domain.trim().trim_end_matches('.');
        if local.is_empty() || domain.is_empty() {
            continue;
        }
        if out.len() >= MAX_ADDRESSES_PER_VALUE {
            return Err(EvalError::TooLarge);
        }
        out.push(format!("{local}@{domain}"));
    }
    Ok(out)
}

fn any_key(
    value: &str,
    keys: &[String],
    options: &MatchOptions,
    work: &mut u64,
) -> Result<bool, EvalError> {
    // Fold the value once per test, not once per key.
    charge(work, value.len())?;
    any_folded(&casefold(value, options), keys, options, work)
}

/// [`any_key`] for a value that is already case-folded and charged.
fn any_folded(
    value: &str,
    keys: &[String],
    options: &MatchOptions,
    work: &mut u64,
) -> Result<bool, EvalError> {
    for key in keys {
        if matches_value(value, key, options, work)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn charge(work: &mut u64, amount: usize) -> Result<(), EvalError> {
    *work = work
        .checked_sub(amount as u64)
        .ok_or(EvalError::WorkBudget)?;
    Ok(())
}

fn casefold<'a>(text: &'a str, options: &MatchOptions) -> Cow<'a, str> {
    if options.comparator == Comparator::AsciiCasemap {
        Cow::Owned(text.to_ascii_lowercase())
    } else {
        Cow::Borrowed(text)
    }
}

/// `value` is already case-folded and charged once by [`any_key`].
fn matches_value(
    value: &str,
    key: &str,
    options: &MatchOptions,
    work: &mut u64,
) -> Result<bool, EvalError> {
    charge(work, key.len())?;
    let key = casefold(key, options);
    Ok(match options.match_type {
        MatchType::Is => value == key,
        MatchType::Contains => {
            // Two-way search is linear in the value.
            charge(work, value.len())?;
            value.contains(key.as_ref())
        }
        MatchType::Matches => {
            charge(work, value.len())?;
            wildcard(value, &key, work)?
        }
        MatchType::Regex => return Err(EvalError::Unsupported),
    })
}

/// RFC 5228 `:matches` wildcard with `*` (any run) and `?` (one character).
fn wildcard(value: &str, pattern: &str, work: &mut u64) -> Result<bool, EvalError> {
    let value: Vec<char> = value.chars().collect();
    let pattern: Vec<char> = pattern.chars().collect();
    let (mut v, mut p) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while v < value.len() {
        charge(work, 1)?;
        // `*` must be checked first: a literal `*` in the value is not a match.
        if p < pattern.len() && pattern[p] == '*' {
            star = Some((p, v));
            p += 1;
        } else if p < pattern.len() && (pattern[p] == '?' || pattern[p] == value[v]) {
            v += 1;
            p += 1;
        } else if let Some((star_p, star_v)) = star {
            p = star_p + 1;
            v = star_v + 1;
            star = Some((star_p, star_v + 1));
        } else {
            return Ok(false);
        }
    }
    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }
    Ok(p == pattern.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sieve::{Limits, Validator};

    fn script(source: &str) -> Script {
        Validator::new(Limits::default())
            .unwrap()
            .validate(source.as_bytes())
            .unwrap()
    }

    fn run_script(source: &str, raw: &[u8]) -> Result<Outcome, EvalError> {
        let view = MessageView::new(raw, Some("sender@example.org"), "alice@example.test").unwrap();
        execute(&script(source), &view)
    }

    const MESSAGE: &[u8] =
        b"From: sender@example.org\r\nTo: alice@example.test\r\nSubject: Hello World\r\nX-Tag: a\r\nX-Tag: b\r\n\r\nbody\r\n";

    #[test]
    fn html_lines_keeps_line_breaks_and_html_text_one_line() {
        let html = "<p>a</p>\r\n<p>b<br>c</p><script>x</script><div><p> d \t e </p></div>";
        assert_eq!(html_lines(html), "a\n\nb\nc\n\nd e");
        assert_eq!(html_text(html), "a b c d e");
        assert_eq!(
            html_lines("<p>a</p><p>b<br>c</p><script>x</script>"),
            "a\n\nb\nc"
        );
    }

    #[test]
    fn body_tests_search_plain_and_html_text() {
        let mail = concat!(
            "From: shop@example.org\r\nSubject: Offer\r\nMIME-Version: 1.0\r\n",
            "Content-Type: multipart/alternative; boundary=\"b\"\r\n\r\n",
            "--b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nYour invoice number 42\r\n",
            "--b\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Pay <b>NOW</b> &amp; save</p><script>hidden secret</script>\r\n",
            "--b--\r\n"
        );
        let rule = |test: &str| {
            format!("require [\"body\", \"fileinto\"];\nif {test} {{ fileinto \"Hit\"; }}\n")
        };
        let hit = |test: &str| {
            run_script(&rule(test), mail.as_bytes())
                .unwrap()
                .actions
                .contains(&Action::FileInto {
                    mailbox: "Hit".into(),
                    copy: false,
                })
        };
        assert!(hit("body :text :contains \"invoice number\""));
        assert!(
            hit("body :text :contains \"pay now & save\""),
            "html text, case-insensitive, entities decoded"
        );
        let view = MessageView::new(mail.as_bytes(), None, "a@example.test").unwrap();
        assert!(
            !hit("body :text :contains \"hidden secret\""),
            "script text is not body text: {:?}",
            view.body_text()
        );
        assert!(hit(
            "allof (header :contains \"from\" \"shop\", body :contains \"invoice\")"
        ));
        assert!(!hit(
            "allof (header :contains \"from\" \"bank\", body :contains \"invoice\")"
        ));
        assert!(hit(
            "anyof (header :contains \"from\" \"bank\", body :contains \"invoice\")"
        ));
        assert!(hit("body :raw :contains \"<b>NOW</b>\""));
    }

    #[test]
    fn address_tests_read_the_addr_spec_not_the_display_name() {
        let filed = |rule: &str, from: &str| {
            let raw = format!("From: {from}\r\nTo: alice@example.test\r\n\r\nbody\r\n");
            let source = format!("require [\"fileinto\"];\nif {rule} {{ fileinto \"Boss\"; }}\n");
            !run_script(&source, raw.as_bytes()).unwrap().implicit_keep
        };
        let is = "address :is \"from\" \"boss@example.org\"";
        let contains = "address :contains \"from\" \"boss@example.org\"";
        assert!(filed(is, "Boss <boss@example.org>"));
        assert!(filed(is, "boss@example.org (Doe, Jane)"));
        assert!(!filed(contains, "\"boss@example.org\" <x@evil.test>"));
        assert!(!filed(contains, "x@evil.test (boss@example.org)"));
        assert!(!filed(
            contains,
            "\"a\\\", boss@example.org\" <x@evil.test>"
        ));
    }

    #[test]
    fn header_and_exists_tests_route_to_a_folder() {
        let outcome = run_script(
            "require [\"fileinto\"];\nif header :contains \"subject\" \"hello\" { fileinto \"Greetings\"; }\n",
            MESSAGE,
        )
        .unwrap();
        assert_eq!(
            outcome.actions,
            vec![Action::FileInto {
                mailbox: "Greetings".into(),
                copy: false
            }]
        );
        assert!(!outcome.implicit_keep);

        let outcome = run_script(
            "require [\"fileinto\"];\nif allof (exists \"X-Tag\", not size :over 10M) { fileinto \"Tagged\"; } else { keep; }\n",
            MESSAGE,
        )
        .unwrap();
        assert_eq!(
            outcome.actions,
            vec![Action::FileInto {
                mailbox: "Tagged".into(),
                copy: false
            }]
        );
    }

    #[test]
    fn discard_and_reject_suppress_keep_and_stop_halts() {
        let outcome = run_script("discard;\nkeep;\n", MESSAGE).unwrap();
        assert_eq!(outcome.actions, vec![Action::Discard, Action::Keep]);
        assert!(!outcome.implicit_keep);

        let outcome =
            run_script("require [\"reject\"];\nreject \"no thanks\";\n", MESSAGE).unwrap();
        assert_eq!(
            outcome.actions,
            vec![Action::Reject {
                reason: "no thanks".into()
            }]
        );

        let outcome = run_script("if true { discard; stop; }\nkeep;\n", MESSAGE).unwrap();
        assert_eq!(outcome.actions, vec![Action::Discard]);
    }

    #[test]
    fn copy_actions_preserve_the_implicit_keep() {
        let outcome = run_script(
            "require [\"copy\", \"fileinto\"];\nfileinto :copy \"Archive\";\nredirect :copy \"bob@example.org\";\n",
            MESSAGE,
        )
        .unwrap();
        assert!(outcome.implicit_keep);
        assert_eq!(outcome.actions.len(), 2);
    }

    #[test]
    fn address_envelope_and_wildcards_are_evaluated() {
        let outcome = run_script(
            "require [\"fileinto\"];\nif address :domain :is \"from\" \"example.org\" { fileinto \"Partners\"; }\n",
            MESSAGE,
        )
        .unwrap();
        assert_eq!(
            outcome.actions,
            vec![Action::FileInto {
                mailbox: "Partners".into(),
                copy: false
            }]
        );

        let outcome = run_script(
            "require [\"fileinto\", \"envelope\"];\nif envelope :localpart :is \"to\" \"alice\" { fileinto \"ToAlice\"; }\n",
            MESSAGE,
        )
        .unwrap();
        assert_eq!(outcome.actions.len(), 1);

        let outcome = run_script(
            "require [\"fileinto\"];\nif header :matches \"subject\" \"hello*\" { fileinto \"Wild\"; }\n",
            MESSAGE,
        )
        .unwrap();
        assert_eq!(outcome.actions.len(), 1);

        let outcome = run_script(
            "require [\"fileinto\"];\nif header :is \"subject\" \"HELLO WORLD\" { fileinto \"Case\"; }\n",
            MESSAGE,
        )
        .unwrap();
        assert_eq!(outcome.actions.len(), 1);
    }

    #[test]
    fn exhausted_work_budget_falls_back_to_implicit_keep() {
        // A near-miss `*aaa…b` against a long run of `a`s is quadratic work.
        let source = format!(
            "discard;\nif header :matches \"x\" \"*{}b\" {{ stop; }}\n",
            "a".repeat(15_000)
        );
        let raw = format!("X: {}\r\n\r\nbody\r\n", "a".repeat(60_000));
        let outcome = run_script(&source, raw.as_bytes()).unwrap();
        assert_eq!(outcome.actions, Vec::new());
        assert!(outcome.implicit_keep);
        // Within budget the same script runs normally.
        let outcome = run_script(&source, MESSAGE).unwrap();
        assert_eq!(outcome.actions, vec![Action::Discard]);

        // Header lookups and address extraction are charged too, even for
        // values without an `@`: one name repeated against ~1 MiB of headers.
        let names = vec!["\"x\""; 250].join(",");
        let rule = format!("if address [{names}] \"y@z\" {{ stop; }}\n");
        let source = format!("discard;\n{rule}{rule}");
        let header = format!("X: {}\r\n", "a".repeat(1000));
        let raw = format!("{}\r\nbody\r\n", header.repeat(990));
        let outcome = run_script(&source, raw.as_bytes()).unwrap();
        assert_eq!(outcome.actions, Vec::new());
        assert!(outcome.implicit_keep);
    }

    #[test]
    fn ordinary_rules_on_a_maximum_size_header_block_stay_within_budget() {
        // ~1 MiB of headers, as a long relay chain would produce.
        let mut raw = String::from(
            "From: Boss <boss@example.org>\r\nTo: alice@example.test\r\nSubject: Quarterly report and invoice\r\n",
        );
        for hop in 0..900 {
            raw.push_str(&format!(
                "Received: from relay{hop}.example.net (relay{hop}.example.net [192.0.2.1]) by mx.example.test with ESMTPS id {}\r\n",
                "q".repeat(1000)
            ));
        }
        raw.push_str("\r\nbody\r\n");
        assert!(raw.len() > 900 * 1024);
        let keys = |prefix: &str, count: usize| {
            (0..count)
                .map(|i| format!("\"{prefix}{i}\""))
                .collect::<Vec<_>>()
                .join(",")
        };
        let mut source = String::from("require [\"fileinto\", \"copy\"];\n");
        for rule in 0..20 {
            source.push_str(&format!(
                "if header :contains \"subject\" [{}, \"report\"] {{ fileinto :copy \"S{rule}\"; }}\n",
                keys("word", 16)
            ));
            source.push_str(&format!(
                "if address :domain \"from\" [{}, \"example.org\"] {{ fileinto :copy \"F{rule}\"; }}\n",
                keys("domain", 16)
            ));
            source.push_str(&format!(
                "if anyof (exists \"list-id\", header :matches \"subject\" \"*spam*\") {{ discard; }}\nif header :matches \"subject\" \"*report*\" {{ fileinto :copy \"M{rule}\"; }}\n"
            ));
        }
        // Rules over the whole relay chain are the expensive kind.
        for _ in 0..10 {
            source.push_str(&format!(
                "if header :contains \"received\" [{}] {{ discard; }}\n",
                keys("evil", 8)
            ));
        }
        let outcome = run_script(&source, raw.as_bytes()).unwrap();
        // Every rule ran: 20 subject + 20 from + 20 matches copies, no discard.
        assert_eq!(outcome.actions.len(), 60);
        assert!(outcome.implicit_keep);
    }

    #[test]
    fn sender_long_subjects_do_not_skip_the_users_rules() {
        // 15 near-maximum Subject fields against a 16-keyword rule.
        let raw = format!(
            "{}\r\nbody\r\n",
            format!("Subject: {}\r\n", "s".repeat(64_000)).repeat(15)
        );
        let keys = (0..16)
            .map(|i| format!("\"word{i}\""))
            .collect::<Vec<_>>()
            .join(",");
        // The first rule scans every value without a match; the second must still run.
        let source = format!("if header :contains \"subject\" [{keys}] {{ stop; }}\ndiscard;\n");
        let outcome = run_script(&source, raw.as_bytes()).unwrap();
        assert_eq!(outcome.actions, vec![Action::Discard]);
    }

    #[test]
    fn wildcard_star_is_not_consumed_as_a_literal() {
        let mut work = MAX_WORK;
        assert!(wildcard("a*b", "a*", &mut work).unwrap());
        assert!(wildcard("x*y", "*y", &mut work).unwrap());
        assert!(!wildcard("ab", "a*c", &mut work).unwrap());
    }

    #[test]
    fn no_matching_actions_keep_the_implicit_delivery() {
        let outcome = run_script(
            "require [\"fileinto\"];\nif header :contains \"subject\" \"nope\" { fileinto \"Never\"; }\n",
            MESSAGE,
        )
        .unwrap();
        assert!(outcome.actions.is_empty());
        assert!(outcome.implicit_keep);
    }

    #[test]
    fn currentdate_windows_run_in_utc() {
        use crate::sieve::{DatePart, ZoneSpec};
        // 2024-02-29T23:30:05Z, a Thursday.
        let now = 1_709_249_405;
        let utc = ZoneSpec::Fixed { offset_minutes: 0 };
        assert_eq!(
            current_part(DatePart::Iso8601, utc, now).unwrap(),
            "2024-02-29T23:30:05+00:00"
        );
        assert_eq!(current_part(DatePart::Weekday, utc, now).unwrap(), "4");
        let ahead = ZoneSpec::Fixed { offset_minutes: 90 };
        assert_eq!(
            current_part(DatePart::Date, ahead, now).unwrap(),
            "2024-03-01"
        );
        assert_eq!(current_part(DatePart::Zone, ahead, now).unwrap(), "+0130");
        // Without :zone: the zone in TZ, else UTC.
        assert_eq!(zone_offset_minutes(Some(":Europe/Vienna"), now), 60);
        assert_eq!(
            zone_offset_minutes(Some("Europe/Vienna"), 1_720_000_000),
            120
        );
        assert_eq!(zone_offset_minutes(Some("Nowhere/Else"), now), 0);
        assert_eq!(zone_offset_minutes(None, now), 0);
        let window = |start: &str, end: &str| {
            format!(
                "require [\"date\", \"relational\"];\n\
if allof (currentdate :zone \"+0000\" :value \"ge\" \"iso8601\" \"{start}\", \
currentdate :zone \"+0000\" :value \"lt\" \"iso8601\" \"{end}\") {{ discard; }}\n"
            )
        };
        let inside = run_script(
            &window("2000-01-01T00:00:00+00:00", "2999-01-01T00:00:00+00:00"),
            MESSAGE,
        )
        .unwrap();
        assert_eq!(inside.actions, vec![Action::Discard]);
        let past = run_script(
            &window("2000-01-01T00:00:00+00:00", "2001-01-01T00:00:00+00:00"),
            MESSAGE,
        )
        .unwrap();
        assert!(past.actions.is_empty());
    }

    #[test]
    fn unsupported_constructs_and_bad_messages_fail_closed() {
        let view = MessageView::new(MESSAGE, None, "alice@example.test").unwrap();
        for source in [
            "require [\"vacation\"];\nvacation :mime \"away\";\n",
            "require [\"fileinto\", \"body\"];\nif body :content \"image\" :contains \"x\" { fileinto \"B\"; }\n",
            "require [\"regex\"];\nif header :regex \"subject\" \"H.*\" { keep; }\n",
            "require [\"variables\"];\nset \"x\" \"y\";\n",
        ] {
            let script = script(source);
            assert!(execute(&script, &view).is_err(), "{source}");
        }

        let outcome = run_script("keep;\n", MESSAGE).unwrap();
        assert_eq!(outcome.actions, vec![Action::Keep]);
    }

    #[test]
    fn oversized_headers_are_cut_and_the_script_still_runs() {
        // A sender must not be able to switch the recipient's script off.
        let mut mail = b"Subject: spam offer\r\n".to_vec();
        for _ in 0..=MAX_HEADERS {
            mail.extend_from_slice(b"X-A: b\r\n");
        }
        mail.extend_from_slice(format!("X-Long: {}\r\n\r\n", "y".repeat(70_000)).as_bytes());
        let outcome = run_script(
            "if header :contains \"subject\" \"spam\" { discard; }\n",
            &mail,
        )
        .unwrap();
        assert_eq!(outcome.actions, vec![Action::Discard]);

        let mut giant = b"Subject: spam\r\nX: ".to_vec();
        giant.extend(vec![b'x'; MAX_HEADER_BYTES + 1]);
        giant.extend_from_slice(b"\r\n\r\n");
        let view = MessageView::new(&giant, None, "a@b").unwrap();
        assert_eq!(view.headers[1].1.len(), MAX_HEADER_VALUE_BYTES);

        // Folded continuation lines are capped too, on a char boundary.
        let mut folded = b"X-Fold: start\r\n".to_vec();
        for _ in 0..200 {
            folded.extend_from_slice(format!(" {}\r\n", "\u{e9}".repeat(500)).as_bytes());
        }
        folded.extend_from_slice(b"\r\n");
        let view = MessageView::new(&folded, None, "a@b").unwrap();
        assert!(view.headers[0].1.len() <= MAX_HEADER_VALUE_BYTES);
        assert!(view.headers[0].1.len() > MAX_HEADER_VALUE_BYTES - 1_100);
    }

    #[test]
    fn html_stripping_is_linear_in_script_tags() {
        // Each tag used to copy the rest of the document: this took minutes.
        let html = "<SCRIPT>x</script>".repeat(200_000) + "<p>end</p>";
        let started = std::time::Instant::now();
        assert_eq!(html_text(&html), "end");
        assert!(started.elapsed() < std::time::Duration::from_secs(20));
        assert_eq!(html_text("a<style>b</STYLE >c<script>never closed"), "a c");
        // Numeric references decode like named ones: a filter on "Refund" matches.
        assert_eq!(
            html_text("<p>&#82;efund &#x26; &amp;lt;</p>"),
            "Refund & &lt;"
        );
        // A decoded line feed is a space, not a new line.
        assert_eq!(html_text("<p>a&#10;b&#x0A;c</p>"), "a b c");
    }

    #[test]
    fn upload_check_counts_depth_as_delivery_does_and_refuses_bad_redirects() {
        // Blocks and tests share one depth at run time: 2 blocks + 16 `not`.
        let deep = format!(
            "if true {{ if {}true {{ keep; }} }}\n",
            "not ".repeat(MAX_DEPTH)
        );
        assert_eq!(check_supported(&script(&deep)), Err(EvalError::TooLarge));
        let fits = format!("if {}true {{ keep; }}\n", "not ".repeat(MAX_DEPTH));
        assert!(run_script(&fits, MESSAGE).is_ok());

        assert!(check_supported(&script("redirect \"bob@example.org\";\n")).is_ok());
        assert_eq!(
            check_supported(&script("redirect \"x\";\n")),
            Err(EvalError::Unsupported)
        );
    }

    #[test]
    fn upload_check_refuses_header_options_delivery_cannot_run() {
        for source in [
            "require [\"regex\"];\nif header :regex \"subject\" \"x\" { keep; }\n",
            "require [\"relational\"];\nif header :value \"gt\" \"subject\" \"x\" { keep; }\n",
            "require [\"index\"];\nif header :index 2 \"received\" \"x\" { keep; }\n",
            "require [\"index\"];\nif header :index 1 :last \"received\" \"x\" { keep; }\n",
        ] {
            assert_eq!(
                check_supported(&script(source)),
                Err(EvalError::Unsupported),
                "{source}"
            );
        }
        assert!(
            check_supported(&script("if header :contains \"subject\" \"x\" { keep; }\n")).is_ok()
        );
    }
}
