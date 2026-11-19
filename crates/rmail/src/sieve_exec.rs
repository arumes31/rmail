//! Bounded execution of validated Sieve scripts (the RFC 5228 core).
//!
//! [`crate::sieve`] parses and validates a script but never runs it. This module
//! evaluates the parsed [`Script`] against one message and returns the ordered
//! actions plus the implicit-keep decision from RFC 5228 §2.10.2. It performs no
//! I/O and does not touch a mailbox.
//!
//! Supported actions: `if`/`elsif`/`else`, `stop`, `keep`, `discard`,
//! `fileinto`, `redirect` and `reject`. Supported tests: `true`, `false`,
//! `allof`, `anyof`, `not`, `exists`, `header`, `address`, `envelope` and
//! `size`. Everything else (including `:regex`, `:count`/`:value` relations,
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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvalError {
    Unsupported,
    TooLarge,
    InvalidMessage,
    InvalidScript,
    /// [`MAX_WORK`] ran out; `execute` turns this into a plain implicit keep.
    WorkBudget,
}

impl fmt::Display for EvalError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Unsupported => "sieve construct is not supported",
            Self::TooLarge => "sieve evaluation exceeds its bounds",
            Self::InvalidMessage => "message cannot be evaluated",
            Self::InvalidScript => "sieve script cannot be evaluated",
            Self::WorkBudget => "sieve evaluation exceeds its work budget",
        })
    }
}

impl std::error::Error for EvalError {}

/// The bounded facts a script may test.
pub struct MessageView<'a> {
    headers: Vec<(String, String)>,
    pub size: u64,
    pub envelope_from: Option<&'a str>,
    pub envelope_to: &'a str,
}

impl<'a> MessageView<'a> {
    /// Split the header block from `raw` and unfold continuation lines.
    pub fn new(
        raw: &[u8],
        envelope_from: Option<&'a str>,
        envelope_to: &'a str,
    ) -> Result<Self, EvalError> {
        let header_end = raw
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|index| index + 2)
            .or_else(|| {
                raw.windows(2)
                    .position(|window| window == b"\n\n")
                    .map(|index| index + 1)
            })
            .unwrap_or(raw.len());
        if header_end > MAX_HEADER_BYTES {
            return Err(EvalError::TooLarge);
        }
        let text =
            std::str::from_utf8(&raw[..header_end]).map_err(|_| EvalError::InvalidMessage)?;
        let mut headers: Vec<(String, String)> = Vec::new();
        for line in text.split('\n') {
            let line = line.strip_suffix('\r').unwrap_or(line);
            if line.is_empty() {
                break;
            }
            if line.starts_with([' ', '\t']) {
                let Some((_, value)) = headers.last_mut() else {
                    return Err(EvalError::InvalidMessage);
                };
                value.push(' ');
                value.push_str(line.trim());
            } else {
                let Some((name, value)) = line.split_once(':') else {
                    return Err(EvalError::InvalidMessage);
                };
                if headers.len() >= MAX_HEADERS {
                    return Err(EvalError::TooLarge);
                }
                let name = name.trim();
                if name.is_empty() || !name.bytes().all(|byte| byte.is_ascii_graphic()) {
                    return Err(EvalError::InvalidMessage);
                }
                let value = value.trim();
                if value.len() > MAX_HEADER_VALUE_BYTES {
                    return Err(EvalError::TooLarge);
                }
                headers.push((name.to_ascii_lowercase(), value.to_owned()));
            }
        }
        Ok(Self {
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

/// Reject a script that uses a construct this interpreter cannot execute.
pub fn check_supported(script: &Script) -> Result<(), EvalError> {
    check_commands(script.commands())
}

fn check_commands(commands: &[Command]) -> Result<(), EvalError> {
    for command in commands {
        match command {
            Command::Require { .. }
            | Command::Stop { .. }
            | Command::Keep { .. }
            | Command::Discard { .. }
            | Command::FileInto { .. }
            | Command::Redirect { .. }
            | Command::Reject { .. } => {}
            // A MIME reason (:mime) is not supported; plain-text replies are.
            Command::Vacation(vacation) if !vacation.mime => {}
            Command::If {
                arms, otherwise, ..
            } => {
                for arm in arms {
                    check_test(&arm.test)?;
                    check_commands(&arm.block)?;
                }
                if let Some(block) = otherwise {
                    check_commands(block)?;
                }
            }
            _ => return Err(EvalError::Unsupported),
        }
    }
    Ok(())
}

fn check_test(test: &Test) -> Result<(), EvalError> {
    match test {
        Test::True { .. } | Test::False { .. } => Ok(()),
        Test::AllOf { tests, .. } | Test::AnyOf { tests, .. } => {
            for test in tests {
                check_test(test)?;
            }
            Ok(())
        }
        Test::Not { test, .. } => check_test(test),
        Test::Exists { .. } | Test::Header { .. } | Test::Size { .. } => Ok(()),
        Test::Address { options, .. } | Test::Envelope { options, .. } => check_options(options),
        _ => Err(EvalError::Unsupported),
    }
}

fn check_options(options: &MatchOptions) -> Result<(), EvalError> {
    if options.relation.is_some() || options.comparator == Comparator::AsciiNumeric {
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
            });
        }
        result => result?,
    }
    Ok(Outcome {
        implicit_keep: !state.suppressed,
        actions: state.actions,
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

fn extract_addresses(value: &str) -> Result<Vec<String>, EvalError> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut angle = false;
    for character in value.chars() {
        match character {
            '"' => {
                quoted = !quoted;
                current.push(character);
            }
            '<' if !quoted => angle = true,
            '>' if !quoted => angle = false,
            ',' | ';' if !quoted && !angle => {
                push_address(&mut out, &current)?;
                current.clear();
            }
            _ => current.push(character),
        }
    }
    push_address(&mut out, &current)?;
    Ok(out)
}

fn push_address(out: &mut Vec<String>, candidate: &str) -> Result<(), EvalError> {
    let candidate = candidate.trim();
    if candidate.is_empty() {
        return Ok(());
    }
    let inner = match (candidate.find('<'), candidate.rfind('>')) {
        (Some(start), Some(end)) if end > start => candidate[start + 1..end].trim(),
        _ => candidate,
    };
    let Some((local, domain)) = inner.rsplit_once('@') else {
        return Ok(());
    };
    let local = local.trim().trim_matches('"');
    let domain = domain.trim().trim_end_matches('.');
    if local.is_empty() || domain.is_empty() {
        return Ok(());
    }
    if out.len() >= MAX_ADDRESSES_PER_VALUE {
        return Err(EvalError::TooLarge);
    }
    out.push(format!("{local}@{domain}"));
    Ok(())
}

fn any_key(
    value: &str,
    keys: &[String],
    options: &MatchOptions,
    work: &mut u64,
) -> Result<bool, EvalError> {
    // Fold the value once per test, not once per key.
    charge(work, value.len())?;
    let value = casefold(value, options);
    for key in keys {
        if matches_value(&value, key, options, work)? {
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
    fn unsupported_constructs_and_bad_messages_fail_closed() {
        let view = MessageView::new(MESSAGE, None, "alice@example.test").unwrap();
        for source in [
            "require [\"vacation\"];\nvacation :mime \"away\";\n",
            "require [\"fileinto\", \"body\"];\nif body :contains \"x\" { fileinto \"B\"; }\n",
            "require [\"regex\"];\nif header :regex \"subject\" \"H.*\" { keep; }\n",
            "require [\"variables\"];\nset \"x\" \"y\";\n",
        ] {
            let script = script(source);
            assert!(execute(&script, &view).is_err(), "{source}");
        }

        let outcome = run_script("keep;\n", MESSAGE).unwrap();
        assert_eq!(outcome.actions, vec![Action::Keep]);

        let mut giant = vec![b'x'; MAX_HEADER_BYTES + 1];
        giant.extend_from_slice(b"\r\n\r\n");
        assert!(matches!(
            MessageView::new(&giant, None, "a@b"),
            Err(EvalError::TooLarge)
        ));
    }
}
