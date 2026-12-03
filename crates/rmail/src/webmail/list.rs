//! Message list, threads and search.

use super::*;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Deserialize)]
pub(super) struct ListQuery {
    pub(super) folder: Option<String>,
    pub(super) offset: Option<usize>,
    pub(super) limit: Option<usize>,
}

/// Header block of a message without reading all of it.
pub(crate) fn head_of(message: &Message) -> Vec<u8> {
    if !message.raw.is_empty() {
        return crate::mime::split(&message.raw).0.to_vec();
    }
    let Some(path) = &message.source else {
        return Vec::new();
    };
    let mut prefix = Vec::new();
    if let Ok(file) = std::fs::File::open(path) {
        let _ = file.take(HEADER_PREFIX_BYTES).read_to_end(&mut prefix);
    }
    crate::mime::split(&prefix).0.to_vec()
}

pub(super) fn summary(message: &Message) -> Value {
    summarize(message).0
}

/// What conversation grouping needs from one message.
#[derive(Debug, Default)]
pub(super) struct ThreadHeaders {
    pub(super) id: Option<String>,
    /// In-Reply-To and References message IDs.
    pub(super) parents: Vec<String>,
    pub(super) subject: String,
    pub(super) is_reply: bool,
    /// Lowercased From address and all From/To/Cc addresses.
    pub(super) from: Option<String>,
    pub(super) people: Vec<String>,
}

/// The `<...>` message IDs in a header value (bounded).
pub(crate) fn message_ids(value: &str) -> Vec<String> {
    value
        .split('<')
        .skip(1)
        .filter_map(|rest| rest.split_once('>'))
        .map(|(id, _)| id.trim().to_owned())
        .filter(|id| !id.is_empty() && id.len() <= 250)
        .take(50)
        .collect()
}

/// Subject without reply/forward prefixes, lowercased; and whether it had one.
pub(super) fn base_subject(subject: &str) -> (String, bool) {
    let mut rest = subject.trim();
    let mut prefixed = false;
    loop {
        let lower = rest.to_ascii_lowercase();
        let Some(len) = ["re:", "fw:", "fwd:", "aw:", "wg:"]
            .iter()
            .find(|p| lower.starts_with(*p))
            .map(|p| p.len())
        else {
            break;
        };
        rest = rest[len..].trim_start();
        prefixed = true;
    }
    (rest.to_lowercase(), prefixed)
}

/// For each message, the index of the first (newest, the list is newest
/// first) message of its conversation: linked by Message-ID, In-Reply-To and
/// References; replies without those headers join the newest same-subject
/// message they share a correspondent with (their sender is among its
/// addresses or the other way round; the mailbox `owner` addresses (own
/// address and send-as identities, lowercase) are in every message and do not
/// count), so strangers' mail never merges.
pub(super) fn thread_groups(items: &[ThreadHeaders], owner: &[String]) -> Vec<usize> {
    fn root(parent: &mut [usize], mut i: usize) -> usize {
        while parent[i] != i {
            parent[i] = parent[parent[i]];
            i = parent[i];
        }
        i
    }
    fn join(parent: &mut [usize], a: usize, b: usize) {
        let (a, b) = (root(parent, a), root(parent, b));
        parent[a.max(b)] = a.min(b);
    }
    let mut parent: Vec<usize> = (0..items.len()).collect();
    let mut seen: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for (i, item) in items.iter().enumerate() {
        for id in item.id.iter().chain(&item.parents) {
            match seen.get(id.as_str()) {
                Some(&j) => join(&mut parent, i, j),
                None => {
                    seen.insert(id.as_str(), i);
                }
            }
        }
    }
    let knows = |a: &ThreadHeaders, b: &ThreadHeaders| {
        a.from
            .as_ref()
            .is_some_and(|from| !owner.contains(from) && b.people.contains(from))
    };
    for (i, item) in items.iter().enumerate() {
        if !item.is_reply || !item.parents.is_empty() || item.subject.is_empty() {
            continue;
        }
        if let Some(j) = (0..items.len()).find(|&j| {
            j != i
                && items[j].subject == item.subject
                && (knows(item, &items[j]) || knows(&items[j], item))
        }) {
            join(&mut parent, i, j);
        }
    }
    (0..items.len()).map(|i| root(&mut parent, i)).collect()
}

/// Keyword flags (`$Pinned`, labels), without the `\` system flags.
pub(super) fn keywords(flags: &[String]) -> Vec<&str> {
    flags
        .iter()
        .filter(|flag| !flag.starts_with('\\'))
        .map(String::as_str)
        .collect()
}

/// Keyword the webmail pins messages with; pinned mail lists first.
pub(super) const PINNED: &str = "$Pinned";

pub(super) fn summarize(message: &Message) -> (Value, ThreadHeaders) {
    let fields = crate::mime::header_fields(&head_of(message));
    let field = |name: &str| {
        crate::mime::header(&fields, name)
            .map(crate::mime::decode_words)
            .unwrap_or_default()
    };
    let (subject, is_reply) = base_subject(&field("subject"));
    let raw = |name: &str| crate::mime::header(&fields, name).unwrap_or("");
    let mut parents = message_ids(raw("in-reply-to"));
    parents.extend(message_ids(raw("references")));
    let from = crate::activesync::addresses(raw("from")).into_iter().next();
    let mut people = crate::activesync::addresses(raw("from"));
    people.extend(crate::activesync::addresses(raw("to")));
    people.extend(crate::activesync::addresses(raw("cc")));
    let thread = ThreadHeaders {
        id: message_ids(raw("message-id")).into_iter().next(),
        parents,
        subject,
        is_reply,
        from,
        people,
    };
    let content_type = field("content-type").to_ascii_lowercase();
    let value = json!({
        "uid": message.uid,
        "from": field("from"),
        "to": field("to"),
        "subject": field("subject"),
        "date": field("date"),
        "internal_date": message.internal_date,
        "size": message.size,
        "seen": has(&message.flags, "\\Seen"),
        "flagged": has(&message.flags, "\\Flagged"),
        "answered": has(&message.flags, "\\Answered"),
        "attachments": content_type.starts_with("multipart/mixed"),
        "keywords": keywords(&message.flags),
    });
    (value, thread)
}

pub(super) async fn messages(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Query(query): Query<ListQuery>,
) -> Response {
    let mailbox = match state.open(&headers) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    let folder = query.folder.unwrap_or_else(|| "INBOX".into());
    let offset = query.offset.unwrap_or(0);
    let limit = query.limit.unwrap_or(50).clamp(1, MAX_PAGE);
    let address = state.users.signed_in(&headers).unwrap_or_default();
    let mut owner = match &state.pool {
        Some(pool) => identity_list(pool, &address).await,
        None => vec![address],
    };
    owner.iter_mut().for_each(|a| a.make_ascii_lowercase());
    blocking(move || {
        let snapshot = mailbox
            .snapshot(&folder)
            .map_err(mailbox_error)?
            .ok_or_else(|| mailbox_error(MailboxError::NotFound))?;
        let total = snapshot.messages.len();
        // Newest first with pinned mail ahead, one order for every page, so
        // offsets stay consistent and pinned mail never repeats.
        let (pinned, rest): (Vec<&Message>, Vec<&Message>) = snapshot
            .messages
            .iter()
            .rev()
            .partition(|m| has(&m.flags, PINNED));
        let (mut page, threads): (Vec<Value>, Vec<ThreadHeaders>) = pinned
            .into_iter()
            .chain(rest)
            .skip(offset)
            .take(limit)
            .map(summarize)
            .unzip();
        // shortcut: conversations are grouped within one page, not across
        // the whole folder; the client asks for large pages in that view.
        let groups = thread_groups(&threads, &owner);
        let uids: Vec<Value> = page.iter().map(|m| m["uid"].clone()).collect();
        for (row, group) in page.iter_mut().zip(groups) {
            row["thread"] = uids[group].clone();
        }
        Ok(Json(json!({ "folder": folder, "total": total, "messages": page })).into_response())
    })
    .await
}

#[derive(Deserialize)]
pub(super) struct SearchQuery {
    pub(super) folder: Option<String>,
    pub(super) q: String,
    /// Search every folder (one shared byte budget) instead of `folder`.
    #[serde(default)]
    pub(super) all: bool,
    /// With `all`: Trash and Junk too (left out by default).
    #[serde(default)]
    pub(super) trash: bool,
}

/// Bodies above this size are matched on their headers only.
pub(crate) const SEARCH_BODY_BYTES: u64 = 256 * 1024;
pub(super) const SEARCH_RESULTS: usize = 200;
/// Message bytes one search may read; past it the hits so far come back
/// with `truncated: true`.
pub(crate) const SEARCH_TOTAL_BYTES: u64 = 256 * 1024 * 1024;

/// Longest query and most terms (words, phrases, operators) one search takes.
pub(super) const SEARCH_QUERY_BYTES: usize = 500;
pub(super) const SEARCH_TERMS: usize = 20;

/// Search form of text: lowercase, accents and other marks removed (é→e,
/// ü→u), ß→ss and a few letters without a decomposition mapped likewise.
/// Query, mail and the reader's highlighting (`fold` in web-core.js) all
/// use this form, so "muller" finds "Müller".
pub(crate) fn fold(text: &str) -> String {
    use unicode_normalization::UnicodeNormalization as _;
    if text.is_ascii() {
        return text.to_ascii_lowercase();
    }
    let mut out = String::with_capacity(text.len());
    // Decomposed first, so compatibility forms (Ⅻ, ﬁ) are lowercased too.
    for c in text.nfkd().flat_map(char::to_lowercase) {
        match c {
            _ if unicode_normalization::char::is_combining_mark(c) => {}
            'ß' => out.push_str("ss"),
            'æ' => out.push_str("ae"),
            'œ' => out.push_str("oe"),
            'þ' => out.push_str("th"),
            'ø' => out.push('o'),
            'ł' => out.push('l'),
            'đ' => out.push('d'),
            'ı' => out.push('i'),
            // Final sigma: context-dependent lowercasing must not matter.
            'ς' => out.push('σ'),
            _ => out.push(c),
        }
    }
    out
}

/// `needle` occurs in `text` where a word starts: "art" finds "Article",
/// not "start"; "invoic" still finds "invoices". A needle starting with a
/// non-word character or in a script written without spaces (Chinese,
/// Japanese, Korean, Thai...) matches anywhere. Both are [`fold`]ed.
pub(crate) fn has_word(text: &str, needle: &str) -> bool {
    let word = |c: char| c.is_alphanumeric();
    let anywhere = needle
        .chars()
        .next()
        .is_none_or(|c| !word(c) || unspaced(c));
    let mut from = 0;
    while let Some(i) = text[from..].find(needle) {
        let at = from + i;
        if anywhere || !text[..at].chars().next_back().is_some_and(word) {
            return true;
        }
        from = at + text[at..].chars().next().map_or(1, char::len_utf8);
    }
    false
}

/// A letter of a script written without spaces between words (Han, kana,
/// Hangul, Thai, Lao, Khmer, Myanmar); `UNSPACED` in web-reader.js.
fn unspaced(c: char) -> bool {
    matches!(u32::from(c),
        0x0E00..=0x0EFF | 0x1000..=0x109F | 0x1100..=0x11FF | 0x1780..=0x17FF
        | 0x19E0..=0x19FF | 0x2E80..=0x2FDF | 0x3005..=0x3007 | 0x3021..=0x3029
        | 0x3038..=0x303B | 0x3040..=0x30FF | 0x3130..=0x318F | 0x31F0..=0x31FF
        | 0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xA960..=0xA97F | 0xA9E0..=0xA9FF
        | 0xAA60..=0xAA7F | 0xAC00..=0xD7FF | 0xF900..=0xFAFF | 0xFF66..=0xFFDC
        | 0x20000..=0x3FFFF)
}

/// A parsed search query: every term must match (AND). Values are [`fold`]ed.
#[derive(Debug, Default, PartialEq)]
pub(super) struct SearchTerms {
    pub(super) from: Vec<String>,
    /// To or Cc.
    pub(super) to: Vec<String>,
    pub(super) subject: Vec<String>,
    /// Message text or text attachments.
    pub(super) body: Vec<String>,
    /// Plain words and "phrases": headers, text or text attachments.
    pub(super) words: Vec<String>,
    pub(super) attachment: bool,
    pub(super) unread: bool,
    pub(super) flagged: bool,
    /// Arrival (internal date) on or after this day, Unix seconds UTC.
    pub(super) after: Option<i64>,
    /// Arrival strictly before this day, Unix seconds UTC.
    pub(super) before: Option<i64>,
}

/// `from:a to:b subject:"two words" body:x has:attachment is:unread
/// is:flagged before:2026-01-31 after:2026-01-01 plain "a phrase"`;
/// unknown `x:` tokens are plain words.
pub(super) fn parse_search(q: &str) -> Result<SearchTerms, &'static str> {
    if q.len() > SEARCH_QUERY_BYTES {
        return Err("the search is too long");
    }
    let mut terms = SearchTerms::default();
    let mut rest = q.trim();
    let mut count = 0;
    while !rest.is_empty() {
        // One token: up to whitespace outside double quotes.
        let mut quoted = false;
        let end = rest
            .char_indices()
            .find(|&(_, c)| {
                if c == '"' {
                    quoted = !quoted;
                }
                c.is_whitespace() && !quoted
            })
            .map_or(rest.len(), |(i, _)| i);
        let token = &rest[..end];
        rest = rest[end..].trim_start();
        count += 1;
        if count > SEARCH_TERMS {
            return Err("too many search terms");
        }
        let unquote = |value: &str| fold(value.replace('"', "").trim());
        let (key, value) = match token.split_once(':') {
            Some((key, value)) if !key.contains('"') => (key.to_ascii_lowercase(), unquote(value)),
            _ => (String::new(), String::new()),
        };
        match (key.as_str(), value.as_str()) {
            ("from", v) if !v.is_empty() => terms.from.push(v.to_owned()),
            ("to", v) if !v.is_empty() => terms.to.push(v.to_owned()),
            ("subject", v) if !v.is_empty() => terms.subject.push(v.to_owned()),
            ("body", v) if !v.is_empty() => terms.body.push(v.to_owned()),
            ("has", "attachment") => terms.attachment = true,
            ("is", "unread") => terms.unread = true,
            ("is", "flagged") => terms.flagged = true,
            ("before" | "after", v) => {
                let day = search_day(v).ok_or("write dates as YYYY-MM-DD")?;
                if key == "before" {
                    terms.before = Some(day);
                } else {
                    terms.after = Some(day);
                }
            }
            _ => {
                let word = unquote(token);
                if !word.is_empty() {
                    terms.words.push(word);
                }
            }
        }
    }
    if terms == SearchTerms::default() {
        return Err("enter what to search for");
    }
    Ok(terms)
}

/// `YYYY-MM-DD` as Unix seconds at 00:00 UTC.
pub(super) fn search_day(value: &str) -> Option<i64> {
    let mut parts = value.splitn(3, '-').map(|p| p.parse::<i64>().ok());
    let (y, m, d) = (parts.next()??, parts.next()??, parts.next()??);
    let days = crate::util::days_from_civil(y, m, d);
    // A real calendar day: 2026-02-30 would come back as 2026-03-02.
    let real =
        crate::util::civil_from_days(days) == (y, u32::try_from(m).ok()?, u32::try_from(d).ok()?);
    (value.len() == 10 && real).then_some(days * 86_400)
}

/// IMAP internal date (arrival) as Unix seconds; 0 if unreadable.
pub(super) fn arrival_secs(internal_date: &str) -> i64 {
    crate::imap::parse_internal_date(internal_date)
        .and_then(|at| at.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

pub(super) async fn search(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Query(query): Query<SearchQuery>,
) -> Response {
    let mailbox = match state.open(&headers) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    let terms = match parse_search(&query.q) {
        Ok(terms) => terms,
        Err(problem) => return reply(StatusCode::BAD_REQUEST, problem),
    };
    let folder = query.folder.unwrap_or_else(|| "INBOX".into());
    let user = state.users.signed_in(&headers).unwrap_or_default();
    let (all, trash) = (query.all, query.trash);
    // Ends the account's previous search; dropped with this request (the
    // client gave up or started another), it ends this one.
    let shared = state.clone();
    let run = SearchRun::start(&shared.search_runs, &user);
    let stop = run.stop.clone();
    let response = blocking(move || {
        // The previous search sees its stop flag within one message.
        let mut slot = state.searches.try_acquire(&user);
        for _ in 0..SEARCH_SLOT_WAITS {
            if slot.is_some() || stop.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(SEARCH_SLOT_WAIT);
            slot = state.searches.try_acquire(&user);
        }
        let Some(_slot) = slot else {
            return Err(reply(
                StatusCode::TOO_MANY_REQUESTS,
                "too many searches are running; try again in a moment",
            ));
        };
        let (found, truncated) = if all {
            search_all(&mailbox, &terms, trash, SEARCH_TOTAL_BYTES, &stop)?
        } else {
            search_folder(&mailbox, &folder, &terms, SEARCH_TOTAL_BYTES, &stop)?
        };
        Ok(Json(json!({
            "folder": if all { Value::Null } else { Value::from(folder) },
            "total": found.len(),
            "messages": found,
            "truncated": truncated,
            "terms": terms.words.iter().chain(&terms.body).collect::<Vec<_>>(),
        }))
        .into_response())
    })
    .await;
    drop(run);
    response
}

/// How long a new search waits for the account's previous one to stop.
const SEARCH_SLOT_WAITS: u32 = 100;
const SEARCH_SLOT_WAIT: std::time::Duration = std::time::Duration::from_millis(20);

/// Each account's running search, by lowercase login.
pub(super) type SearchRuns = std::sync::Mutex<HashMap<String, Arc<AtomicBool>>>;

/// The account's running search: starting one stops the one before, and
/// dropping it (the request ended or went away) stops it.
pub(super) struct SearchRun<'a> {
    runs: &'a SearchRuns,
    user: String,
    pub(super) stop: Arc<AtomicBool>,
}

impl<'a> SearchRun<'a> {
    pub(super) fn start(runs: &'a SearchRuns, user: &str) -> Self {
        let user = user.to_ascii_lowercase();
        let stop = Arc::new(AtomicBool::new(false));
        if let Some(previous) = lock(runs).insert(user.clone(), stop.clone()) {
            previous.store(true, Ordering::Relaxed);
        }
        Self { runs, user, stop }
    }
}

impl Drop for SearchRun<'_> {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let mut runs = lock(self.runs);
        if runs
            .get(&self.user)
            .is_some_and(|s| Arc::ptr_eq(s, &self.stop))
        {
            runs.remove(&self.user);
        }
    }
}

fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Trash and Junk (and folders inside them), which "all folders" leaves
/// out unless asked.
pub(super) fn trash_or_junk(folder: &str) -> bool {
    let top = folder.split('.').next().unwrap_or(folder);
    top.eq_ignore_ascii_case("Trash") || top.eq_ignore_ascii_case("Junk")
}

/// Hits in every folder (without Trash and Junk unless `trash`), newest
/// first overall, each with its `folder`; one byte budget for all of them.
pub(super) fn search_all(
    mailbox: &UserMailbox,
    terms: &SearchTerms,
    trash: bool,
    mut budget: u64,
    stop: &AtomicBool,
) -> Result<(Vec<Value>, bool), Response> {
    let mut found = Vec::new();
    let mut truncated = false;
    for entry in mailbox.entries().map_err(mailbox_error)? {
        if !trash && trash_or_junk(&entry.name) {
            continue;
        }
        let (hits, cut) = search_budgeted(mailbox, &entry.name, terms, &mut budget, stop)?;
        found.extend(hits.into_iter().map(|mut hit| {
            hit["folder"] = Value::from(entry.name.clone());
            hit
        }));
        // Every folder is searched (each yields at most SEARCH_RESULTS) so the
        // newest hits win whatever the folder order; only the budget stops early.
        if cut {
            truncated = true;
            break;
        }
    }
    truncated |= found.len() >= SEARCH_RESULTS;
    found.sort_by_key(|hit| {
        std::cmp::Reverse(arrival_secs(hit["internal_date"].as_str().unwrap_or("")))
    });
    found.truncate(SEARCH_RESULTS);
    Ok((found, truncated))
}

/// Newest-first hits for `terms`, and whether `budget` (message bytes
/// read) ran out before the folder was fully searched.
pub(super) fn search_folder(
    mailbox: &UserMailbox,
    folder: &str,
    terms: &SearchTerms,
    mut budget: u64,
    stop: &AtomicBool,
) -> Result<(Vec<Value>, bool), Response> {
    search_budgeted(mailbox, folder, terms, &mut budget, stop)
}

/// [`search_folder`] drawing on a budget shared with other folders. Flags
/// and dates are checked first, then headers; a body is read only for words
/// the headers lack and for `body:` terms. `stop` ends it early (truncated).
pub(super) fn search_budgeted(
    mailbox: &UserMailbox,
    folder: &str,
    terms: &SearchTerms,
    budget: &mut u64,
    stop: &AtomicBool,
) -> Result<(Vec<Value>, bool), Response> {
    let snapshot = mailbox
        .snapshot(folder)
        .map_err(mailbox_error)?
        .ok_or_else(|| mailbox_error(MailboxError::NotFound))?;
    let all_in = |wanted: &[String], text: &str| wanted.iter().all(|w| has_word(text, w));
    let mut found = Vec::new();
    for message in snapshot.messages.iter().rev() {
        if stop.load(Ordering::Relaxed) {
            return Ok((found, true));
        }
        if (terms.unread && has(&message.flags, "\\Seen"))
            || (terms.flagged && !has(&message.flags, "\\Flagged"))
        {
            continue;
        }
        if terms.after.is_some() || terms.before.is_some() {
            let at = arrival_secs(&message.internal_date);
            if terms.after.is_some_and(|day| at < day) || terms.before.is_some_and(|day| at >= day)
            {
                continue;
            }
        }
        let head = head_of(message);
        let Some(left) = budget.checked_sub(head.len() as u64) else {
            return Ok((found, true));
        };
        *budget = left;
        let fields = crate::mime::header_fields(&head);
        let field = |name: &str| {
            fold(
                &crate::mime::header(&fields, name)
                    .map(crate::mime::decode_words)
                    .unwrap_or_default(),
            )
        };
        let (from, subject) = (field("from"), field("subject"));
        let to = format!("{} {}", field("to"), field("cc"));
        if !all_in(&terms.from, &from)
            || !all_in(&terms.to, &to)
            || !all_in(&terms.subject, &subject)
        {
            continue;
        }
        let headers = format!("{from} {to} {subject}");
        let open: Vec<String> = terms
            .words
            .iter()
            .filter(|w| !has_word(&headers, w))
            .chain(&terms.body)
            .cloned()
            .collect();
        let mut in_attachment = false;
        if message.size > SEARCH_BODY_BYTES {
            // shortcut: too large to parse; has:attachment falls back to the
            // top-level type, the row paperclip's own test.
            if !open.is_empty()
                || (terms.attachment && !field("content-type").starts_with("multipart/mixed"))
            {
                continue;
            }
        } else if !open.is_empty() || terms.attachment {
            let Some(left) = budget.checked_sub(message.size) else {
                return Ok((found, true));
            };
            *budget = left;
            let mut full = message.clone();
            if mailbox.load_body(folder, &mut full).is_err() {
                continue;
            }
            let parts = crate::mime::parts(&full.raw);
            // The reading pane's attachment list: what has:attachment means.
            if terms.attachment && !parts.iter().any(listed_attachment) {
                continue;
            }
            let (text, attached) = searchable_text(&parts);
            let (text, attached) = (fold(&text), fold(&attached));
            if !all_in(&open, &text) {
                if !open
                    .iter()
                    .all(|w| has_word(&text, w) || has_word(&attached, w))
                {
                    continue;
                }
                in_attachment = true;
            }
        }
        let mut hit = summary(message);
        if in_attachment {
            hit["in_attachment"] = Value::Bool(true);
        }
        found.push(hit);
        if found.len() >= SEARCH_RESULTS {
            break;
        }
    }
    Ok((found, false))
}

/// Lowercase text of a message's text parts, and of its text attachments
/// (HTML as visible text; a forwarded message's headers and text).
/// shortcut: PDFs and office files are not read (no parser in the tree).
pub(crate) fn searchable_text(parts: &[crate::mime::Part]) -> (String, String) {
    fn attachment_text(part: &crate::mime::Part) -> String {
        if part.media_type == "text/html" {
            crate::sieve_exec::html_text(&part.text())
        } else {
            part.text()
        }
    }
    let (mut text, mut attached) = (String::new(), String::new());
    for part in parts {
        if !part.attachment && part.media_type.starts_with("text/") {
            text.push_str(&attachment_text(part));
            text.push(' ');
        } else if part.media_type == "message/rfc822" {
            let fields = crate::mime::header_fields(crate::mime::split(&part.body).0);
            for name in ["from", "to", "cc", "subject"] {
                if let Some(value) = crate::mime::header(&fields, name) {
                    attached.push_str(&crate::mime::decode_words(value));
                    attached.push(' ');
                }
            }
            for inner in crate::mime::parts(&part.body) {
                if !inner.attachment && inner.media_type.starts_with("text/") {
                    attached.push_str(&attachment_text(&inner));
                    attached.push(' ');
                }
            }
        } else if part.media_type.starts_with("text/") {
            attached.push_str(&attachment_text(part));
            attached.push(' ');
        }
    }
    (text.to_lowercase(), attached.to_lowercase())
}
