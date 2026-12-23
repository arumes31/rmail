//! Message list, threads and search.

use super::*;
use std::collections::{HashMap, HashSet};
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
    let address = state.mailbox_address(&headers).unwrap_or_default();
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
    /// The `next` of the page before: go on with older mail.
    pub(super) cursor: Option<String>,
}

/// Largest message whose text a search reads (attachments are not
/// decoded); larger ones match on their headers only.
pub(crate) const SEARCH_READ_BYTES: u64 = 64 * 1024 * 1024;
/// Text a search looks at per message, each of text and text attachments.
pub(crate) const SEARCH_TEXT_BYTES: usize = 1024 * 1024;
/// Hits per page; `next` goes on from the last one.
pub(super) const SEARCH_RESULTS: usize = 200;
/// Message bytes one page may read; past it the hits so far come back with
/// `next` to go on from there.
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
pub(crate) fn unspaced(c: char) -> bool {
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
    /// Size in bytes strictly above / below.
    pub(super) larger: Option<u64>,
    pub(super) smaller: Option<u64>,
    /// `in:` folder as typed (not folded), searched instead of the open one.
    pub(super) folder: Option<String>,
}

/// `5M`, `200K`, `1G` or plain bytes (binary multiples).
fn search_size(value: &str) -> Option<u64> {
    let unit = match value.chars().last()? {
        'k' => 1 << 10,
        'm' => 1 << 20,
        'g' => 1 << 30,
        _ => 1,
    };
    let digits = value.trim_end_matches(['k', 'm', 'g']);
    digits.parse::<u64>().ok()?.checked_mul(unit)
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
            // shortcut: cc: matches To or Cc like to: (the index keeps them
            // as one field); split the field if Cc-only is ever needed.
            ("to" | "cc", v) if !v.is_empty() => terms.to.push(v.to_owned()),
            ("larger" | "smaller", v) => {
                let bytes = search_size(v).ok_or("write sizes like 200K or 5M")?;
                if key == "larger" {
                    terms.larger = Some(bytes);
                } else {
                    terms.smaller = Some(bytes);
                }
            }
            ("in", v) if !v.is_empty() => {
                let name = token[3..].replace('"', "");
                terms.folder = Some(name.trim().to_owned());
            }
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
    let cursor = match query.cursor.as_deref().map(str::parse::<SearchKey>) {
        None => None,
        Some(Ok(key)) => Some(key),
        Some(Err(())) => return reply(StatusCode::BAD_REQUEST, "invalid search cursor"),
    };
    let mut folder = query.folder.unwrap_or_else(|| "INBOX".into());
    let user = state.users.signed_in(&headers).unwrap_or_default();
    let (mut all, trash) = (query.all, query.trash);
    // The index lives in the account's own Maildir: a session reading a
    // mailbox shared with it (read-only) never writes there.
    let own = headers.get(DELEGATE_HEADER).is_none();
    // Ends the account's previous search; dropped with this request (the
    // client gave up or started another), it ends this one.
    let shared = state.clone();
    let run = SearchRun::start(&shared.search_runs, &user);
    let stop = run.stop.clone();
    // The previous search sees its stop flag within one message; wait asynchronously
    // so queued searches do not park blocking OS threads.
    let mut slot = state.searches.try_acquire(&user);
    for _ in 0..SEARCH_SLOT_WAITS {
        if slot.is_some() || stop.load(Ordering::Relaxed) {
            break;
        }
        tokio::time::sleep(SEARCH_SLOT_WAIT).await;
        slot = state.searches.try_acquire(&user);
    }
    let Some(_slot) = slot else {
        return reply(
            StatusCode::TOO_MANY_REQUESTS,
            "too many searches are running; try again in a moment",
        );
    };
    let response = blocking(move || {
        if let Some(name) = &terms.folder {
            // `in:sent` names the folder as listed, any case.
            folder = mailbox
                .entries()
                .ok()
                .and_then(|entries| {
                    entries
                        .into_iter()
                        .find(|entry| entry.name.eq_ignore_ascii_case(name))
                })
                .map_or_else(|| name.clone(), |entry| entry.name);
            all = false;
        }
        let folders = if all {
            searched_folders(&mailbox, trash)?
        } else {
            vec![folder.clone()]
        };
        let index = if own {
            mailbox
                .own_maildir()
                .and_then(crate::search_index::SearchIndex::open)
        } else {
            None
        };
        let (found, next) = search_messages(
            &mailbox,
            &folders,
            all,
            &terms,
            cursor.as_ref(),
            SEARCH_TOTAL_BYTES,
            &stop,
            index,
        )?;
        Ok(Json(json!({
            "folder": if all { Value::Null } else { Value::from(folder) },
            "total": found.len(),
            "messages": found,
            "truncated": next.is_some(),
            "next": next.map(|key| key.to_string()),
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

/// The folders "all folders" searches: every selectable one, without Trash
/// and Junk unless `trash`.
pub(super) fn searched_folders(
    mailbox: &UserMailbox,
    trash: bool,
) -> Result<Vec<String>, Response> {
    Ok(mailbox
        .entries()
        .map_err(mailbox_error)?
        .into_iter()
        .filter(|entry| !has(&entry.attributes, "\\Noselect"))
        .filter(|entry| trash || !trash_or_junk(&entry.name))
        .map(|entry| entry.name)
        .collect())
}

/// A message's place in search order: newest arrival first, then folder
/// name, then highest UID. A page's `next` is the key of its last message;
/// the next page takes only what sorts after it. As text
/// `<arrival>:<uid>:<folder>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SearchKey {
    pub(super) at: i64,
    pub(super) uid: u32,
    pub(super) folder: String,
}

impl SearchKey {
    fn order(&self) -> (std::cmp::Reverse<i64>, &str, std::cmp::Reverse<u32>) {
        (
            std::cmp::Reverse(self.at),
            &self.folder,
            std::cmp::Reverse(self.uid),
        )
    }
}

impl std::fmt::Display for SearchKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}:{}", self.at, self.uid, self.folder)
    }
}

impl std::str::FromStr for SearchKey {
    type Err = ();
    fn from_str(value: &str) -> Result<Self, ()> {
        let mut parts = value.splitn(3, ':');
        let at = parts.next().and_then(|v| v.parse().ok()).ok_or(())?;
        let uid = parts.next().and_then(|v| v.parse().ok()).ok_or(())?;
        let folder = parts.next().filter(|f| !f.is_empty()).ok_or(())?;
        Ok(Self {
            at,
            uid,
            folder: folder.to_owned(),
        })
    }
}

/// Newest-first hits for `terms` in `folders` (each hit with its `folder`
/// when `tag`), after `cursor` if given, and the key to go on from when the
/// page is full, `budget` (message bytes read) ran out or `stop` was set.
/// With an `index`, mail it covers is answered from it without a read, and
/// mail it lacks is read whole and added (up to [`INDEX_READ_BYTES`]);
/// the rest is scanned: flags and dates first, then headers, and a body
/// only for words the headers lack, `body:` terms and `has:attachment`.
#[allow(clippy::too_many_arguments)]
pub(super) fn search_messages(
    mailbox: &UserMailbox,
    folders: &[String],
    tag: bool,
    terms: &SearchTerms,
    cursor: Option<&SearchKey>,
    mut budget: u64,
    stop: &AtomicBool,
    index: Option<crate::search_index::SearchIndex>,
) -> Result<(Vec<Value>, Option<SearchKey>), Response> {
    let mut snapshots = Vec::new();
    for folder in folders {
        match mailbox.snapshot(folder).map_err(mailbox_error)? {
            Some(snapshot) => snapshots.push((folder, snapshot)),
            // A folder gone since the list: nothing to find there.
            None if tag => {}
            None => return Err(mailbox_error(MailboxError::NotFound)),
        }
    }
    let mut index = IndexUse::prepare(index, mailbox, &snapshots, terms);
    // Every candidate of every folder in one order, so pages run newest
    // first across folders; the cheap tests need no read.
    let mut candidates = Vec::new();
    for (folder, snapshot) in &snapshots {
        for message in &snapshot.messages {
            if (terms.unread && has(&message.flags, "\\Seen"))
                || (terms.flagged && !has(&message.flags, "\\Flagged"))
            {
                continue;
            }
            let at = arrival_secs(&message.internal_date);
            if terms.after.is_some_and(|day| at < day)
                || terms.before.is_some_and(|day| at >= day)
                || terms.larger.is_some_and(|bytes| message.size <= bytes)
                || terms.smaller.is_some_and(|bytes| message.size >= bytes)
            {
                continue;
            }
            let key = SearchKey {
                at,
                uid: message.uid,
                folder: (*folder).clone(),
            };
            if cursor.is_some_and(|cursor| key.order() <= cursor.order()) {
                continue;
            }
            candidates.push((key, message));
        }
    }
    candidates.sort_unstable_by(|a, b| a.0.order().cmp(&b.0.order()));
    // Just before `key`: the next page starts with that message.
    let at = |key: &SearchKey| SearchKey {
        uid: key.uid.saturating_add(1),
        ..key.clone()
    };
    let mut found = Vec::new();
    for (i, (key, message)) in candidates.iter().enumerate() {
        if stop.load(Ordering::Relaxed) {
            return Ok((found, Some(at(key))));
        }
        // The first message of a page is always read, so every page makes
        // progress; out of budget later: go on with this message next time.
        let mut unlimited = u64::MAX;
        let paid = if i == 0 { &mut unlimited } else { &mut budget };
        let answer = match index.answer(key, terms) {
            Some(answer) => Some(answer),
            None => match index.grow(mailbox, key, message, paid) {
                Some(Some(doc)) => Some(doc_matches(terms, &doc)),
                Some(None) => None,
                None => search_one(mailbox, &key.folder, message, terms, paid),
            },
        };
        let Some(answer) = answer else {
            return Ok((found, Some(at(key))));
        };
        let Some(in_attachment) = answer else {
            continue;
        };
        let mut hit = summary(message);
        if in_attachment {
            hit["in_attachment"] = Value::Bool(true);
        }
        if tag {
            hit["folder"] = Value::from(key.folder.clone());
        }
        found.push(hit);
        if found.len() >= SEARCH_RESULTS {
            let more = i + 1 < candidates.len();
            return Ok((found, more.then(|| key.clone())));
        }
    }
    Ok((found, None))
}

/// Mail one search may read whole to add it to the index (also charged to
/// the page's budget); a mailbox is indexed over several searches.
pub(super) const INDEX_READ_BYTES: u64 = 64 * 1024 * 1024;

/// `(folder, UID)` of messages the index found.
type Hits = HashSet<(String, u32)>;

/// The index during one search: what it covers, what matched in it, and
/// how much more may be read to grow it. Without one, everything is scanned.
#[derive(Default)]
struct IndexUse {
    index: Option<crate::search_index::SearchIndex>,
    /// `(folder, UID)` covered, with whether it has an attachment.
    covered: HashMap<(String, u32), bool>,
    /// Covered mail matching every text term, and that outside text
    /// attachments (`None`: no text terms, all covered mail matches).
    matched: Option<(Hits, Hits)>,
    left: u64,
}

impl IndexUse {
    fn prepare(
        index: Option<crate::search_index::SearchIndex>,
        mailbox: &UserMailbox,
        snapshots: &[(&String, crate::imap::MailboxSnapshot)],
        terms: &SearchTerms,
    ) -> Self {
        let Some(mut index) = index else {
            return Self::default();
        };
        // A term the index cannot answer like the scan: scan all of it.
        let query = crate::search_index::query(
            &terms.from,
            &terms.to,
            &terms.subject,
            &terms.body,
            &terms.words,
        );
        if query == crate::search_index::Query::Unusable {
            return Self::default();
        }
        let mut covered = HashMap::new();
        let ready = (|| -> rusqlite::Result<_> {
            // Unlisted folders leave the index; no list, nothing leaves.
            if let Ok(entries) = mailbox.entries() {
                let own: HashSet<String> = entries
                    .into_iter()
                    .map(|entry| entry.name)
                    .filter(|name| !mailbox.is_shared_folder(name))
                    .collect();
                index.keep_folders(&own)?;
            }
            for (folder, snapshot) in snapshots {
                if mailbox.is_shared_folder(folder) {
                    continue;
                }
                let uids = snapshot.messages.iter().map(|m| m.uid).collect();
                for (uid, attachment) in index.sync_folder(folder, snapshot.uid_validity, &uids)? {
                    covered.insert((folder.to_string(), uid), attachment);
                }
            }
            Ok(match &query {
                crate::search_index::Query::Text { all, outside } => {
                    Some((index.matching(all)?, index.matching(outside)?))
                }
                _ => None,
            })
        })();
        match ready {
            Ok(matched) => Self {
                index: Some(index),
                covered,
                matched,
                left: INDEX_READ_BYTES,
            },
            Err(error) => {
                index.fail(&error);
                Self::default()
            }
        }
    }

    /// The answer for a covered message, as [`doc_matches`] gives it.
    fn answer(&self, key: &SearchKey, terms: &SearchTerms) -> Option<Option<bool>> {
        let id = (key.folder.clone(), key.uid);
        let attachment = *self.covered.get(&id)?;
        if terms.attachment && !attachment {
            return Some(None);
        }
        Some(match &self.matched {
            None => Some(false),
            Some((all, outside)) => all.contains(&id).then(|| !outside.contains(&id)),
        })
    }

    /// Read a message the index lacks, add it and return its fields.
    /// `None`: not indexed here (no index, shared folder, too large, no
    /// room or read allowance left): scan it. `Some(None)`: out of budget.
    fn grow(
        &mut self,
        mailbox: &UserMailbox,
        key: &SearchKey,
        message: &Message,
        budget: &mut u64,
    ) -> Option<Option<crate::search_index::Doc>> {
        let index = self.index.as_mut().filter(|index| index.has_room())?;
        if message.size > SEARCH_READ_BYTES
            || message.size > self.left
            || mailbox.is_shared_folder(&key.folder)
        {
            return None;
        }
        let Some(left) = budget.checked_sub(message.size) else {
            return Some(None);
        };
        *budget = left;
        self.left -= message.size;
        let mut full = message.clone();
        mailbox.load_body(&key.folder, &mut full).ok()?;
        let fields = crate::mime::header_fields(crate::mime::split(&full.raw).0);
        let parts = crate::mime::text_parts(&full.raw);
        let doc = document(&fields, Some(&parts));
        if let Err(error) = index.add(&key.folder, key.uid, &doc)
            && let Some(index) = self.index.take()
        {
            index.fail(&error);
        }
        Some(Some(doc))
    }
}

/// A message's searchable fields, folded; text only when `parts` are given.
fn document(
    fields: &[(String, String)],
    parts: Option<&[crate::mime::Part]>,
) -> crate::search_index::Doc {
    let field = |name: &str| {
        fold(
            &crate::mime::header(fields, name)
                .map(crate::mime::decode_words)
                .unwrap_or_default(),
        )
    };
    let (text, attached) = parts.map(searchable_text).unwrap_or_default();
    crate::search_index::Doc {
        from: field("from"),
        to: format!("{} {}", field("to"), field("cc")),
        subject: field("subject"),
        text: fold(&text),
        attached: fold(&attached),
        attachment: parts.is_some_and(|parts| parts.iter().any(listed_attachment)),
    }
}

/// Whether a whole document matches `terms` (`None`: no), and whether only
/// with its text attachments. Flags and dates are checked by the caller.
fn doc_matches(terms: &SearchTerms, doc: &crate::search_index::Doc) -> Option<bool> {
    let all_in = |wanted: &[String], text: &str| wanted.iter().all(|w| has_word(text, w));
    if !all_in(&terms.from, &doc.from)
        || !all_in(&terms.to, &doc.to)
        || !all_in(&terms.subject, &doc.subject)
        || (terms.attachment && !doc.attachment)
    {
        return None;
    }
    let headers = format!("{} {} {}", doc.from, doc.to, doc.subject);
    let open: Vec<&String> = terms
        .words
        .iter()
        .filter(|w| !has_word(&headers, w))
        .chain(&terms.body)
        .collect();
    if open.iter().all(|w| has_word(&doc.text, w)) {
        return Some(false);
    }
    open.iter()
        .all(|w| has_word(&doc.text, w) || has_word(&doc.attached, w))
        .then_some(true)
}

/// The scan of one message: `Some(answer)` as [`doc_matches`] gives it, or
/// `None` when `budget` cannot pay for reading it. Reads the body only when
/// the headers do not decide.
fn search_one(
    mailbox: &UserMailbox,
    folder: &str,
    message: &Message,
    terms: &SearchTerms,
    budget: &mut u64,
) -> Option<Option<bool>> {
    let head = head_of(message);
    // What head_of read: the header prefix of the file, not just the header.
    let read = if message.raw.is_empty() {
        HEADER_PREFIX_BYTES.min(message.size)
    } else {
        head.len() as u64
    };
    *budget = budget.checked_sub(read)?;
    let fields = crate::mime::header_fields(&head);
    let mut doc = document(&fields, None);
    let all_in = |wanted: &[String], text: &str| wanted.iter().all(|w| has_word(text, w));
    if !all_in(&terms.from, &doc.from)
        || !all_in(&terms.to, &doc.to)
        || !all_in(&terms.subject, &doc.subject)
    {
        return Some(None);
    }
    let headers = format!("{} {} {}", doc.from, doc.to, doc.subject);
    let needs_text = !terms.body.is_empty() || terms.words.iter().any(|w| !has_word(&headers, w));
    if !needs_text && !terms.attachment {
        return Some(Some(false));
    }
    if message.size > SEARCH_READ_BYTES {
        // shortcut: too large to read; has:attachment falls back to the
        // top-level type, the row paperclip's own test.
        let mixed = crate::mime::header(&fields, "content-type").is_some_and(|t| {
            t.trim_start()
                .to_ascii_lowercase()
                .starts_with("multipart/mixed")
        });
        return Some((!needs_text && mixed).then_some(false));
    }
    *budget = budget.checked_sub(message.size)?;
    let Some(parts) = search_parts(mailbox, folder, message) else {
        return Some(None);
    };
    doc = document(&fields, Some(&parts));
    Some(doc_matches(terms, &doc))
}

/// A message's parts for search: text parts decoded, attachments listed
/// (type, name) but not decoded. `None` if unreadable or larger than
/// [`SEARCH_READ_BYTES`].
pub(crate) fn search_parts(
    mailbox: &impl crate::imap::Mailbox,
    folder: &str,
    message: &Message,
) -> Option<Vec<crate::mime::Part>> {
    if message.size > SEARCH_READ_BYTES {
        return None;
    }
    let mut full = message.clone();
    mailbox.load_body(folder, &mut full).ok()?;
    Some(crate::mime::text_parts(&full.raw))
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
        if text.len() >= SEARCH_TEXT_BYTES && attached.len() >= SEARCH_TEXT_BYTES {
            break;
        }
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
    let cap = |mut value: String| {
        if value.len() > SEARCH_TEXT_BYTES {
            let mut end = SEARCH_TEXT_BYTES;
            while !value.is_char_boundary(end) {
                end -= 1;
            }
            value.truncate(end);
        }
        value.to_lowercase()
    };
    (cap(text), cap(attached))
}
