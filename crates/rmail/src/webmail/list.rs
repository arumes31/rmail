//! Message list, threads and search.

use super::*;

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

/// A parsed search query: every term must match (AND). Values are lowercase.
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
        let unquote = |value: &str| value.replace('"', "").trim().to_lowercase();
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
    let all = query.all;
    blocking(move || {
        let Some(_slot) = state.searches.try_acquire(&user) else {
            return Err(reply(
                StatusCode::TOO_MANY_REQUESTS,
                "a search is already running; try again in a moment",
            ));
        };
        let (found, truncated) = if all {
            search_all(&mailbox, &terms, SEARCH_TOTAL_BYTES)?
        } else {
            search_folder(&mailbox, &folder, &terms, SEARCH_TOTAL_BYTES)?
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
    .await
}

/// Hits in every folder, newest first overall, each with its `folder`;
/// one byte budget for all of them.
pub(super) fn search_all(
    mailbox: &UserMailbox,
    terms: &SearchTerms,
    mut budget: u64,
) -> Result<(Vec<Value>, bool), Response> {
    let mut found = Vec::new();
    let mut truncated = false;
    for entry in mailbox.entries().map_err(mailbox_error)? {
        let (hits, cut) = search_budgeted(mailbox, &entry.name, terms, &mut budget)?;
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
) -> Result<(Vec<Value>, bool), Response> {
    search_budgeted(mailbox, folder, terms, &mut budget)
}

/// [`search_folder`] drawing on a budget shared with other folders. Flags
/// and dates are checked first, then headers; a body is read only for words
/// the headers lack and for `body:` terms.
pub(super) fn search_budgeted(
    mailbox: &UserMailbox,
    folder: &str,
    terms: &SearchTerms,
    budget: &mut u64,
) -> Result<(Vec<Value>, bool), Response> {
    let snapshot = mailbox
        .snapshot(folder)
        .map_err(mailbox_error)?
        .ok_or_else(|| mailbox_error(MailboxError::NotFound))?;
    let all_in = |wanted: &[String], text: &str| wanted.iter().all(|w| text.contains(w.as_str()));
    let mut found = Vec::new();
    for message in snapshot.messages.iter().rev() {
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
            crate::mime::header(&fields, name)
                .map(crate::mime::decode_words)
                .unwrap_or_default()
                .to_lowercase()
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
            .filter(|w| !headers.contains(w.as_str()))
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
            if !all_in(&open, &text) {
                if !open
                    .iter()
                    .all(|w| text.contains(w.as_str()) || attached.contains(w.as_str()))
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
