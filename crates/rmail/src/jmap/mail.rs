//! The Mail methods (RFC 8621) over the user's Maildir, through the same
//! [`Mailbox`] backend and webmail helpers (flags, move with spam learning).

use std::collections::{BTreeSet, HashMap, HashSet};

use base64::Engine as _;
use serde_json::{Map, Value, json};
use sha2::Digest;

use super::{Context, MAX_OBJECTS_IN_GET, MAX_OBJECTS_IN_SET, error, invalid, short_hash};
use crate::imap::{FlagUpdate, Mailbox, MailboxError, Message, StoreMode};
use crate::user_mailbox::UserMailbox;

type Args = Map<String, Value>;
type MethodResult = Result<Value, Value>;

/// Most results one Email/query returns; a larger `limit` is cut to it.
const MAX_QUERY: usize = 256;
/// Longest body value returned, whatever `maxBodyValueBytes` asks for.
const MAX_BODY_VALUE: usize = 1024 * 1024;
/// Most conditions in one Email/query filter, and its nesting depth.
const MAX_FILTER_NODES: usize = 32;
const MAX_FILTER_DEPTH: usize = 4;
const PREVIEW_CHARS: usize = 256;

const MAILBOX_PROPERTIES: &[&str] = &[
    "id",
    "name",
    "parentId",
    "role",
    "sortOrder",
    "totalEmails",
    "unreadEmails",
    "totalThreads",
    "unreadThreads",
    "myRights",
    "isSubscribed",
];
const EMAIL_PROPERTIES: &[&str] = &[
    "id",
    "blobId",
    "threadId",
    "mailboxIds",
    "keywords",
    "size",
    "receivedAt",
    "messageId",
    "inReplyTo",
    "references",
    "sender",
    "from",
    "to",
    "cc",
    "bcc",
    "replyTo",
    "subject",
    "sentAt",
    "hasAttachment",
    "preview",
    "bodyValues",
    "textBody",
    "htmlBody",
    "attachments",
];
const BODY_PROPERTIES: &[&str] = &[
    "partId",
    "blobId",
    "size",
    "name",
    "type",
    "charset",
    "disposition",
    "cid",
    "language",
    "location",
];
const THREAD_PROPERTIES: &[&str] = &["id", "emailIds"];
const IDENTITY_PROPERTIES: &[&str] = &[
    "id",
    "name",
    "email",
    "replyTo",
    "bcc",
    "textSignature",
    "htmlSignature",
    "mayDelete",
];
/// Email properties read from the message header.
const HEADER_DERIVED: &[&str] = &[
    "messageId",
    "inReplyTo",
    "references",
    "sender",
    "from",
    "to",
    "cc",
    "bcc",
    "replyTo",
    "subject",
    "sentAt",
];
/// Email properties that need the message body, not just its header.
const BODY_DERIVED: &[&str] = &[
    "hasAttachment",
    "preview",
    "bodyValues",
    "textBody",
    "htmlBody",
    "attachments",
];

/// Every message of every folder by Email id.
pub(super) struct Index {
    pub(super) emails: HashMap<String, (String, Message)>,
    /// Changes with any folder, message or flag change.
    pub(super) state: String,
}

pub(super) fn server_fail(_: MailboxError) -> Value {
    error("serverFail", "mailbox unavailable")
}

pub(super) fn hash_of(message: &Message) -> Option<String> {
    let unique = message
        .source
        .as_deref()
        .and_then(crate::webmail::maildir_unique)?;
    Some(short_hash(&unique, 12))
}

/// shortcut: lists every folder on each request that needs an Email id;
/// keep an id map on disk if large mailboxes make that slow.
pub(super) fn build_index(mailbox: &UserMailbox) -> Result<Index, Value> {
    let mut emails = HashMap::new();
    let mut state = sha2::Sha256::new();
    for entry in mailbox.entries().map_err(server_fail)? {
        let Some(snapshot) = mailbox.snapshot(&entry.name).map_err(server_fail)? else {
            continue;
        };
        state.update(format!("{}\0{}\n", entry.name, snapshot.uid_validity));
        for message in snapshot.messages {
            state.update(format!("{} {}\n", message.uid, message.flags.join(" ")));
            if let Some(hash) = hash_of(&message) {
                emails
                    .entry(format!("M{hash}"))
                    .or_insert((entry.name.clone(), message));
            }
        }
    }
    let state = state
        .finalize()
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok(Index { emails, state })
}

pub(super) fn index<'a>(
    mailbox: &UserMailbox,
    slot: &'a mut Option<Index>,
) -> Result<&'a Index, Value> {
    Ok(match slot {
        Some(index) => index,
        None => slot.insert(build_index(mailbox)?),
    })
}

pub(super) fn mailbox_id(name: &str) -> String {
    format!(
        "F{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(name)
    )
}

pub(super) fn mailbox_name(id: &str) -> Option<String> {
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(id.strip_prefix('F')?)
        .ok()?;
    String::from_utf8(bytes).ok()
}

/// RFC 8621 role by conventional folder name, like the IMAP LIST roles.
fn role(name: &str) -> Option<&'static str> {
    use crate::user_mailbox::Role;
    Some(match crate::user_mailbox::role(name)? {
        Role::Inbox => "inbox",
        Role::Sent => "sent",
        Role::Drafts => "drafts",
        Role::Trash => "trash",
        Role::Junk => "junk",
        Role::Archive => "archive",
    })
}

/// JMAP keyword of an IMAP flag; `\Deleted` and other system flags have none.
pub(super) fn keyword_of(flag: &str) -> Option<String> {
    let lower = flag.to_ascii_lowercase();
    Some(match lower.as_str() {
        "\\seen" => "$seen".into(),
        "\\flagged" => "$flagged".into(),
        "\\answered" => "$answered".into(),
        "\\draft" => "$draft".into(),
        _ if lower.starts_with('\\') => return None,
        _ => lower,
    })
}

/// IMAP flag for a JMAP keyword, or `None` when it cannot be stored.
pub(super) fn flag_of(keyword: &str) -> Option<String> {
    Some(match keyword.to_ascii_lowercase().as_str() {
        "$seen" => "\\Seen".into(),
        "$flagged" => "\\Flagged".into(),
        "$answered" => "\\Answered".into(),
        "$draft" => "\\Draft".into(),
        _ if crate::maildir_mailbox::valid_keyword(keyword) => keyword.to_ascii_lowercase(),
        _ => return None,
    })
}

fn keywords(message: &Message) -> BTreeSet<String> {
    message
        .flags
        .iter()
        .filter_map(|flag| keyword_of(flag))
        .collect()
}

/// `ids`: null (all) or at most [`MAX_OBJECTS_IN_GET`] strings.
pub(super) fn ids_arg(args: &Args) -> Result<Option<Vec<String>>, Value> {
    match args.get("ids") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) if items.len() > MAX_OBJECTS_IN_GET => {
            Err(error("requestTooLarge", "too many ids"))
        }
        Some(Value::Array(items)) => items
            .iter()
            .map(|id| id.as_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()
            .map(Some)
            .ok_or_else(|| invalid("ids must be strings")),
        Some(_) => Err(invalid("ids must be an array or null")),
    }
}

/// A property list argument: null (all) or known names only.
pub(super) fn properties_arg(
    args: &Args,
    key: &str,
    known: &[&str],
) -> Result<Option<Vec<String>>, Value> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item.as_str() {
                    Some(name) if known.contains(&name) => out.push(name.to_owned()),
                    _ => return Err(invalid(&format!("unsupported {key}: {item}"))),
                }
            }
            Ok(Some(out))
        }
        Some(_) => Err(invalid(&format!("{key} must be an array or null"))),
    }
}

fn wants(properties: &Option<Vec<String>>, name: &str) -> bool {
    properties
        .as_ref()
        .is_none_or(|p| p.iter().any(|w| w == name))
}

/// Keep only the requested properties (and `keep`, e.g. `id`).
pub(super) fn pick(mut object: Value, properties: &Option<Vec<String>>, keep: &str) -> Value {
    if let (Some(properties), Value::Object(map)) = (properties, &mut object) {
        map.retain(|key, _| key == keep || properties.contains(key));
    }
    object
}

pub(super) fn flag_arg(args: &Args, key: &str) -> Result<bool, Value> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(invalid(&format!("{key} must be a boolean"))),
    }
}

pub(super) fn account(context: &Context) -> Value {
    Value::from(context.account.clone())
}

pub(super) fn mailbox_get(context: &mut Context, args: &Args) -> MethodResult {
    let ids = ids_arg(args)?.map(|ids| {
        ids.into_iter()
            .map(|id| super::resolve_id(context, &id))
            .collect::<Vec<_>>()
    });
    let properties = properties_arg(args, "properties", MAILBOX_PROPERTIES)?;
    let (list, state, not_found) = mailboxes(&context.mailbox, ids.as_deref())?;
    let list: Vec<Value> = list
        .into_iter()
        .map(|mailbox| pick(mailbox, &properties, "id"))
        .collect();
    Ok(json!({
        "accountId": account(context),
        "state": state,
        "list": list,
        "notFound": not_found,
    }))
}

/// The wanted Mailbox objects, the Mailbox state (over all of them) and the
/// wanted ids that do not exist.
pub(super) fn mailboxes(
    mailbox: &UserMailbox,
    ids: Option<&[String]>,
) -> Result<(Vec<Value>, String, Vec<String>), Value> {
    let entries = mailbox.entries().map_err(server_fail)?;
    let subscribed = mailbox.subscriptions().map_err(server_fail)?;
    let names: HashSet<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    let mut state = sha2::Sha256::new();
    let mut list = Vec::new();
    let mut found = HashSet::new();
    for entry in &entries {
        let Some((total, unread)) = mailbox.counts(&entry.name).map_err(server_fail)? else {
            continue;
        };
        let is_subscribed =
            entry.name.eq_ignore_ascii_case("INBOX") || subscribed.contains(&entry.name);
        state.update(format!(
            "{}\0{total} {unread} {is_subscribed}\n",
            entry.name
        ));
        let id = mailbox_id(&entry.name);
        if ids.is_some_and(|ids| !ids.contains(&id)) {
            continue;
        }
        // A child names its parent folder by prefix (`.` delimiter).
        let (parent, name) = match entry.name.rsplit_once('.') {
            Some((parent, leaf)) if names.contains(parent) => (Some(mailbox_id(parent)), leaf),
            _ => (None, entry.name.as_str()),
        };
        list.push(json!({
            "id": id,
            "name": name,
            "parentId": parent,
            "role": role(&entry.name),
            "sortOrder": 0,
            "totalEmails": total,
            "unreadEmails": unread,
            "totalThreads": total,
            "unreadThreads": unread,
            "myRights": {
                "mayReadItems": true,
                "mayAddItems": true,
                "mayRemoveItems": true,
                "maySetSeen": true,
                "maySetKeywords": true,
                "mayCreateChild": true,
                "mayRename": false,
                "mayDelete": !entry.name.eq_ignore_ascii_case("INBOX"),
                "maySubmit": true,
            },
            "isSubscribed": is_subscribed,
        }));
        found.insert(id);
    }
    let not_found = ids
        .unwrap_or_default()
        .iter()
        .filter(|id| !found.contains(*id))
        .cloned()
        .collect();
    let state = state
        .finalize()
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok((list, state, not_found))
}

/// No change log is kept: "no changes" for the current state, otherwise
/// the client must refetch.
fn changes(context: &Context, args: &Args, current: String, mailbox: bool) -> MethodResult {
    let since = args
        .get("sinceState")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("sinceState is required"))?;
    if since != current {
        return Err(error(
            "cannotCalculateChanges",
            "no change log is kept; fetch again",
        ));
    }
    let mut body = json!({
        "accountId": account(context),
        "oldState": since,
        "newState": current,
        "hasMoreChanges": false,
        "created": [],
        "updated": [],
        "destroyed": [],
    });
    if mailbox {
        body["updatedProperties"] = Value::Null;
    }
    Ok(body)
}

pub(super) fn mailbox_changes(context: &mut Context, args: &Args) -> MethodResult {
    let (_, state, _) = mailboxes(&context.mailbox, Some(&[]))?;
    changes(context, args, state, true)
}

pub(super) fn email_changes(context: &mut Context, args: &Args) -> MethodResult {
    let state = index(&context.mailbox, &mut context.index)?.state.clone();
    changes(context, args, state, false)
}

/// Arrival time as Unix seconds (0 when unreadable).
fn arrival(message: &Message) -> u64 {
    crate::imap::parse_internal_date(&message.internal_date)
        .and_then(|at| at.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs())
}

/// Reject unknown filter properties, operators and shapes up front, so
/// matching itself cannot fail.
fn check_filter(filter: &Value, depth: usize, nodes: &mut usize) -> Result<(), Value> {
    *nodes += 1;
    if depth > MAX_FILTER_DEPTH || *nodes > MAX_FILTER_NODES {
        return Err(error("unsupportedFilter", "filter too complex"));
    }
    let object = filter
        .as_object()
        .ok_or_else(|| invalid("filter must be an object"))?;
    if let Some(operator) = object.get("operator") {
        if !matches!(operator.as_str(), Some("AND" | "OR" | "NOT")) {
            return Err(error("unsupportedFilter", "unknown operator"));
        }
        let conditions = object
            .get("conditions")
            .and_then(Value::as_array)
            .ok_or_else(|| invalid("an operator needs conditions"))?;
        return conditions
            .iter()
            .try_for_each(|condition| check_filter(condition, depth + 1, nodes));
    }
    for (key, value) in object {
        if !matches!(
            key.as_str(),
            "inMailbox" | "text" | "from" | "to" | "subject"
        ) {
            return Err(error(
                "unsupportedFilter",
                &format!("unsupported filter {key}"),
            ));
        }
        if !value.is_string() {
            return Err(invalid(&format!("{key} must be a string")));
        }
    }
    Ok(())
}

/// One message being matched: header and text read once, on demand, each
/// read charged to the request's search `budget`.
struct Candidate<'a> {
    mailbox: &'a UserMailbox,
    folder: &'a str,
    message: &'a Message,
    budget: &'a mut u64,
    /// The budget ran out: the result would be incomplete.
    spent: &'a mut bool,
    /// Lowercase from, to, subject, and cc+bcc.
    header: Option<[String; 4]>,
    text: Option<String>,
}

/// Take `bytes` from the budget, or mark it spent.
pub(super) fn charge(budget: &mut u64, spent: &mut bool, bytes: u64) -> bool {
    match budget.checked_sub(bytes) {
        Some(left) => {
            *budget = left;
            true
        }
        None => {
            *spent = true;
            false
        }
    }
}

impl Candidate<'_> {
    fn header(&mut self) -> &[String; 4] {
        let (message, budget, spent) = (self.message, &mut *self.budget, &mut *self.spent);
        self.header.get_or_insert_with(|| {
            if *spent {
                return Default::default();
            }
            let head = crate::webmail::head_of(message);
            if !charge(budget, spent, head.len() as u64) {
                return Default::default();
            }
            let fields = crate::mime::header_fields(&head);
            let field = |name: &str| {
                crate::mime::header(&fields, name)
                    .map(crate::mime::decode_words)
                    .unwrap_or_default()
                    .to_lowercase()
            };
            [
                field("from"),
                field("to"),
                field("subject"),
                format!("{} {}", field("cc"), field("bcc")),
            ]
        })
    }

    /// The message's text parts, lowercase (attachments not decoded).
    /// Messages over [`crate::webmail::SEARCH_READ_BYTES`] match on their
    /// headers only.
    fn text(&mut self) -> &str {
        let (mailbox, folder, message) = (self.mailbox, self.folder, self.message);
        let (budget, spent) = (&mut *self.budget, &mut *self.spent);
        self.text.get_or_insert_with(|| {
            if message.size > crate::webmail::SEARCH_READ_BYTES
                || !charge(budget, spent, message.size)
            {
                return String::new();
            }
            crate::webmail::search_parts(mailbox, folder, message)
                .map(|parts| crate::webmail::searchable_text(&parts).0)
                .unwrap_or_default()
        })
    }
}

fn matches(filter: &Value, candidate: &mut Candidate, created: &Map<String, Value>) -> bool {
    let Some(object) = filter.as_object() else {
        return false;
    };
    if let Some(operator) = object.get("operator").and_then(Value::as_str) {
        let conditions = object.get("conditions").and_then(Value::as_array);
        let mut results = conditions
            .into_iter()
            .flatten()
            .map(|condition| matches(condition, candidate, created));
        return match operator {
            "AND" => results.all(|hit| hit),
            "OR" => results.any(|hit| hit),
            _ => !results.any(|hit| hit),
        };
    }
    // The folder first: it needs no read at all.
    if object.get("inMailbox").is_some_and(|id| {
        let raw = id.as_str().unwrap_or_default();
        let resolved = raw
            .strip_prefix('#')
            .and_then(|key| created.get(key))
            .and_then(Value::as_str)
            .unwrap_or(raw);
        mailbox_id(candidate.folder) != resolved
    }) {
        return false;
    }
    object.iter().all(|(key, value)| {
        let wanted = value.as_str().unwrap_or_default().to_lowercase();
        match key.as_str() {
            "inMailbox" => true,
            "from" => candidate.header()[0].contains(&wanted),
            "to" => candidate.header()[1].contains(&wanted),
            "subject" => candidate.header()[2].contains(&wanted),
            _ => {
                candidate.header().iter().any(|h| h.contains(&wanted))
                    || candidate.text().contains(&wanted)
            }
        }
    })
}

pub(super) fn int_arg(args: &Args, key: &str) -> Result<Option<i64>, Value> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_i64()
            .map(Some)
            .ok_or_else(|| invalid(&format!("{key} must be an integer"))),
    }
}

pub(super) fn email_query(context: &mut Context, args: &Args) -> MethodResult {
    let filter = args.get("filter").filter(|f| !f.is_null());
    if let Some(filter) = filter {
        check_filter(filter, 0, &mut 0)?;
    }
    let mut ascending = false;
    match args.get("sort") {
        None | Some(Value::Null) => {}
        Some(Value::Array(sort)) => {
            for comparator in sort {
                if comparator.get("property").and_then(Value::as_str) != Some("receivedAt") {
                    return Err(error("unsupportedSort", "only receivedAt can sort"));
                }
                ascending = comparator
                    .get("isAscending")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
            }
        }
        Some(_) => return Err(invalid("sort must be an array")),
    }
    if args.get("anchor").is_some_and(|a| !a.is_null()) {
        return Err(invalid("anchor is not supported; use position"));
    }
    let position = int_arg(args, "position")?.unwrap_or(0);
    let asked = int_arg(args, "limit")?;
    if asked.is_some_and(|limit| limit < 0) {
        return Err(invalid("limit must not be negative"));
    }
    let limit = asked.map_or(MAX_QUERY, |l| {
        usize::try_from(l).unwrap_or(MAX_QUERY).min(MAX_QUERY)
    });
    let account = account(context);
    let index = index(&context.mailbox, &mut context.index)?;
    let mut hits: Vec<(u64, &String)> = Vec::new();
    let mut spent = false;
    for (id, (folder, message)) in &index.emails {
        if spent {
            break;
        }
        let keep = filter.is_none_or(|filter| {
            let mut candidate = Candidate {
                mailbox: &context.mailbox,
                folder,
                message,
                budget: &mut context.read_budget,
                spent: &mut spent,
                header: None,
                text: None,
            };
            matches(filter, &mut candidate, &context.created)
        });
        if keep {
            hits.push((arrival(message), id));
        }
    }
    if spent {
        return Err(error(
            "serverFail",
            "the text search read too much mail; narrow it with inMailbox",
        ));
    }
    hits.sort_unstable();
    if !ascending {
        hits.reverse();
    }
    let total = hits.len();
    // A negative position counts from the end (RFC 8620 5.5).
    let start = if position < 0 {
        total.saturating_sub(usize::try_from(-position).unwrap_or(usize::MAX))
    } else {
        usize::try_from(position).unwrap_or(usize::MAX).min(total)
    };
    let ids: Vec<&String> = hits
        .iter()
        .skip(start)
        .take(limit)
        .map(|(_, id)| *id)
        .collect();
    let mut body = json!({
        "accountId": account,
        "queryState": index.state,
        "canCalculateChanges": false,
        "position": start,
        "ids": ids,
    });
    if flag_arg(args, "calculateTotal")? {
        body["total"] = Value::from(total);
    }
    if asked.is_none_or(|asked| usize::try_from(asked).unwrap_or(usize::MAX) > MAX_QUERY) {
        body["limit"] = Value::from(MAX_QUERY);
    }
    Ok(body)
}

/// `name <email>` items of an address header (null when it is absent).
pub(super) fn addresses(value: Option<&str>) -> Value {
    let Some(value) = value else {
        return Value::Null;
    };
    let list: Vec<Value> = crate::imap_mime::split_addresses(value)
        .iter()
        .filter_map(|item| {
            let email = crate::dkim::addr_spec(item).filter(|e| e.contains('@'))?;
            let name = item
                .split_once('<')
                .map(|(name, _)| {
                    let name = name.trim();
                    // One pair of quotes: an escaped quote may end the name.
                    let name = name
                        .strip_prefix('"')
                        .and_then(|n| n.strip_suffix('"'))
                        .unwrap_or(name)
                        .replace("\\\"", "\"");
                    crate::mime::decode_words(&name.replace("\\\\", "\\"))
                })
                .filter(|name| !name.is_empty());
            Some(json!({ "name": name, "email": email }))
        })
        .collect();
    Value::Array(list)
}

/// RFC 5322 `Date:` as UTC RFC 3339; obsolete zones other than GMT/UT give None.
pub(super) fn sent_at(date: &str) -> Option<String> {
    let date = date.split('(').next()?;
    let date = date.split_once(',').map_or(date, |(_, rest)| rest);
    let mut words = date.split_whitespace();
    let (day, month, year, time) = (words.next()?, words.next()?, words.next()?, words.next()?);
    let zone = match words.next().unwrap_or("+0000") {
        "GMT" | "UT" | "UTC" | "Z" => "+0000",
        zone => zone,
    };
    let time = if time.len() == 5 {
        format!("{time}:00")
    } else {
        time.to_owned()
    };
    let at = crate::imap::parse_internal_date(&format!("{day}-{month}-{year} {time} {zone}"))?;
    Some(crate::rmail_http::rfc3339(at))
}

/// The ids of a Message-ID, In-Reply-To or References header; null when it
/// is absent or holds none (RFC 8621 4.1.2.1).
pub(super) fn message_id_list(value: Option<&str>) -> Value {
    let ids = value.map(crate::webmail::message_ids).unwrap_or_default();
    if ids.is_empty() {
        Value::Null
    } else {
        json!(ids)
    }
}

/// Body value for one part, cut at `max` bytes on a character boundary.
fn body_value(part: &crate::mime::Part, max: usize) -> Value {
    let mut text = part.text();
    let truncated = text.len() > max;
    if truncated {
        let mut end = max;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    json!({ "value": text, "isEncodingProblem": false, "isTruncated": truncated })
}

/// What one Email/get call asked for.
struct EmailFetch {
    properties: Option<Vec<String>>,
    body_properties: Option<Vec<String>>,
    text_values: bool,
    html_values: bool,
    all_values: bool,
    max_value: usize,
}

fn email_object(
    mailbox: &UserMailbox,
    folder: &str,
    message: &Message,
    fetch: &EmailFetch,
) -> Value {
    let hash = hash_of(message).unwrap_or_default();
    let mut object = json!({
        "id": format!("M{hash}"),
        "blobId": format!("B{hash}"),
        "threadId": format!("T{hash}"),
        "mailboxIds": { mailbox_id(folder): true },
        "keywords": keywords(message).into_iter().map(|k| (k, Value::Bool(true))).collect::<Map<_, _>>(),
        "size": message.size,
        "receivedAt": crate::imap::parse_internal_date(&message.internal_date)
            .map(crate::rmail_http::rfc3339),
    });
    let wants_header = HEADER_DERIVED
        .iter()
        .any(|name| wants(&fetch.properties, name));
    if wants_header {
        let fields = crate::mime::header_fields(&crate::webmail::head_of(message));
        let raw = |name: &str| crate::mime::header(&fields, name);
        object["messageId"] = message_id_list(raw("message-id"));
        object["inReplyTo"] = message_id_list(raw("in-reply-to"));
        object["references"] = message_id_list(raw("references"));
        for (property, name) in [
            ("sender", "sender"),
            ("from", "from"),
            ("to", "to"),
            ("cc", "cc"),
            ("bcc", "bcc"),
            ("replyTo", "reply-to"),
        ] {
            object[property] = addresses(raw(name));
        }
        object["subject"] = json!(raw("subject").map(crate::mime::decode_words));
        object["sentAt"] = json!(raw("date").and_then(sent_at));
    }
    if BODY_DERIVED
        .iter()
        .any(|name| wants(&fetch.properties, name))
    {
        let mut full = message.clone();
        // An unreadable body reads as an empty one; the header still shows.
        let _ = mailbox.load_body(folder, &mut full);
        let parts = crate::mime::parts(&full.raw);
        let body_text = |kind: &str| -> Vec<usize> {
            (0..parts.len())
                .filter(|&i| !parts[i].attachment && parts[i].media_type == kind)
                .collect()
        };
        let (plain, html) = (body_text("text/plain"), body_text("text/html"));
        let text_body = if plain.is_empty() {
            html.clone()
        } else {
            plain.clone()
        };
        let html_body = if html.is_empty() {
            plain.clone()
        } else {
            html.clone()
        };
        let attachments: Vec<usize> = (0..parts.len())
            .filter(|i| !plain.contains(i) && !html.contains(i))
            .collect();
        let describe = |indices: &[usize]| -> Value {
            indices
                .iter()
                .map(|&i| {
                    let part = &parts[i];
                    let value = json!({
                        "partId": i.to_string(),
                        "blobId": format!("B{hash}-{i}"),
                        "size": part.body.len(),
                        "name": part.filename,
                        "type": part.media_type,
                        "charset": part.charset,
                        "disposition": if part.attachment { "attachment" } else { "inline" },
                        "cid": part.content_id,
                        "language": null,
                        "location": null,
                    });
                    pick(value, &fetch.body_properties, "")
                })
                .collect()
        };
        object["textBody"] = describe(&text_body);
        object["htmlBody"] = describe(&html_body);
        object["attachments"] = describe(&attachments);
        object["hasAttachment"] = Value::Bool(
            attachments
                .iter()
                .any(|&i| parts[i].attachment || parts[i].content_id.is_none()),
        );
        let preview = text_body.first().map_or_else(String::new, |&i| {
            let text = if parts[i].media_type == "text/html" {
                crate::sieve_exec::html_text(&parts[i].text())
            } else {
                parts[i].text()
            };
            text.split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .chars()
                .take(PREVIEW_CHARS)
                .collect()
        });
        object["preview"] = Value::from(preview);
        let mut values = Map::new();
        for (i, part) in parts.iter().enumerate() {
            let wanted = (fetch.all_values && part.media_type.starts_with("text/"))
                || (fetch.text_values && text_body.contains(&i))
                || (fetch.html_values && html_body.contains(&i));
            if wanted {
                values.insert(i.to_string(), body_value(part, fetch.max_value));
            }
        }
        object["bodyValues"] = Value::Object(values);
    }
    pick(object, &fetch.properties, "id")
}

pub(super) fn email_get(context: &mut Context, args: &Args) -> MethodResult {
    let ids = ids_arg(args)?;
    let fetch = EmailFetch {
        properties: properties_arg(args, "properties", EMAIL_PROPERTIES)?,
        body_properties: properties_arg(args, "bodyProperties", BODY_PROPERTIES)?,
        text_values: flag_arg(args, "fetchTextBodyValues")?,
        html_values: flag_arg(args, "fetchHTMLBodyValues")?,
        all_values: flag_arg(args, "fetchAllBodyValues")?,
        max_value: match int_arg(args, "maxBodyValueBytes")? {
            None | Some(0) => MAX_BODY_VALUE,
            Some(n) if n > 0 => usize::try_from(n)
                .unwrap_or(MAX_BODY_VALUE)
                .min(MAX_BODY_VALUE),
            Some(_) => return Err(invalid("maxBodyValueBytes must be positive")),
        },
    };
    let account = account(context);
    // Creation ids (`#k`) of earlier calls name their Emails.
    let ids: Option<Vec<String>> = ids.map(|ids| {
        ids.iter()
            .map(|id| super::resolve_id(context, id))
            .collect()
    });
    let index = index(&context.mailbox, &mut context.index)?;
    let ids = match ids {
        Some(ids) => ids,
        None if index.emails.len() > MAX_OBJECTS_IN_GET => {
            return Err(error("requestTooLarge", "too many emails; pass ids"));
        }
        None => index.emails.keys().cloned().collect(),
    };
    let mut list = Vec::new();
    let mut not_found = Vec::new();
    // Stop as soon as the list outgrows a response, not after building it all.
    let mut size = 0usize;
    for id in ids {
        match index.emails.get(&id) {
            Some((folder, message)) => {
                // Full messages are read and parsed: charged like search reads.
                if BODY_DERIVED
                    .iter()
                    .any(|name| wants(&fetch.properties, name))
                    && !charge(&mut context.read_budget, &mut false, message.size)
                {
                    return Err(error(
                        "requestTooLarge",
                        "too much mail to read in one request; ask for fewer ids",
                    ));
                }
                let object = email_object(&context.mailbox, folder, message, &fetch);
                size += object.to_string().len();
                if size > super::MAX_SIZE_RESPONSE {
                    return Err(error(
                        "serverFail",
                        "response too large: ask for fewer ids or smaller body values",
                    ));
                }
                list.push(object);
            }
            None => not_found.push(id),
        }
    }
    Ok(json!({
        "accountId": account,
        "state": index.state,
        "list": list,
        "notFound": not_found,
    }))
}

pub(super) fn thread_get(context: &mut Context, args: &Args) -> MethodResult {
    let ids = ids_arg(args)?.ok_or_else(|| invalid("ids are required"))?;
    let properties = properties_arg(args, "properties", THREAD_PROPERTIES)?;
    let account = account(context);
    let index = index(&context.mailbox, &mut context.index)?;
    let (mut list, mut not_found) = (Vec::new(), Vec::new());
    for id in ids {
        let email = id.strip_prefix('T').map(|hash| format!("M{hash}"));
        match email.filter(|email| index.emails.contains_key(email)) {
            Some(email) => list.push(pick(
                json!({ "id": id, "emailIds": [email] }),
                &properties,
                "id",
            )),
            None => not_found.push(id),
        }
    }
    Ok(json!({
        "accountId": account,
        "state": index.state,
        "list": list,
        "notFound": not_found,
    }))
}

pub(super) fn identity_get(context: &mut Context, args: &Args) -> MethodResult {
    let ids = ids_arg(args)?;
    let properties = properties_arg(args, "properties", IDENTITY_PROPERTIES)?;
    let all: Vec<(String, &String)> = context
        .identities
        .iter()
        .map(|address| (format!("I{}", short_hash(address, 12)), address))
        .collect();
    let mut list = Vec::new();
    for (id, address) in &all {
        if ids.as_ref().is_none_or(|ids| ids.contains(id)) {
            list.push(pick(
                json!({
                    "id": id,
                    "name": "",
                    "email": address,
                    "replyTo": null,
                    "bcc": null,
                    "textSignature": "",
                    "htmlSignature": "",
                    "mayDelete": false,
                }),
                &properties,
                "id",
            ));
        }
    }
    let not_found: Vec<&String> = ids
        .iter()
        .flatten()
        .filter(|id| !all.iter().any(|(known, _)| known == *id))
        .collect();
    let state = short_hash(&context.identities.join(","), 8);
    Ok(json!({
        "accountId": account(context),
        "state": state,
        "list": list,
        "notFound": not_found,
    }))
}

pub(super) fn set_error(kind: &str, description: &str, properties: &[&str]) -> Value {
    let mut value = error(kind, description);
    if !properties.is_empty() {
        value["properties"] = json!(properties);
    }
    value
}

/// A `keywords/…` or `mailboxIds/…` patch path segment (JSON Pointer escaping).
fn unescape(segment: &str) -> String {
    segment.replace("~1", "/").replace("~0", "~")
}

/// Apply one Email/set update: keywords as flags, then a mailbox change as
/// a webmail move (so moves into or out of Junk train the spam filter).
fn update_email(
    context: &mut Context,
    folder: &str,
    message: &Message,
    patch: &Args,
    folders: &HashSet<String>,
) -> Result<(), Value> {
    let current = keywords(message);
    let mut wanted = current.clone();
    let mut boxes: BTreeSet<String> = BTreeSet::from([folder.to_owned()]);
    let true_keys = |value: &Value, what: &str| -> Result<Vec<String>, Value> {
        let object = value
            .as_object()
            .ok_or_else(|| set_error("invalidProperties", "expected an object", &[what]))?;
        if object.values().any(|v| v != &Value::Bool(true)) {
            return Err(set_error(
                "invalidProperties",
                "values must be true",
                &[what],
            ));
        }
        Ok(object.keys().cloned().collect())
    };
    // RFC 8620 5.3: no patch path may be a prefix of another.
    for whole in ["keywords", "mailboxIds"] {
        let prefix = format!("{whole}/");
        if patch.contains_key(whole) && patch.keys().any(|path| path.starts_with(&prefix)) {
            return Err(set_error(
                "invalidPatch",
                "overlapping patch paths",
                &[whole],
            ));
        }
    }
    for (path, value) in patch {
        let (property, key) = match path.split_once('/') {
            Some((property, key)) => (property, Some(unescape(key))),
            None => (path.as_str(), None),
        };
        match (property, key, value) {
            ("keywords", None, _) => {
                wanted = true_keys(value, "keywords")?
                    .iter()
                    .map(|k| k.to_ascii_lowercase())
                    .collect();
            }
            ("mailboxIds", None, _) => {
                boxes = true_keys(value, "mailboxIds")?
                    .iter()
                    .map(|id| mailbox_name(&super::resolve_id(context, id)).unwrap_or_default())
                    .collect();
            }
            ("keywords", Some(key), Value::Bool(true)) => {
                wanted.insert(key.to_ascii_lowercase());
            }
            ("keywords", Some(key), Value::Null) => {
                wanted.remove(&key.to_ascii_lowercase());
            }
            ("mailboxIds", Some(id), Value::Bool(true)) => {
                boxes.insert(mailbox_name(&super::resolve_id(context, &id)).unwrap_or_default());
            }
            ("mailboxIds", Some(id), Value::Null) => {
                boxes.remove(&mailbox_name(&super::resolve_id(context, &id)).unwrap_or_default());
            }
            ("keywords" | "mailboxIds", Some(_), _) => {
                return Err(set_error("invalidPatch", "expected true or null", &[path]));
            }
            _ => {
                return Err(set_error(
                    "invalidProperties",
                    "only keywords and mailboxIds can change",
                    &[path],
                ));
            }
        }
    }
    let target = match boxes.into_iter().collect::<Vec<_>>().as_slice() {
        [one] if folders.contains(one) => one.clone(),
        [_] => {
            return Err(set_error(
                "invalidProperties",
                "no such mailbox",
                &["mailboxIds"],
            ));
        }
        _ => {
            return Err(set_error(
                "tooManyMailboxes",
                "an email is in exactly one mailbox",
                &["mailboxIds"],
            ));
        }
    };
    let to_flags = |set: Vec<&String>| -> Result<Vec<String>, Value> {
        set.into_iter()
            .map(|keyword| {
                flag_of(keyword)
                    .ok_or_else(|| set_error("invalidProperties", "invalid keyword", &["keywords"]))
            })
            .collect()
    };
    let add = to_flags(wanted.difference(&current).collect())?;
    let remove = to_flags(current.difference(&wanted).collect())?;
    let limit = |error| match error {
        MailboxError::Limit => set_error(
            "tooManyKeywords",
            "a folder holds at most 26 different keywords",
            &["keywords"],
        ),
        MailboxError::OverQuota => set_error("overQuota", "mailbox is full", &[]),
        _ => set_error("forbidden", "mailbox unavailable", &[]),
    };
    // Flags first (a move keeps them), then the move; if anything fails the
    // flags written so far are put back, so a notUpdated email is unchanged.
    let mut done: Vec<(StoreMode, Vec<String>)> = Vec::new();
    let mut result = Ok(());
    for (mode, flags) in [(StoreMode::Add, add), (StoreMode::Remove, remove)] {
        if flags.is_empty() {
            continue;
        }
        let update = FlagUpdate { mode, flags };
        result = context
            .mailbox
            .store_flags(folder, message.uid, &update)
            .map(|_| ());
        if result.is_err() {
            break;
        }
        done.push((update.mode, update.flags));
    }
    if result.is_ok() && target != folder {
        result = crate::webmail::move_and_learn_opts(
            &mut context.mailbox,
            context.learner.as_ref(),
            folder,
            &[message.uid],
            &target,
            false,
        )
        .map(|_| ());
    }
    if let Err(error) = result {
        for (mode, flags) in done {
            let mode = match mode {
                StoreMode::Add => StoreMode::Remove,
                _ => StoreMode::Add,
            };
            let _ = context
                .mailbox
                .store_flags(folder, message.uid, &FlagUpdate { mode, flags });
        }
        return Err(limit(error));
    }
    Ok(())
}

pub(super) fn string_list(value: Option<&Value>, key: &str) -> Result<Vec<String>, Value> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().map(str::to_owned))
            .collect::<Option<_>>()
            .ok_or_else(|| invalid(&format!("{key} must hold strings"))),
        Some(_) => Err(invalid(&format!("{key} must be an array"))),
    }
}

pub(super) fn object_arg<'a>(args: &'a Args, key: &str) -> Result<Option<&'a Args>, Value> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(object)) => Ok(Some(object)),
        Some(_) => Err(invalid(&format!("{key} must be an object"))),
    }
}

/// Email/set: keywords and mailboxIds updates, destroy (expunged for good,
/// as RFC 8621 means it; clients move to Trash with a mailboxIds update).
/// Creates build a message from JMAP properties ([`super::write`]).
pub(super) fn email_set(context: &mut Context, args: &Args) -> MethodResult {
    let create = object_arg(args, "create")?;
    let update = object_arg(args, "update")?;
    let destroy = string_list(args.get("destroy"), "destroy")?;
    let count = create.map_or(0, Map::len) + update.map_or(0, Map::len) + destroy.len();
    if count > MAX_OBJECTS_IN_SET {
        return Err(error("requestTooLarge", "too many objects"));
    }
    let old_state = index(&context.mailbox, &mut context.index)?.state.clone();
    if let Some(expected) = args.get("ifInState").filter(|s| !s.is_null())
        && expected.as_str() != Some(old_state.as_str())
    {
        return Err(error("stateMismatch", "the state has changed"));
    }
    let folders: HashSet<String> = context
        .mailbox
        .entries()
        .map_err(server_fail)?
        .into_iter()
        .map(|entry| entry.name)
        .collect();
    let lookup = |context: &mut Context, id: &str| -> Result<Option<(String, Message)>, Value> {
        Ok(index(&context.mailbox, &mut context.index)?
            .emails
            .get(id)
            .cloned())
    };
    let (mut created, mut not_created) = (Map::new(), Map::new());
    for (key, item) in create.into_iter().flatten() {
        context.index = None;
        let result = item
            .as_object()
            .ok_or_else(|| set_error("invalidProperties", "expected an object", &[]))
            .and_then(|item| super::write::create_email(context, item));
        match result {
            Ok(object) => {
                context.created.insert(key.clone(), object["id"].clone());
                created.insert(key.clone(), object);
            }
            Err(error) => {
                not_created.insert(key.clone(), error);
            }
        }
    }
    let destroy: Vec<String> = destroy
        .into_iter()
        .map(|id| super::resolve_id(context, &id))
        .collect();
    // Every target is looked up before the first write changes the index.
    let mut updates = Vec::new();
    let mut not_updated = Map::new();
    for (id, patch) in update.into_iter().flatten() {
        let id = &super::resolve_id(context, id);
        match (lookup(context, id)?, patch.as_object()) {
            _ if destroy.contains(id) => {
                not_updated.insert(
                    id.clone(),
                    set_error("willDestroy", "destroyed in this call", &[]),
                );
            }
            (Some(found), Some(patch)) => updates.push((id.clone(), found, patch.clone())),
            (None, _) => {
                not_updated.insert(id.clone(), set_error("notFound", "no such email", &[]));
            }
            (Some(_), None) => {
                not_updated.insert(
                    id.clone(),
                    set_error("invalidPatch", "expected an object", &[]),
                );
            }
        }
    }
    let mut doomed: Vec<(String, String, u32)> = Vec::new();
    let mut not_destroyed = Map::new();
    for id in &destroy {
        match lookup(context, id)? {
            Some((folder, message)) => doomed.push((id.clone(), folder, message.uid)),
            None => {
                not_destroyed.insert(id.clone(), set_error("notFound", "no such email", &[]));
            }
        }
    }
    let mut updated = Map::new();
    for (id, (folder, message), patch) in updates {
        context.index = None;
        match update_email(context, &folder, &message, &patch, &folders) {
            Ok(()) => {
                updated.insert(id, Value::Null);
            }
            Err(error) => {
                not_updated.insert(id, error);
            }
        }
    }
    let mut destroyed = Vec::new();
    for (id, folder, uid) in doomed {
        context.index = None;
        // The webmail's delete-for-good path: flag \Deleted, then expunge.
        let gone = context
            .mailbox
            .store_flags(
                &folder,
                uid,
                &FlagUpdate {
                    mode: StoreMode::Add,
                    flags: vec!["\\Deleted".into()],
                },
            )
            .and_then(|_| context.mailbox.expunge(&folder, &[uid]));
        match gone {
            Ok(uids) if uids.contains(&uid) => destroyed.push(id),
            _ => {
                not_destroyed.insert(id, set_error("forbidden", "could not delete", &[]));
            }
        }
    }
    let new_state = index(&context.mailbox, &mut context.index)?.state.clone();
    Ok(json!({
        "accountId": account(context),
        "oldState": old_state,
        "newState": new_state,
        "created": super::or_null(created),
        "updated": super::or_null(updated),
        "destroyed": if destroyed.is_empty() { Value::Null } else { json!(destroyed) },
        "notCreated": super::or_null(not_created),
        "notUpdated": super::or_null(not_updated),
        "notDestroyed": super::or_null(not_destroyed),
    }))
}

/// Bytes of a blob: `B<hash>` the raw message, `B<hash>-<n>` its n-th MIME
/// part (decoded). None when there is no such blob.
pub(super) fn blob(mailbox: &UserMailbox, blob: &str) -> Option<Vec<u8>> {
    let index = build_index(mailbox).ok()?;
    let (folder, message, part) = blob_source(&index, blob)?;
    read_blob(mailbox, &folder, message, part)
}

/// The folder, message and part number blob id `blob` names in `index`.
pub(super) fn blob_source(index: &Index, blob: &str) -> Option<(String, Message, Option<usize>)> {
    let rest = blob.strip_prefix('B')?;
    let (hash, part) = match rest.split_once('-') {
        Some((hash, part)) => (hash, Some(part.parse::<usize>().ok()?)),
        None => (rest, None),
    };
    let (folder, message) = index.emails.get(&format!("M{hash}"))?;
    Some((folder.clone(), message.clone(), part))
}

/// The bytes of a [`blob_source`].
pub(super) fn read_blob(
    mailbox: &UserMailbox,
    folder: &str,
    mut message: Message,
    part: Option<usize>,
) -> Option<Vec<u8>> {
    mailbox.load_body(folder, &mut message).ok()?;
    match part {
        None => Some(message.raw),
        Some(n) => crate::mime::parts(&message.raw)
            .into_iter()
            .nth(n)
            .map(|part| part.body),
    }
}
