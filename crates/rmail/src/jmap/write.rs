//! Creating mail: Email/set `create` (a draft built by the webmail's
//! [`crate::webmail::compose`]), Email/import of uploaded messages, and
//! Mailbox/set through the same folder operations as the webmail.

use base64::Engine as _;
use serde_json::{Map, Value, json};

use super::mail::{
    charge, flag_arg, flag_of, index, mailbox_id, mailbox_name, mailboxes, object_arg, set_error,
    string_list,
};
use super::{Context, MAX_OBJECTS_IN_SET, error, invalid, resolve_id, short_hash};
use crate::imap::{FlagUpdate, Mailbox, MailboxError, StoreMode};

type Args = Map<String, Value>;

/// Email/set create properties; any other one must be null or absent.
const CREATE_PROPERTIES: &[&str] = &[
    "mailboxIds",
    "keywords",
    "from",
    "to",
    "cc",
    "bcc",
    "subject",
    "inReplyTo",
    "references",
    "bodyValues",
    "bodyStructure",
    "textBody",
    "htmlBody",
    "attachments",
    // Accepted and ignored: the composer dates the message itself.
    "sentAt",
    "receivedAt",
];
/// Nesting of a created `bodyStructure`.
const MAX_BODY_DEPTH: usize = 8;
/// Text parts plus attachments of one created Email.
pub(super) const MAX_PARTS: usize = 100;

fn or_null(map: Map<String, Value>) -> Value {
    if map.is_empty() {
        Value::Null
    } else {
        Value::Object(map)
    }
}

/// Bytes of an uploaded blob or of a message (part) in the mailbox. Mail is
/// found through the request's cached index and charged to its read budget.
fn blob_bytes(context: &mut Context, id: &str) -> Result<Vec<u8>, Value> {
    if let Some((_, bytes)) = context.state.blobs.get(&context.account, id) {
        return Ok(bytes.to_vec());
    }
    let index = index(&context.mailbox, &mut context.index)
        .map_err(|_| set_error("forbidden", "mailbox unavailable", &[]))?;
    let (folder, message, part) =
        super::mail::blob_source(index, id).ok_or_else(|| blob_not_found(id))?;
    if !charge(&mut context.read_budget, &mut false, message.size) {
        return Err(set_error(
            "tooLarge",
            "too much mail to read in one request",
            &[],
        ));
    }
    super::mail::read_blob(&context.mailbox, &folder, message, part)
        .ok_or_else(|| blob_not_found(id))
}

fn blob_not_found(id: &str) -> Value {
    let mut value = set_error("blobNotFound", "no such blob", &[]);
    value["notFound"] = json!([id]);
    value
}

/// The one existing folder `mailboxIds` names.
fn target_mailbox(context: &Context, value: Option<&Value>) -> Result<String, Value> {
    let bad = |kind: &str, text: &str| set_error(kind, text, &["mailboxIds"]);
    let ids = value
        .and_then(Value::as_object)
        .ok_or_else(|| bad("invalidProperties", "mailboxIds is required"))?;
    let [(id, flag)] = ids.iter().collect::<Vec<_>>()[..] else {
        return Err(bad(
            "tooManyMailboxes",
            "an email is in exactly one mailbox",
        ));
    };
    if flag != &Value::Bool(true) {
        return Err(bad("invalidProperties", "values must be true"));
    }
    let name = mailbox_name(&resolve_id(context, id))
        .ok_or_else(|| bad("invalidProperties", "no such mailbox"))?;
    let entries = context
        .mailbox
        .entries()
        .map_err(|_| set_error("forbidden", "mailbox unavailable", &[]))?;
    if !entries.iter().any(|entry| entry.name == name) {
        return Err(bad("invalidProperties", "no such mailbox"));
    }
    Ok(name)
}

/// File `message` in the item's mailbox with its keywords; the created
/// Email's server-set properties.
fn file_email(context: &mut Context, message: &[u8], item: &Args) -> Result<Value, Value> {
    let folder = target_mailbox(context, item.get("mailboxIds"))?;
    let bad_keywords = || set_error("invalidProperties", "invalid keywords", &["keywords"]);
    let (mut letters, mut custom) = (Vec::new(), Vec::new());
    if let Some(keywords) = item.get("keywords").filter(|k| !k.is_null()) {
        let keywords = keywords
            .as_object()
            .filter(|k| k.values().all(|v| v == &Value::Bool(true)))
            .ok_or_else(bad_keywords)?;
        for keyword in keywords.keys() {
            match keyword.to_ascii_lowercase().as_str() {
                "$seen" => letters.push('S'),
                "$flagged" => letters.push('F'),
                "$answered" => letters.push('R'),
                "$draft" => letters.push('D'),
                _ => custom.push(flag_of(keyword).ok_or_else(bad_keywords)?),
            }
        }
    }
    letters.sort_unstable();
    // The webmail's filing path: within the operator quota, folder checked above.
    let unique = crate::webmail::file_copy_named(
        &context.state.webmail.mail_root,
        &context.address,
        &folder,
        message,
        &letters,
    )
    .map_err(|error| match error {
        MailboxError::OverQuota => set_error("overQuota", "mailbox is full", &[]),
        MailboxError::Limit => set_error("tooLarge", "the message is too large", &[]),
        _ => set_error("forbidden", "mailbox unavailable", &[]),
    })?;
    context.index = None;
    // shortcut: custom keywords are added after filing, best effort (a full
    // keyword table drops them); file them atomically if that matters.
    if !custom.is_empty()
        && let Some(uid) = crate::webmail::uid_of(&context.mailbox, &folder, &unique)
    {
        let update = FlagUpdate {
            mode: StoreMode::Add,
            flags: custom,
        };
        let _ = context.mailbox.store_flags(&folder, uid, &update);
    }
    let hash = short_hash(&unique, 12);
    Ok(json!({
        "id": format!("M{hash}"),
        "blobId": format!("B{hash}"),
        "threadId": format!("T{hash}"),
        "size": message.len(),
    }))
}

/// `[{name, email}]` of an address property.
fn address_list(item: &Args, key: &str) -> Result<Vec<(String, String)>, Value> {
    let bad = || set_error("invalidProperties", "expected [{name, email}]", &[key]);
    let Some(list) = item.get(key).filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    list.as_array()
        .ok_or_else(bad)?
        .iter()
        .map(|address| {
            let email = address
                .get("email")
                .and_then(Value::as_str)
                .ok_or_else(bad)?;
            let name = match address.get("name") {
                None | Some(Value::Null) => "",
                Some(Value::String(name)) => name,
                Some(_) => return Err(bad()),
            };
            Ok((name.to_owned(), email.trim().to_owned()))
        })
        .collect()
}

/// `<id> <id>` of a message id list property.
fn message_ids(item: &Args, key: &str) -> Result<Option<String>, Value> {
    let ids = string_list(item.get(key), key)
        .map_err(|_| set_error("invalidProperties", "expected message ids", &[key]))?;
    if ids
        .iter()
        .any(|id| id.is_empty() || id.chars().any(|c| c.is_whitespace() || "<>".contains(c)))
    {
        return Err(set_error("invalidProperties", "invalid message id", &[key]));
    }
    Ok((!ids.is_empty()).then(|| {
        ids.iter()
            .map(|id| format!("<{id}>"))
            .collect::<Vec<_>>()
            .join(" ")
    }))
}

/// Text, HTML and attachments of a created Email, from `bodyStructure` or
/// `textBody`/`htmlBody`/`attachments`.
#[derive(Default)]
struct Body<'a> {
    text: Option<String>,
    html: Option<String>,
    files: Vec<&'a Args>,
    parts: Vec<&'a str>,
}

fn collect<'a>(
    part: &'a Value,
    default_type: &str,
    values: Option<&Args>,
    body: &mut Body<'a>,
    depth: usize,
) -> Result<(), Value> {
    let bad = |text: &str| set_error("invalidProperties", text, &["bodyStructure"]);
    let part = part
        .as_object()
        .ok_or_else(|| bad("a body part must be an object"))?;
    if depth > MAX_BODY_DEPTH {
        return Err(bad("body structure too deep"));
    }
    if let Some(children) = part.get("subParts").filter(|v| !v.is_null()) {
        for child in children
            .as_array()
            .ok_or_else(|| bad("subParts must be a list"))?
        {
            collect(child, default_type, values, body, depth + 1)?;
        }
        return Ok(());
    }
    let media_type = part
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or(default_type)
        .to_ascii_lowercase();
    if let Some(id) = part.get("partId").and_then(Value::as_str) {
        if body.parts.contains(&id) {
            return Ok(());
        }
        body.parts.push(id);
        let value = values
            .and_then(|values| values.get(id))
            .and_then(|value| value.get("value"))
            .and_then(Value::as_str)
            .ok_or_else(|| set_error("invalidProperties", "missing body value", &["bodyValues"]))?
            .to_owned();
        let slot = match media_type.as_str() {
            "text/plain" => &mut body.text,
            "text/html" => &mut body.html,
            _ => return Err(bad("text parts must be text/plain or text/html")),
        };
        if slot.replace(value).is_some() {
            return Err(bad("one text/plain and one text/html part at most"));
        }
        return Ok(());
    }
    if part.get("blobId").and_then(Value::as_str).is_none() {
        return Err(bad("a body part needs a partId or a blobId"));
    }
    body.files.push(part);
    Ok(())
}

/// Email/set create: a draft built and checked like the webmail's.
pub(super) fn create_email(context: &mut Context, item: &Args) -> Result<Value, Value> {
    for (key, value) in item {
        if !CREATE_PROPERTIES.contains(&key.as_str()) && !value.is_null() {
            return Err(set_error(
                "invalidProperties",
                "this property cannot be set",
                &[key],
            ));
        }
    }
    let from = address_list(item, "from")?;
    let (name, email) = match from.as_slice() {
        [] => (String::new(), context.address.clone()),
        [(name, email)] => (name.trim().to_owned(), email.to_ascii_lowercase()),
        _ => {
            return Err(set_error(
                "invalidProperties",
                "one From address",
                &["from"],
            ));
        }
    };
    // The webmail's rule: only the user's own identities.
    if !context
        .identities
        .iter()
        .any(|identity| identity.eq_ignore_ascii_case(&email))
    {
        return Err(set_error(
            "invalidProperties",
            "From must be one of your identities",
            &["from"],
        ));
    }
    let from = if name.is_empty() {
        email
    } else {
        format!("{} <{email}>", crate::webmail::display_name(&name))
    };
    let (to_named, cc_named, bcc_named) = (
        address_list(item, "to")?,
        address_list(item, "cc")?,
        address_list(item, "bcc")?,
    );
    let emails = |list: &[(String, String)]| -> Vec<String> {
        list.iter().map(|(_, email)| email.clone()).collect()
    };
    let (to, cc, bcc) = (emails(&to_named), emails(&cc_named), emails(&bcc_named));
    let subject = match item.get("subject") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(subject)) => subject.clone(),
        Some(_) => {
            return Err(set_error(
                "invalidProperties",
                "expected a string",
                &["subject"],
            ));
        }
    };
    let values = item.get("bodyValues").and_then(Value::as_object);
    let mut body = Body::default();
    if let Some(structure) = item.get("bodyStructure").filter(|v| !v.is_null()) {
        if ["textBody", "htmlBody", "attachments"]
            .iter()
            .any(|key| item.get(*key).is_some_and(|v| !v.is_null()))
        {
            return Err(set_error(
                "invalidProperties",
                "bodyStructure excludes textBody, htmlBody and attachments",
                &["bodyStructure"],
            ));
        }
        collect(structure, "text/plain", values, &mut body, 0)?;
    } else {
        for (key, default_type) in [
            ("textBody", "text/plain"),
            ("htmlBody", "text/html"),
            ("attachments", "application/octet-stream"),
        ] {
            let Some(parts) = item.get(key).filter(|v| !v.is_null()) else {
                continue;
            };
            let parts = parts
                .as_array()
                .ok_or_else(|| set_error("invalidProperties", "expected a list", &[key]))?;
            for part in parts {
                collect(part, default_type, values, &mut body, 0)?;
            }
        }
    }
    if body.files.len() + body.parts.len() > MAX_PARTS {
        return Err(set_error(
            "invalidProperties",
            "too many body parts",
            &["attachments"],
        ));
    }
    let mut attachments = Vec::with_capacity(body.files.len());
    let mut total = 0usize;
    for part in &body.files {
        let id = part
            .get("blobId")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let bytes = blob_bytes(context, id)?;
        total = total.saturating_add(bytes.len());
        if total > crate::webmail::MAX_ATTACHMENT_BYTES {
            return Err(set_error(
                "tooLarge",
                "attachments are larger than 35 MB",
                &[],
            ));
        }
        let text = |key: &str| part.get(key).and_then(Value::as_str).map(str::to_owned);
        attachments.push(crate::webmail::Upload {
            name: text("name").unwrap_or_else(|| "attachment".to_owned()),
            content_type: text("type"),
            data: base64::engine::general_purpose::STANDARD.encode(&bytes),
            cid: text("cid").map(|cid| cid.trim_matches(['<', '>']).to_owned()),
        });
    }
    let text = match (body.text, &body.html) {
        (Some(text), _) => text,
        (None, Some(html)) => crate::sieve_exec::html_text(html),
        (None, None) => String::new(),
    };
    let request = crate::webmail::SendRequest {
        to,
        cc,
        bcc: bcc.clone(),
        subject,
        text,
        html: body.html,
        in_reply_to: message_ids(item, "inReplyTo")?,
        references: message_ids(item, "references")?,
        attachments,
        ..Default::default()
    };
    let (message, _) = crate::webmail::compose(&from, &request, crate::util::unix_now())
        .map_err(|problem| set_error("invalidProperties", problem, &[]))?;
    // The composer writes plain addresses (which it checked): put the
    // recipients' display names back.
    let message = with_names(message, "To", &to_named);
    let message = with_names(message, "Cc", &cc_named);
    // Like an ActiveSync draft: Bcc stays as a header (compose checked it)
    // and is stripped when the draft is submitted.
    let message = if bcc.is_empty() {
        message
    } else {
        [
            format!("Bcc: {}\r\n", named_addresses(&bcc_named)).as_bytes(),
            &message,
        ]
        .concat()
    };
    file_email(context, &message, item)
}

/// `"Name" <email>` (or the bare address) items, folded one per line.
pub(super) fn named_addresses(list: &[(String, String)]) -> String {
    list.iter()
        .map(|(name, email)| match name.trim() {
            "" => email.clone(),
            name => format!("{} <{email}>", crate::webmail::display_name(name)),
        })
        .collect::<Vec<_>>()
        .join(",\r\n ")
}

/// Replace the `field` line of the message head with the named addresses.
pub(super) fn with_names(message: Vec<u8>, field: &str, list: &[(String, String)]) -> Vec<u8> {
    if list.iter().all(|(name, _)| name.trim().is_empty()) {
        return message;
    }
    let head_end = memchr::memmem::find(&message, b"\r\n\r\n").map_or(message.len(), |end| end + 2);
    let prefix = format!("{field}: ");
    let mut start = 0;
    while start < head_end {
        let end = memchr::memmem::find(&message[start..head_end], b"\r\n")
            .map_or(head_end, |end| start + end + 2);
        if message[start..end].starts_with(prefix.as_bytes()) {
            // The field with its folded continuation lines.
            let mut end = end;
            while end < head_end && matches!(message[end], b' ' | b'\t') {
                end = memchr::memmem::find(&message[end..head_end], b"\r\n")
                    .map_or(head_end, |next| end + next + 2);
            }
            let line = format!("{field}: {}\r\n", named_addresses(list));
            return [&message[..start], line.as_bytes(), &message[end..]].concat();
        }
        start = end;
    }
    message
}

/// Email/import: uploaded (or existing) RFC 5322 messages into a mailbox.
/// `receivedAt` is ignored: the arrival time is the import.
pub(super) fn email_import(context: &mut Context, args: &Args) -> Result<Value, Value> {
    let emails = object_arg(args, "emails")?.ok_or_else(|| invalid("emails is required"))?;
    if emails.len() > MAX_OBJECTS_IN_SET {
        return Err(error("requestTooLarge", "too many emails"));
    }
    let old_state = index(&context.mailbox, &mut context.index)?.state.clone();
    if let Some(expected) = args.get("ifInState").filter(|s| !s.is_null())
        && expected.as_str() != Some(old_state.as_str())
    {
        return Err(error("stateMismatch", "the state has changed"));
    }
    let (mut created, mut not_created) = (Map::new(), Map::new());
    for (key, item) in emails {
        let result = item
            .as_object()
            .ok_or_else(|| set_error("invalidProperties", "expected an object", &[]))
            .and_then(|item| {
                let id = item.get("blobId").and_then(Value::as_str).ok_or_else(|| {
                    set_error("invalidProperties", "blobId is required", &["blobId"])
                })?;
                let bytes = blob_bytes(context, id)?;
                if crate::mime::header_fields(crate::mime::split(&bytes).0).is_empty() {
                    return Err(set_error("invalidEmail", "the blob is not an email", &[]));
                }
                let filed = file_email(context, &bytes, item)?;
                // An imported upload has served its purpose: free its share.
                context.state.blobs.remove(&context.account, id);
                Ok(filed)
            });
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
    let new_state = index(&context.mailbox, &mut context.index)?.state.clone();
    Ok(json!({
        "accountId": context.account,
        "oldState": old_state,
        "newState": new_state,
        "created": or_null(created),
        "notCreated": or_null(not_created),
    }))
}

/// Mailbox properties Mailbox/set changes; others must be null (or a zero
/// `sortOrder`).
const MAILBOX_SETTABLE: &[&str] = &["name", "parentId", "isSubscribed"];

fn check_mailbox_properties(object: &Args) -> Result<(), Value> {
    for (key, value) in object {
        let fine = MAILBOX_SETTABLE.contains(&key.as_str())
            || value.is_null()
            || (key == "sortOrder" && *value == 0);
        if !fine {
            return Err(set_error(
                "invalidProperties",
                "this property cannot be set",
                &[key],
            ));
        }
    }
    Ok(())
}

fn folder_error(error: MailboxError) -> Value {
    match error {
        MailboxError::Exists => set_error(
            "invalidProperties",
            "a mailbox with that name exists",
            &["name"],
        ),
        MailboxError::NotFound | MailboxError::InvalidName => {
            set_error("invalidProperties", "invalid name", &["name"])
        }
        MailboxError::ReadOnly => set_error("forbidden", "the Inbox cannot be changed", &[]),
        MailboxError::Limit => set_error("overQuota", "too many mailboxes", &[]),
        _ => set_error("forbidden", "mailbox unavailable", &[]),
    }
}

fn folder_names(context: &Context) -> Result<Vec<String>, Value> {
    Ok(context
        .mailbox
        .entries()
        .map_err(|_| set_error("forbidden", "mailbox unavailable", &[]))?
        .into_iter()
        .map(|entry| entry.name)
        .collect())
}

/// A mailbox name: one level, so no `.` (the folder delimiter).
fn leaf_name(value: Option<&Value>) -> Result<String, Value> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|name| !name.is_empty() && name.len() <= 128 && !name.contains('.'))
        .map(str::to_owned)
        .ok_or_else(|| {
            set_error(
                "invalidProperties",
                "a name without '.' is required",
                &["name"],
            )
        })
}

fn parent_name(
    context: &Context,
    value: Option<&Value>,
    names: &[String],
) -> Result<Option<String>, Value> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(id)) => mailbox_name(&resolve_id(context, id))
            .filter(|name| names.contains(name))
            .map(Some)
            .ok_or_else(|| set_error("invalidProperties", "no such parent", &["parentId"])),
        Some(_) => Err(set_error(
            "invalidProperties",
            "expected an id",
            &["parentId"],
        )),
    }
}

fn full_name(parent: Option<String>, leaf: &str) -> String {
    parent.map_or_else(|| leaf.to_owned(), |parent| format!("{parent}.{leaf}"))
}

fn subscribe(context: &mut Context, name: &str, value: Option<&Value>) -> Result<(), Value> {
    match value {
        None | Some(Value::Null) => Ok(()),
        Some(Value::Bool(on)) => context
            .mailbox
            .set_subscribed(name, *on)
            .map_err(folder_error),
        Some(_) => Err(set_error(
            "invalidProperties",
            "expected a boolean",
            &["isSubscribed"],
        )),
    }
}

fn create_mailbox(context: &mut Context, item: &Args) -> Result<String, Value> {
    check_mailbox_properties(item)?;
    let names = folder_names(context)?;
    let leaf = leaf_name(item.get("name"))?;
    let name = full_name(parent_name(context, item.get("parentId"), &names)?, &leaf);
    // Subscribed on creation, like the webmail's new folders.
    context
        .mailbox
        .create_mailbox(&name)
        .map_err(folder_error)?;
    subscribe(context, &name, item.get("isSubscribed"))?;
    Ok(mailbox_id(&name))
}

/// (Un)subscribe; `name`/`parentId` may only repeat the current values.
fn update_mailbox(context: &mut Context, id: &str, patch: &Args) -> Result<(), Value> {
    check_mailbox_properties(patch)?;
    let names = folder_names(context)?;
    let current = mailbox_name(id)
        .filter(|name| names.contains(name))
        .ok_or_else(|| set_error("notFound", "no such mailbox", &[]))?;
    // Same parent rule as Mailbox/get.
    let (parent, leaf) = match current.rsplit_once('.') {
        Some((parent, leaf)) if names.iter().any(|n| n == parent) => {
            (Some(parent.to_owned()), leaf.to_owned())
        }
        _ => (None, current.clone()),
    };
    let leaf = if patch.contains_key("name") {
        leaf_name(patch.get("name"))?
    } else {
        leaf
    };
    let parent = if patch.contains_key("parentId") {
        parent_name(context, patch.get("parentId"), &names)?
    } else {
        parent
    };
    // Ids derive from names and must never change (RFC 8620 1.2): no
    // rename or move here (`mayRename: false`); the webmail renames.
    if full_name(parent, &leaf) != current {
        return Err(set_error(
            "forbidden",
            "mailboxes cannot be renamed or moved over JMAP",
            &["name", "parentId"],
        ));
    }
    subscribe(context, &current, patch.get("isSubscribed"))
}

pub(super) fn destroy_mailbox(
    context: &mut Context,
    id: &str,
    remove_emails: bool,
) -> Result<(), Value> {
    let names = folder_names(context)?;
    let name = mailbox_name(id)
        .filter(|name| names.contains(name))
        .ok_or_else(|| set_error("notFound", "no such mailbox", &[]))?;
    if name.eq_ignore_ascii_case("INBOX") {
        return Err(folder_error(MailboxError::ReadOnly));
    }
    let prefix = format!("{name}.");
    if names.iter().any(|n| n.starts_with(&prefix)) {
        return Err(set_error(
            "mailboxHasChild",
            "the mailbox has children",
            &[],
        ));
    }
    // An unreadable folder is never taken for an empty one: that would delete mail.
    let has_mail = match context.mailbox.counts(&name) {
        Ok(counts) => counts.is_some_and(|(total, _)| total > 0),
        Err(_) => return Err(set_error("forbidden", "mailbox unavailable", &[])),
    };
    if has_mail && !remove_emails {
        return Err(set_error("mailboxHasEmail", "the mailbox holds email", &[]));
    }
    context.mailbox.delete_mailbox(&name).map_err(folder_error)
}

/// Mailbox/set: create, (un)subscribe and destroy with the webmail's folder
/// operations; no rename (ids derive from names).
pub(super) fn mailbox_set(context: &mut Context, args: &Args) -> Result<Value, Value> {
    let create = object_arg(args, "create")?;
    let update = object_arg(args, "update")?;
    let destroy = string_list(args.get("destroy"), "destroy")?;
    let count = create.map_or(0, Map::len) + update.map_or(0, Map::len) + destroy.len();
    if count > MAX_OBJECTS_IN_SET {
        return Err(error("requestTooLarge", "too many objects"));
    }
    let old_state = mailboxes(&context.mailbox, Some(&[]))?.1;
    if let Some(expected) = args.get("ifInState").filter(|s| !s.is_null())
        && expected.as_str() != Some(old_state.as_str())
    {
        return Err(error("stateMismatch", "the state has changed"));
    }
    let remove_emails = flag_arg(args, "onDestroyRemoveEmails")?;
    context.index = None;
    let (mut created, mut not_created) = (Map::new(), Map::new());
    // A parent created in this call (`parentId: "#key"`) goes first: the
    // arguments arrive sorted by key, not in the client's order.
    let mut pending: Vec<(&String, &Value)> = create.into_iter().flatten().collect();
    while !pending.is_empty() {
        let waits = |item: &Value| {
            item.get("parentId")
                .and_then(Value::as_str)
                .and_then(|parent| parent.strip_prefix('#'))
                .is_some_and(|key| pending.iter().any(|(k, _)| k.as_str() == key))
        };
        let next = pending
            .iter()
            .position(|(_, item)| !waits(item))
            .unwrap_or(0);
        let (key, item) = pending.remove(next);
        let result = item
            .as_object()
            .ok_or_else(|| set_error("invalidProperties", "expected an object", &[]))
            .and_then(|item| create_mailbox(context, item));
        match result {
            Ok(id) => {
                context.created.insert(key.clone(), Value::from(id.clone()));
                created.insert(key.clone(), json!({ "id": id }));
            }
            Err(error) => {
                not_created.insert(key.clone(), error);
            }
        }
    }
    let (mut updated, mut not_updated) = (Map::new(), Map::new());
    for (id, patch) in update.into_iter().flatten() {
        let id = resolve_id(context, id);
        let result = patch
            .as_object()
            .ok_or_else(|| set_error("invalidPatch", "expected an object", &[]))
            .and_then(|patch| update_mailbox(context, &id, patch));
        match result {
            Ok(()) => updated.insert(id, Value::Null),
            Err(error) => not_updated.insert(id, error),
        };
    }
    let (mut destroyed, mut not_destroyed) = (Vec::new(), Map::new());
    for id in destroy {
        let id = resolve_id(context, &id);
        match destroy_mailbox(context, &id, remove_emails) {
            Ok(()) => destroyed.push(id),
            Err(error) => {
                not_destroyed.insert(id, error);
            }
        }
    }
    let new_state = mailboxes(&context.mailbox, Some(&[]))?.1;
    Ok(json!({
        "accountId": context.account,
        "oldState": old_state,
        "newState": new_state,
        "created": or_null(created),
        "updated": or_null(updated),
        "destroyed": if destroyed.is_empty() { Value::Null } else { json!(destroyed) },
        "notCreated": or_null(not_created),
        "notUpdated": or_null(not_updated),
        "notDestroyed": or_null(not_destroyed),
    }))
}
