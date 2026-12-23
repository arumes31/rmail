//! EmailSubmission (RFC 8621 section 7): sending a stored Email through
//! [`crate::submit::SubmitServices::submit_scheduled`], the path the webmail
//! and ActiveSync send through (sender and identity checks, sending limits,
//! outbound spam scan, DKIM, queue). Submissions are final at once (no undo);
//! the last few per account are kept in memory for EmailSubmission/get.

use std::collections::VecDeque;

use serde_json::{Map, Value, json};

use super::mail::{
    account, ids_arg, index, int_arg, object_arg, pick, properties_arg, set_error, string_list,
};
use super::{Context, MAX_OBJECTS_IN_SET, error, invalid, resolve_id, short_hash};
use crate::imap::Mailbox;

type Args = Map<String, Value>;

/// Submissions kept per account for get/query.
pub(super) const KEEP: usize = 100;

const PROPERTIES: &[&str] = &[
    "id",
    "identityId",
    "emailId",
    "threadId",
    "envelope",
    "sendAt",
    "undoStatus",
    "deliveryStatus",
    "dsnBlobIds",
    "mdnBlobIds",
];

/// Maximum accounts retained in the in-memory submissions cache.
const MAX_ACCOUNTS: usize = 1000;
/// In-memory submission entries expire after this long without writes.
const TTL: std::time::Duration = std::time::Duration::from_secs(3600);

/// Recent submissions by account, with last-write timestamp, newest last.
pub(super) type Submissions =
    std::sync::Mutex<std::collections::HashMap<String, (std::time::Instant, VecDeque<Value>)>>;

fn read_store<T>(context: &Context, work: impl FnOnce(Option<&VecDeque<Value>>) -> T) -> T {
    let store = context
        .state
        .submissions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let now = std::time::Instant::now();
    let list = store
        .get(&context.account)
        .filter(|(updated, _)| now.duration_since(*updated) < TTL)
        .map(|(_, list)| list);
    work(list)
}

fn push_store(context: &Context, object: Value) {
    let mut store = context
        .state
        .submissions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let now = std::time::Instant::now();
    store.retain(|_, (updated, _)| now.duration_since(*updated) < TTL);
    if store.len() >= MAX_ACCOUNTS
        && !store.contains_key(&context.account)
        && let Some(oldest) = store
            .iter()
            .min_by_key(|(_, (updated, _))| *updated)
            .map(|(k, _)| k.clone())
    {
        store.remove(&oldest);
    }
    let (updated, list) = store
        .entry(context.account.clone())
        .or_insert_with(|| (now, VecDeque::new()));
    *updated = now;
    list.push_back(object);
    if list.len() > KEEP {
        list.pop_front();
    }
}

fn destroy_store(context: &Context, id: &str) -> bool {
    let mut store = context
        .state
        .submissions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((_, list)) = store.get_mut(&context.account) else {
        return false;
    };
    let before = list.len();
    list.retain(|s| s["id"] != id);
    let gone = list.len() < before;
    if list.is_empty() {
        store.remove(&context.account);
    }
    gone
}

fn state(context: &Context) -> String {
    let ids = read_store(context, |list| {
        list.into_iter()
            .flatten()
            .filter_map(|s| s["id"].as_str().map(str::to_owned))
            .collect::<Vec<_>>()
            .join(",")
    });
    short_hash(&ids, 8)
}

fn identity_of(context: &Context, id: &str) -> Option<String> {
    context
        .identities
        .iter()
        .find(|address| format!("I{}", short_hash(address, 12)) == id)
        .cloned()
}

/// `{email, parameters: null}` items; parameters (e.g. HOLDUNTIL) are refused.
fn envelope_addresses(value: Option<&Value>) -> Option<Vec<String>> {
    let items: Vec<&Value> = match value? {
        Value::Array(items) => items.iter().collect(),
        object @ Value::Object(_) => vec![object],
        _ => return None,
    };
    items
        .into_iter()
        .map(|item| {
            if item.get("parameters").is_some_and(|p| !p.is_null()) {
                return None;
            }
            item.get("email")
                .and_then(Value::as_str)
                .map(|email| email.trim().to_ascii_lowercase())
        })
        .collect()
}

/// Send one EmailSubmission create; its stored object.
fn send(context: &mut Context, item: &Args) -> Result<Value, Value> {
    let (services, runtime) = context
        .state
        .webmail
        .sending()
        .ok_or_else(|| set_error("forbiddenToSend", "sending is not configured", &[]))?;
    let grant = context.grant.clone().ok_or_else(|| {
        set_error(
            "forbiddenToSend",
            "this sign-in cannot send; sign in again",
            &[],
        )
    })?;
    let identity_id = item
        .get("identityId")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let identity = identity_of(context, &identity_id)
        .ok_or_else(|| set_error("invalidProperties", "no such identity", &["identityId"]))?;
    let email_id = resolve_id(
        context,
        item.get("emailId")
            .and_then(Value::as_str)
            .unwrap_or_default(),
    );
    let (folder, mut message) = index(&context.mailbox, &mut context.index)
        .map_err(|_| set_error("forbidden", "mailbox unavailable", &[]))?
        .emails
        .get(&email_id)
        .cloned()
        .ok_or_else(|| set_error("invalidProperties", "no such email", &["emailId"]))?;
    context
        .mailbox
        .load_body(&folder, &mut message)
        .map_err(|_| set_error("forbidden", "mailbox unavailable", &[]))?;
    // As ActiveSync sends a client's MIME: CRLF lines, Bcc out of the header.
    let (raw, header_recipients) =
        crate::activesync::strip_bcc(&crate::activesync::crlf_lines(&message.raw));
    let recipients = match item.get("envelope").filter(|e| !e.is_null()) {
        None => header_recipients,
        Some(envelope) => {
            let bad = |what: &str| {
                set_error(
                    "invalidProperties",
                    &format!("invalid {what}; SMTP parameters are not supported"),
                    &["envelope"],
                )
            };
            let mail_from =
                envelope_addresses(envelope.get("mailFrom")).ok_or_else(|| bad("mailFrom"))?;
            if mail_from.len() != 1 || !mail_from[0].eq_ignore_ascii_case(&identity) {
                return Err(set_error(
                    "forbiddenMailFrom",
                    "the envelope sender must be the identity's address",
                    &[],
                ));
            }
            envelope_addresses(envelope.get("rcptTo")).ok_or_else(|| bad("rcptTo"))?
        }
    };
    if recipients.is_empty() {
        return Err(set_error(
            "noRecipients",
            "the email has no recipients",
            &[],
        ));
    }
    // The webmail composer's address rule, for envelope and header recipients.
    let invalid: Vec<&String> = recipients
        .iter()
        .filter(|address| !crate::webmail::valid_address(address))
        .collect();
    if !invalid.is_empty() {
        let mut refusal = set_error("invalidRecipients", "invalid recipient addresses", &[]);
        refusal["invalidRecipients"] = json!(invalid);
        return Err(refusal);
    }
    if crate::dkim::from_count(&raw) != 1
        || crate::dkim::from_has_multiple_mailboxes(&raw)
        || !crate::dkim::from_address(&raw).is_some_and(|from| from.eq_ignore_ascii_case(&identity))
    {
        return Err(set_error(
            "forbiddenFrom",
            "the From address must be the identity's",
            &[],
        ));
    }
    services
        .submit_scheduled(runtime, grant, &identity, &recipients, &raw, None)
        // Submission's refusals (sending limits are permanent 554s) and its
        // temporary outages alike: `rateLimit` would invite endless retries.
        .map_err(|failure| set_error("forbiddenToSend", &failure.text, &[]))?;
    let id = crate::util::random_hex(12)
        .map(|hex| format!("S{hex}"))
        .ok_or_else(|| set_error("forbidden", "random numbers are unavailable", &[]))?;
    let hash = email_id.strip_prefix('M').unwrap_or_default();
    Ok(json!({
        "id": id,
        "identityId": identity_id,
        "emailId": email_id,
        "threadId": format!("T{hash}"),
        "envelope": {
            "mailFrom": { "email": identity, "parameters": null },
            "rcptTo": recipients
                .iter()
                .map(|email| json!({ "email": email, "parameters": null }))
                .collect::<Vec<_>>(),
        },
        "sendAt": crate::rmail_http::rfc3339(std::time::SystemTime::now()),
        "undoStatus": "final",
        "deliveryStatus": null,
        "dsnBlobIds": [],
        "mdnBlobIds": [],
    }))
}

/// EmailSubmission/set: create sends; update cannot unsend; destroy forgets
/// the record. `onSuccessUpdateEmail`/`onSuccessDestroyEmail` run as an
/// implicit Email/set whose response follows this one.
pub(super) fn submission_set(context: &mut Context, args: &Args) -> Result<Value, Value> {
    let create = object_arg(args, "create")?;
    let update = object_arg(args, "update")?;
    let destroy = string_list(args.get("destroy"), "destroy")?;
    let count = create.map_or(0, Map::len) + update.map_or(0, Map::len) + destroy.len();
    if count > MAX_OBJECTS_IN_SET {
        return Err(error("requestTooLarge", "too many objects"));
    }
    let on_update = object_arg(args, "onSuccessUpdateEmail")?;
    let on_destroy = string_list(args.get("onSuccessDestroyEmail"), "onSuccessDestroyEmail")?;
    let old_state = state(context);
    if let Some(expected) = args.get("ifInState").filter(|s| !s.is_null())
        && expected.as_str() != Some(old_state.as_str())
    {
        return Err(error("stateMismatch", "the state has changed"));
    }
    let (mut created, mut not_created) = (Map::new(), Map::new());
    // Submission id and Email id of each successful create, by reference.
    let mut sent: Vec<(String, String, String)> = Vec::new();
    for (key, item) in create.into_iter().flatten() {
        let result = item
            .as_object()
            .ok_or_else(|| set_error("invalidProperties", "expected an object", &[]))
            .and_then(|item| send(context, item));
        match result {
            Ok(object) => {
                let id = object["id"].as_str().unwrap_or_default().to_owned();
                let email = object["emailId"].as_str().unwrap_or_default().to_owned();
                sent.push((format!("#{key}"), id.clone(), email));
                context.created.insert(key.clone(), Value::from(id.clone()));
                created.insert(
                    key.clone(),
                    json!({
                        "id": id,
                        "threadId": object["threadId"],
                        "sendAt": object["sendAt"],
                        "undoStatus": "final",
                    }),
                );
                push_store(context, object);
            }
            Err(error) => {
                not_created.insert(key.clone(), error);
            }
        }
    }
    let mut not_updated = Map::new();
    for id in update.into_iter().flat_map(Map::keys) {
        not_updated.insert(
            id.clone(),
            set_error("cannotUnsend", "the email has been sent", &[]),
        );
    }
    let (mut destroyed, mut not_destroyed) = (Vec::new(), Map::new());
    for id in destroy {
        let id = resolve_id(context, &id);
        let gone = destroy_store(context, &id);
        if gone {
            destroyed.push(id);
        } else {
            not_destroyed.insert(id, set_error("notFound", "no such submission", &[]));
        }
    }
    let email_of = |reference: &str| {
        sent.iter()
            .find(|(key, id, _)| key == reference || id == reference)
            .map(|(_, _, email)| email.clone())
    };
    let mut email_update = Map::new();
    for (reference, patch) in on_update.into_iter().flatten() {
        if let Some(email) = email_of(reference) {
            email_update.insert(email, patch.clone());
        }
    }
    let email_destroy: Vec<String> = on_destroy.iter().filter_map(|r| email_of(r)).collect();
    let response = json!({
        "accountId": account(context),
        "oldState": old_state,
        "newState": state(context),
        "created": super::or_null(created),
        "updated": null,
        "destroyed": if destroyed.is_empty() { Value::Null } else { json!(destroyed) },
        "notCreated": super::or_null(not_created),
        "notUpdated": super::or_null(not_updated),
        "notDestroyed": super::or_null(not_destroyed),
    });
    if !email_update.is_empty() || !email_destroy.is_empty() {
        let mut email_args = Map::new();
        email_args.insert("accountId".into(), account(context));
        email_args.insert("update".into(), Value::Object(email_update));
        email_args.insert("destroy".into(), json!(email_destroy));
        let extra = match super::mail::email_set(context, &email_args) {
            Ok(result) => ("Email/set".to_owned(), result),
            Err(error) => ("error".to_owned(), error),
        };
        context.extra.push(extra);
    }
    Ok(response)
}

pub(super) fn submission_get(context: &mut Context, args: &Args) -> Result<Value, Value> {
    let ids = ids_arg(args)?.map(|ids| {
        ids.into_iter()
            .map(|id| resolve_id(context, &id))
            .collect::<Vec<_>>()
    });
    let properties = properties_arg(args, "properties", PROPERTIES)?;
    let all = read_store(context, |list| {
        list.into_iter().flatten().cloned().collect::<Vec<_>>()
    });
    let list: Vec<Value> = all
        .iter()
        .filter(|s| {
            ids.as_ref()
                .is_none_or(|ids| ids.iter().any(|id| s["id"] == id.as_str()))
        })
        .map(|s| pick(s.clone(), &properties, "id"))
        .collect();
    let not_found: Vec<&String> = ids
        .iter()
        .flatten()
        .filter(|id| !all.iter().any(|s| s["id"] == id.as_str()))
        .collect();
    Ok(json!({
        "accountId": account(context),
        "state": state(context),
        "list": list,
        "notFound": not_found,
    }))
}

/// EmailSubmission/query: no filter or sort, newest first.
pub(super) fn submission_query(context: &mut Context, args: &Args) -> Result<Value, Value> {
    if args.get("filter").is_some_and(|f| !f.is_null()) {
        return Err(error("unsupportedFilter", "filters are not supported"));
    }
    if args.get("sort").is_some_and(|s| !s.is_null()) {
        return Err(error("unsupportedSort", "sorting is not supported"));
    }
    let position = usize::try_from(int_arg(args, "position")?.unwrap_or(0))
        .map_err(|_| invalid("position must not be negative"))?;
    let limit = usize::try_from(int_arg(args, "limit")?.unwrap_or(KEEP as i64))
        .map_err(|_| invalid("limit must not be negative"))?;
    let ids: Vec<Value> = read_store(context, |list| {
        list.into_iter()
            .flatten()
            .rev()
            .map(|s| s["id"].clone())
            .collect()
    });
    let total = ids.len();
    let page: Vec<Value> = ids.into_iter().skip(position).take(limit).collect();
    Ok(json!({
        "accountId": account(context),
        "queryState": state(context),
        "canCalculateChanges": false,
        "position": position.min(total),
        "ids": page,
        "total": total,
    }))
}
