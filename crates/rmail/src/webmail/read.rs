//! Reading a message: body, view links, attachments, source and ZIP.

use super::*;

#[derive(Deserialize)]
pub(super) struct MessageQuery {
    pub(super) folder: String,
    pub(super) uid: u32,
    pub(super) index: Option<usize>,
    /// Attachment: an attached message (`.eml`) as JSON text for its preview.
    #[serde(default)]
    pub(super) message: bool,
}

/// An attached message for the preview: decoded headers and its text (an
/// HTML-only one as its visible text), never HTML, so nothing can run or
/// load remote content.
pub(super) fn attached_message(raw: &[u8]) -> Value {
    let fields = crate::mime::header_fields(crate::mime::split(raw).0);
    let field = |name: &str| {
        crate::mime::header(&fields, name)
            .map(crate::mime::decode_words)
            .unwrap_or_default()
    };
    let parts = crate::mime::parts(raw);
    let body = |media_type: &str| {
        parts
            .iter()
            .find(|p| !p.attachment && p.media_type == media_type)
            .map(crate::mime::Part::text)
    };
    let text = body("text/plain")
        .or_else(|| body("text/html").map(|html| crate::sieve_exec::html_lines(&html)))
        .unwrap_or_default();
    let attachments: Vec<String> = parts
        .iter()
        .filter(|p| listed_attachment(p))
        .filter_map(|p| p.filename.clone())
        .collect();
    json!({
        "from": field("from"),
        "to": field("to"),
        "cc": field("cc"),
        "subject": field("subject"),
        "date": field("date"),
        "text": text.chars().take(MAX_BODY_CHARS).collect::<String>(),
        "attachments": attachments,
    })
}

/// One message with its content loaded, or 404.
pub(super) fn load(mailbox: &UserMailbox, folder: &str, uid: u32) -> Result<Message, Response> {
    let Some(mut message) = mailbox.message_by_uid(folder, uid).map_err(mailbox_error)? else {
        if mailbox
            .uid_validity(folder)
            .map_err(mailbox_error)?
            .is_none()
        {
            return Err(mailbox_error(MailboxError::NotFound));
        }
        return Err(reply(StatusCode::NOT_FOUND, "no such message"));
    };
    mailbox
        .load_body(folder, &mut message)
        .map_err(mailbox_error)?;
    Ok(message)
}

pub(super) async fn message(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Query(query): Query<MessageQuery>,
) -> Response {
    let (Some(own), Some(address)) = (
        state.users.signed_in(&headers),
        state.mailbox_address(&headers),
    ) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let mut mailbox = match state.open_address(&address) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    // The reader's own trusted senders, also in a shared mailbox.
    let trusted_senders = match &state.pool {
        Some(pool) => load_prefs(pool, &own).await.trusted_senders,
        None => Vec::new(),
    };
    // Reading a shared mailbox leaves its owner's unread mail unread.
    let delegated = own != address;
    let session = state.users.session_id(&headers).map(|(id, _)| id);
    let authserv = state.authserv.clone();
    let mail_root = state.mail_root.clone();
    blocking(move || {
        let message = load(&mailbox, &query.folder, query.uid)?;
        let (head, _) = crate::mime::split(&message.raw);
        let fields = crate::mime::header_fields(head);
        // Only our own results count: the MX strips inbound copies of our id.
        let auth = authserv
            .as_deref()
            .and_then(|id| crate::itip::own_auth(&message.raw, id))
            .map(|[spf, dkim, dmarc]| json!({"spf": spf, "dkim": dkim, "dmarc": dmarc}));
        let field = |name: &str| {
            crate::mime::header(&fields, name)
                .map(crate::mime::decode_words)
                .unwrap_or_default()
        };
        let parts = crate::mime::parts(&message.raw);
        let body = |media_type: &str| {
            parts
                .iter()
                .find(|p| !p.attachment && p.media_type == media_type)
                .map(|p| p.text().chars().take(MAX_BODY_CHARS).collect::<String>())
        };
        let (html, inline_images) = match body("text/html") {
            Some(html) => {
                let (html, count) = inline_cid_images(&html, &parts);
                (Some(html), count)
            }
            None => (None, 0),
        };
        let html_view = html
            .as_ref()
            .zip(session.as_deref())
            .and_then(|(_, session)| view_link(session, &address, &query.folder, message.uid));
        let remote_images = html.as_deref().is_some_and(has_remote_images);
        let attachments: Vec<Value> = parts
            .iter()
            .enumerate()
            .filter(|(_, p)| listed_attachment(p))
            .map(|(index, p)| {
                json!({
                    "index": index,
                    "name": p.filename.clone().unwrap_or_else(|| format!("part-{index}")),
                    "type": p.media_type,
                    "size": p.body.len(),
                })
            })
            .collect();
        if !delegated && !has(&message.flags, "\\Seen") {
            let _ = mailbox.store_flags(
                &query.folder,
                message.uid,
                &FlagUpdate {
                    mode: StoreMode::Add,
                    flags: vec!["\\Seen".into()],
                },
            );
        }
        // The sender as written, parsed before RFC 2047 decoding (an encoded
        // display name must not pass for the address) and one mailbox only.
        let from = crate::dkim::from_address(&message.raw);
        let trusted = from
            .as_deref()
            .is_some_and(|from| is_trusted(&trusted_senders, from));
        let auto_images = auto_images(trusted, &message.raw, authserv.as_deref(), |domain| {
            hosted_domain(&mail_root, domain)
        });
        // Shown, and offered to trust or block: the parsed sender, else the
        // address of the undecoded header.
        let from_address = from.or_else(|| crate::mime::header(&fields, "from").map(sender_address));
        Ok(Json(json!({
            "uid": message.uid,
            "folder": query.folder,
            "from": field("from"),
            "to": field("to"),
            "cc": field("cc"),
            "reply_to": field("reply-to"),
            "subject": field("subject"),
            "date": field("date"),
            "message_id": field("message-id"),
            "in_reply_to": field("in-reply-to"),
            "references": field("references"),
            // A mailing list: replying to all of it deserves a second thought.
            "list": crate::mime::header(&fields, "list-id").is_some()
                || crate::mime::header(&fields, "list-post").is_some(),
            "flagged": has(&message.flags, "\\Flagged"),
            "keywords": keywords(&message.flags),
            "text": body("text/plain"),
            "html": html,
            "html_view": html_view,
            "remote_images": remote_images,
            "from_address": from_address,
            "trusted": trusted,
            "auto_images": auto_images,
            "inline_images": inline_images,
            "attachments": attachments,
            "security": security_of(&message.raw),
            "invite": parts.iter().any(crate::itip::is_invite),
            "auth": auth,
            "unsubscribe": crate::mime::header(&fields, "list-unsubscribe").and_then(unsubscribe_links),
            // A shared mailbox is read-only: no unsubscribing on its owner's behalf.
            "one_click": !delegated
                && authserv.as_deref().and_then(|id| one_click_url(&message.raw, id)).is_some(),
        }))
        .into_response())
    })
    .await
}

/// Remote images load unasked only for a trusted sender whose From this
/// server proved, by the rule calendar replies use
/// ([`crate::itip::proven_from`]): DMARC passed under our own id, or a hosted
/// From that came through submission. Without an authserv-id nothing is.
pub(super) fn auto_images(
    trusted: bool,
    raw: &[u8],
    authserv: Option<&str>,
    hosted: impl Fn(&str) -> bool,
) -> bool {
    trusted && crate::itip::proven_from(raw, authserv, hosted).is_some()
}

// shortcut: "hosted here" means a domain directory under the mail root, as
// delivery decides it (`MaildirSink::hosted`); share one helper if homes move.
pub(super) fn hosted_domain(mail_root: &std::path::Path, domain: &str) -> bool {
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    !domain.is_empty()
        && !domain.starts_with('.')
        && !domain.contains(['/', '\\'])
        && mail_root.join(&domain).is_dir()
}

/// How long a formatted-view link works after the message was opened.
pub(super) const VIEW_LINK_SECS: u64 = 600;

pub(super) fn view_key() -> &'static ring::hmac::Key {
    static KEY: std::sync::LazyLock<ring::hmac::Key> = std::sync::LazyLock::new(|| {
        let mut secret = [0u8; 32];
        crate::util::fill_random(&mut secret).expect("system RNG");
        ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &secret)
    });
    &KEY
}

pub(super) fn view_signed(
    session: &str,
    address: &str,
    folder: &str,
    uid: u32,
    expires: u64,
) -> String {
    format!("{session}\n{address}\n{folder}\n{uid}\n{expires}")
}

/// A link that shows one message's HTML in the reading pane's frame. The
/// sandboxed frame cannot send the session token, so the link carries an
/// HMAC (per-process key) over the session's id, who, which message and
/// until when; it stops working when that session ends.
pub(super) fn view_link(session: &str, address: &str, folder: &str, uid: u32) -> Option<String> {
    let expires = crate::util::unix_now().checked_add(VIEW_LINK_SECS)?;
    let tag = ring::hmac::sign(
        view_key(),
        view_signed(session, address, folder, uid, expires).as_bytes(),
    );
    let hex: String = tag.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    Some(format!(
        "/api/v1/user/mail/view?{}",
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("k", session)
            .append_pair("a", address)
            .append_pair("f", folder)
            .append_pair("u", &uid.to_string())
            .append_pair("e", &expires.to_string())
            .append_pair("s", &hex)
            .finish()
    ))
}

fn is_remote_url(value: &str) -> bool {
    let bytes = value
        .trim_start_matches(|c: char| c.is_ascii_whitespace())
        .as_bytes();
    bytes.starts_with(b"//")
        || bytes
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"http://"))
        || bytes
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"https://"))
}

/// `src`/`srcset`/`background`/`poster`/`url(...)` pointing at http(s) or
/// protocol-relative URLs: images the formatted view blocks until requested.
pub(super) fn has_remote_images(html: &str) -> bool {
    let lower = html.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut found = false;
    let mut i = 0;
    while i < bytes.len() && !found {
        if bytes[i] == b'<' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_alphabetic() {
            let mut j = i + 1;
            while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'-') {
                j += 1;
            }
            if let Some(after) = scan_attributes(html, &lower, j, |attr, value| {
                if found {
                    return;
                }
                match attr {
                    "src" | "background" | "poster" => found = is_remote_url(value),
                    "srcset" => {
                        found = value.split(',').any(|entry| {
                            entry
                                .split_ascii_whitespace()
                                .next()
                                .is_some_and(is_remote_url)
                        });
                    }
                    _ => {}
                }
            }) {
                i = after;
                continue;
            }
        }
        i += 1;
    }
    if found {
        return true;
    }
    let mut rest = lower.as_str();
    while let Some(pos) = rest.find("url(") {
        let mut after = rest[pos + 4..].trim_start_matches(|c: char| c.is_ascii_whitespace());
        if let Some(stripped) = after.strip_prefix('"').or_else(|| after.strip_prefix('\'')) {
            after = stripped.trim_start_matches(|c: char| c.is_ascii_whitespace());
        }
        if after.starts_with("http://") || after.starts_with("https://") || after.starts_with("//")
        {
            return true;
        }
        rest = &rest[pos + 4..];
    }
    false
}

#[derive(Deserialize)]
pub(super) struct ViewQuery {
    pub(super) k: String,
    pub(super) a: String,
    pub(super) f: String,
    pub(super) u: u32,
    pub(super) e: u64,
    pub(super) s: String,
    pub(super) remote: Option<u8>,
}

/// The message HTML as its own document, for the reading pane's sandboxed
/// frame. Its policy allows the inline styles and `data:` images and fonts
/// email depends on (the page's own policy, which a `srcdoc` frame inherits,
/// blocks them), never scripts, and remote images only with `remote=1`.
pub(super) async fn view(
    State(state): State<Arc<WebmailState>>,
    Query(query): Query<ViewQuery>,
) -> Response {
    let signature = (0..query.s.len())
        .step_by(2)
        .map(|i| {
            query
                .s
                .get(i..i + 2)
                .and_then(|b| u8::from_str_radix(b, 16).ok())
        })
        .collect::<Option<Vec<u8>>>();
    let valid = query.e >= crate::util::unix_now()
        && signature.is_some_and(|signature| {
            ring::hmac::verify(
                view_key(),
                view_signed(&query.k, &query.a, &query.f, query.u, query.e).as_bytes(),
                &signature,
            )
            .is_ok()
        });
    // Signed out (or expired) since: a copied link opens nothing.
    let Some(own) = valid
        .then(|| state.users.session_address(&query.k))
        .flatten()
    else {
        return reply(
            StatusCode::FORBIDDEN,
            "this view link has expired; open the message again",
        );
    };
    // A link into a shared mailbox ends with the grant, not when it expires.
    if own != query.a {
        let shared = match &state.pool {
            Some(pool) => shared_with(pool, &own)
                .await
                .is_ok_and(|list| list.contains(&query.a)),
            None => false,
        };
        if !shared {
            return reply(StatusCode::FORBIDDEN, "this mailbox is not shared with you");
        }
    }
    let mailbox = match state.open_address(&query.a) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    let remote = query.remote == Some(1);
    blocking(move || {
        let message = load(&mailbox, &query.f, query.u)?;
        let parts = crate::mime::parts(&message.raw);
        let html = parts
            .iter()
            .find(|p| !p.attachment && p.media_type == "text/html")
            .map(|p| p.text().chars().take(MAX_BODY_CHARS).collect::<String>())
            .ok_or_else(|| reply(StatusCode::NOT_FOUND, "no formatted version"))?;
        let (html, _) = inline_cid_images(&html, &parts);
        let html = strip_navigation_tags(&html);
        // Links open in a new tab (the frame may open popups, nothing else).
        let document =
            format!("<!doctype html><meta charset=\"utf-8\"><base target=\"_blank\">{html}");
        let images = if remote {
            "data: https: http:"
        } else {
            "data:"
        };
        let policy = format!(
            "default-src 'none'; style-src 'unsafe-inline'; img-src {images}; font-src data:; \
             media-src data:; form-action 'none'; frame-ancestors 'self'; \
             sandbox allow-popups allow-popups-to-escape-sandbox"
        );
        let mut response = document.into_response();
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-store"),
        );
        headers.insert(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        );
        headers.insert(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("SAMEORIGIN"),
        );
        // No DNS lookups for hosts the mail names: they would tell its
        // sender it was opened.
        headers.insert(
            header::X_DNS_PREFETCH_CONTROL,
            HeaderValue::from_static("off"),
        );
        if let Ok(policy) = HeaderValue::from_str(&policy) {
            headers.insert(header::CONTENT_SECURITY_POLICY, policy);
        }
        Ok(response)
    })
    .await
}

/// Parts shown as attachments: inline images referenced by Content-ID are not.
pub(crate) fn listed_attachment(part: &crate::mime::Part) -> bool {
    part.attachment || (part.filename.is_some() && part.content_id.is_none())
}

/// Inline images in one message may add at most this much to the HTML.
pub(super) const MAX_INLINE_IMAGE_BYTES: usize = 10 * 1024 * 1024;

/// Replace `cid:` references with `data:` URIs of the matching image parts.
/// The sandboxed frame cannot send the session token, so the images travel
/// inside the HTML; the page's CSP already allows `data:` images and nothing
/// remote. Returns the HTML and how many images were embedded.
pub(super) fn inline_cid_images(html: &str, parts: &[crate::mime::Part]) -> (String, usize) {
    use base64::Engine as _;
    let mut out = html.to_owned();
    let mut count = 0;
    let mut budget = MAX_INLINE_IMAGE_BYTES;
    for part in parts {
        let Some(id) = part.content_id.as_deref().filter(|id| !id.is_empty()) else {
            continue;
        };
        let safe_type = part.media_type.starts_with("image/")
            && part.media_type != "image/svg+xml"
            && part
                .media_type
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/.+-".contains(&b));
        if !safe_type || part.body.len() > budget {
            continue;
        }
        let needle = format!("cid:{id}");
        let mut replaced = String::with_capacity(out.len());
        let mut rest = out.as_str();
        let mut data_uri = None;
        while let Some(at) = rest.find(&needle) {
            let after = &rest[at + needle.len()..];
            // Whole references only: `cid:a` must not match `cid:ab`.
            let whole = after
                .chars()
                .next()
                .is_none_or(|c| matches!(c, '"' | '\'' | ')' | '>') || c.is_whitespace());
            replaced.push_str(&rest[..at]);
            // Charge every inserted copy: one image referenced many times must not
            // multiply past the budget. Once spent, leave the `cid:` reference as-is.
            if whole && part.body.len() <= budget {
                budget -= part.body.len();
                replaced.push_str(data_uri.get_or_insert_with(|| {
                    format!(
                        "data:{};base64,{}",
                        part.media_type,
                        base64::engine::general_purpose::STANDARD.encode(&part.body)
                    )
                }));
            } else {
                replaced.push_str(&needle);
            }
            rest = after;
        }
        replaced.push_str(rest);
        if data_uri.is_some() {
            count += 1;
            out = replaced;
        }
    }
    (out, count)
}

pub(super) async fn attachment(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Query(query): Query<MessageQuery>,
) -> Response {
    let mailbox = match state.open(&headers) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    blocking(move || {
        let message = load(&mailbox, &query.folder, query.uid)?;
        let index = query.index.unwrap_or(usize::MAX);
        let part = crate::mime::parts(&message.raw)
            .into_iter()
            .nth(index)
            .ok_or_else(|| reply(StatusCode::NOT_FOUND, "no such attachment"))?;
        if query.message {
            return Ok(Json(attached_message(&part.body)).into_response());
        }
        let name: String = part
            .filename
            .unwrap_or_else(|| format!("attachment-{index}"))
            .chars()
            .filter(|c| !c.is_control() && *c != '"' && *c != '\\')
            .collect();
        // Never let the browser render mail content on our origin.
        let disposition = format!(
            "attachment; filename=\"{}\"; filename*=UTF-8''{}",
            name.replace(|c: char| !c.is_ascii(), "_"),
            percent_encode(&name)
        );
        let mut response = part.body.into_response();
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        headers.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        if let Ok(value) = HeaderValue::from_str(&disposition) {
            headers.insert(header::CONTENT_DISPOSITION, value);
        }
        Ok(response)
    })
    .await
}

/// The `mailto:` and `https:` links of a `List-Unsubscribe` header (RFC
/// 2369: `<uri>, <uri>`); anything else is dropped. The server never fetches
/// them: the reader's browser opens them.
pub(super) fn unsubscribe_links(header: &str) -> Option<Value> {
    const MAX_URI: usize = 2048;
    let (mut mailto, mut https) = (None, None);
    for entry in header.split('<').skip(1).take(8) {
        let Some((uri, _)) = entry.split_once('>') else {
            continue;
        };
        // The URL parser would quietly drop whitespace; refuse it instead.
        if uri.len() > MAX_URI || uri.chars().any(|c| c.is_whitespace() || c.is_control()) {
            continue;
        }
        let Ok(url) = url::Url::parse(uri) else {
            continue;
        };
        let slot = match url.scheme() {
            "mailto" => &mut mailto,
            "https" => &mut https,
            _ => continue,
        };
        slot.get_or_insert_with(|| url.to_string());
    }
    (mailto.is_some() || https.is_some()).then(|| json!({"mailto": mailto, "https": https}))
}

/// An RFC 8058 one-click candidate: the `https` link and the
/// `DKIM-Signature` fields that would vouch for it, as `(header field
/// number, d=, s=)`. Needs `List-Unsubscribe-Post:
/// List-Unsubscribe=One-Click`, our own `Authentication-Results`
/// (authserv-id `authserv`) with `dkim=pass` and `dmarc=pass`, and
/// signatures of the From domain (or a parent of it) whose `h=` covers both
/// List-Unsubscribe fields. Their tags are only claims:
/// [`verified_one_click`] checks the signatures themselves.
type Candidate = (String, Vec<(usize, String, String)>);

fn one_click_candidate(raw: &[u8], authserv: &str) -> Option<Candidate> {
    let fields = crate::mime::header_fields(crate::mime::split(raw).0);
    let post = crate::mime::header(&fields, "list-unsubscribe-post")?;
    if !post
        .trim()
        .eq_ignore_ascii_case("List-Unsubscribe=One-Click")
    {
        return None;
    }
    let links = unsubscribe_links(crate::mime::header(&fields, "list-unsubscribe")?)?;
    let url = links["https"].as_str()?.to_owned();
    // DMARC pass too: a forged signature claiming the From domain next to
    // a valid one of another domain would pass dkim alone.
    let [_, dkim, dmarc] = crate::itip::own_auth(raw, authserv)?;
    if dkim.as_deref() != Some("pass") || dmarc.as_deref() != Some("pass") {
        return None;
    }
    let from = crate::dkim::from_domain(raw)?;
    let label = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_';
    let normalized = crlf(raw);
    let (headers, _) = crate::dkim::split_message(&normalized)?;
    // DKIM signs the bottom-most instance of a field, the reader reads the
    // first: with a second List-Unsubscribe added on top, the URL would not be
    // the signed one. Exactly one of each, counted as DKIM parses them.
    let count = |wanted: &str| {
        headers
            .iter()
            .filter(|field| {
                field
                    .split_once(':')
                    .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case(wanted))
            })
            .count()
    };
    if count("list-unsubscribe") != 1 || count("list-unsubscribe-post") != 1 {
        return None;
    }
    let signatures: Vec<(usize, String, String)> = headers
        .iter()
        .enumerate()
        .filter_map(|(at, field)| {
            let (name, value) = field.split_once(':')?;
            if !name.trim().eq_ignore_ascii_case("dkim-signature") {
                return None;
            }
            let domain = crate::dkim::tag_value(value, "d")?.to_ascii_lowercase();
            let selector = crate::dkim::tag_value(value, "s")?;
            let signed = crate::dkim::tag_value(value, "h")?.to_ascii_lowercase();
            let signed: Vec<&str> = signed.split(':').map(str::trim).collect();
            (domain.contains('.')
                && domain.chars().all(label)
                && !selector.is_empty()
                && selector.chars().all(label)
                && (from == domain || from.ends_with(&format!(".{domain}")))
                && signed.contains(&"list-unsubscribe")
                && signed.contains(&"list-unsubscribe-post"))
            .then_some((at, domain, selector))
        })
        .collect();
    (!signatures.is_empty()).then_some((url, signatures))
}

/// Whether the reader offers one-click (the tags; the POST verifies).
pub(super) fn one_click_url(raw: &[u8], authserv: &str) -> Option<String> {
    one_click_candidate(raw, authserv).map(|(url, _)| url)
}

/// The one-click link, only when one of the candidate signatures verifies
/// with the key DNS publishes for it. A DNS failure gives `None`: no
/// one-click for this request.
pub(super) async fn verified_one_click(
    raw: &[u8],
    authserv: &str,
    resolver: &dyn crate::dns::DnsResolver,
) -> Option<String> {
    let (url, signatures) = one_click_candidate(raw, authserv)?;
    for (at, domain, selector) in signatures.into_iter().take(5) {
        let records = resolver
            .txt(&format!("{selector}._domainkey.{domain}"))
            .await
            .ok()?;
        if records
            .iter()
            .any(|record| crate::dkim::verify_field(raw, at, record).is_ok())
        {
            return Some(url);
        }
    }
    None
}

/// The message with bare LF line ends as CRLF, as DKIM hashes it.
fn crlf(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + raw.len() / 32);
    for (i, &b) in raw.iter().enumerate() {
        if b == b'\n' && (i == 0 || raw[i - 1] != b'\r') {
            out.push(b'\r');
        }
        out.push(b);
    }
    out
}

/// One-click unsubscribes per account and hour: each one makes the server
/// POST to a URL a sender chose.
const UNSUBSCRIBES_PER_HOUR: u32 = 10;
static UNSUBSCRIBES: std::sync::Mutex<BTreeMap<String, (u64, u32)>> =
    std::sync::Mutex::new(BTreeMap::new());

/// Count one unsubscribe of `address` at `now`; false over the hourly limit.
pub(super) fn unsubscribe_allowed(address: &str, now: u64) -> bool {
    let mut counts = UNSUBSCRIBES.lock().unwrap_or_else(|e| e.into_inner());
    counts.retain(|_, (start, _)| now < *start + 3600);
    let (_, used) = counts
        .entry(address.to_ascii_lowercase())
        .or_insert((now, 0));
    *used += 1;
    *used <= UNSUBSCRIBES_PER_HOUR
}

#[derive(Deserialize)]
pub(super) struct UnsubscribeRequest {
    folder: String,
    uid: u32,
}

/// RFC 8058: the server POSTs `List-Unsubscribe=One-Click` to the message's
/// verified link (https, public addresses only, no redirects followed, no
/// cookies, 10 s, only the status line read). The link comes from the
/// stored message, never from the browser.
pub(super) async fn one_click_unsubscribe(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<UnsubscribeRequest>,
) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let Some(authserv) = state.authserv.clone() else {
        return reply(
            StatusCode::BAD_REQUEST,
            "one-click unsubscribe is not available",
        );
    };
    let mailbox = match state.open_address(&address) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    let found = tokio::task::spawn_blocking(move || {
        load(&mailbox, &request.folder, request.uid).map(|message| crlf(&message.raw))
    })
    .await;
    let raw = match found {
        Ok(Ok(raw)) => raw,
        Ok(Err(response)) => return response,
        Err(_) => return reply(StatusCode::SERVICE_UNAVAILABLE, "mailbox unavailable"),
    };
    // The signature is checked again here, with the key in DNS: the reader
    // only looked at its tags.
    let resolver = crate::dns::outbound_resolver(|key| std::env::var(key).ok())
        .ok()
        .flatten();
    let Some(resolver) = resolver else {
        return reply(
            StatusCode::BAD_REQUEST,
            "one-click unsubscribe needs OUTBOUND_DNS_SERVER; use the unsubscribe page instead",
        );
    };
    if one_click_candidate(&raw, &authserv).is_none() {
        return reply(
            StatusCode::BAD_REQUEST,
            "this message has no verified one-click unsubscribe",
        );
    }
    if !unsubscribe_allowed(&address, crate::util::unix_now()) {
        return reply(
            StatusCode::TOO_MANY_REQUESTS,
            "too many unsubscribes in the last hour; try again later",
        );
    }
    let Some(url) = verified_one_click(&raw, &authserv, &*resolver).await else {
        return reply(
            StatusCode::BAD_REQUEST,
            "this message has no verified one-click unsubscribe",
        );
    };
    let headers =
        "User-Agent: rmail-webmail\r\nContent-Type: application/x-www-form-urlencoded\r\n";
    match crate::alerting::post_https(&url, headers, b"List-Unsubscribe=One-Click").await {
        Ok(200..=299) => Json(json!({ "unsubscribed": true })).into_response(),
        Ok(code) => reply(
            StatusCode::BAD_GATEWAY,
            &format!("the sender's server answered {code}; use its unsubscribe page instead"),
        ),
        Err(_) => reply(
            StatusCode::BAD_GATEWAY,
            "the sender's server could not be reached; use its unsubscribe page instead",
        ),
    }
}

/// "View source" shows at most this much of the raw message.
pub(super) const MAX_SOURCE_BYTES: usize = 5 * 1024 * 1024;

#[derive(Deserialize)]
pub(super) struct SourceQuery {
    pub(super) folder: String,
    pub(super) uid: u32,
    #[serde(default)]
    pub(super) download: bool,
}

/// The first `cap` bytes of `raw` as text, with a note when it was cut.
pub(super) fn source_text(raw: &[u8], cap: usize) -> String {
    let text = String::from_utf8_lossy(&raw[..raw.len().min(cap)]);
    if raw.len() <= cap {
        return text.into_owned();
    }
    format!(
        "{text}\n\n[Cut after {cap} of {} bytes. Download the .eml file for the whole message.]",
        raw.len()
    )
}

/// `<subject>.eml` without characters that break a file name or the header.
pub(super) fn eml_name(subject: &str) -> String {
    let name: String = subject
        .chars()
        .filter(|c| !c.is_control() && !"\"\\/:*?<>|".contains(*c))
        .take(100)
        .collect();
    let name = name.trim().trim_matches('.');
    format!("{}.eml", if name.is_empty() { "message" } else { name })
}

pub(super) async fn source(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Query(query): Query<SourceQuery>,
) -> Response {
    let Some(user) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let mailbox = match state.open(&headers) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    let _slot = if query.download {
        let Some(slot) = state.downloads.try_acquire(&user) else {
            return reply(
                StatusCode::SERVICE_UNAVAILABLE,
                "too many downloads are running; try again in a moment",
            );
        };
        Some(slot)
    } else {
        None
    };
    blocking(move || {
        let message = load(&mailbox, &query.folder, query.uid)?;
        let mut response = if query.download {
            let (head, _) = crate::mime::split(&message.raw);
            let fields = crate::mime::header_fields(head);
            let subject = crate::mime::header(&fields, "subject")
                .map(crate::mime::decode_words)
                .unwrap_or_default();
            let name = eml_name(&subject);
            let disposition = format!(
                "attachment; filename=\"{}\"; filename*=UTF-8''{}",
                name.replace(|c: char| !c.is_ascii(), "_"),
                percent_encode(&name)
            );
            let mut response = message.raw.into_response();
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("message/rfc822"),
            );
            if let Ok(value) = HeaderValue::from_str(&disposition) {
                response
                    .headers_mut()
                    .insert(header::CONTENT_DISPOSITION, value);
            }
            response
        } else {
            let mut response = source_text(&message.raw, MAX_SOURCE_BYTES).into_response();
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            response
        };
        response.headers_mut().insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        Ok(response)
    })
    .await
}

/// All attachments of a message as one uncompressed ZIP.
/// `name`, or `{index}-name` (then `{index}-{n}-name`) when an earlier file
/// already took it: the same name twice would overwrite on extraction.
pub(super) fn unique_name(
    used: &mut std::collections::HashSet<String>,
    index: usize,
    name: String,
) -> String {
    let mut candidate = name.clone();
    let mut n = 0;
    while !used.insert(candidate.clone()) {
        n += 1;
        candidate = if n == 1 {
            format!("{index}-{name}")
        } else {
            format!("{index}-{n}-{name}")
        };
    }
    candidate
}

pub(super) async fn attachments_zip(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Query(query): Query<MessageQuery>,
) -> Response {
    let Some(user) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let mailbox = match state.open(&headers) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    let Some(_slot) = state.downloads.try_acquire(&user) else {
        return reply(
            StatusCode::SERVICE_UNAVAILABLE,
            "too many downloads are running; try again in a moment",
        );
    };
    blocking(move || {
        let message = load(&mailbox, &query.folder, query.uid)?;
        let parts = crate::mime::parts(&message.raw);
        let mut used = std::collections::HashSet::new();
        let files: Vec<(String, &[u8])> = parts
            .iter()
            .enumerate()
            .filter(|(_, p)| listed_attachment(p))
            .map(|(index, p)| {
                let name: String = p
                    .filename
                    .as_deref()
                    .unwrap_or("")
                    .chars()
                    .filter(|c| !c.is_control() && !matches!(c, '/' | '\\' | ':'))
                    .take(200)
                    .collect();
                let name = name.trim_start_matches('.').trim().to_owned();
                let name = if name.is_empty() {
                    format!("attachment-{index}")
                } else {
                    name
                };
                (unique_name(&mut used, index, name), p.body.as_slice())
            })
            .collect();
        if files.is_empty() {
            return Err(reply(StatusCode::NOT_FOUND, "no attachments"));
        }
        let mut response = zip_store(&files).into_response();
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/zip"),
        );
        headers.insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=\"attachments.zip\""),
        );
        Ok(response)
    })
    .await
}

/// CRC-32 (IEEE), as ZIP needs it.
pub(super) fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// A STORE-only (no compression) ZIP archive. Mail attachments are bounded
/// by the message size limit, far below ZIP's 4 GiB and 65535-entry limits.
pub(super) fn zip_store(files: &[(String, &[u8])]) -> Vec<u8> {
    let u32_of = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    let u16_of = |n: usize| u16::try_from(n).unwrap_or(u16::MAX);
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in files {
        let offset = u32_of(out.len());
        // Shared by the local and central headers: version needed 2.0,
        // UTF-8 names, stored, 1980-01-01 00:00, CRC, sizes, name length.
        let mut common = Vec::with_capacity(26);
        for value in [20u16, 0x0800, 0, 0, 0x21] {
            common.extend_from_slice(&value.to_le_bytes());
        }
        common.extend_from_slice(&crc32(data).to_le_bytes());
        common.extend_from_slice(&u32_of(data.len()).to_le_bytes());
        common.extend_from_slice(&u32_of(data.len()).to_le_bytes());
        common.extend_from_slice(&u16_of(name.len()).to_le_bytes());
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&common);
        out.extend_from_slice(&0u16.to_le_bytes()); // extra field length
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central.extend_from_slice(&common);
        // Extra, comment, disk number, internal and external attributes.
        central.extend_from_slice(&[0u8; 12]);
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let central_offset = u32_of(out.len());
    let central_size = u32_of(central.len());
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&[0u8; 4]); // this disk, disk with the directory
    out.extend_from_slice(&u16_of(files.len()).to_le_bytes());
    out.extend_from_slice(&u16_of(files.len()).to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment length
    out
}

/// RFC 2231 `key*=UTF-8''…` for a non-ASCII parameter value, split into
/// folded `key*N*=` continuations so no header line gets long.
pub(super) fn rfc2231_parameter(key: &str, value: &str) -> String {
    const CHUNK: usize = 60;
    let mut chunks: Vec<String> = vec![String::new()];
    for character in value.chars() {
        let mut bytes = [0u8; 4];
        let encoded = percent_encode(character.encode_utf8(&mut bytes));
        // Never split one character's %XX sequence across two chunks.
        if chunks
            .last()
            .is_some_and(|c| c.len() + encoded.len() > CHUNK)
        {
            chunks.push(String::new());
        }
        if let Some(last) = chunks.last_mut() {
            last.push_str(&encoded);
        }
    }
    if chunks.len() == 1 {
        return format!("{key}*=UTF-8''{}", chunks[0]);
    }
    chunks
        .iter()
        .enumerate()
        .map(|(index, chunk)| match index {
            0 => format!("\r\n {key}*0*=UTF-8''{chunk}"),
            _ => format!("\r\n {key}*{index}*={chunk}"),
        })
        .collect::<Vec<_>>()
        .join(";")
}

pub(crate) fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}
