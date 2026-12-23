//! Sending, drafts and scheduled sends.

use super::*;

#[derive(Deserialize)]
pub(crate) struct Upload {
    pub(crate) name: String,
    #[serde(rename = "type")]
    pub(crate) content_type: Option<String>,
    /// Base64 file content.
    pub(crate) data: String,
    /// An image the HTML shows inline (`<img src="cid:...">`), not an attachment.
    pub(crate) cid: Option<String>,
}

#[derive(Default, Deserialize)]
pub(crate) struct SendRequest {
    #[serde(default)]
    pub(crate) to: Vec<String>,
    #[serde(default)]
    pub(crate) cc: Vec<String>,
    #[serde(default)]
    pub(crate) bcc: Vec<String>,
    #[serde(default)]
    pub(crate) subject: String,
    #[serde(default)]
    pub(crate) text: String,
    /// The formatted version from the rich editor; sanitised by `compose`.
    pub(crate) html: Option<String>,
    pub(crate) in_reply_to: Option<String>,
    pub(crate) references: Option<String>,
    #[serde(default)]
    pub(crate) attachments: Vec<Upload>,
    /// Send as one of the user's identities (default: the mailbox address).
    pub(crate) from: Option<String>,
    /// Forwarding: the original message, whose attachments are added.
    pub(crate) forward: Option<MessageRef>,
    /// Set by `add_forwarded`: the formatted version of a forwarded HTML mail.
    #[serde(skip)]
    pub(crate) forwarded_html: Option<ForwardedHtml>,
    /// Send later (unix seconds); see [`schedule_time`].
    pub(crate) send_at: Option<u64>,
    /// Hold the message [`UNDO_SECS`] so "Undo" can still cancel it. The
    /// server adds the delay: a client clock behind would make it past.
    #[serde(default)]
    pub(crate) undo: bool,
    /// Draft: the previous autosave of this message, replaced by the new one.
    /// Send: the draft to delete once the message is sent.
    #[serde(alias = "replace_uid")]
    pub(crate) draft_uid: Option<u32>,
}

#[derive(Deserialize)]
pub(crate) struct MessageRef {
    pub(crate) folder: String,
    pub(crate) uid: u32,
    /// Whether the original's attachments go along (the compose checkbox).
    #[serde(default = "default_true")]
    pub(crate) attachments: bool,
}

pub(crate) fn default_true() -> bool {
    true
}

/// The HTML body of a forward and the inline images it references.
pub(crate) struct ForwardedHtml {
    pub(crate) html: String,
    pub(crate) inline: Vec<crate::mime::Part>,
}

/// The line the compose window puts above the quoted original.
pub(super) const FORWARD_MARKER: &str = "---------- Forwarded message ----------";

/// The original's HTML with the user's text and the forward header placed at
/// the top of its body (so its own styles still apply). `None` when the user
/// removed the forward marker, which leaves a plain-text forward.
pub(super) fn forward_html(text: &str, original: &str) -> Option<String> {
    use crate::activesync::escape_html;
    let at = text.find(FORWARD_MARKER)?;
    let (mine, rest) = text.split_at(at);
    let header: Vec<String> = rest
        .lines()
        .skip(1)
        .take_while(|line| !line.trim().is_empty())
        .map(escape_html)
        .collect();
    let mine = escape_html(mine.trim_end()).replace('\n', "<br>\n");
    let block = format!(
        "<div style=\"font-family:sans-serif;font-size:14px\">{mine}</div><br>\
<div style=\"font-family:sans-serif;font-size:13px;color:#555;border-top:1px solid #ccc;\
padding-top:8px;margin-bottom:16px\">{FORWARD_MARKER}<br>{}</div>",
        header.join("<br>")
    );
    // Scrub active/navigation markup while keeping layout tags and cid: images.
    let original = super::prefs::sanitize_forwarded_html(original);
    // ASCII lowercasing keeps byte offsets, so positions map back to `original`.
    let lower = original.to_ascii_lowercase();
    let mut at = 0;
    let mut body_end = None;
    while let Some(rel) = lower[at..].find("<body") {
        let start = at + rel;
        let next = lower.as_bytes().get(start + 5).copied();
        if matches!(next, Some(b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n')) {
            body_end = super::prefs::scan_attributes(&original, &lower, start + 5, |_, _| {});
            break;
        }
        at = start + 5;
    }
    Some(match body_end {
        Some(at) => format!("{}{block}{}", &original[..at], &original[at..]),
        None => format!("{block}{original}"),
    })
}

/// Add the attachments of the message being forwarded to `request`.
pub(super) async fn add_forwarded(
    state: &WebmailState,
    headers: &HeaderMap,
    request: &mut SendRequest,
) -> Result<(), Response> {
    use base64::Engine as _;
    let Some(source) = request.forward.take() else {
        return Ok(());
    };
    let mailbox = state.open(headers)?;
    let (uploads, html, inline) = tokio::task::spawn_blocking(move || {
        let message = load(&mailbox, &source.folder, source.uid)?;
        let mut uploads = Vec::new();
        let mut html = None;
        let mut inline = Vec::new();
        let mut inline_bytes = 0usize;
        for (index, part) in crate::mime::parts(&message.raw).into_iter().enumerate() {
            if listed_attachment(&part) {
                if source.attachments {
                    uploads.push(Upload {
                        name: part
                            .filename
                            .unwrap_or_else(|| format!("attachment-{index}")),
                        content_type: Some(part.media_type),
                        data: base64::engine::general_purpose::STANDARD.encode(&part.body),
                        cid: None,
                    });
                }
            } else if part.content_id.is_some()
                && part.media_type.starts_with("image/")
                && !part.media_type.eq_ignore_ascii_case("image/svg+xml")
            {
                inline_bytes = inline_bytes.saturating_add(part.body.len());
                if inline_bytes <= MAX_INLINE_IMAGE_BYTES {
                    inline.push(part);
                }
            } else if html.is_none() && !part.attachment && part.media_type == "text/html" {
                html = Some(part.text().chars().take(MAX_BODY_CHARS).collect::<String>());
            }
        }
        Ok::<_, Response>((uploads, html, inline))
    })
    .await
    .map_err(|_| reply(StatusCode::SERVICE_UNAVAILABLE, "mailbox unavailable"))??;
    request.attachments.extend(uploads);
    // The rich editor already carries the original in its own HTML.
    request.forwarded_html = html
        .filter(|_| request.html.is_none())
        .and_then(|original| forward_html(&request.text, &original))
        .map(|html| ForwardedHtml {
            // Only the images the HTML still refers to.
            inline: inline
                .into_iter()
                .filter(|p| {
                    p.content_id
                        .as_deref()
                        .is_some_and(|id| html.contains(&format!("cid:{id}")))
                })
                .collect(),
            html,
        });
    Ok(())
}

/// `multipart/alternative` of the plain text and the forwarded HTML (with its
/// inline images in `multipart/related`).
pub(super) fn alternative_body(
    text_part: &str,
    forwarded: &ForwardedHtml,
) -> Result<String, &'static str> {
    let boundary = || {
        crate::util::random_hex(16)
            .map(|hex| format!("=_rmail_{hex}"))
            .ok_or("random numbers are unavailable")
    };
    let mut html_part = format!(
        "Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}",
        base64_lines(forwarded.html.as_bytes())
    );
    if !forwarded.inline.is_empty() {
        let related = boundary()?;
        let mut out = format!(
            "Content-Type: multipart/related; boundary=\"{related}\"\r\n\r\n--{related}\r\n{html_part}"
        );
        for part in &forwarded.inline {
            let id: String = clean_header(part.content_id.as_deref().unwrap_or_default())
                .chars()
                .filter(|c| !matches!(c, '<' | '>' | '"'))
                .collect();
            let media_type = if part
                .media_type
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/.+-".contains(&b))
            {
                part.media_type.as_str()
            } else {
                "application/octet-stream"
            };
            out.push_str(&format!(
                "\r\n--{related}\r\nContent-Type: {media_type}\r\nContent-ID: <{id}>\r\n\
Content-Disposition: inline\r\nContent-Transfer-Encoding: base64\r\n\r\n{}",
                base64_lines(&part.body)
            ));
        }
        out.push_str(&format!("\r\n--{related}--\r\n"));
        html_part = out;
    }
    let alternative = boundary()?;
    Ok(format!(
        "Content-Type: multipart/alternative; boundary=\"{alternative}\"\r\n\r\n\
--{alternative}\r\n{text_part}\r\n--{alternative}\r\n{html_part}\r\n--{alternative}--\r\n"
    ))
}

pub(super) const MAX_RECIPIENTS: usize = 100;
// Base64 grows attachments by ~37 %, so 35 MiB stays inside the 50 MiB message limit.
pub(crate) const MAX_ATTACHMENT_BYTES: usize = 35 * 1024 * 1024;

pub(crate) fn valid_address(address: &str) -> bool {
    let address = address.trim();
    address.len() <= 320
        && address.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && domain.contains('.') && !domain.starts_with('.')
        })
        && !address.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, '<' | '>' | ',' | ';' | '"')
        })
}

/// One header line value: no CR/LF (header injection), bounded.
pub(super) fn clean_header(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .take(998)
        .collect()
}

/// A display name for an address header: a quoted string, so `Doe, Jane`
/// stays one mailbox, or RFC 2047 words when it is not ASCII.
pub(crate) fn display_name(value: &str) -> String {
    let value = clean_header(value);
    if !value.is_ascii() {
        return encode_header(&value);
    }
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

/// RFC 2047 for non-ASCII header text.
pub(crate) fn encode_header(value: &str) -> String {
    let value = clean_header(value);
    if value.is_ascii() {
        return value;
    }
    use base64::Engine as _;
    // Short encoded words keep lines under the limit.
    let mut out = Vec::new();
    let mut chunk = String::new();
    for c in value.chars() {
        if chunk.len() + c.len_utf8() > 45 {
            out.push(format!(
                "=?UTF-8?B?{}?=",
                base64::engine::general_purpose::STANDARD.encode(chunk.as_bytes())
            ));
            chunk.clear();
        }
        chunk.push(c);
    }
    if !chunk.is_empty() {
        out.push(format!(
            "=?UTF-8?B?{}?=",
            base64::engine::general_purpose::STANDARD.encode(chunk.as_bytes())
        ));
    }
    out.join("\r\n ")
}

pub(crate) fn base64_lines(bytes: &[u8]) -> String {
    use base64::Engine as _;
    let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
    let mut out = String::with_capacity(encoded.len() + encoded.len() / 76 * 2 + 2);
    for line in encoded.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(line).unwrap_or(""));
        out.push_str("\r\n");
    }
    out
}

/// Build the RFC 5322 message; returns it with its envelope recipients.
pub(crate) fn compose(
    from: &str,
    request: &SendRequest,
    now: u64,
) -> Result<(Vec<u8>, Vec<String>), &'static str> {
    use base64::Engine as _;
    let recipients: Vec<String> = request
        .to
        .iter()
        .chain(&request.cc)
        .chain(&request.bcc)
        .map(|a| a.trim().to_ascii_lowercase())
        .filter(|a| !a.is_empty())
        .collect();
    if recipients.len() > MAX_RECIPIENTS || recipients.iter().any(|a| !valid_address(a)) {
        return Err("check the recipient addresses");
    }
    let domain = from
        .rsplit_once('@')
        .map_or("localhost", |(_, d)| d.trim_end_matches('>'));
    let mut head = String::new();
    head.push_str(&format!("From: {from}\r\n"));
    // One address per folded line: a long list is never cut short, so every
    // envelope recipient of To and Cc also shows in the header.
    for (name, list) in [("To", &request.to), ("Cc", &request.cc)] {
        let list: Vec<String> = list
            .iter()
            .map(|a| clean_header(a.trim()))
            .filter(|a| !a.is_empty())
            .collect();
        if !list.is_empty() {
            head.push_str(&format!("{name}: {}\r\n", list.join(",\r\n ")));
        }
    }
    head.push_str(&format!("Subject: {}\r\n", encode_header(&request.subject)));
    head.push_str(&format!(
        "Date: {}\r\n",
        crate::queue_dsn::rfc5322_date(now)
    ));
    head.push_str(&format!(
        "Message-ID: <{}@{domain}>\r\n",
        crate::util::random_hex(16).ok_or("random numbers are unavailable")?
    ));
    for (name, value) in [
        ("In-Reply-To", &request.in_reply_to),
        ("References", &request.references),
    ] {
        if let Some(value) = value.as_deref().map(clean_header).filter(|v| !v.is_empty()) {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    head.push_str("MIME-Version: 1.0\r\nUser-Agent: Rmail Web\r\n");
    let html = request.html.as_deref().map(sanitize_html);
    // Inline images (with `html`) and attachments share the 35 MB limit.
    let mut inline = Vec::new();
    let mut files = Vec::new();
    let mut total = 0usize;
    for upload in &request.attachments {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(upload.data.as_bytes())
            .map_err(|_| "an attachment could not be read")?;
        total = total.saturating_add(bytes.len());
        if total > MAX_ATTACHMENT_BYTES {
            return Err("attachments are larger than 35 MB");
        }
        let media_type = upload
            .content_type
            .as_deref()
            .filter(|t| {
                t.len() <= 100
                    && t.contains('/')
                    && t.chars()
                        .all(|c| c.is_ascii_alphanumeric() || "/.+-".contains(c))
            })
            .unwrap_or("application/octet-stream");
        let Some(cid) = upload.cid.as_deref().filter(|_| html.is_some()) else {
            files.push((upload, media_type, bytes));
            continue;
        };
        if cid.is_empty()
            || cid.len() > 100
            || !cid
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".@_-".contains(&b))
            || !media_type.starts_with("image/")
            || media_type.eq_ignore_ascii_case("image/svg+xml")
        {
            return Err("an inline image could not be read");
        }
        inline.push(crate::mime::Part {
            media_type: media_type.to_owned(),
            charset: None,
            filename: None,
            attachment: false,
            content_id: Some(cid.to_owned()),
            body: bytes,
        });
    }
    let text = request.text.replace("\r\n", "\n").replace('\n', "\r\n");
    let text_part = format!(
        "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}",
        base64_lines(text.as_bytes())
    );
    let text_part = match (html, &request.forwarded_html) {
        (Some(html), _) => alternative_body(
            &text_part,
            &ForwardedHtml {
                html: format!(
                    "<!doctype html><html><head><meta charset=\"utf-8\"></head><body>{html}</body></html>"
                ),
                inline,
            },
        )?,
        (None, Some(forwarded)) => alternative_body(&text_part, forwarded)?,
        (None, None) => text_part,
    };
    let mut message = head.into_bytes();
    if files.is_empty() {
        message.extend_from_slice(text_part.as_bytes());
        return Ok((message, recipients));
    }
    let boundary = format!(
        "=_rmail_{}",
        crate::util::random_hex(16).ok_or("random numbers are unavailable")?
    );
    message.extend_from_slice(
        format!("Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\n{text_part}")
            .as_bytes(),
    );
    for (upload, media_type, bytes) in files {
        let name: String = clean_header(&upload.name)
            .chars()
            .filter(|c| !matches!(c, '"' | '\\' | '/'))
            .collect();
        // RFC 2047 forbids encoded words in quoted parameters (section 5), so
        // a non-ASCII file name goes out as RFC 2231 `filename*=`; the
        // encoded-word `name=` stays on Content-Type for older readers
        // (Outlook), as Thunderbird sends it.
        let (name_parameter, filename_parameter) = if name.is_ascii() {
            (format!("name=\"{name}\""), format!("filename=\"{name}\""))
        } else {
            (
                format!("name=\"{}\"", encode_header(&name)),
                rfc2231_parameter("filename", &name),
            )
        };
        message.extend_from_slice(
            format!(
                "\r\n--{boundary}\r\nContent-Type: {media_type}; {name_parameter}\r\n\
Content-Disposition: attachment; {filename_parameter}\r\nContent-Transfer-Encoding: base64\r\n\r\n{0}",
                base64_lines(&bytes)
            )
            .as_bytes(),
        );
    }
    message.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    Ok((message, recipients))
}

/// Store a copy in `address`'s `folder` (created if missing) with `flags`
/// letters, within the operator quota.
pub(crate) fn file_copy(
    mail_root: &std::path::Path,
    address: &str,
    folder: &str,
    message: &[u8],
    flags: &[char],
) -> Result<(), MailboxError> {
    file_copy_named(mail_root, address, folder, message, flags).map(|_| ())
}

/// [`file_copy`], returning the Maildir unique name of the new message.
pub(crate) fn file_copy_named(
    mail_root: &std::path::Path,
    address: &str,
    folder: &str,
    message: &[u8],
    flags: &[char],
) -> Result<String, MailboxError> {
    file_entry(mail_root, address, folder, message, flags, true).map(|(_, unique)| unique)
}

/// [`file_copy_named`] with the folder's Maildir. `check_quota` is off only
/// for a copy that replaces one of the same size (a cancelled send).
fn file_entry(
    mail_root: &std::path::Path,
    address: &str,
    folder: &str,
    message: &[u8],
    flags: &[char],
    check_quota: bool,
) -> Result<(crate::maildir::Maildir, String), MailboxError> {
    let (user, domain) = address.split_once('@').ok_or(MailboxError::Unavailable)?;
    let mailbox_root = crate::user_mailbox::user_maildir_path(
        mail_root,
        &AuthenticatedUser {
            username: user.to_owned(),
            domain: Some(domain.to_owned()),
        },
    )
    .map_err(|_| MailboxError::Unavailable)?;
    let bytes = message.len() as u64;
    if check_quota {
        crate::maildir_sink::check_store_quota(mail_root, address, &mailbox_root, || Ok(bytes))?;
    }
    let path = if folder.eq_ignore_ascii_case("INBOX") {
        mailbox_root.clone()
    } else {
        mailbox_root
            .join(crate::maildir_mailbox::folder_dir_name(folder).ok_or(MailboxError::InvalidName)?)
    };
    let maildir = if path.is_dir() {
        crate::maildir::Maildir::open(&path)
    } else {
        crate::maildir::Maildir::create(&path)
    }
    .map_err(|_| MailboxError::Unavailable)?;
    let limits = crate::maildir::MaildirLimits::default();
    let entry = maildir
        .deliver(message, limits)
        .map_err(|_| MailboxError::Limit)?;
    crate::maildir_sink::charge_store_quota(mail_root, address, &mailbox_root, bytes);
    maildir
        .set_flags(&entry, flags, limits)
        .map_err(|_| MailboxError::Unavailable)?;
    maildir.sync();
    Ok((maildir, entry.unique))
}

/// The UID of the message with Maildir unique name `unique` in `folder`.
pub(crate) fn uid_of(mailbox: &UserMailbox, folder: &str, unique: &str) -> Option<u32> {
    // Just filed, so it is near the end.
    mailbox
        .snapshot(folder)
        .ok()??
        .messages
        .iter()
        .rev()
        .find_map(|m| {
            (m.source.as_deref().and_then(maildir_unique).as_deref() == Some(unique))
                .then_some(m.uid)
        })
}

/// Remove draft `uid` for good (an autosave it replaced, or a sent draft).
/// Best effort: a draft already gone is fine.
pub(crate) fn drop_draft(mailbox: &mut UserMailbox, uid: u32) {
    let marked = mailbox.store_flags(
        "Drafts",
        uid,
        &FlagUpdate {
            mode: StoreMode::Add,
            flags: vec!["\\Deleted".into()],
        },
    );
    if marked.is_ok() {
        let _ = mailbox.expunge("Drafts", &[uid]);
    }
}

/// How long "Undo" can take a sent message back.
pub(super) const UNDO_SECS: u64 = 10;

/// How far ahead "Send later" may go (the queue's expiry then starts).
pub(super) const MAX_SCHEDULE_SECS: u64 = 30 * 24 * 60 * 60;

/// A requested send time: `None` sends now; past times and times more than
/// [`MAX_SCHEDULE_SECS`] ahead are refused.
pub(super) fn schedule_time(send_at: Option<u64>, now: u64) -> Result<Option<u64>, &'static str> {
    match send_at {
        None => Ok(None),
        Some(at) if at <= now => Err("choose a time in the future"),
        Some(at) if at > now.saturating_add(MAX_SCHEDULE_SECS) => {
            Err("messages can be scheduled up to 30 days ahead")
        }
        Some(at) => Ok(Some(at)),
    }
}

/// [`schedule_time`], and a send now held [`UNDO_SECS`] with `undo`; an
/// explicit time wins.
pub(super) fn send_time(
    send_at: Option<u64>,
    undo: bool,
    now: u64,
) -> Result<Option<u64>, &'static str> {
    Ok(match schedule_time(send_at, now)? {
        None if undo => Some(now + UNDO_SECS),
        at => at,
    })
}

pub(super) async fn send(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(mut request): Json<SendRequest>,
) -> Response {
    let now = crate::util::unix_now();
    let send_at = match send_time(request.send_at, request.undo, now) {
        Ok(at) => at,
        Err(problem) => return reply(StatusCode::BAD_REQUEST, problem),
    };
    let Some((address, grant)) = state.users.session_grant(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let Some((services, runtime)) = state.submit.get().cloned() else {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "sending is not configured");
    };
    if request.to.is_empty() && request.cc.is_empty() && request.bcc.is_empty() {
        return reply(StatusCode::BAD_REQUEST, "add at least one recipient");
    }
    // The chosen identity must be the user's; submission re-checks send-as.
    let mut sender = address.clone();
    if let (Some(chosen), Some(pool)) = (request.from.as_deref(), &state.pool) {
        let chosen = chosen.trim().to_ascii_lowercase();
        if !identity_list(pool, &address).await.contains(&chosen) {
            return reply(StatusCode::FORBIDDEN, "you cannot send as that address");
        }
        sender = chosen;
    }
    if let Err(response) = add_forwarded(&state, &headers, &mut request).await {
        return response;
    }
    let prefs = match &state.pool {
        Some(pool) => load_prefs(pool, &address).await,
        None => Prefs::default(),
    };
    let from = if prefs.display_name.trim().is_empty() {
        sender.clone()
    } else {
        format!("{} <{sender}>", display_name(prefs.display_name.trim()))
    };
    // A scheduled message is dated when it goes out (and so is its Sent copy).
    let (message, recipients) = match compose(&from, &request, send_at.unwrap_or(now)) {
        Ok((message, recipients)) => match autocrypt_header(&sender, &prefs.pgp_public_key) {
            // Only the mailbox's own key: never advertise it for an alias.
            Some(header) if sender == address => {
                let mut with_key = header.into_bytes();
                with_key.extend_from_slice(&message);
                (with_key, recipients)
            }
            _ => (message, recipients),
        },
        Err(problem) => return reply(StatusCode::BAD_REQUEST, problem),
    };
    let mail_root = state.mail_root.clone();
    let mailbox = state.open_address(&address);
    let draft_uid = request.draft_uid;
    // "Undo" finds the queued message by it among the scheduled ones.
    let message_id = crate::mime::header(
        &crate::mime::header_fields(crate::mime::split(&message).0),
        "message-id",
    )
    .map(str::to_owned);
    if request.undo {
        // The queue polls every QUEUE_POLL_SECS: wake it when the hold ends,
        // so the mail leaves (close to its Date header) once Undo expires.
        let wake = services.wake.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(UNDO_SECS + 1)).await;
            wake.notify_one();
        });
    }
    blocking(move || {
        services
            .submit_scheduled(runtime, grant, &sender, &recipients, &message, send_at)
            .map_err(|failure| {
                let status = if failure.code >= 500 {
                    StatusCode::UNPROCESSABLE_ENTITY
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                };
                reply(status, &failure.text)
            })?;
        // The mail is queued; a failed Sent copy must not report failure.
        if file_copy(&mail_root, &address, "Sent", &message, &['S']).is_err() {
            // The draft stays: it is then the user's only copy.
            eprintln!("webmail: could not file the Sent copy");
        } else if let (Some(uid), Ok(mut mailbox)) = (draft_uid, mailbox) {
            drop_draft(&mut mailbox, uid);
        }
        Ok(
            Json(json!({ "sent": true, "send_at": send_at, "message_id": message_id }))
                .into_response(),
        )
    })
    .await
}

pub(super) async fn draft(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(mut request): Json<SendRequest>,
) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    if let Err(response) = add_forwarded(&state, &headers, &mut request).await {
        return response;
    }
    let (message, _) = match compose(&address, &request, crate::util::unix_now()) {
        Ok(built) => built,
        Err(problem) => return reply(StatusCode::BAD_REQUEST, problem),
    };
    let mail_root = state.mail_root.clone();
    let mut mailbox = match state.open_address(&address) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    blocking(move || {
        let uid = file_draft(
            &mail_root,
            &address,
            &mut mailbox,
            &message,
            request.draft_uid,
        )
        .map_err(mailbox_error)?;
        Ok(Json(json!({ "saved": true, "uid": uid })).into_response())
    })
    .await
}

/// File `message` in Drafts, replacing draft `replace`; returns its UID.
pub(crate) fn file_draft(
    mail_root: &std::path::Path,
    address: &str,
    mailbox: &mut UserMailbox,
    message: &[u8],
    replace: Option<u32>,
) -> Result<Option<u32>, MailboxError> {
    let unique = file_copy_named(mail_root, address, "Drafts", message, &['D', 'S'])?;
    let uid = uid_of(mailbox, "Drafts", &unique);
    // Autosave: the new copy is filed first, so a failure never loses the
    // draft; with its UID unknown the previous copy stays too.
    if let (Some(previous), Some(uid)) = (replace, uid)
        && previous != uid
    {
        drop_draft(mailbox, previous);
    }
    Ok(uid)
}

/// A file of a phone draft: an attachment, or an inline image when `cid`
/// is set and the draft has an HTML body.
pub(crate) struct DraftFile {
    pub(crate) name: String,
    pub(crate) content_type: Option<String>,
    pub(crate) data: Vec<u8>,
    pub(crate) cid: Option<String>,
}

/// The fields of a draft written on a phone (ActiveSync).
#[derive(Default)]
pub(crate) struct PhoneDraft {
    pub(crate) to: Vec<String>,
    pub(crate) cc: Vec<String>,
    pub(crate) bcc: Vec<String>,
    pub(crate) subject: String,
    pub(crate) text: String,
    pub(crate) html: Option<String>,
    pub(crate) in_reply_to: Option<String>,
    pub(crate) references: Option<String>,
    pub(crate) files: Vec<DraftFile>,
}

/// A draft written on a phone (ActiveSync), built and checked like webmail's.
/// Bcc is kept as a header: ActiveSync takes it out (into the envelope)
/// before a draft is submitted.
pub(crate) fn compose_draft(from: &str, draft: PhoneDraft) -> Result<Vec<u8>, &'static str> {
    use base64::Engine as _;
    let bcc_header = (!draft.bcc.is_empty())
        .then(|| format!("Bcc: {}\r\n", clean_header(&draft.bcc.join(", "))));
    let attachments = draft
        .files
        .into_iter()
        .map(|file| Upload {
            name: file.name,
            content_type: file.content_type,
            data: base64::engine::general_purpose::STANDARD.encode(&file.data),
            cid: file.cid,
        })
        .collect();
    let request = SendRequest {
        to: draft.to,
        cc: draft.cc,
        bcc: draft.bcc,
        subject: draft.subject,
        text: draft.text,
        html: draft.html,
        in_reply_to: draft.in_reply_to,
        references: draft.references,
        attachments,
        ..SendRequest::default()
    };
    let (message, _) = compose(from, &request, crate::util::unix_now())?;
    // Checked by compose like every recipient, so the header is safe.
    Ok(match bcc_header {
        Some(header) => [header.as_bytes(), &message].concat(),
        None => message,
    })
}

/// A scheduled send of the signed-in user still waiting in the queue.
/// A scheduled send due within this many seconds can no longer be cancelled.
const CANCEL_MARGIN_SECS: u64 = 2;

pub(super) fn own_scheduled(job: &crate::queue_spool::QueueJob, address: &str, now: u64) -> bool {
    job.held(now)
        && job
            .owner
            .as_deref()
            .is_some_and(|owner| owner.eq_ignore_ascii_case(address))
}

/// The user's scheduled messages, soonest first.
pub(super) async fn scheduled(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let Some(spool) = state.queue.get().cloned() else {
        return Json(json!({ "scheduled": [] })).into_response();
    };
    blocking(move || {
        let now = crate::util::unix_now();
        // shortcut: reads every job header in the spool; index scheduled jobs per owner if queues get large.
        let listing = spool
            .list_heads(100, |job| own_scheduled(job, &address, now))
            .map_err(|_| reply(StatusCode::SERVICE_UNAVAILABLE, "queue unavailable"))?;
        let mut jobs: Vec<Value> = listing
            .jobs
            .iter()
            .map(|(_, job)| {
                let fields = crate::mime::header_fields(crate::mime::split(&job.payload).0);
                let field = |name: &str| {
                    crate::mime::header(&fields, name)
                        .map(crate::mime::decode_words)
                        .unwrap_or_default()
                };
                json!({
                    "id": job.id,
                    "send_at": job.created_at,
                    "to": field("to"),
                    "subject": field("subject"),
                    "message_id": field("message-id"),
                })
            })
            .collect();
        jobs.sort_by_key(|job| job["send_at"].as_u64());
        Ok(Json(json!({ "scheduled": jobs })).into_response())
    })
    .await
}

#[derive(Deserialize)]
pub(super) struct CancelRequest {
    pub(super) id: String,
}

/// Cancel one of the user's scheduled messages: it goes back to Drafts and
/// its Sent copy (filed when it was scheduled) is removed. Another user's job,
/// or one already due, is "not found".
pub(super) async fn cancel_scheduled(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<CancelRequest>,
) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let Some(spool) = state.queue.get().cloned() else {
        return reply(StatusCode::NOT_FOUND, "no such scheduled message");
    };
    let mut mailbox = match state.open_address(&address) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    let mail_root = state.mail_root.clone();
    blocking(move || {
        let gone = || reply(StatusCode::NOT_FOUND, "no such scheduled message");
        let job = spool.load(&request.id).map_err(|_| gone())?;
        // A margin: a job due this instant may already be with the queue worker.
        // shortcut: not a claim; a cancel stalled > CANCEL_MARGIN_SECS between this
        // check and the remove can still lose to the worker. Upgrade with a spool lease.
        if !own_scheduled(&job, &address, crate::util::unix_now() + CANCEL_MARGIN_SECS) {
            return Err(gone());
        }
        // Drafts first: a copy that cannot be filed leaves the job queued. No
        // quota check: the Sent copy of the same size is removed below.
        let (drafts, unique) = file_entry(
            &mail_root,
            &address,
            "Drafts",
            &job.payload,
            &['D', 'S'],
            false,
        )
        .map_err(mailbox_error)?;
        // Its UID lets "Undo" reopen the draft for editing.
        let uid = uid_of(&mailbox, "Drafts", &unique);
        // Filing took time: only a job still held is taken out of the queue.
        let cancelled = spool.load(&job.id).is_ok_and(|job| {
            own_scheduled(&job, &address, crate::util::unix_now() + CANCEL_MARGIN_SECS)
        }) && spool.remove(&job.id).is_ok();
        if !cancelled {
            match uid {
                Some(uid) => drop_draft(&mut mailbox, uid),
                None => {
                    let limits = crate::maildir::MaildirLimits::default();
                    if let Ok(listing) = drafts.list(limits)
                        && let Some(entry) = listing.entries.iter().find(|e| e.unique == unique)
                    {
                        let _ = drafts.remove(entry);
                    }
                }
            }
            return Err(gone());
        }
        let fields = crate::mime::header_fields(crate::mime::split(&job.payload).0);
        if let Some(id) = crate::mime::header(&fields, "message-id") {
            remove_sent_copy(&mut mailbox, id);
        }
        Ok(Json(json!({ "cancelled": true, "uid": uid })).into_response())
    })
    .await
}

/// Delete the Sent copy with Message-ID `id` among the newest Sent mail.
pub(super) fn remove_sent_copy(mailbox: &mut UserMailbox, id: &str) {
    let Ok(Some(snapshot)) = mailbox.snapshot("Sent") else {
        return;
    };
    let found = snapshot.messages.iter().rev().take(500).find(|m| {
        let head = head_of(m);
        crate::mime::header(&crate::mime::header_fields(&head), "message-id")
            .is_some_and(|value| value.trim() == id.trim())
    });
    if let Some(uid) = found.map(|m| m.uid) {
        let marked = mailbox.store_flags(
            "Sent",
            uid,
            &FlagUpdate {
                mode: StoreMode::Add,
                flags: vec!["\\Deleted".into()],
            },
        );
        if marked.is_ok() {
            let _ = mailbox.expunge("Sent", &[uid]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forward_html_sanitizes_original_markup() {
        let text = format!("hi\n\n{FORWARD_MARKER}\nFrom: a@x.test\n\nbody");
        let dirty = "<html><head><style>p{color:blue}</style><meta http-equiv=\"refresh\" content=\"0\"></head><body class=\"x\"><p onclick=\"evil()\">ok <img src=\"cid:logo1\"><a href=\"javascript:alert(1)\">x</a></p><form action=\"https://evil.test\"><script>alert(1)</script></form></body></html>";
        let out = forward_html(&text, dirty).unwrap();
        assert!(out.contains("<body class=\"x\">"));
        assert!(out.contains("<style>p{color:blue}</style>"));
        assert!(out.contains("<img src=\"cid:logo1\">"));
        assert!(!out.contains("<script"));
        assert!(!out.contains("alert(1)"));
        assert!(!out.contains("<meta"));
        assert!(!out.contains("<form"));
        assert!(!out.contains("onclick="));
        assert!(!out.contains("javascript:"));
    }
}
