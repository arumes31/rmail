//! Raw RFC 5322 message -> [`SnapshotParts`] for the classifier pipeline,
//! built on the shared [`crate::mime`] reader: top-level headers, the first
//! `text/plain` part (or tag-stripped `text/html`), URLs from the text and the
//! raw HTML, and attachment names/types/sizes.

use std::net::IpAddr;

use super::{AttachmentDescriptor, SnapshotParts};

const MAX_URLS: usize = 50;
const MAX_TEXT_CHARS: usize = 256 * 1024;
/// Longest URL kept; also bounds the work per scheme match.
const MAX_URL_CHARS: usize = 2_048;

/// SMTP envelope facts the snapshot also carries.
pub struct Envelope<'a> {
    pub helo: Option<&'a str>,
    pub peer_ip: Option<IpAddr>,
    pub mail_from: Option<&'a str>,
    pub rcpt_count: usize,
}

pub fn parts_from_message(message: &[u8], envelope: &Envelope<'_>) -> SnapshotParts {
    let (head, _) = crate::mime::split(message);
    let headers = crate::mime::header_fields(head);
    let values = |name: &str| -> Vec<String> {
        headers
            .iter()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| crate::mime::decode_words(value))
            .collect()
    };
    let first = |name: &str| values(name).into_iter().next();

    let leaves = crate::mime::parts(message);
    let text_of = |media_type: &str| {
        leaves
            .iter()
            .find(|part| !part.attachment && part.media_type == media_type)
            .map(|part| part.text().chars().take(MAX_TEXT_CHARS).collect::<String>())
    };
    let plain = text_of("text/plain");
    let html = text_of("text/html");
    // URLs from the plain text and the raw HTML (links live in href=).
    let mut urls = Vec::new();
    for text in [plain.as_deref(), html.as_deref()].into_iter().flatten() {
        for url in urls_in(text) {
            if urls.len() < MAX_URLS && !urls.contains(&url) {
                urls.push(url);
            }
        }
    }
    // Mail clients show the HTML alternative, so that is what gets judged: a
    // harmless text/plain decoy must not hide the HTML the reader sees.
    let (body_text, html_only) = match (plain, html) {
        (plain, Some(html)) => {
            let text = strip_tags(&html);
            match plain {
                Some(plain) if text.trim().is_empty() => (Some(plain), false),
                Some(_) => (Some(text), false),
                None => (Some(text), true),
            }
        }
        (Some(plain), None) => (Some(plain), false),
        (None, None) => (None, false),
    };
    let attachments = leaves
        .iter()
        .filter(|part| part.attachment)
        .map(|part| AttachmentDescriptor {
            name: part.filename.clone().unwrap_or_default(),
            media_type: part.media_type.clone(),
            size: part.body.len() as u64,
            sha256: None,
        })
        .collect();
    SnapshotParts {
        helo: envelope.helo.map(str::to_owned),
        peer_ip: envelope.peer_ip,
        mail_from: envelope.mail_from.map(str::to_owned),
        rcpt_count: envelope.rcpt_count,
        from: values("from"),
        return_path: values("return-path"),
        reply_to: values("reply-to"),
        subject: first("subject"),
        message_id: first("message-id"),
        date: first("date"),
        received: values("received"),
        // Sender-supplied Authentication-Results are never trusted.
        auth_results: Vec::new(),
        auth_results_trusted: false,
        body_text,
        urls,
        attachments,
        html_only,
    }
}

/// Visible text of an HTML part: tags dropped, `<style>` and `<script>`
/// (raw-text elements: unclosed, they swallow the rest, as in a browser) and
/// comments dropped with their content, common character references
/// decoded, runs of whitespace collapsed. `<head>` content is kept: a
/// browser closes it implicitly at `<body>`, so dropping it could hide the
/// whole visible message.
fn strip_tags(html: &str) -> String {
    let mut out = String::with_capacity(html.len() / 2);
    let lower = html.to_ascii_lowercase();
    let mut at = 0;
    while at < html.len() {
        let rest = &lower[at..];
        if rest.starts_with("<!--") {
            at = rest.find("-->").map_or(html.len(), |end| at + end + 3);
            out.push(' ');
            continue;
        }
        // The tag name must end here: `<styles>` or `<scripted>` are other tags.
        if let Some(element) = ["<style", "<script"].into_iter().find(|open| {
            rest.starts_with(open)
                && rest[open.len()..]
                    .chars()
                    .next()
                    .is_none_or(|c| c == '>' || c == '/' || c.is_ascii_whitespace())
        }) {
            let close = format!("</{}", &element[1..]);
            at = match rest.find(&close) {
                Some(end) => rest[end..]
                    .find('>')
                    .map_or(html.len(), |gt| at + end + gt + 1),
                None => html.len(),
            };
            out.push(' ');
            continue;
        }
        if rest.starts_with('<') {
            at = rest.find('>').map_or(html.len(), |gt| at + gt + 1);
            out.push(' ');
            continue;
        }
        let next = rest.find('<').map_or(html.len(), |lt| at + lt);
        out.push_str(&decode_entities(&html[at..next]));
        at = next;
    }
    collapse_whitespace(&out)
}

/// Decode numeric (`&#83;`, `&#x53;`) and the common named references.
fn decode_entities(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp..];
        // Look at most 11 bytes ahead (`&#x10FFFF;`), fewer near the end of
        // the text, and never into the middle of a character.
        let mut window_end = rest.len().min(12);
        while !rest.is_char_boundary(window_end) {
            window_end -= 1;
        }
        let decoded = rest.get(1..window_end).and_then(|window| {
            let end = window.find(';')?;
            let name = &window[..end];
            let character =
                if let Some(hex) = name.strip_prefix("#x").or_else(|| name.strip_prefix("#X")) {
                    u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
                } else if let Some(decimal) = name.strip_prefix('#') {
                    decimal.parse().ok().and_then(char::from_u32)
                } else {
                    match name {
                        "amp" => Some('&'),
                        "lt" => Some('<'),
                        "gt" => Some('>'),
                        "quot" => Some('"'),
                        "apos" => Some('\''),
                        "nbsp" => Some(' '),
                        _ => None,
                    }
                }?;
            Some((character, end + 2))
        });
        match decoded {
            Some((character, length)) => {
                out.push(character);
                rest = &rest[length..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Runs of whitespace become one space, or one newline when they hold one.
fn collapse_whitespace(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut pending: Option<char> = None;
    for character in text.chars() {
        if character.is_whitespace() {
            if character == '\n' || pending.is_none() {
                pending = Some(if character == '\n' { '\n' } else { ' ' });
            }
            continue;
        }
        if let Some(space) = pending.take()
            && !out.is_empty()
        {
            out.push(space);
        }
        out.push(character);
    }
    out
}

/// `http(s)://` URLs, scheme matched case-insensitively and character
/// references decoded (`http&#58;//` is a link in an `href`). Stops at
/// [`MAX_URLS`] distinct URLs and cuts each at [`MAX_URL_CHARS`], so a long
/// run without whitespace cannot make the scan quadratic.
fn urls_in(text: &str) -> Vec<String> {
    let decoded = decode_entities(text);
    let text = decoded.as_str();
    // ASCII lowercasing keeps byte offsets, so matches index `text` directly.
    let lower = text.to_ascii_lowercase();
    let mut urls = Vec::new();
    for scheme in ["https://", "http://"] {
        let mut from = 0;
        while let Some(found) = lower[from..].find(scheme) {
            let at = from + found;
            let url: String = text[at..]
                .chars()
                .take_while(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | '<' | '>' | ')'))
                .take(MAX_URL_CHARS)
                .collect();
            // Resume after this URL: each byte is scanned once per scheme.
            from = at + url.len().max(scheme.len());
            if !urls.contains(&url) {
                urls.push(url);
                if urls.len() >= MAX_URLS {
                    return urls;
                }
            }
        }
    }
    urls
}

#[cfg(test)]
mod tests {
    use super::*;

    fn envelope() -> Envelope<'static> {
        Envelope {
            helo: Some("mx.shop.example"),
            peer_ip: None,
            mail_from: Some("a@shop.example"),
            rcpt_count: 1,
        }
    }

    #[test]
    fn walks_multipart_and_decodes() {
        let message = b"From: Shop <a@shop.example>\r\nSubject: =?UTF-8?Q?Gewinn?=\r\n\
Content-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n\
--b1\r\nContent-Type: text/plain; charset=utf-8\r\n\
Content-Transfer-Encoding: quoted-printable\r\n\r\n\
Click https://bad.example/x=3D1 now=\r\n!\r\n\
--b1\r\nContent-Type: application/pdf; name=\"inv.pdf\"\r\n\
Content-Disposition: attachment; filename=\"inv.pdf\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\naGVsbG8=\r\n--b1--\r\n";
        let parts = parts_from_message(message, &envelope());
        assert_eq!(parts.subject.as_deref(), Some("Gewinn"));
        assert_eq!(parts.from, vec!["Shop <a@shop.example>".to_owned()]);
        assert_eq!(
            parts.body_text.as_deref(),
            Some("Click https://bad.example/x=1 now!")
        );
        assert_eq!(parts.urls, vec!["https://bad.example/x=1".to_owned()]);
        assert_eq!(parts.attachments.len(), 1);
        assert_eq!(parts.attachments[0].name, "inv.pdf");
        assert_eq!(parts.attachments[0].media_type, "application/pdf");
        assert_eq!(parts.attachments[0].size, 5);
        assert!(!parts.html_only);
        assert!(!parts.auth_results_trusted);
    }

    #[test]
    fn html_alternative_is_judged_over_a_plain_decoy() {
        let message = b"Subject: x\r\nContent-Type: multipart/alternative; boundary=b\r\n\r\n\
--b\r\nContent-Type: text/plain\r\n\r\nHi, see you\r\n\
--b\r\nContent-Type: text/html\r\n\r\n<style>p{color:red}</style><!-- x > y -->\
<p>Verify&#32;your &amp; account</p>\r\n--b--\r\n";
        let parts = parts_from_message(message, &envelope());
        assert_eq!(parts.body_text.as_deref(), Some("Verify your & account"));
        assert!(!parts.html_only);
    }

    #[test]
    fn head_and_header_text_stays_visible_and_short_entities_decode() {
        // No `</head>`: a browser closes it at `<body>`, the text is shown.
        assert_eq!(
            strip_tags("<html><head><title>t</title><body>Verify now</body>"),
            "t Verify now"
        );
        assert_eq!(strip_tags("<header>Pay here</header>"), "Pay here");
        assert_eq!(
            strip_tags("<styles>shown</styles><style>p{}</style>x"),
            "shown x"
        );
        assert_eq!(decode_entities("a &amp; b"), "a & b");
        assert_eq!(decode_entities("x&#58;"), "x:");
        assert_eq!(decode_entities("&"), "&");
        assert_eq!(decode_entities("&am\u{e4}"), "&am\u{e4}");
        assert_eq!(urls_in("http&#58;//a.io"), vec!["http://a.io".to_owned()]);
    }

    #[test]
    fn urls_are_case_insensitive_entity_decoded_and_bounded() {
        assert_eq!(
            urls_in("go HTTP://1.2.3.4/x or http&#58;//e.example/y"),
            vec![
                "HTTP://1.2.3.4/x".to_owned(),
                "http://e.example/y".to_owned()
            ]
        );
        // A long run without whitespace: bounded count and length, and fast.
        let run = "http://".repeat(40_000);
        let started = std::time::Instant::now();
        let urls = urls_in(&run);
        assert!(!urls.is_empty() && urls.len() <= MAX_URLS);
        assert!(urls.iter().all(|url| url.chars().count() <= MAX_URL_CHARS));
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn html_only_is_stripped_and_hrefs_count() {
        let message = b"Subject: x\r\nContent-Type: text/html\r\n\r\n<p>Hi <a href=\"http://e.example\">here</a></p>";
        let parts = parts_from_message(message, &envelope());
        assert!(parts.html_only);
        assert_eq!(parts.urls, vec!["http://e.example".to_owned()]);
        assert!(parts.body_text.unwrap().contains("Hi"));
    }
}
