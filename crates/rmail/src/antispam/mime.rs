//! Raw RFC 5322 message -> [`SnapshotParts`] for the classifier pipeline.
//!
//! A small, bounded MIME walk: top-level headers, the first `text/plain`
//! part (or tag-stripped `text/html`), URLs from that text, and attachment
//! names/types/sizes. Transfer encodings base64 and quoted-printable are
//! decoded; other charsets are read as lossy UTF-8.
//! shortcut: no charset conversion beyond UTF-8/ASCII; add encoding_rs if
//! non-UTF-8 bodies prove to hurt classification.

use std::net::IpAddr;

use base64::Engine as _;

use super::{AttachmentDescriptor, SnapshotParts};

const MAX_DEPTH: usize = 4;
const MAX_PARTS: usize = 64;
const MAX_URLS: usize = 50;
const MAX_TEXT_BYTES: usize = 256 * 1024;

/// SMTP envelope facts the snapshot also carries.
pub struct Envelope<'a> {
    pub helo: Option<&'a str>,
    pub peer_ip: Option<IpAddr>,
    pub mail_from: Option<&'a str>,
    pub rcpt_count: usize,
}

pub fn parts_from_message(message: &[u8], envelope: &Envelope<'_>) -> SnapshotParts {
    let (head, body) = split(message);
    let headers = header_fields(head);
    let values = |name: &str| -> Vec<String> {
        headers
            .iter()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
            .collect()
    };
    let first = |name: &str| values(name).into_iter().next();

    let mut walk = Walk::default();
    walk.part(&headers, body, 0);
    // URLs from the plain text and the raw HTML (links live in href=).
    let mut urls = walk.plain.as_deref().map(urls_in).unwrap_or_default();
    for url in walk.html.as_deref().map(urls_in).unwrap_or_default() {
        if urls.len() < MAX_URLS && !urls.contains(&url) {
            urls.push(url);
        }
    }
    let (body_text, html_only) = match (walk.plain, walk.html) {
        (Some(plain), _) => (Some(plain), false),
        (None, Some(html)) => (Some(strip_tags(&html)), true),
        (None, None) => (None, false),
    };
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
        attachments: walk.attachments,
        html_only,
    }
}

#[derive(Default)]
struct Walk {
    plain: Option<String>,
    html: Option<String>,
    attachments: Vec<AttachmentDescriptor>,
    parts: usize,
}

impl Walk {
    fn part(&mut self, headers: &[(String, String)], body: &[u8], depth: usize) {
        self.parts += 1;
        if self.parts > MAX_PARTS {
            return;
        }
        let header = |name: &str| {
            headers
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.as_str())
                .unwrap_or("")
        };
        let content_type = header("content-type");
        let media_type = content_type
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if media_type.starts_with("multipart/") {
            if depth >= MAX_DEPTH {
                return;
            }
            let Some(boundary) = parameter(content_type, "boundary") else {
                return;
            };
            for child in split_multipart(body, &boundary) {
                let (child_head, child_body) = split(child);
                self.part(&header_fields(child_head), child_body, depth + 1);
            }
            return;
        }
        let disposition = header("content-disposition");
        let name = parameter(disposition, "filename").or_else(|| parameter(content_type, "name"));
        let decoded = decode(body, header("content-transfer-encoding"));
        let is_attachment =
            name.is_some() || disposition.to_ascii_lowercase().starts_with("attachment");
        if is_attachment {
            self.attachments.push(AttachmentDescriptor {
                name: name.unwrap_or_default(),
                media_type: if media_type.is_empty() {
                    "application/octet-stream".into()
                } else {
                    media_type
                },
                size: decoded.len() as u64,
                sha256: None,
            });
            return;
        }
        let text = || {
            let end = decoded.len().min(MAX_TEXT_BYTES);
            String::from_utf8_lossy(&decoded[..end]).into_owned()
        };
        if (media_type.is_empty() || media_type == "text/plain") && self.plain.is_none() {
            self.plain = Some(text());
        } else if media_type == "text/html" && self.html.is_none() {
            self.html = Some(text());
        }
    }
}

fn split(message: &[u8]) -> (&[u8], &[u8]) {
    match message.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(at) => (&message[..at], &message[at + 4..]),
        None => match message.windows(2).position(|w| w == b"\n\n") {
            Some(at) => (&message[..at], &message[at + 2..]),
            None => (message, &[]),
        },
    }
}

fn header_fields(head: &[u8]) -> Vec<(String, String)> {
    let head = String::from_utf8_lossy(head);
    let mut fields: Vec<(String, String)> = Vec::new();
    for line in head.lines() {
        if line.starts_with([' ', '\t']) {
            if let Some(last) = fields.last_mut() {
                last.1.push(' ');
                last.1.push_str(line.trim());
            }
        } else if let Some((name, value)) = line.split_once(':') {
            fields.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
        }
    }
    fields
}

/// `name=value` or `name="value"` from a header value (case-insensitive name).
fn parameter(value: &str, name: &str) -> Option<String> {
    for piece in value.split(';').skip(1) {
        let (key, raw) = piece.split_once('=')?;
        if key.trim().eq_ignore_ascii_case(name) {
            let raw = raw.trim();
            let raw = raw
                .strip_prefix('"')
                .and_then(|r| r.strip_suffix('"'))
                .unwrap_or(raw);
            return Some(raw.to_owned()).filter(|r| !r.is_empty());
        }
    }
    None
}

fn split_multipart<'a>(body: &'a [u8], boundary: &str) -> Vec<&'a [u8]> {
    let delimiter = format!("--{boundary}");
    let delimiter = delimiter.as_bytes();
    let mut starts = Vec::new();
    let mut at = 0;
    while let Some(found) = find(&body[at..], delimiter) {
        let start = at + found;
        // A delimiter must start a line.
        if start == 0 || body[start - 1] == b'\n' {
            starts.push(start);
        }
        at = start + delimiter.len();
    }
    let mut parts = Vec::new();
    for pair in starts.windows(2) {
        let mut part = &body[pair[0] + delimiter.len()..pair[1]];
        if part.starts_with(b"--") {
            break;
        }
        part = part
            .strip_prefix(b"\r\n")
            .or_else(|| part.strip_prefix(b"\n"))
            .unwrap_or(part);
        parts.push(part);
    }
    parts
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn decode(body: &[u8], encoding: &str) -> Vec<u8> {
    match encoding.trim().to_ascii_lowercase().as_str() {
        "base64" => {
            let compact: Vec<u8> = body
                .iter()
                .copied()
                .filter(|b| !b.is_ascii_whitespace())
                .collect();
            base64::engine::general_purpose::STANDARD
                .decode(&compact)
                .unwrap_or_default()
        }
        "quoted-printable" => decode_qp(body),
        _ => body.to_vec(),
    }
}

fn decode_qp(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len());
    let mut i = 0;
    while i < body.len() {
        if body[i] == b'=' {
            let rest = &body[i + 1..];
            if rest.starts_with(b"\r\n") {
                i += 3;
                continue;
            }
            if rest.starts_with(b"\n") {
                i += 2;
                continue;
            }
            if rest.len() >= 2
                && let Ok(byte) =
                    u8::from_str_radix(std::str::from_utf8(&rest[..2]).unwrap_or("zz"), 16)
            {
                out.push(byte);
                i += 3;
                continue;
            }
        }
        out.push(body[i]);
        i += 1;
    }
    out
}

fn strip_tags(html: &str) -> String {
    let mut out = String::with_capacity(html.len() / 2);
    let mut in_tag = false;
    for c in html.chars() {
        match c {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    out
}

fn urls_in(text: &str) -> Vec<String> {
    let mut urls = Vec::new();
    for scheme in ["https://", "http://"] {
        let mut rest = text;
        while let Some(at) = rest.find(scheme) {
            let url: String = rest[at..]
                .chars()
                .take_while(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | '<' | '>' | ')'))
                .collect();
            rest = &rest[at + scheme.len()..];
            if urls.len() < MAX_URLS && !urls.contains(&url) {
                urls.push(url);
            }
        }
    }
    urls
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walks_multipart_and_decodes() {
        let message = b"From: Shop <a@shop.example>\r\nSubject: Win\r\n\
Content-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n\
--b1\r\nContent-Type: text/plain; charset=utf-8\r\n\
Content-Transfer-Encoding: quoted-printable\r\n\r\n\
Click https://bad.example/x=3D1 now=\r\n!\r\n\
--b1\r\nContent-Type: application/pdf; name=\"inv.pdf\"\r\n\
Content-Disposition: attachment; filename=\"inv.pdf\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\naGVsbG8=\r\n--b1--\r\n";
        let parts = parts_from_message(
            message,
            &Envelope {
                helo: Some("mx.shop.example"),
                peer_ip: None,
                mail_from: Some("a@shop.example"),
                rcpt_count: 1,
            },
        );
        assert_eq!(parts.subject.as_deref(), Some("Win"));
        assert_eq!(parts.from, vec!["Shop <a@shop.example>".to_owned()]);
        assert_eq!(
            parts.body_text.as_deref(),
            Some("Click https://bad.example/x=1 now!\r\n")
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
    fn html_only_is_stripped() {
        let message = b"Subject: x\r\nContent-Type: text/html\r\n\r\n<p>Hi <a href=\"http://e.example\">here</a></p>";
        let parts = parts_from_message(
            message,
            &Envelope {
                helo: None,
                peer_ip: None,
                mail_from: None,
                rcpt_count: 1,
            },
        );
        assert!(parts.html_only);
        assert_eq!(parts.urls, vec!["http://e.example".to_owned()]);
        assert!(parts.body_text.unwrap().contains("Hi"));
    }
}
