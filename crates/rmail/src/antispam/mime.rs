//! Raw RFC 5322 message -> [`SnapshotParts`] for the classifier pipeline,
//! built on the shared [`crate::mime`] reader: top-level headers, the first
//! `text/plain` part (or tag-stripped `text/html`), URLs from the text and the
//! raw HTML, and attachment names/types/sizes.

use std::net::IpAddr;

use super::{AttachmentDescriptor, SnapshotParts};

const MAX_URLS: usize = 50;
const MAX_TEXT_CHARS: usize = 256 * 1024;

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
    let (body_text, html_only) = match (plain, html) {
        (Some(plain), _) => (Some(plain), false),
        (None, Some(html)) => (Some(strip_tags(&html)), true),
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
    fn html_only_is_stripped_and_hrefs_count() {
        let message = b"Subject: x\r\nContent-Type: text/html\r\n\r\n<p>Hi <a href=\"http://e.example\">here</a></p>";
        let parts = parts_from_message(message, &envelope());
        assert!(parts.html_only);
        assert_eq!(parts.urls, vec!["http://e.example".to_owned()]);
        assert!(parts.body_text.unwrap().contains("Hi"));
    }
}
