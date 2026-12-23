//! Raw RFC 5322 message -> [`SnapshotParts`] for the classifier pipeline,
//! built on the shared [`crate::mime`] reader: top-level headers, every
//! `text/plain` part a reader is shown (or the tag-stripped `text/html`
//! ones), URLs from the text and the raw HTML, and attachment
//! names/types/sizes.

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

    let (leaves, _) = crate::mime::parts_meta_text(message);
    // Every text part a client shows, not just the first: a harmless first
    // part, or a file name on the only one, must not hide the rest.
    let shown = crate::mime::shown_text_parts(message);
    let texts_of = |media_type: &str| -> Vec<String> {
        shown
            .iter()
            .filter(|part| part.media_type == media_type)
            .map(|part| part.text().chars().take(MAX_TEXT_CHARS).collect())
            .collect()
    };
    let plain = texts_of("text/plain");
    let html = texts_of("text/html");
    // URLs from the plain text and the raw HTML (links live in href=).
    let mut urls = Vec::new();
    for text in plain.iter().chain(&html) {
        for url in urls_in(text) {
            if urls.len() < MAX_URLS && !urls.contains(&url) {
                urls.push(url);
            }
        }
    }
    // Each HTML part is its own document: an unclosed element ends with it.
    let html: Vec<String> = html.iter().map(|part| strip_tags(part)).collect();
    let joined = |texts: &[String]| {
        (!texts.is_empty()).then(|| {
            texts
                .join("\n")
                .chars()
                .take(MAX_TEXT_CHARS)
                .collect::<String>()
        })
    };
    // Mail clients show the HTML alternative, so that is what gets judged: a
    // harmless text/plain decoy must not hide the HTML the reader sees.
    let (body_text, html_only) = match (joined(&plain), joined(&html)) {
        (plain, Some(text)) => match plain {
            Some(plain) if text.trim().is_empty() => (Some(plain), false),
            Some(_) => (Some(text), false),
            None => (Some(text), true),
        },
        (Some(plain), None) => (Some(plain), false),
        (None, None) => (None, false),
    };
    let attachments = leaves
        .iter()
        .filter(|(part, _)| part.attachment)
        .map(|(part, size)| AttachmentDescriptor {
            name: part.filename.clone().unwrap_or_default(),
            media_type: part.media_type.clone(),
            size: *size,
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

/// Elements whose content a browser shows as literal text, or parses by
/// other rules (foreign content has CDATA), and style sheets, which can show
/// what is hidden by default or by an inline style. With any of them in the
/// document nothing is treated as hidden: dropping text a reader sees would
/// hide it from the classifier, keeping text they do not see only adds noise.
const NOT_PLAIN: [&str; 8] = [
    "<style",
    "<link",
    "<textarea",
    "<xmp",
    "<plaintext",
    "<select",
    "<svg",
    "<math",
];

enum Token {
    Text,
    Tag,
    /// A comment or a raw-text element with its content.
    Dropped,
}

/// The token at `at` of lowercased HTML and where it ends. `<style>`,
/// `<script>` and, with `title`, `<title>` are raw-text elements: unclosed,
/// they swallow the rest, as in a browser. A `<` that opens no tag is text.
fn token(lower: &str, at: usize, title: bool) -> (Token, usize) {
    let rest = &lower[at..];
    let end = |offset: Option<usize>| offset.map_or(lower.len(), |offset| at + offset);
    if rest.starts_with("<!--") {
        // As a browser ends it: `<!-->` and `<!--->` are empty comments,
        // `--!>` closes one too.
        let close = ["<!-->", "<!--->"]
            .into_iter()
            .find(|empty| rest.starts_with(empty))
            .map(str::len)
            .or_else(|| {
                let found = rest.find("-->").map(|found| found + 3);
                let bang = rest.find("--!>").map(|found| found + 4);
                found.into_iter().chain(bang).min()
            });
        return (Token::Dropped, end(close));
    }
    // The tag name must end here: `<styles>` or `<scripted>` are other tags.
    if let Some(element) = ["<style", "<script", "<title"].into_iter().find(|open| {
        rest.starts_with(open)
            && (title || *open != "<title")
            && rest[open.len()..]
                .chars()
                .next()
                .is_none_or(|c| c == '>' || c == '/' || c.is_ascii_whitespace())
    }) {
        let close = format!("</{}", &element[1..]);
        let found = rest
            .find(&close)
            .and_then(|close| rest[close..].find('>').map(|gt| close + gt + 1));
        return (Token::Dropped, end(found));
    }
    let first = rest.chars().next().map_or(0, char::len_utf8);
    if rest.starts_with('<')
        && rest[1..].starts_with(|c: char| c.is_ascii_alphabetic() || matches!(c, '/' | '!' | '?'))
    {
        return (Token::Tag, end(rest.find('>').map(|gt| gt + 1)));
    }
    (
        Token::Text,
        end(rest[first..].find('<').map(|lt| first + lt)),
    )
}

const SPACE: [char; 5] = [' ', '\t', '\n', '\r', '\u{c}'];

/// The first `style` attribute of the lowercased start tag `tag` (its name
/// is `name` bytes long), read as an HTML tokenizer reads attributes. `None`
/// too when the tag does not end where the first `>` is (one sits in a
/// quoted value).
fn style_attribute(tag: &str, name: usize) -> Option<&str> {
    let bytes = tag.as_bytes();
    let space = |at: usize| {
        bytes
            .get(at)
            .is_some_and(|b| SPACE.contains(&char::from(*b)))
    };
    let mut at = 1 + name;
    let mut style = None;
    loop {
        while space(at) || bytes.get(at) == Some(&b'/') {
            at += 1;
        }
        if bytes.get(at) == Some(&b'>') {
            return style.filter(|_| at + 1 == bytes.len());
        }
        let start = at;
        while at < bytes.len() && !space(at) && !matches!(bytes[at], b'/' | b'>' | b'=') {
            at += 1;
        }
        if at == start {
            return None;
        }
        let attribute = &tag[start..at];
        while space(at) {
            at += 1;
        }
        let mut value = "";
        if bytes.get(at) == Some(&b'=') {
            at += 1;
            while space(at) {
                at += 1;
            }
            if let Some(quote @ (b'"' | b'\'')) = bytes.get(at) {
                let close = at + 1 + tag[at + 1..].find(char::from(*quote))?;
                value = &tag[at + 1..close];
                at = close + 1;
            } else {
                let start = at;
                while at < bytes.len() && !space(at) && bytes[at] != b'>' {
                    at += 1;
                }
                value = &tag[start..at];
            }
        }
        if attribute == "style" && style.is_none() {
            style = Some(value);
        }
    }
}

/// Whether an inline style is exactly one valid `display: none`. Anything a
/// CSS parser might read differently (escapes, comments, strings, functions,
/// a second `display`) counts as shown.
fn hides(style: &str) -> bool {
    if !style
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || SPACE.contains(&c) || ":;!-.%#,".contains(c))
    {
        return false;
    }
    let mut display = style
        .split(';')
        .filter_map(|declaration| declaration.split_once(':'))
        .filter(|(property, _)| property.trim_matches(SPACE) == "display")
        .map(|(_, value)| value.trim_matches(SPACE));
    let (Some(value), None) = (display.next(), display.next()) else {
        return false;
    };
    match value
        .strip_prefix("none")
        .map(|rest| rest.trim_matches(SPACE))
    {
        Some("") => true,
        Some(rest) => rest
            .strip_prefix('!')
            .is_some_and(|rest| rest.trim_matches(SPACE) == "important"),
        None => false,
    }
}

/// Where the `<div>` or `<span>` opened by the start tag `lower[at..end]`
/// closes, when its inline style hides it. Only text, comments, `<br>` and
/// bare tags of the same name (in a `div` also `span`) may sit inside: any
/// other tag could make a browser see a different end (a `<p>` or `<div>`
/// in a `span` closes an open paragraph and the `span` with it), and then
/// nothing is hidden. `budget` bounds
/// the total look-ahead (unclosed elements would make it quadratic).
fn hidden_end(lower: &str, at: usize, end: usize, budget: &mut usize) -> Option<usize> {
    let tag = &lower[at..end];
    let name = ["div", "span"]
        .into_iter()
        .find(|name| tag[1..].starts_with(name) && tag[1 + name.len()..].starts_with(SPACE))?;
    if !hides(style_attribute(tag, name.len())?) {
        return None;
    }
    let mut depth = 1usize;
    let mut at = end;
    while at < lower.len() {
        let (kind, next) = token(lower, at, true);
        *budget = budget.checked_sub(next - at)?;
        if let Token::Tag = kind {
            let inner = &lower[at..next];
            let closing = inner.starts_with("</");
            let bare = inner[1 + usize::from(closing)..].strip_suffix('>')?;
            let bare = bare.strip_suffix('/').unwrap_or(bare);
            if bare != name && bare != "br" && (name, bare) != ("div", "span") {
                return None;
            }
            if bare == name && closing {
                depth -= 1;
                if depth == 0 {
                    return Some(next);
                }
            } else if bare == name {
                depth += 1;
            }
        }
        at = next;
    }
    None
}

/// Visible text of an HTML part: tags dropped, `<style>` and `<script>`
/// (raw-text elements: unclosed, they swallow the rest, as in a browser) and
/// comments dropped with their content, common character references
/// decoded, runs of whitespace collapsed. `<head>` content is kept: a
/// browser closes it implicitly at `<body>`, so dropping it could hide the
/// whole visible message. In a document without [`NOT_PLAIN`] elements,
/// `<title>` and `display:none` blocks ([`hidden_end`]) are dropped too:
/// filler no reader sees must not fill the classifier's window.
/// shortcut: other ways to hide text (classes, colours, sizes) are not
/// detected; render the HTML if hidden filler keeps getting through.
fn strip_tags(html: &str) -> String {
    let mut out = String::with_capacity(html.len() / 2);
    let lower = html.to_ascii_lowercase();
    let plain = !NOT_PLAIN.iter().any(|element| lower.contains(element));
    let mut budget = lower.len().saturating_mul(4);
    let mut at = 0;
    while at < html.len() {
        let (kind, mut end) = token(&lower, at, plain);
        match kind {
            Token::Text => out.push_str(&decode_entities(&html[at..end])),
            Token::Tag if plain => {
                end = hidden_end(&lower, at, end, &mut budget).unwrap_or(end);
                out.push(' ');
            }
            Token::Tag | Token::Dropped => out.push(' '),
        }
        at = end;
    }
    collapse_whitespace(&out)
}

/// Decode numeric (`&#83;`, `&#x53;`) and the common named references.
pub(crate) fn decode_entities(text: &str) -> String {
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
            // Digits only (`from_str_radix` would take a leading `+`).
            let number = |digits: &str, radix: u32| {
                digits
                    .chars()
                    .all(|c| c.is_digit(radix))
                    .then(|| u32::from_str_radix(digits, radix).ok())
                    .flatten()
                    .and_then(char::from_u32)
                    // NUL and other C0 controls (not tab, line feed) are a space.
                    .map(|c| match c {
                        '\t' | '\n' => c,
                        c if c < ' ' => ' ',
                        c => c,
                    })
            };
            let character =
                if let Some(hex) = name.strip_prefix("#x").or_else(|| name.strip_prefix("#X")) {
                    number(hex, 16)
                } else if let Some(decimal) = name.strip_prefix('#') {
                    number(decimal, 10)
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
    fn entities_need_digits_and_controls_become_spaces() {
        assert_eq!(decode_entities("a&#0;b&#x1B;c&#9;d&#10;e"), "a b c\td\ne");
        assert_eq!(decode_entities("&#+65; &#x+41; &#65;"), "&#+65; &#x+41; A");
    }

    #[test]
    fn head_and_header_text_stays_visible_and_short_entities_decode() {
        // No `</head>`: a browser closes it at `<body>`, the text is shown.
        assert_eq!(
            strip_tags("<html><head><meta name=x><body>Verify now</body>"),
            "Verify now"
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
    fn every_shown_text_part_is_judged() {
        // A lone named part without a disposition is shown as the body.
        let named = b"Subject: x\r\nContent-Type: text/html; name=\"m.html\"\r\n\r\n\
<a href=\"http://e.example\">Verify your account</a>";
        let parts = parts_from_message(named, &envelope());
        assert_eq!(parts.body_text.as_deref(), Some("Verify your account"));
        assert_eq!(parts.urls, vec!["http://e.example".to_owned()]);
        // Every inline part counts, each HTML part as its own document; an
        // explicit attachment does not.
        let mixed = b"Subject: x\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n\
--b\r\nContent-Type: text/html\r\n\r\n<p>Hello<style>\r\n\
--b\r\nContent-Type: text/html\r\n\r\n<p>Verify your account</p>\r\n\
--b\r\nContent-Type: text/html\r\nContent-Disposition: attachment; filename=a.html\r\n\r\n\
<p>attached</p>\r\n--b--\r\n";
        let parts = parts_from_message(mixed, &envelope());
        assert_eq!(
            parts.body_text.as_deref(),
            Some("Hello\nVerify your account")
        );
        assert_eq!(parts.attachments.len(), 1);
    }

    #[test]
    fn hidden_filler_is_dropped_only_where_a_browser_hides_it() {
        // Title and inline display:none blocks are not shown.
        assert_eq!(
            strip_tags("<title>filler</title><div style=\"display:none\">fill<br>er</div>Pay"),
            "Pay"
        );
        assert_eq!(
            strip_tags(
                "<span style='color:red; display: none !important'>x<span>y</span></span>Pay"
            ),
            "Pay"
        );
        // A `<` that opens no tag is text, not the start of one.
        assert_eq!(strip_tags("a < b and <b>c</b> > d"), "a < b and c > d");
        // Everything a browser would (or might) show stays.
        for shown in [
            // A style sheet can show the block again.
            "<style>div{display:block!important}</style><div style=\"display:none\">Pay</div>",
            "<title>Pay</title><style>title{display:block}</style>",
            // The later declaration wins; an invalid one is ignored.
            "<div style=\"display:none;display:block\">Pay</div>",
            "<div style=\"display:none x\">Pay</div>",
            "<div style=\"background:url('a;display:none;b')\">Pay</div>",
            "<div title=\"display:none\">Pay</div>",
            "<div title=\"style=display:none\">Pay</div>",
            // Not the hidden element's end tag.
            "<div style=\"display:none\">x<!-- <div> -->y</div>Pay</div>",
            "<div style=\"display:none\"><a title=\"><div>\">x</div>Pay</div>",
            "<p style=\"display:none\">x<p>Pay</p></p>",
            "<p><span style=\"display:none\">x<p>Pay</p></span>",
            "<p><span style=\"display:none\">x<div>Pay</div></span>",
            "<div><span style=\"display:none\">x</div>Pay</span>",
            "<div style=\"display:none\">x<!--></div>Pay<!-- --></div>",
            "<div style=\"display:none\">x<!-- --!></div>Pay<!-- --></div>",
            // Literal text in a browser.
            "<xmp><div style=\"display:none\">Pay</div></xmp>",
            "<textarea><title>Pay</title></textarea>",
            // Never closed: nothing is hidden.
            "<div style=\"display:none\">Pay",
        ] {
            assert!(strip_tags(shown).contains("Pay"), "{shown}");
        }
        // Many unclosed hidden blocks stay cheap.
        let run = "<div style=\"display:none\">x".repeat(20_000);
        let started = std::time::Instant::now();
        assert!(strip_tags(&run).contains('x'));
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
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
