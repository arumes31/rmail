//! Small, bounded MIME reader shared by webmail and the antispam snapshot:
//! unfolded headers, RFC 2047 encoded words, RFC 2231 parameters, leaf parts
//! with base64 / quoted-printable decoded, and text in common charsets.
//! shortcut: charsets beyond UTF-8, UTF-16, US-ASCII, ISO-8859-1/15 and
//! Windows-1252 are read as lossy UTF-8; add encoding_rs if other charsets matter.

use base64::Engine as _;

const MAX_DEPTH: usize = 16;
pub(crate) const MAX_PARTS: usize = 256;

/// One leaf part with its body decoded from the transfer encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    pub media_type: String,
    pub charset: Option<String>,
    pub filename: Option<String>,
    pub attachment: bool,
    pub content_id: Option<String>,
    pub body: Vec<u8>,
}

impl Part {
    /// Body as text in its declared charset.
    pub fn text(&self) -> String {
        to_text(&self.body, self.charset.as_deref())
    }
}

/// `(header block, body)`; tolerates LF-only messages and picks whichever
/// blank separator appears earliest.
pub fn split(message: &[u8]) -> (&[u8], &[u8]) {
    let (head, body) = crate::imap_mime::split(message);
    if body.is_empty() && head.len() == message.len() {
        return (message, &[]);
    }
    let trimmed = head
        .strip_suffix(b"\r\n")
        .or_else(|| head.strip_suffix(b"\n"))
        .unwrap_or(head);
    (trimmed, body)
}

/// Unfolded header fields, names lowercased, values raw (not word-decoded).
pub fn header_fields(head: &[u8]) -> Vec<(String, String)> {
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

/// First value of `name` (lowercase) in `fields`.
pub fn header<'a>(fields: &'a [(String, String)], name: &str) -> Option<&'a str> {
    fields
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

/// Split a header value on `;` outside double-quoted strings (RFC 2045).
fn split_params(value: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut start, mut quoted, mut escaped) = (0usize, false, false);
    for (index, ch) in value.char_indices() {
        if escaped {
            escaped = false;
        } else if ch == '\\' && quoted {
            escaped = true;
        } else if ch == '"' {
            quoted = !quoted;
        } else if ch == ';' && !quoted {
            parts.push(&value[start..index]);
            start = index + 1;
        }
    }
    parts.push(&value[start..]);
    parts
}

/// A header parameter (`name=value`, quoted, or RFC 2231 `name*=charset''pct`
/// and `name*0*=` continuations). Like mail clients, an RFC 2231 value wins
/// over a plain one wherever it appears.
pub fn parameter(value: &str, name: &str) -> Option<String> {
    let mut plain = None;
    let mut extended = None;
    // RFC 2231 continuations: (index, percent-encoded, value) of `name*N[*]`.
    let mut sections: Vec<(usize, bool, &str)> = Vec::new();
    for piece in split_params(value).into_iter().skip(1) {
        let Some((key, raw)) = piece.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let raw = raw.trim();
        let unquoted = raw
            .strip_prefix('"')
            .and_then(|r| r.strip_suffix('"'))
            .unwrap_or(raw);
        if key.eq_ignore_ascii_case(name) {
            plain = plain.or(Some(unquoted));
        } else if key.eq_ignore_ascii_case(&format!("{name}*")) && extended.is_none() {
            extended = decode_rfc2231(unquoted);
        } else if let Some(section) = key
            .get(..name.len() + 1)
            .filter(|prefix| prefix.eq_ignore_ascii_case(&format!("{name}*")))
            .map(|_| &key[name.len() + 1..])
        {
            let encoded = section.ends_with('*');
            if let Ok(index) = section.trim_end_matches('*').parse() {
                sections.push((index, encoded, unquoted));
            }
        }
    }
    let plain = || plain.map(decode_words).filter(|v| !v.is_empty());
    if extended.is_some() || sections.is_empty() {
        return extended.or_else(plain);
    }
    sections.sort_by_key(|s| s.0);
    // Rebuild one extended value; plain sections get their `%` escaped.
    let mut joined = String::new();
    for (position, (_, encoded, text)) in sections.into_iter().enumerate() {
        // Only an encoded first section may carry `charset'lang'`.
        if position == 0 && !(encoded && text.matches('\'').count() >= 2) {
            joined.push_str("''");
        }
        if encoded {
            joined.push_str(text);
        } else {
            joined.push_str(&text.replace('%', "%25"));
        }
    }
    decode_rfc2231(&joined).or_else(plain)
}

/// `charset'lang'pct-encoded`; without the two quotes the whole value is
/// read as percent-encoded, as clients do.
fn decode_rfc2231(value: &str) -> Option<String> {
    let mut pieces = value.splitn(3, '\'');
    let (charset, encoded) = match (pieces.next(), pieces.next(), pieces.next()) {
        (Some(charset), Some(_language), Some(encoded)) => (charset, encoded),
        _ => ("", value),
    };
    let mut bytes = Vec::with_capacity(encoded.len());
    let raw = encoded.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%'
            && let Some(byte) = raw.get(i + 1..i + 3).and_then(hex_byte)
        {
            bytes.push(byte);
            i += 3;
        } else {
            bytes.push(raw[i]);
            i += 1;
        }
    }
    Some(to_text(&bytes, Some(charset))).filter(|v| !v.is_empty())
}

fn hex_byte(pair: &[u8]) -> Option<u8> {
    u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()
}

/// Decode RFC 2047 encoded words (`=?charset?B|Q?text?=`); whitespace
/// between two encoded words is dropped, as the RFC requires.
pub fn decode_words(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    let mut last_was_word = false;
    while let Some(start) = rest.find("=?") {
        let (before, candidate) = rest.split_at(start);
        let decoded = parse_word(candidate);
        match decoded {
            Some((text, used)) => {
                if !(last_was_word && before.trim().is_empty()) {
                    out.push_str(before);
                }
                out.push_str(&text);
                rest = &candidate[used..];
                last_was_word = true;
            }
            None => {
                out.push_str(before);
                out.push_str("=?");
                rest = &candidate[2..];
                last_was_word = false;
            }
        }
    }
    out.push_str(rest);
    out
}

/// `=?charset?enc?text?=` at the start of `input`: (decoded, bytes used).
fn parse_word(input: &str) -> Option<(String, usize)> {
    let inner = input.strip_prefix("=?")?;
    let (charset, rest) = inner.split_once('?')?;
    let (encoding, rest) = rest.split_once('?')?;
    let end = rest.find("?=")?;
    let text = &rest[..end];
    if text.contains(' ') || charset.is_empty() {
        return None;
    }
    let bytes = match encoding {
        "B" | "b" => base64::engine::general_purpose::STANDARD
            .decode(text)
            .or_else(|_| {
                base64::engine::general_purpose::STANDARD_NO_PAD.decode(text.trim_end_matches('='))
            })
            .ok()?,
        "Q" | "q" => {
            let mut out = Vec::with_capacity(text.len());
            let raw = text.as_bytes();
            let mut i = 0;
            while i < raw.len() {
                match raw[i] {
                    b'_' => {
                        out.push(b' ');
                        i += 1;
                    }
                    b'=' => match raw.get(i + 1..i + 3).and_then(hex_byte) {
                        Some(byte) => {
                            out.push(byte);
                            i += 3;
                        }
                        None => {
                            out.push(b'=');
                            i += 1;
                        }
                    },
                    byte => {
                        out.push(byte);
                        i += 1;
                    }
                }
            }
            out
        }
        _ => return None,
    };
    let used = 2 + charset.len() + 1 + encoding.len() + 1 + end + 2;
    // RFC 2231 allows `charset*language`; the language is not needed.
    let charset = charset.split('*').next().unwrap_or(charset);
    Some((to_text(&bytes, Some(charset)), used))
}

/// Bytes in `charset` as text.
pub fn to_text(bytes: &[u8], charset: Option<&str>) -> String {
    let charset = charset.unwrap_or("us-ascii").trim().to_ascii_lowercase();
    match charset.as_str() {
        "iso-8859-1" | "latin1" | "iso_8859-1" => bytes.iter().map(|&b| char::from(b)).collect(),
        "windows-1252" | "cp1252" => bytes.iter().map(|&b| cp1252(b)).collect(),
        "iso-8859-15" | "latin9" => bytes.iter().map(|&b| latin9(b)).collect(),
        // Read as UTF-8, UTF-16 text hides from every filter while clients
        // show it. A byte order mark decides; without one only `utf-16be`
        // is big endian (as browsers read the plain `utf-16` label).
        "utf-16" | "utf-16le" | "utf-16be" => {
            let (big, bytes) = match bytes {
                [0xFE, 0xFF, rest @ ..] => (true, rest),
                [0xFF, 0xFE, rest @ ..] => (false, rest),
                _ => (charset == "utf-16be", bytes),
            };
            let units = bytes.as_chunks::<2>().0.iter().map(|&pair| {
                if big {
                    u16::from_be_bytes(pair)
                } else {
                    u16::from_le_bytes(pair)
                }
            });
            char::decode_utf16(units)
                .map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER))
                .collect()
        }
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

fn cp1252(byte: u8) -> char {
    const HIGH: [u16; 32] = [
        0x20AC, 0xFFFD, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160,
        0x2039, 0x0152, 0xFFFD, 0x017D, 0xFFFD, 0xFFFD, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022,
        0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0xFFFD, 0x017E, 0x0178,
    ];
    match byte {
        0x80..=0x9F => {
            char::from_u32(u32::from(HIGH[usize::from(byte - 0x80)])).unwrap_or('\u{FFFD}')
        }
        _ => char::from(byte),
    }
}

fn latin9(byte: u8) -> char {
    match byte {
        0xA4 => '\u{20AC}',
        0xA6 => '\u{0160}',
        0xA8 => '\u{0161}',
        0xB4 => '\u{017D}',
        0xB8 => '\u{017E}',
        0xBC => '\u{0152}',
        0xBD => '\u{0153}',
        0xBE => '\u{0178}',
        _ => char::from(byte),
    }
}

/// Leaf parts of a message, bounded in depth and count.
pub fn parts(message: &[u8]) -> Vec<Part> {
    parts_decoding(message, |_| true, false).0
}

/// [`parts`], and whether its part or depth limit left content unread.
pub fn parts_checked(message: &[u8]) -> (Vec<Part>, bool) {
    parts_decoding(message, |_| true, false)
}

/// [`parts_checked`] without decoding non-text leaf bodies (keeps metadata
/// and `text/*` bodies; `Part::body` is empty for non-text leaves).
pub fn parts_checked_text(message: &[u8]) -> (Vec<Part>, bool) {
    parts_decoding(
        message,
        |media| media.is_empty() || media.starts_with("text/"),
        false,
    )
}

/// Decoded byte length estimate for a transfer-encoded body without allocating.
pub(crate) fn encoded_body_len(body: &[u8], encoding: &str) -> usize {
    if encoding.trim().eq_ignore_ascii_case("base64") {
        let mut chars = 0usize;
        let mut pad = 0usize;
        for &b in body {
            if b.is_ascii_whitespace() {
                continue;
            }
            if b == b'=' {
                pad += 1;
            }
            chars += 1;
        }
        return (chars / 4).saturating_mul(3).saturating_sub(pad.min(2));
    }
    body.len()
}

/// Like [`parts_checked_text`], paired with each leaf's estimated decoded byte length.
pub(crate) fn parts_meta_text(message: &[u8]) -> (Vec<(Part, u64)>, bool) {
    let (head, body) = split(message);
    let mut out = Vec::new();
    let mut truncated = false;
    walk_meta(&header_fields(head), body, 0, &mut out, &mut truncated);
    (out, truncated)
}

fn walk_meta(
    headers: &[(String, String)],
    body: &[u8],
    depth: usize,
    out: &mut Vec<(Part, u64)>,
    truncated: &mut bool,
) {
    if out.len() >= MAX_PARTS {
        *truncated = true;
        return;
    }
    let content_type = header(headers, "content-type").unwrap_or("");
    let media_type = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if media_type.starts_with("multipart/") {
        if depth >= MAX_DEPTH {
            *truncated = true;
            return;
        }
        if let Some(boundary) = parameter(content_type, "boundary") {
            let (children, cut) = multipart_parts(body, &boundary);
            if cut {
                *truncated = true;
            }
            if !children.is_empty() {
                for child in children {
                    let (child_head, child_body) = split(child);
                    walk_meta(
                        &header_fields(child_head),
                        child_body,
                        depth + 1,
                        out,
                        truncated,
                    );
                }
                return;
            }
        }
        // Fallback multipart without boundary or children to text/plain.
        let part = leaf(headers, "text/plain".to_owned(), body);
        let size = part.body.len() as u64;
        out.push((part, size));
        return;
    }
    let encoding = header(headers, "content-transfer-encoding").unwrap_or("");
    let decode_body = media_type.is_empty() || media_type.starts_with("text/");
    let part = leaf(headers, media_type, if decode_body { body } else { &[] });
    let size = if decode_body {
        part.body.len()
    } else {
        encoded_body_len(body, encoding)
    };
    out.push((part, size as u64));
}

/// The text leaves a reader may be shown as body: [`text_parts`], but a named
/// `text/*` part counts as an attachment only with an explicit
/// `Content-Disposition: attachment` (clients show the others inline).
pub fn shown_text_parts(message: &[u8]) -> Vec<Part> {
    let (mut parts, _) = parts_decoding(
        message,
        |media| media.is_empty() || media.starts_with("text/"),
        true,
    );
    parts.retain(|part| part.media_type.starts_with("text/") && !part.attachment);
    parts
}

/// [`parts`] with only text and `message/rfc822` leaves decoded; the others
/// keep their type, name and disposition but no body. For search: a large
/// attachment costs no decoding.
pub fn text_parts(message: &[u8]) -> Vec<Part> {
    text_parts_checked(message).0
}

/// Like [`text_parts`], also returning whether depth/part limits truncated the walk.
pub fn text_parts_checked(message: &[u8]) -> (Vec<Part>, bool) {
    parts_decoding(
        message,
        |media_type| {
            media_type.is_empty()
                || media_type.starts_with("text/")
                || media_type == "message/rfc822"
        },
        false,
    )
}

/// `shown`: only an explicit disposition makes a text leaf an attachment.
/// Also says whether a limit cut the walk short.
fn parts_decoding(message: &[u8], decode: fn(&str) -> bool, shown: bool) -> (Vec<Part>, bool) {
    let (head, body) = split(message);
    let mut out = Vec::new();
    let mut truncated = false;
    walk(
        &header_fields(head),
        body,
        0,
        decode,
        shown,
        &mut out,
        &mut truncated,
    );
    (out, truncated)
}

fn walk(
    headers: &[(String, String)],
    body: &[u8],
    depth: usize,
    decode: fn(&str) -> bool,
    shown: bool,
    out: &mut Vec<Part>,
    truncated: &mut bool,
) {
    if out.len() >= MAX_PARTS {
        *truncated = true;
        return;
    }
    let content_type = header(headers, "content-type").unwrap_or("");
    let media_type = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if media_type.starts_with("multipart/") {
        if depth >= MAX_DEPTH {
            *truncated = true;
            return;
        }
        if let Some(boundary) = parameter(content_type, "boundary") {
            let (children, cut) = multipart_parts(body, &boundary);
            if cut {
                *truncated = true;
            }
            if !children.is_empty() {
                for child in children {
                    let (child_head, child_body) = split(child);
                    walk(
                        &header_fields(child_head),
                        child_body,
                        depth + 1,
                        decode,
                        shown,
                        out,
                        truncated,
                    );
                }
                return;
            }
        }
        let body = if decode("text/plain") { body } else { &[] };
        let part = leaf(headers, "text/plain".to_owned(), body);
        out.push(part);
        return;
    }
    let body = if decode(&media_type) { body } else { &[] };
    let mut part = leaf(headers, media_type, body);
    if shown && part.media_type.starts_with("text/") {
        part.attachment = header(headers, "content-disposition").is_some_and(|value| {
            value
                .trim_start()
                .to_ascii_lowercase()
                .starts_with("attachment")
        });
    }
    out.push(part);
}

/// File name of a part, decoded as the reader sees it (RFC 2231 / 2047).
pub fn filename(headers: &[(String, String)]) -> Option<String> {
    let disposition = header(headers, "content-disposition").unwrap_or("");
    let content_type = header(headers, "content-type").unwrap_or("");
    parameter(disposition, "filename").or_else(|| parameter(content_type, "name"))
}

/// Whether a part with these headers and media type is an attachment.
fn is_attachment(headers: &[(String, String)], media_type: &str) -> bool {
    let disposition = header(headers, "content-disposition")
        .unwrap_or("")
        .to_ascii_lowercase();
    disposition.starts_with("attachment")
        || (!disposition.starts_with("inline") && filename(headers).is_some())
        || media_type == "message/rfc822"
}

/// One leaf part from its header fields, lowercase media type and raw body.
pub fn leaf(headers: &[(String, String)], media_type: String, body: &[u8]) -> Part {
    let content_type = header(headers, "content-type").unwrap_or("");
    let filename = filename(headers);
    let attachment = is_attachment(headers, &media_type);
    Part {
        media_type: if media_type.is_empty() {
            "text/plain".into()
        } else {
            media_type
        },
        charset: parameter(content_type, "charset"),
        filename,
        attachment,
        content_id: header(headers, "content-id")
            .map(|id| id.trim_matches(['<', '>', ' ']).to_owned()),
        body: decode(
            body,
            header(headers, "content-transfer-encoding").unwrap_or(""),
        ),
    }
}

/// Every leaf of the IMAP view of a message (deeper than [`parts`], and
/// recursing into `message/rfc822`, which is reported too): what IMAP
/// clients can show, so filters see at least that much.
/// shortcut: content past the IMAP view's own depth/node budget is skipped;
/// fail closed there if raw-fetching clients matter.
/// `f` gets the header fields, the media type IMAP reports and the raw body.
pub fn deep_leaves<'a>(
    message: &'a [u8],
    f: &mut impl FnMut(&[(String, String)], String, &'a [u8]),
) {
    fn visit<'a>(
        node: &crate::imap_mime::Node<'a>,
        f: &mut impl FnMut(&[(String, String)], String, &'a [u8]),
    ) {
        if !node.children.is_empty() {
            node.children.iter().for_each(|child| visit(child, f));
        } else if node.media_type != "multipart" {
            let media_type = format!("{}/{}", node.media_type, node.subtype);
            f(&header_fields(node.header), media_type, node.body);
            if let Some(inner) = &node.message {
                visit(inner, f);
            }
        }
    }
    visit(&crate::imap_mime::parse(message), f);
}

fn multipart_parts<'a>(body: &'a [u8], boundary: &str) -> (Vec<&'a [u8]>, bool) {
    let mut parts = crate::imap_mime::multipart_bodies(body, boundary);
    let body_end = body.as_ptr() as usize + body.len();
    if let Some(last) = parts.last_mut()
        && last.as_ptr() as usize + last.len() == body_end
    {
        *last = last
            .strip_suffix(b"\r\n")
            .or_else(|| last.strip_suffix(b"\n"))
            .unwrap_or(last);
    }
    let truncated = parts.len() > MAX_PARTS;
    parts.truncate(MAX_PARTS);
    (parts, truncated)
}

/// The parts of a multipart body, each with its own header block.
pub fn split_multipart<'a>(body: &'a [u8], boundary: &str) -> Vec<&'a [u8]> {
    multipart_parts(body, boundary).0
}

/// Decode a transfer encoding (base64, quoted-printable; others verbatim).
pub fn decode(body: &[u8], encoding: &str) -> Vec<u8> {
    match encoding.trim().to_ascii_lowercase().as_str() {
        "base64" => {
            // Lenient like mail clients: skip bytes outside the alphabet,
            // ignore padding, drop a dangling sextet. A strict decoder turns
            // one stray byte or missing `=` into an empty body, which filters
            // would then judge instead of the text the reader sees.
            use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
            const LENIENT: GeneralPurpose = GeneralPurpose::new(
                &base64::alphabet::STANDARD,
                GeneralPurposeConfig::new()
                    .with_decode_padding_mode(DecodePaddingMode::RequireNone)
                    .with_decode_allow_trailing_bits(true),
            );
            let mut compact: Vec<u8> = body
                .iter()
                .copied()
                .filter(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
                .collect();
            if compact.len() % 4 == 1 {
                compact.pop();
            }
            LENIENT.decode(&compact).unwrap_or_default()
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
            if let Some(byte) = rest.get(..2).and_then(hex_byte) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoded_words_and_charsets() {
        assert_eq!(
            decode_words("=?UTF-8?B?R3LDvMOfZQ==?= aus Wien"),
            "Grüße aus Wien"
        );
        assert_eq!(
            decode_words("=?iso-8859-1?Q?M=FCnchen_ist?= =?utf-8?q?_sch=C3=B6n?="),
            "München ist schön"
        );
        assert_eq!(decode_words("plain =? not a word"), "plain =? not a word");
        assert_eq!(to_text(&[0x80, b'5'], Some("windows-1252")), "€5");
        assert_eq!(to_text(&[0xA4], Some("ISO-8859-15")), "€");
        assert_eq!(to_text(b"\xff\xfeh\0i\0", Some("UTF-16")), "hi");
        assert_eq!(to_text(b"\xfe\xff\0h\0i", Some("utf-16")), "hi");
        assert_eq!(to_text(b"\0h\0i", Some("utf-16be")), "hi");
        assert_eq!(to_text(b"h\0\x00\xd8", Some("utf-16le")), "h\u{fffd}");
    }

    #[test]
    fn an_unterminated_last_part_is_kept() {
        let message = b"Content-Type: multipart/mixed; boundary=b\r\n\r\n\
--b\r\nContent-Type: text/plain\r\n\r\nfirst\r\n\
--b\r\nContent-Type: text/html\r\n\r\n<p>last</p>\r\n";
        let leaves = parts(message);
        assert_eq!(leaves.len(), 2);
        assert_eq!(leaves[1].media_type, "text/html");
        assert_eq!(leaves[1].text(), "<p>last</p>");
        // A closed multipart still ends at its closing delimiter.
        let closed = b"Content-Type: multipart/mixed; boundary=b\r\n\r\n\
--b\r\n\r\nonly\r\n--b--\r\nepilogue\r\n";
        assert_eq!(parts(closed).len(), 1);
    }

    #[test]
    fn base64_is_decoded_leniently() {
        assert_eq!(decode(b"aGVsbG8=", "base64"), b"hello");
        // Missing padding, a stray byte, line breaks: still the text.
        assert_eq!(decode(b"aGVsbG8", "base64"), b"hello");
        assert_eq!(decode(b"aGV*sbG8=\r\n", "base64"), b"hello");
        assert_eq!(decode(b"aGVs\r\nbG8=", "base64"), b"hello");
        // A dangling sextet (length % 4 == 1) is dropped, not fatal.
        assert_eq!(decode(b"aGVsbG8gd", "base64"), b"hello ");
    }

    #[test]
    fn parameters_including_rfc2231() {
        assert_eq!(
            parameter("attachment; filename=\"a b.pdf\"", "filename").as_deref(),
            Some("a b.pdf")
        );
        assert_eq!(
            parameter(
                "attachment; filename*=UTF-8''Rechnung%20M%C3%A4rz.pdf",
                "filename"
            )
            .as_deref(),
            Some("Rechnung März.pdf")
        );
        assert_eq!(
            parameter(
                "attachment; filename*1*=%2Eexe; filename*0*=UTF-8''x; filename*2=%",
                "filename"
            )
            .as_deref(),
            Some("x.exe%")
        );
        assert_eq!(
            parameter("attachment; name*0=\"a b\"; name*1=.js", "name").as_deref(),
            Some("a b.js")
        );
        assert_eq!(
            parameter(
                "attachment; filename=\"safe.txt\"; filename*=UTF-8''evil.exe",
                "filename"
            )
            .as_deref(),
            Some("evil.exe")
        );
        assert_eq!(
            parameter("attachment; filename*0*=abc; filename*1*=.exe", "filename").as_deref(),
            Some("abc.exe")
        );
        assert_eq!(
            parameter("attachment; filename*=evil%2Eexe", "filename").as_deref(),
            Some("evil.exe")
        );
    }

    #[test]
    fn leaf_parts_are_decoded() {
        let message = b"Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
--b\r\nContent-Type: text/plain; charset=iso-8859-1\r\n\
Content-Transfer-Encoding: quoted-printable\r\n\r\nGr=FC=DFe\r\n\
--b\r\nContent-Type: application/pdf; name=\"x.pdf\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\naGVsbG8=\r\n--b--\r\n";
        let parts = parts(message);
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].text(), "Grüße");
        assert!(!parts[0].attachment);
        assert!(parts[1].attachment);
        assert_eq!(parts[1].filename.as_deref(), Some("x.pdf"));
        assert_eq!(parts[1].body, b"hello");
        let text = text_parts(message);
        assert_eq!(text[0].text(), "Grüße");
        assert!(text[1].attachment && text[1].body.is_empty(), "not decoded");
        assert_eq!(text[1].filename.as_deref(), Some("x.pdf"));
    }

    #[test]
    fn delimiter_floods_stop_at_the_part_budget() {
        let body = b"--x\r\n".repeat(10_000);
        assert_eq!(split_multipart(&body, "x").len(), MAX_PARTS);
    }

    #[test]
    fn parameter_and_multipart_respect_quotes_and_boundary_end() {
        assert_eq!(
            parameter("attachment; filename=\"a;b.txt\"", "filename").as_deref(),
            Some("a;b.txt")
        );
        let body = b"--b\r\n\r\nfirst\r\n--bfoo\r\nnot a split\r\n--b--\r\n";
        let parts = split_multipart(body, "b");
        assert_eq!(parts.len(), 1);
        assert!(parts[0].contains(&b'f') && String::from_utf8_lossy(parts[0]).contains("--bfoo"));
    }
}
