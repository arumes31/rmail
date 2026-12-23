//! Raw MIME structure for IMAP: the part tree with byte ranges (for
//! `BODY[1.2]`, `BODY[1.MIME]`), `BODYSTRUCTURE` and `ENVELOPE` (RFC 3501
//! 7.4.2). Content stays undecoded, as IMAP requires.

const MAX_DEPTH: usize = 16;
const MAX_PARTS: usize = 512;

/// One MIME entity: its own header, its raw body, and its children
/// (multipart) or the encapsulated message (`message/rfc822`).
#[derive(Debug)]
pub struct Node<'a> {
    pub header: &'a [u8],
    pub body: &'a [u8],
    pub media_type: String,
    pub subtype: String,
    pub params: Vec<(String, String)>,
    pub children: Vec<Node<'a>>,
    pub message: Option<Box<Node<'a>>>,
}

/// `(header, body)`: the header without the blank separator line.
pub fn split(raw: &[u8]) -> (&[u8], &[u8]) {
    let lf = raw.windows(2).position(|w| w == b"\n\n");
    let crlf = raw.windows(4).position(|w| w == b"\r\n\r\n");
    match (crlf, lf) {
        (Some(c), Some(l)) if l < c => (&raw[..=l], &raw[l + 2..]),
        (Some(c), _) => (&raw[..c + 2], &raw[c + 4..]),
        (None, Some(l)) => (&raw[..=l], &raw[l + 2..]),
        (None, None) => (raw, &[]),
    }
}

/// Parse a whole message.
pub fn parse(raw: &[u8]) -> Node<'_> {
    let mut budget = MAX_PARTS;
    parse_entity(raw, 0, &mut budget, ("text", "plain"))
}

fn parse_entity<'a>(
    raw: &'a [u8],
    depth: usize,
    budget: &mut usize,
    default: (&str, &str),
) -> Node<'a> {
    *budget = budget.saturating_sub(1);
    let (header, body) = split(raw);
    let fields = crate::mime::header_fields(header);
    let content_type = crate::mime::header(&fields, "content-type").unwrap_or("");
    let (media_type, subtype, params) = parse_content_type(content_type, default);
    let mut node = Node {
        header,
        body,
        media_type,
        subtype,
        params,
        children: Vec::new(),
        message: None,
    };
    if depth >= MAX_DEPTH || *budget == 0 {
        if node.media_type == "multipart" {
            node.media_type = "text".into();
            node.subtype = "plain".into();
        } else if node.media_type == "message" && node.subtype == "rfc822" {
            node.media_type = "application".into();
            node.subtype = "octet-stream".into();
        }
        return node;
    }
    if node.media_type == "multipart" {
        let boundary = node
            .params
            .iter()
            .find(|(k, _)| k == "boundary")
            .map(|(_, v)| v.clone());
        if let Some(boundary) = boundary.filter(|b| !b.is_empty() && b.len() <= 200) {
            let child_default = if node.subtype == "digest" {
                ("message", "rfc822")
            } else {
                ("text", "plain")
            };
            for part in multipart_bodies(body, &boundary) {
                if *budget == 0 {
                    break;
                }
                node.children
                    .push(parse_entity(part, depth + 1, budget, child_default));
            }
        }
        if node.children.is_empty() {
            // A multipart without parts is shown as plain text.
            node.media_type = "text".into();
            node.subtype = "plain".into();
        }
    } else if node.media_type == "message" && node.subtype == "rfc822" {
        node.message = Some(Box::new(parse_entity(
            body,
            depth + 1,
            budget,
            ("text", "plain"),
        )));
    }
    node
}

/// Raw bodies between `--boundary` lines (preamble and epilogue dropped).
pub(crate) fn multipart_bodies<'a>(body: &'a [u8], boundary: &str) -> Vec<&'a [u8]> {
    let mut parts = Vec::new();
    let mut start: Option<usize> = None;
    for (offset, next, is_close) in delimiter_lines(body, boundary) {
        if let Some(begin) = start {
            // The line break before the delimiter belongs to it.
            let mut end = offset;
            if end > begin && body[end - 1] == b'\n' {
                end -= 1;
                if end > begin && body[end - 1] == b'\r' {
                    end -= 1;
                }
            }
            parts.push(&body[begin..end.max(begin)]);
            // parse_entity never uses more than MAX_PARTS: stop enumerating.
            if parts.len() >= MAX_PARTS {
                return parts;
            }
        }
        if is_close {
            return parts;
        }
        start = Some(next);
    }
    // Missing close delimiter: keep the last part.
    if let Some(begin) = start
        && begin <= body.len()
    {
        parts.push(&body[begin..]);
    }
    parts
}

/// `(line start, next line start, is close)` of each `--boundary` line.
/// A byte search finds the candidates, so ordinary lines cost no per-line
/// work and nested levels stay linear in the body size.
fn delimiter_lines<'b>(
    body: &'b [u8],
    boundary: &str,
) -> impl Iterator<Item = (usize, usize, bool)> + 'b {
    let needle = format!("\n--{boundary}").into_bytes();
    let finder = memchr::memmem::Finder::new(&needle).into_owned();
    let delimiter_len = needle.len() - 1;
    let mut at = 0;
    let mut first = true;
    std::iter::from_fn(move || {
        loop {
            let line = if std::mem::take(&mut first) && body.starts_with(&needle[1..]) {
                0
            } else {
                at + finder.find(body.get(at..)?)? + 1
            };
            let after = line + delimiter_len;
            let next = memchr::memchr(b'\n', &body[after..]).map_or(body.len(), |p| after + p + 1);
            // The next delimiter's leading `\n` ends this line.
            at = next - 1;
            let tail = &body[after..next];
            let tail = tail.strip_suffix(b"\n").unwrap_or(tail);
            let tail = tail.strip_suffix(b"\r").unwrap_or(tail);
            let tail = trim_end_spaces(tail);
            if tail.is_empty() || tail == b"--" {
                return Some((line, next, tail == b"--"));
            }
        }
    })
}

fn trim_end_spaces(text: &[u8]) -> &[u8] {
    let mut end = text.len();
    while end > 0 && (text[end - 1] == b' ' || text[end - 1] == b'\t') {
        end -= 1;
    }
    &text[..end]
}

fn parse_content_type(
    value: &str,
    default: (&str, &str),
) -> (String, String, Vec<(String, String)>) {
    let mut pieces = split_params(value);
    let main = pieces.remove(0);
    let (media_type, subtype) = match main.split_once('/') {
        Some((t, s)) if !t.trim().is_empty() && !s.trim().is_empty() => {
            (t.trim().to_ascii_lowercase(), s.trim().to_ascii_lowercase())
        }
        _ => (default.0.to_owned(), default.1.to_owned()),
    };
    let mut params = Vec::new();
    for piece in pieces {
        if let Some((key, value)) = piece.split_once('=') {
            let value = value.trim();
            let value = value
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .map(|v| v.replace("\\\"", "\"").replace("\\\\", "\\"))
                .unwrap_or_else(|| value.to_owned());
            params.push((key.trim().to_ascii_lowercase(), value));
        }
    }
    if media_type == "text" && !params.iter().any(|(k, _)| k == "charset") {
        params.push(("charset".into(), "us-ascii".into()));
    }
    (media_type, subtype, params)
}

/// Split a header value at `;` outside quotes; the first item is the value.
fn split_params(value: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut quoted = false;
    let mut escaped = false;
    for c in value.chars() {
        if escaped {
            escaped = false;
        } else if c == '\\' && quoted {
            escaped = true;
        } else if c == '"' {
            quoted = !quoted;
        } else if c == ';' && !quoted {
            out.push(String::new());
            continue;
        }
        if let Some(last) = out.last_mut() {
            last.push(c);
        }
    }
    out
}

/// The node at an IMAP part path (`[2, 1]` = `BODY[2.1]`). Part 1 of a
/// non-multipart entity is the entity itself; inside `message/rfc822` the
/// path continues in the encapsulated message.
pub fn find<'n, 'a>(root: &'n Node<'a>, path: &[u32]) -> Option<&'n Node<'a>> {
    let mut node = root;
    for &number in path {
        let index = usize::try_from(number).ok()?.checked_sub(1)?;
        // Descend into an encapsulated message first.
        let container = match &node.message {
            Some(message) if node.children.is_empty() => message.as_ref(),
            _ => node,
        };
        node = if container.children.is_empty() {
            if index != 0 {
                return None;
            }
            container
        } else {
            container.children.get(index)?
        };
    }
    Some(node)
}

/// IMAP string: NIL, a quoted string, or a literal for 8-bit/CR/LF data.
pub fn nstring(value: Option<&[u8]>) -> String {
    let Some(value) = value else {
        return "NIL".into();
    };
    let plain = value.len() <= 1024 && value.iter().all(|b| (0x20..0x7f).contains(b));
    if plain {
        let text = String::from_utf8_lossy(value);
        format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        let text = String::from_utf8_lossy(value);
        format!("{{{}}}\r\n{text}", text.len())
    }
}

fn nstr(value: Option<&str>) -> String {
    nstring(value.map(str::as_bytes))
}

fn field<'f>(fields: &'f [(String, String)], name: &str) -> Option<&'f str> {
    crate::mime::header(fields, name)
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

/// RFC 3501 `ENVELOPE` of a message header.
pub fn envelope(header: &[u8]) -> String {
    let fields = crate::mime::header_fields(header);
    let from = field(&fields, "from");
    let addresses =
        |name: &str, fallback: Option<&str>| address_list(field(&fields, name).or(fallback));
    format!(
        "({} {} {} {} {} {} {} {} {} {})",
        nstr(field(&fields, "date")),
        nstr(field(&fields, "subject")),
        address_list(from),
        addresses("sender", from),
        addresses("reply-to", from),
        addresses("to", None),
        addresses("cc", None),
        addresses("bcc", None),
        nstr(field(&fields, "in-reply-to")),
        nstr(field(&fields, "message-id")),
    )
}

/// `((name adl mailbox host) ...)` or NIL. Groups are flattened.
fn address_list(value: Option<&str>) -> String {
    let Some(value) = value else {
        return "NIL".into();
    };
    let mut items = Vec::new();
    for item in split_addresses(value) {
        let item = item.trim();
        // "Group: a@b, c@d;" -> the members.
        let item = match item.split_once(':') {
            Some((_, rest)) if !item.contains('<') || item.find(':') < item.find('<') => {
                rest.trim_end_matches(';').trim()
            }
            _ => item,
        };
        if item.is_empty() {
            continue;
        }
        let (name, address) = match (item.rfind('<'), item.rfind('>')) {
            (Some(open), Some(close)) if open < close => {
                let name = item[..open].trim().trim_matches('"').trim();
                (Some(name).filter(|n| !n.is_empty()), &item[open + 1..close])
            }
            _ => (None, item),
        };
        let address = address.trim();
        let (mailbox, host) = address.rsplit_once('@').unwrap_or((address, ""));
        items.push(format!(
            "({} NIL {} {})",
            nstr(name),
            nstr(Some(mailbox).filter(|m| !m.is_empty())),
            nstr(Some(host).filter(|h| !h.is_empty())),
        ));
        if items.len() >= 256 {
            break;
        }
    }
    if items.is_empty() {
        "NIL".into()
    } else {
        format!("({})", items.concat())
    }
}

/// Split at commas (and group-ending semicolons) outside quotes, angle
/// brackets and comments; comments are dropped.
pub(crate) fn split_addresses(value: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let (mut quoted, mut escaped, mut angle, mut comment) = (false, false, false, 0u32);
    for c in value.chars() {
        if escaped {
            escaped = false;
        } else {
            match c {
                '\\' if quoted || comment > 0 => escaped = true,
                '"' if comment == 0 => quoted = !quoted,
                '<' if !quoted && comment == 0 => angle = true,
                '>' if !quoted && comment == 0 => angle = false,
                '(' if !quoted => comment += 1,
                ')' if !quoted && comment > 0 => comment -= 1,
                ',' | ';' if !quoted && !angle && comment == 0 => {
                    out.push(String::new());
                    continue;
                }
                _ => {}
            }
        }
        if comment == 0
            && (c != ')' || quoted)
            && let Some(last) = out.last_mut()
        {
            last.push(c);
        }
    }
    out
}

fn params_list(params: &[(String, String)]) -> String {
    if params.is_empty() {
        return "NIL".into();
    }
    let items: Vec<String> = params
        .iter()
        .take(64)
        .map(|(k, v)| format!("{} {}", nstr(Some(&k.to_ascii_uppercase())), nstr(Some(v))))
        .collect();
    format!("({})", items.join(" "))
}

fn disposition(fields: &[(String, String)]) -> String {
    let Some(value) = field(fields, "content-disposition") else {
        return "NIL".into();
    };
    let mut pieces = split_params(value);
    let kind = pieces.remove(0).trim().to_ascii_uppercase();
    let params: Vec<(String, String)> = pieces
        .iter()
        .filter_map(|p| {
            let (k, v) = p.split_once('=')?;
            let v = v.trim();
            let v = v
                .strip_prefix('"')
                .and_then(|x| x.strip_suffix('"'))
                .unwrap_or(v);
            Some((k.trim().to_ascii_lowercase(), v.to_owned()))
        })
        .collect();
    format!("({} {})", nstr(Some(&kind)), params_list(&params))
}

fn line_count(body: &[u8]) -> usize {
    body.iter().filter(|b| **b == b'\n').count()
}

/// `BODYSTRUCTURE` (with extension data) or `BODY` (without).
pub fn bodystructure(node: &Node<'_>, extensible: bool) -> String {
    let fields = crate::mime::header_fields(node.header);
    if !node.children.is_empty() {
        let children: String = node
            .children
            .iter()
            .map(|child| bodystructure(child, extensible))
            .collect();
        let mut out = format!(
            "({children} {}",
            nstr(Some(&node.subtype.to_ascii_uppercase()))
        );
        if extensible {
            let params: Vec<(String, String)> = node
                .params
                .iter()
                .filter(|(k, _)| k != "charset")
                .cloned()
                .collect();
            out.push_str(&format!(
                " {} {} NIL NIL",
                params_list(&params),
                disposition(&fields)
            ));
        }
        out.push(')');
        return out;
    }
    let encoding = field(&fields, "content-transfer-encoding")
        .map(|e| e.to_ascii_uppercase())
        .unwrap_or_else(|| "7BIT".into());
    let mut out = format!(
        "({} {} {} {} {} {} {}",
        nstr(Some(&node.media_type.to_ascii_uppercase())),
        nstr(Some(&node.subtype.to_ascii_uppercase())),
        params_list(&node.params),
        nstr(field(&fields, "content-id")),
        nstr(field(&fields, "content-description")),
        nstr(Some(&encoding)),
        node.body.len(),
    );
    if let Some(message) = &node.message {
        out.push_str(&format!(
            " {} {} {}",
            envelope(message.header),
            bodystructure(message, extensible),
            line_count(node.body)
        ));
    } else if node.media_type == "text" {
        out.push_str(&format!(" {}", line_count(node.body)));
    }
    if extensible {
        out.push_str(&format!(
            " {} {} {} NIL",
            nstr(field(&fields, "content-md5")),
            disposition(&fields),
            nstr(field(&fields, "content-language")),
        ));
    }
    out.push(')');
    out
}

/// A message as non-BINARY FETCH sends it. Only a BINARY literal8
/// may carry NUL (RFC 9051 4.3, RFC 3516), so each leaf body with NUL is
/// sent base64-encoded (its Content-Transfer-Encoding replaced) and line
/// ends become CRLF; BINARY decodes that back to the stored bytes. `None`
/// when `raw` has no NUL: it is sent as stored.
pub fn textual(raw: &[u8]) -> Option<Vec<u8>> {
    raw.contains(&0).then(|| transcode(raw).0)
}

/// Whether a NUL in `raw` sits where no encoding can carry it: a header, a
/// multipart preamble, or a base64 / quoted-printable body. APPEND refuses
/// those (`[UNKNOWN-CTE]`); a binary body is fine.
pub fn unencodable_nul(raw: &[u8]) -> bool {
    if !raw.contains(&0) {
        return false;
    }
    // A single-part message's own header changes in the textual form; the
    // header-only FETCH path can only tell that from `binary_message`.
    let root = parse(raw);
    let single = root.children.is_empty() && root.message.is_none();
    (single && root.body.contains(&0) && !binary_message(root.header)) || transcode(raw).1
}

/// Whether a message header declares a single-part binary body, the only
/// top-level body that may hold NUL: its header is sent rewritten (see
/// [`textual`]), so a header-only FETCH has to load the body.
pub fn binary_message(header: &[u8]) -> bool {
    let root = parse(header);
    root.media_type != "multipart"
        && !(root.media_type == "message" && root.subtype == "rfc822")
        && encoding(root.header) == "binary"
}

fn encoding(header: &[u8]) -> String {
    let fields = crate::mime::header_fields(header);
    crate::mime::header(&fields, "content-transfer-encoding")
        .unwrap_or("7bit")
        .trim()
        .to_ascii_lowercase()
}

/// `(textual form, a NUL had to be replaced)`. A stored message APPEND did
/// not check (an LMTP delivery) still never sends NUL: it becomes `?`.
fn transcode(raw: &[u8]) -> (Vec<u8>, bool) {
    fn leaves<'n, 'a>(node: &'n Node<'a>, out: &mut Vec<&'n Node<'a>>) {
        if let Some(message) = &node.message {
            leaves(message, out);
        } else if node.children.is_empty() {
            if node.body.contains(&0) {
                out.push(node);
            }
        } else {
            node.children.iter().for_each(|child| leaves(child, out));
        }
    }
    let root = parse(raw);
    let mut nodes = Vec::new();
    leaves(&root, &mut nodes);
    let base = raw.as_ptr() as usize;
    let mut out = Vec::with_capacity(raw.len() / 3 * 4 + 64);
    let mut at = 0;
    for node in nodes {
        if !matches!(
            encoding(node.header).as_str(),
            "7bit" | "8bit" | "binary" | ""
        ) {
            continue;
        }
        // Both are slices of `raw` (a body with NUL is never the empty default).
        let start = node.header.as_ptr() as usize - base;
        let end = node.body.as_ptr() as usize - base + node.body.len();
        out.extend_from_slice(&raw[at..start]);
        let mut skipping = false;
        for line in node.header.split_inclusive(|byte| *byte == b'\n') {
            let folded = line
                .first()
                .is_some_and(|byte| matches!(byte, b' ' | b'\t'));
            if !folded {
                skipping = line.len() >= 26
                    && line[..26].eq_ignore_ascii_case(b"content-transfer-encoding:");
            }
            if !skipping {
                out.extend_from_slice(line);
            }
        }
        out.extend_from_slice(b"Content-Transfer-Encoding: base64\r\n\r\n");
        let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, node.body);
        for (index, chunk) in encoded.as_bytes().chunks(76).enumerate() {
            if index > 0 {
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(chunk);
        }
        at = end;
    }
    out.extend_from_slice(&raw[at..]);
    let mut out = canonicalize(&out);
    let lossy = out.contains(&0);
    for byte in out.iter_mut().filter(|byte| **byte == 0) {
        *byte = b'?';
    }
    (out, lossy)
}

/// Every line end (bare CR, bare LF or CRLF) as CRLF, with a final CRLF.
fn canonicalize(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 16);
    let mut index = 0usize;
    while index < raw.len() {
        match raw[index] {
            b'\r' => {
                out.extend_from_slice(b"\r\n");
                index += if raw.get(index + 1) == Some(&b'\n') {
                    2
                } else {
                    1
                };
            }
            b'\n' => {
                out.extend_from_slice(b"\r\n");
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    if !out.is_empty() && !out.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalization_normalizes_bare_cr_and_lf() {
        assert_eq!(canonicalize(b"a\nb\r\nc"), b"a\r\nb\r\nc\r\n");
        assert_eq!(canonicalize(b""), b"");
        assert_eq!(canonicalize(b"a\rb\r"), b"a\r\nb\r\n");
    }

    #[test]
    fn textual_form_base64_encodes_binary_bodies_only() {
        let raw = b"Subject: b\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nplain\r\n--x\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: binary\r\n\r\n\x00\n\r\x01\r\n--x--\r\n";
        assert_eq!(textual(b"Subject: a\r\n\r\nno nul\n"), None);
        let text = textual(raw).unwrap();
        assert!(!text.contains(&0));
        let text = String::from_utf8(text).unwrap();
        assert!(
            text.contains("Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\nAAoNAQ==\r\n--x--\r\n"),
            "{text}"
        );
        assert!(!text.contains("binary"), "{text}");
        assert!(text.contains("\r\n\r\nplain\r\n--x\r\n"), "{text}");
        assert!(!unencodable_nul(raw));
        // A NUL in a header or a base64 body cannot be carried.
        assert!(unencodable_nul(b"Subject: \x00\r\n\r\nbody\r\n"));
        assert!(unencodable_nul(
            b"Content-Transfer-Encoding: base64\r\n\r\nAA\x00\r\n"
        ));
        assert_eq!(
            textual(b"Subject: \x00\r\n\r\n").unwrap(),
            b"Subject: ?\r\n\r\n"
        );
    }

    const MIXED: &[u8] = b"From: \"Ann B\" <ann@example.com>\r\nTo: bob@example.org, \"C, D\" <cd@example.net>\r\nSubject: Hi\r\nMessage-ID: <m1@example.com>\r\nContent-Type: multipart/mixed; boundary=\"b1\"\r\n\r\npreamble\r\n--b1\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHello\r\nthere\r\n--b1\r\nContent-Type: application/pdf; name=a.pdf\r\nContent-Disposition: attachment; filename=\"a.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nUERG\r\n--b1\r\nContent-Type: message/rfc822\r\n\r\nSubject: inner\r\nContent-Type: text/plain\r\n\r\ninner body\r\n--b1--\r\nepilogue\r\n";

    #[test]
    fn address_splitting_ignores_commas_in_comments_quotes_and_escapes() {
        assert_eq!(
            crate::activesync::addresses("a@b.example (Doe, Jane), \"x\\\", y\" <C@D.example>;"),
            vec!["a@b.example", "c@d.example"]
        );
        // Group members count; a trailing root dot is the same domain.
        assert_eq!(
            crate::activesync::addresses(
                "team: Alice@Example.test., bob@x.example;, \"a:b\" <c@d.example>, \"Support: EU\": e@f.example;"
            ),
            vec![
                "alice@example.test",
                "bob@x.example",
                "c@d.example",
                "e@f.example"
            ]
        );
    }

    #[test]
    fn nstring_literal_length_matches_utf8_lossy_and_split_addresses_keeps_quoted_paren() {
        let out = nstring(Some(&[0xff, b'a']));
        let (len_part, body) = out.split_once("\r\n").unwrap();
        let declared: usize = len_part
            .strip_prefix('{')
            .unwrap()
            .strip_suffix('}')
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(declared, body.len());
        assert_eq!(
            split_addresses("\"Jane (Ops)\" <jane@example.test>, bob@example.test"),
            vec!["\"Jane (Ops)\" <jane@example.test>", " bob@example.test"]
        );
    }

    #[test]
    fn delimiter_floods_stop_at_the_part_budget() {
        let body = b"--x\r\n".repeat(10_000);
        assert_eq!(multipart_bodies(&body, "x").len(), MAX_PARTS);
    }

    #[test]
    fn only_delimiter_lines_are_candidates() {
        // Ordinary and look-alike lines are skipped by the byte search; only
        // real delimiter lines come out, CRLF or LF, close marked.
        let body = b"--b\r\na\n--bx\n --b\n--b \t\r\n\n\n--b--\r\n";
        let lines: Vec<_> = delimiter_lines(body, "b").collect();
        assert_eq!(lines, [(0, 5, false), (17, 24, false), (26, 33, true)]);
        // 16 nested levels over many bare lines: every level is found.
        let mut message = b"Content-Type: multipart/mixed; boundary=b0\r\n\r\n".to_vec();
        for level in 0..15 {
            message.extend_from_slice(
                format!(
                    "--b{level}\r\nContent-Type: multipart/mixed; boundary=b{}\r\n\r\n",
                    level + 1
                )
                .as_bytes(),
            );
        }
        message.extend_from_slice(b"--b15\r\nContent-Type: text/plain\r\n\r\nx\r\n");
        message.extend(std::iter::repeat_n(b'\n', 1 << 20));
        let mut node = &parse(&message);
        let mut depth = 0;
        while let Some(child) = node.children.first() {
            depth += 1;
            node = child;
        }
        assert_eq!(depth, 16);
    }

    #[test]
    fn tree_sections_and_structure() {
        let root = parse(MIXED);
        assert_eq!(root.children.len(), 3);
        assert_eq!(find(&root, &[1]).unwrap().body, b"Hello\r\nthere");
        assert_eq!(find(&root, &[2]).unwrap().body, b"UERG");
        let embedded = find(&root, &[3]).unwrap();
        assert!(embedded.message.is_some());
        assert_eq!(find(&root, &[3, 1]).unwrap().body, b"inner body");
        assert!(find(&root, &[4]).is_none());

        let structure = bodystructure(&root, true);
        assert!(
            structure
                .starts_with("((\"TEXT\" \"PLAIN\" (\"CHARSET\" \"utf-8\") NIL NIL \"7BIT\" 12 1"),
            "{structure}"
        );
        assert!(structure.contains("(\"APPLICATION\" \"PDF\" (\"NAME\" \"a.pdf\") NIL NIL \"BASE64\" 4 NIL (\"ATTACHMENT\" (\"FILENAME\" \"a.pdf\")) NIL NIL)"), "{structure}");
        assert!(structure.contains("\"MESSAGE\" \"RFC822\""), "{structure}");
        assert!(
            structure.contains(" \"MIXED\" (\"BOUNDARY\" \"b1\") NIL NIL NIL)"),
            "{structure}"
        );
        assert!(!bodystructure(&root, false).contains("BOUNDARY"));

        let env = envelope(root.header);
        assert!(
            env.starts_with("(NIL \"Hi\" ((\"Ann B\" NIL \"ann\" \"example.com\"))"),
            "{env}"
        );
        assert!(
            env.contains(
                "((NIL NIL \"bob\" \"example.org\")(\"C, D\" NIL \"cd\" \"example.net\"))"
            ),
            "{env}"
        );
        assert!(env.ends_with("NIL \"<m1@example.com>\")"), "{env}");
    }

    #[test]
    fn simple_messages_and_strings() {
        let root = parse(b"Subject: x\r\n\r\nbody\r\n");
        assert_eq!(root.media_type, "text");
        assert!(root.children.is_empty());
        assert_eq!(find(&root, &[1]).unwrap().body, b"body\r\n");
        assert!(find(&root, &[2]).is_none());
        assert_eq!(
            bodystructure(&root, false),
            "(\"TEXT\" \"PLAIN\" (\"CHARSET\" \"us-ascii\") NIL NIL \"7BIT\" 6 1)"
        );
        assert_eq!(nstring(Some(b"a\"b")), "\"a\\\"b\"");
        assert_eq!(nstring(Some(b"\x07")), "{1}\r\n\x07");
        assert_eq!(nstring(Some("Jürgen".as_bytes())), "{7}\r\nJürgen");
        assert_eq!(nstring(None), "NIL");
        // A multipart without its boundary falls back to text.
        let broken = parse(b"Content-Type: multipart/mixed\r\n\r\nx");
        assert_eq!(
            (broken.media_type.as_str(), broken.children.len()),
            ("text", 0)
        );
    }
}
