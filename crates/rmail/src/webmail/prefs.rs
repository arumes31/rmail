//! Preferences, folder styles, trusted senders, HTML sanitising and PGP.

use super::*;

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
pub(super) struct Prefs {
    #[serde(default)]
    pub(super) display_name: String,
    #[serde(default)]
    pub(super) signature: String,
    /// ASCII-armored OpenPGP public key, sent as an Autocrypt header.
    #[serde(default)]
    pub(super) pgp_public_key: String,
    /// Saved text snippets to insert while writing.
    #[serde(default)]
    pub(super) canned: Vec<Canned>,
    /// Senders (`user@example.com`) or domains (`@example.com`) whose
    /// messages show remote images. Changed only through `/mail/trusted`.
    #[serde(default)]
    pub(super) trusted_senders: Vec<String>,
    /// Label (keyword) name -> colour from [`STYLE_COLORS`]. Changed only
    /// through `/mail/styles`, like the folder styles.
    #[serde(default)]
    pub(super) label_colors: BTreeMap<String, String>,
    /// Folder name -> colour and icon shown in the folder list.
    #[serde(default)]
    pub(super) folder_styles: BTreeMap<String, FolderStyle>,
    /// Folder name -> archive and retention policy, applied by
    /// [`crate::folder_policy::run`]. Changed only through `/mail/folders/policy`.
    #[serde(default)]
    pub(super) folder_policies: BTreeMap<String, crate::folder_policy::FolderPolicy>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
pub(super) struct FolderStyle {
    #[serde(default)]
    pub(super) color: String,
    #[serde(default)]
    pub(super) icon: String,
    /// Also listed under Favorites at the top of the folder list.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) favorite: bool,
    /// Position among the sibling folders (1 first); 0 keeps the default order.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub(super) order: u32,
    /// The count the folder list shows: "" (unread) or "total".
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(super) count: String,
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}

/// The colours labels and folders can have (the webmail shows the same list).
pub(super) const STYLE_COLORS: [&str; 8] = [
    "#d13438", "#ca5010", "#c19c00", "#498205", "#038387", "#0078d4", "#8764b8", "#69797e",
];
/// Icons a folder can have, from the shared icon font.
pub(super) const FOLDER_STYLE_ICONS: [&str; 12] = [
    "Folder",
    "FavoriteStar",
    "Work",
    "Home",
    "People",
    "Airplane",
    "Calendar",
    "Tag",
    "Lock",
    "Bookmarks",
    "Mail",
    "Archive",
];
pub(super) const MAX_LABEL_COLORS: usize = 100;
pub(super) const MAX_FOLDER_STYLES: usize = 200;
/// Highest sibling position a folder style can hold.
pub(super) const MAX_FOLDER_ORDER: u32 = 10_000;

#[derive(Deserialize)]
pub(super) struct StylesRequest {
    pub(super) label_colors: Option<BTreeMap<String, String>>,
    pub(super) folder_styles: Option<BTreeMap<String, FolderStyle>>,
}

/// Labels are keywords without a leading `$`, each with a palette colour;
/// folder styles use the palette (or none) and a known icon (or none).
pub(super) fn valid_styles(request: &StylesRequest) -> bool {
    let color = |c: &str| STYLE_COLORS.contains(&c);
    request.label_colors.as_ref().is_none_or(|labels| {
        labels.len() <= MAX_LABEL_COLORS
            && labels.iter().all(|(name, c)| {
                crate::maildir_mailbox::valid_keyword(name) && !name.starts_with('$') && color(c)
            })
    }) && request.folder_styles.as_ref().is_none_or(|folders| {
        folders.len() <= MAX_FOLDER_STYLES
            && folders.iter().all(|(name, style)| {
                !name.is_empty()
                    && name.len() <= 128
                    && !name.chars().any(char::is_control)
                    && (style.color.is_empty() || color(&style.color))
                    && (style.icon.is_empty() || FOLDER_STYLE_ICONS.contains(&style.icon.as_str()))
                    && style.order <= MAX_FOLDER_ORDER
                    && matches!(style.count.as_str(), "" | "unread" | "total")
            })
    })
}

pub(super) const MAX_TRUSTED_SENDERS: usize = 1000;

/// `sender` (address or `@domain`) normalized, or `None` when it is not one.
pub(super) fn trusted_entry(sender: &str) -> Option<String> {
    let entry = sender.trim().to_ascii_lowercase();
    let (local, domain) = entry.rsplit_once('@')?;
    let ok = entry.len() <= 254
        && !domain.is_empty()
        && domain.contains('.')
        && !local.contains('@')
        && !entry
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '<' | '>' | '"' | ','));
    ok.then_some(entry)
}

pub(super) fn is_trusted(list: &[String], sender: &str) -> bool {
    let sender = sender.to_ascii_lowercase();
    let domain = sender.rsplit_once('@').map(|(_, d)| format!("@{d}"));
    list.iter()
        .any(|t| *t == sender || Some(t) == domain.as_ref())
}

/// The bare address of a From header (`Name <a@b>` or `a@b`), lowercased.
pub(super) fn sender_address(from: &str) -> String {
    // Drop comments and quoted strings first: `evil@x.example
    // (<trusted@bank.example>)` must not read as the trusted address.
    let mut plain = String::with_capacity(from.len());
    let (mut depth, mut quoted, mut escaped) = (0usize, false, false);
    for c in from.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' if quoted || depth > 0 => escaped = true,
            '"' if depth == 0 => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted && depth > 0 => depth -= 1,
            _ if quoted || depth > 0 => {}
            _ => plain.push(c),
        }
    }
    let inner = match (plain.find('<'), plain.find('>')) {
        (Some(open), Some(close)) if open < close => &plain[open + 1..close],
        _ => plain.as_str(),
    };
    inner.trim().to_ascii_lowercase()
}

/// `<meta>` (a refresh would navigate the frame to a remote page, a tracker
/// past the image block), `<link>` (prefetch hints reach remote hosts too)
/// and `<base>` removed from mail HTML unconditionally so comment-bang
/// (`--!>`) or RCDATA differentials cannot smuggle them past the filter.
pub(super) fn strip_navigation_tags(html: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let mut out = String::with_capacity(html.len());
    let mut rest = 0;
    let mut at = 0;
    while let Some(found) = lower[at..].find('<').map(|i| at + i) {
        let tag = &lower[found + 1..];
        let name = ["base", "meta", "link"].into_iter().find(|name| {
            tag.starts_with(name)
                && tag[name.len()..]
                    .starts_with(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
        });
        // Any other `<` (a stray one too) hides nothing: the next may be a tag.
        at = found + 1;
        if let Some(name) = name {
            // To the first `>` outside quotes; a tag cut off runs to the end.
            let end = scan_attributes(html, &lower, found + 1 + name.len(), |_, _| {})
                .unwrap_or(html.len());
            out.push_str(&html[rest..found]);
            rest = end;
            at = end;
        }
    }
    out.push_str(&html[rest..]);
    out
}

fn skip_to_end_tag(lower: &str, name: &str, mut search: usize) -> usize {
    let end_tag = format!("</{name}");
    while let Some(rel) = lower[search..].find(&end_tag) {
        let close = search + rel;
        let tail = &lower[close + end_tag.len()..];
        if tail.starts_with(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/') {
            return tail
                .find('>')
                .map_or(lower.len(), |gt| close + end_tag.len() + gt + 1);
        }
        search = close + end_tag.len();
    }
    lower.len()
}

/// The attributes of a tag from `i` (just after its name) to its closing
/// `>`, honouring quotes: each `(name, value)` (name lower case) goes to
/// `each`. Returns the index after the `>`, or `None` when the tag is cut off.
pub(super) fn scan_attributes<'a>(
    html: &'a str,
    lower: &'a str,
    mut i: usize,
    mut each: impl FnMut(&'a str, &'a str),
) -> Option<usize> {
    let bytes = html.as_bytes();
    while i < html.len() {
        match bytes[i] {
            b'>' => return Some(i + 1),
            b if b.is_ascii_whitespace() || b == b'/' => i += 1,
            _ => {
                let start = i;
                while i < html.len() && !b" \t\r\n\x0c=>/".contains(&bytes[i]) {
                    i += 1;
                }
                let attribute = &lower[start..i];
                while i < html.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                let mut value = "";
                if i < html.len() && bytes[i] == b'=' {
                    i += 1;
                    while i < html.len() && bytes[i].is_ascii_whitespace() {
                        i += 1;
                    }
                    if i < html.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                        let quote = bytes[i] as char;
                        let end = html[i + 1..].find(quote).map_or(html.len(), |e| i + 1 + e);
                        value = &html[i + 1..end];
                        i = (end + 1).min(html.len());
                    } else {
                        let start = i;
                        while i < html.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>'
                        {
                            i += 1;
                        }
                        value = &html[start..i];
                    }
                }
                each(attribute, value);
            }
        }
    }
    None
}

/// Tags the compose editor may send; everything else is dropped (its text
/// kept). The web client's `sanitizeHtml` uses the same list.
pub(super) const HTML_TAGS: &[&str] = &[
    "a",
    "b",
    "strong",
    "i",
    "em",
    "u",
    "s",
    "strike",
    "br",
    "p",
    "div",
    "span",
    "blockquote",
    "ul",
    "ol",
    "li",
    "pre",
    "code",
    "hr",
    "h1",
    "h2",
    "h3",
    "h4",
    "img",
    "table",
    "thead",
    "tbody",
    "tr",
    "td",
    "th",
    "sub",
    "sup",
];
pub(super) const HTML_VOID: &[&str] = &["br", "hr", "img"];
/// Dropped together with their content.
pub(super) const HTML_DROP: &[&str] = &[
    "script",
    "style",
    "head",
    "title",
    "iframe",
    "object",
    "embed",
    "noscript",
    "template",
    "textarea",
    "select",
    "svg",
    "math",
    "xmp",
    "noembed",
    "noframes",
    "plaintext",
];
/// Inline images: Content-ID parts, or images inside the HTML itself.
pub(super) const IMAGE_SOURCES: &[&str] = &[
    "cid:",
    "data:image/png;base64,",
    "data:image/jpeg;base64,",
    "data:image/gif;base64,",
    "data:image/webp;base64,",
];

/// The kept attribute, re-quoted, or `None`. URLs must start with an allowed
/// scheme as written (entities are not decoded first, so `&#106;avascript:`
/// fails the prefix test); numbers must be digits.
pub(super) fn html_attribute(tag: &str, name: &str, value: &str) -> Option<String> {
    let value = value.trim();
    let starts = |prefixes: &[&str]| {
        prefixes.iter().any(|p| {
            value
                .get(..p.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(p))
        })
    };
    let ok = match (tag, name) {
        ("a", "href") => starts(&["http://", "https://", "mailto:"]),
        ("img", "src") => starts(IMAGE_SOURCES),
        ("img", "alt") => true,
        ("img", "width" | "height") | ("td" | "th", "colspan" | "rowspan") => {
            !value.is_empty() && value.len() <= 4 && value.bytes().all(|b| b.is_ascii_digit())
        }
        _ => false,
    };
    ok.then(|| {
        format!(
            " {name}=\"{}\"",
            value
                .replace('"', "&quot;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
        )
    })
}

/// Allowlist HTML sanitiser for composed mail and drafts: only [`HTML_TAGS`]
/// with the attributes [`html_attribute`] keeps; no scripts, styles, event
/// handlers or `javascript:` links; links get `rel="noopener noreferrer"`.
/// The output is rebuilt from the table, so a malformed tag cannot slip
/// through: unknown markup becomes text or is dropped, and every open tag is
/// closed at the end.
pub(super) fn sanitize_html(html: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let bytes = html.as_bytes();
    let mut out = String::with_capacity(html.len());
    let mut open: Vec<&'static str> = Vec::new();
    let mut at = 0;
    while at < html.len() {
        let Some(lt) = html[at..].find('<').map(|i| at + i) else {
            out.push_str(&html[at..].replace('>', "&gt;"));
            break;
        };
        out.push_str(&html[at..lt].replace('>', "&gt;"));
        let rest = &lower[lt..];
        if rest.starts_with("<!--") {
            at = rest.find("-->").map_or(html.len(), |i| lt + i + 3);
            continue;
        }
        if rest.starts_with("<!") || rest.starts_with("<?") {
            at = rest.find('>').map_or(html.len(), |i| lt + i + 1);
            continue;
        }
        let closing = rest.starts_with("</");
        let name_start = lt + if closing { 2 } else { 1 };
        let name_len = lower[name_start..]
            .bytes()
            .take_while(u8::is_ascii_alphanumeric)
            .count();
        if name_len == 0 || !bytes[name_start].is_ascii_alphabetic() {
            out.push_str("&lt;");
            at = lt + 1;
            continue;
        }
        let name = &lower[name_start..name_start + name_len];
        let tag = HTML_TAGS.iter().copied().find(|t| *t == name);
        // Attributes up to the closing `>`, honouring quotes.
        let mut attributes = String::new();
        let ended = scan_attributes(html, &lower, name_start + name_len, |attribute, value| {
            if let Some(tag) = tag
                && let Some(kept) = html_attribute(tag, attribute, value)
            {
                attributes.push_str(&kept);
            }
        });
        let Some(after) = ended else {
            break; // a tag cut off at the end: drop it
        };
        at = after;
        if !closing && HTML_DROP.contains(&name) {
            let self_closed =
                matches!(name, "svg" | "math") && html[lt..after].trim_end().ends_with("/>");
            if self_closed {
                continue;
            }
            at = skip_to_end_tag(&lower, name, at);
            continue;
        }
        let Some(tag) = tag else { continue };
        if closing {
            if let Some(depth) = open.iter().rposition(|t| *t == tag) {
                for t in open.drain(depth..).rev() {
                    out.push_str(&format!("</{t}>"));
                }
            }
            continue;
        }
        if tag == "img" && !attributes.contains(" src=") {
            continue; // a remote or unsafe image: nothing to show
        }
        if tag == "a" {
            attributes.push_str(" rel=\"noopener noreferrer\"");
        }
        out.push_str(&format!("<{tag}{attributes}>"));
        if !HTML_VOID.contains(&tag) {
            open.push(tag);
        }
    }
    for t in open.into_iter().rev() {
        out.push_str(&format!("</{t}>"));
    }
    out
}

fn safe_forwarded_url(val: &str) -> bool {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return true;
    }
    if val.chars().any(char::is_control) {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("mailto:")
        || lower.starts_with("cid:")
        || lower.starts_with("data:image/png;base64,")
        || lower.starts_with("data:image/jpeg;base64,")
        || lower.starts_with("data:image/gif;base64,")
        || lower.starts_with("data:image/webp;base64,")
        || lower.starts_with('#')
        || lower.starts_with('/')
    {
        return true;
    }
    let before_delim = lower.split(&['/', '?', '#'][..]).next().unwrap_or(&lower);
    !before_delim.contains(':') && !before_delim.contains('&')
}

/// Scrub active/dangerous markup (`script`, `iframe`, `object`, `applet`,
/// `svg`, `math`, `form`, `embed`, `title`, `textarea`, `xmp`, `noembed`,
/// `noframes`, `noscript`, `plaintext`, `meta`, `link`, `base`, comments,
/// `on*`, unsafe URL schemes) while preserving layout tags such as `<html>`,
/// `<head>`, `<style>`, `<body ...>` and `cid:` inline images.
pub(super) fn sanitize_forwarded_html(html: &str) -> String {
    let cleaned = strip_navigation_tags(html);
    let lower = cleaned.to_ascii_lowercase();
    let bytes = cleaned.as_bytes();
    let mut out = String::with_capacity(cleaned.len());
    let mut at = 0;
    while at < cleaned.len() {
        let Some(lt) = cleaned[at..].find('<').map(|i| at + i) else {
            out.push_str(&cleaned[at..]);
            break;
        };
        out.push_str(&cleaned[at..lt]);
        let rest = &lower[lt..];
        if let Some(after_open) = rest.strip_prefix("<!--") {
            let end_normal = after_open.find("-->").map(|i| lt + 4 + i + 3);
            let end_bang = after_open.find("--!>").map(|i| lt + 4 + i + 4);
            at = match (end_normal, end_bang) {
                (Some(a), Some(b)) => a.min(b),
                (Some(a), None) | (None, Some(a)) => a,
                (None, None) => cleaned.len(),
            };
            continue;
        }
        if rest.starts_with("<!") || rest.starts_with("<?") {
            let end = rest.find('>').map_or(cleaned.len(), |i| lt + i + 1);
            if rest.starts_with("<!doctype") {
                out.push_str(&cleaned[lt..end]);
            }
            at = end;
            continue;
        }
        let closing = rest.starts_with("</");
        let name_start = lt + if closing { 2 } else { 1 };
        let name_len = lower[name_start..]
            .bytes()
            .take_while(u8::is_ascii_alphanumeric)
            .count();
        if name_len == 0 || !bytes[name_start].is_ascii_alphabetic() {
            out.push('<');
            at = lt + 1;
            continue;
        }
        let name = &lower[name_start..name_start + name_len];
        let Some(after) = scan_attributes(&cleaned, &lower, name_start + name_len, |_, _| {})
        else {
            break;
        };
        if !closing && name == "style" {
            let end = skip_to_end_tag(&lower, "style", after);
            // Emit attribute-free <style> wrapper so onload/etc. cannot pass through.
            out.push_str("<style>");
            out.push_str(&cleaned[after..end]);
            at = end;
            continue;
        }
        if matches!(
            name,
            "script"
                | "iframe"
                | "object"
                | "applet"
                | "svg"
                | "math"
                | "title"
                | "textarea"
                | "xmp"
                | "noembed"
                | "noframes"
                | "noscript"
                | "plaintext"
        ) {
            at = after;
            let self_closed =
                matches!(name, "svg" | "math") && cleaned[lt..after].trim_end().ends_with("/>");
            if !closing && !self_closed {
                at = skip_to_end_tag(&lower, name, at);
            }
            continue;
        }
        if matches!(name, "form" | "embed") {
            at = after;
            continue;
        }
        if closing {
            out.push_str(&cleaned[lt..after]);
            at = after;
            continue;
        }
        let mut bad = false;
        let mut rebuilt = String::new();
        scan_attributes(&cleaned, &lower, name_start + name_len, |attr, val| {
            let url_attr = matches!(
                attr,
                "href" | "src" | "action" | "formaction" | "xlink:href" | "poster" | "background"
            );
            if attr.starts_with("on") || (url_attr && !safe_forwarded_url(val)) {
                bad = true;
            } else {
                rebuilt.push(' ');
                rebuilt.push_str(attr);
                rebuilt.push_str("=\"");
                rebuilt.push_str(&crate::activesync::escape_html(val));
                rebuilt.push('"');
            }
        });
        if bad {
            out.push('<');
            out.push_str(&cleaned[name_start..name_start + name_len]);
            out.push_str(&rebuilt);
            out.push('>');
        } else {
            out.push_str(&cleaned[lt..after]);
        }
        at = after;
    }
    out
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
pub(super) struct Canned {
    pub(super) name: String,
    pub(super) text: String,
}

pub(super) fn valid_canned(canned: &[Canned]) -> bool {
    canned.len() <= 50
        && canned.iter().all(|c| {
            let name = c.name.trim();
            !name.is_empty()
                && name.chars().count() <= 80
                && !name.chars().any(char::is_control)
                && c.text.len() <= 8000
        })
}

/// Base64 key data of an armored OpenPGP public key, or `None`.
pub(super) fn pgp_keydata(armored: &str) -> Option<String> {
    use base64::Engine as _;
    let mut lines = armored.lines().map(str::trim);
    lines.find(|l| *l == "-----BEGIN PGP PUBLIC KEY BLOCK-----")?;
    let mut data = String::new();
    let mut in_headers = true;
    for line in lines {
        if line.starts_with("-----END PGP PUBLIC KEY BLOCK-----") {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(&data)
                .ok()?;
            // First packet must be a public key (tag 6, old or new format).
            let tag = bytes.first().map(|b| {
                if b & 0x40 != 0 {
                    b & 0x3f
                } else {
                    (b >> 2) & 0x0f
                }
            });
            return (tag == Some(6)).then_some(data);
        }
        if in_headers {
            if line.is_empty() {
                in_headers = false;
            } else if !line.contains(": ") {
                in_headers = false;
                data.push_str(line);
            }
            continue;
        }
        if line.starts_with('=') {
            continue; // CRC24 checksum
        }
        data.push_str(line);
    }
    None
}

/// `Autocrypt` header (RFC-like Level 1) carrying the sender's key, folded.
pub(super) fn autocrypt_header(address: &str, armored: &str) -> Option<String> {
    let keydata = pgp_keydata(armored)?;
    let mut header = format!("Autocrypt: addr={address}; prefer-encrypt=mutual; keydata=");
    for chunk in keydata.as_bytes().chunks(76) {
        header.push_str("\r\n ");
        header.push_str(std::str::from_utf8(chunk).ok()?);
    }
    header.push_str("\r\n");
    Some(header)
}

/// Signed / encrypted state of a message (not verified or decrypted here).
pub(super) fn security_of(message: &[u8]) -> Option<&'static str> {
    let (head, body) = crate::mime::split(message);
    let fields = crate::mime::header_fields(head);
    let content_type = crate::mime::header(&fields, "content-type")
        .unwrap_or("")
        .to_ascii_lowercase();
    let protocol = crate::mime::parameter(&content_type, "protocol").unwrap_or_default();
    if content_type.starts_with("multipart/encrypted") {
        return Some("pgp-encrypted");
    }
    if content_type.starts_with("multipart/signed") {
        return Some(if protocol.contains("pgp") {
            "pgp-signed"
        } else {
            "smime-signed"
        });
    }
    if content_type.starts_with("application/pkcs7-mime")
        || content_type.starts_with("application/x-pkcs7-mime")
    {
        let kind = crate::mime::parameter(&content_type, "smime-type").unwrap_or_default();
        return Some(if kind.contains("signed") {
            "smime-signed"
        } else {
            "smime-encrypted"
        });
    }
    let start = &body[..body.len().min(64 * 1024)];
    let text = String::from_utf8_lossy(start);
    if text.contains("-----BEGIN PGP MESSAGE-----") {
        return Some("pgp-encrypted");
    }
    if text.contains("-----BEGIN PGP SIGNED MESSAGE-----") {
        return Some("pgp-signed");
    }
    None
}

pub(super) fn prefs_key(address: &str) -> String {
    format!("user-prefs:{}", address.to_ascii_lowercase())
}

pub(super) async fn load_prefs(pool: &sqlx::PgPool, address: &str) -> Prefs {
    try_load_prefs(pool, address).await.unwrap_or_default()
}

/// The stored preferences (defaults when there are none), or `Err` when they
/// cannot be read: an editor must not start from defaults then.
pub(super) async fn try_load_prefs(pool: &sqlx::PgPool, address: &str) -> Result<Prefs, ()> {
    let stored = sqlx::query_scalar::<_, serde_json::Value>(
        "SELECT value FROM rmail.server_settings WHERE key = $1",
    )
    .bind(prefs_key(address))
    .fetch_optional(pool)
    .await
    .map_err(|_| ())?;
    match stored {
        Some(value) => serde_json::from_value(value).map_err(|_| ()),
        None => Ok(Prefs::default()),
    }
}

pub(super) async fn get_prefs(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let Some(pool) = &state.pool else {
        return Json(Prefs::default()).into_response();
    };
    let Ok(prefs) = try_load_prefs(pool, &address).await else {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "preferences unavailable");
    };
    let mut value = serde_json::to_value(prefs).unwrap_or_default();
    // The top bar shows who is signed in: the display name, else the
    // mailbox name an admin set (imported from the old server), else the
    // address. A restored session knows only its token, so send both.
    let name: Option<String> = sqlx::query_scalar(
        "SELECT name FROM rmail.admin_mailbox_list($2) WHERE lower(address) = lower($1) LIMIT 1",
    )
    .bind(&address)
    // Only this domain's mailboxes are listed (the function caps a list).
    .bind(
        address
            .rsplit_once('@')
            .map(|(_, domain)| domain.to_ascii_lowercase()),
    )
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
    .flatten();
    if let Some(object) = value.as_object_mut() {
        object.insert("address".into(), json!(address));
        let name = name.filter(|n| !n.trim().is_empty() && !n.eq_ignore_ascii_case(&address));
        object.insert("mailbox_name".into(), json!(name));
        // The red "signed in by admin" banner, and the About line.
        object.insert(
            "impersonated_by".into(),
            json!(state.users.impersonator(&headers)),
        );
        object.insert("version".into(), json!(crate::VERSION));
    }
    Json(value).into_response()
}

pub(super) async fn put_prefs(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(prefs): Json<Prefs>,
) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let Some(pool) = &state.pool else {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "preferences unavailable");
    };
    if prefs.display_name.len() > 120
        || prefs
            .display_name
            .chars()
            .any(|c| c.is_control() || matches!(c, '<' | '>' | '"'))
        || prefs.signature.len() > 4000
    {
        return reply(StatusCode::BAD_REQUEST, "check the name and signature");
    }
    if !valid_canned(&prefs.canned) {
        return reply(
            StatusCode::BAD_REQUEST,
            "canned responses need a name (80 characters) and at most 8000 characters of text; at most 50",
        );
    }
    if !prefs.pgp_public_key.trim().is_empty()
        && (prefs.pgp_public_key.len() > 32 * 1024 || pgp_keydata(&prefs.pgp_public_key).is_none())
    {
        return reply(
            StatusCode::BAD_REQUEST,
            "paste an ASCII-armored PGP public key (BEGIN PGP PUBLIC KEY BLOCK)",
        );
    }
    // The settings page does not send the trusted senders or styles: write
    // only its own fields, so a concurrent change to those is never lost.
    let mut value = serde_json::to_value(&prefs).unwrap_or_default();
    if let Some(fields) = value.as_object_mut() {
        for kept in [
            "trusted_senders",
            "label_colors",
            "folder_styles",
            "folder_policies",
        ] {
            fields.remove(kept);
        }
    }
    merge_prefs(pool, &address, value).await
}

/// Replace the label colours and/or folder styles (whichever is sent).
pub(super) async fn set_styles(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<StylesRequest>,
) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    if !valid_styles(&request) {
        return reply(StatusCode::BAD_REQUEST, "invalid label or folder style");
    }
    let Some(pool) = &state.pool else {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "preferences unavailable");
    };
    // Only the sent map, in one statement: a label save and a folder save
    // at the same time both stay.
    let mut fields = serde_json::Map::new();
    if let Some(labels) = request.label_colors {
        fields.insert("label_colors".into(), json!(labels));
    }
    if let Some(folders) = request.folder_styles {
        fields.insert("folder_styles".into(), json!(folders));
    }
    merge_prefs(pool, &address, Value::Object(fields)).await
}

/// Set the top-level fields of `fields` in the stored preferences atomically,
/// keeping every other field.
pub(super) async fn merge_prefs(pool: &sqlx::PgPool, address: &str, fields: Value) -> Response {
    match sqlx::query(
        "INSERT INTO rmail.server_settings(key, value) VALUES($1, $2)
         ON CONFLICT (key) DO UPDATE SET value = rmail.server_settings.value || EXCLUDED.value,
            revision = rmail.server_settings.revision + 1, updated_at = CURRENT_TIMESTAMP",
    )
    .bind(prefs_key(address))
    .bind(fields)
    .execute(pool)
    .await
    {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "preferences unavailable"),
    }
}

#[derive(Deserialize)]
pub(super) struct PolicyRequest {
    pub(super) name: String,
    #[serde(flatten)]
    pub(super) policy: crate::folder_policy::FolderPolicy,
}

/// Set one folder's archive and retention policy (both unset clears it).
pub(super) async fn set_folder_policy(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<PolicyRequest>,
) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    if !request.policy.is_valid() {
        return reply(
            StatusCode::BAD_REQUEST,
            "choose a listed policy; custom periods are 1 to 36500 days",
        );
    }
    let mailbox = match state.open_address(&address) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    let folder = request.name.clone();
    let identity = match tokio::task::spawn_blocking(move || {
        // Own folders only: the job never touches a shared mailbox.
        if mailbox.is_shared_folder(&folder) {
            return Err(MailboxError::NotFound);
        }
        let Some(validity) = mailbox.uid_validity(&folder)? else {
            return Ok(None);
        };
        let root = mailbox.own_maildir().ok_or(MailboxError::Unavailable)?;
        let id = crate::folder_policy::folder_id(root, &folder, true)
            .ok_or(MailboxError::Unavailable)?;
        Ok(Some((validity, id)))
    })
    .await
    {
        Ok(Ok(Some(identity))) => identity,
        Ok(Ok(None) | Err(MailboxError::NotFound)) => {
            return reply(StatusCode::BAD_REQUEST, "check the folder name");
        }
        Ok(Err(error)) => return mailbox_error(error),
        Err(_) => return reply(StatusCode::SERVICE_UNAVAILABLE, "mailbox unavailable"),
    };
    let Some(pool) = &state.pool else {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "preferences unavailable");
    };
    let PolicyRequest { name, mut policy } = request;
    // INBOX matches in any case; the job looks it up as `INBOX`.
    let name = crate::folder_policy::canonical(&name);
    // Binds the policy to this folder: a later folder of the same name
    // (recreated, or renamed over IMAP) has no such ID marker and no policy.
    (policy.uid_validity, policy.folder_id) = identity;
    let result = update_policies(pool, &address, move |policies| {
        if policy.is_empty() {
            policies.remove(&name);
        } else if !policies.contains_key(&name)
            && policies.len() >= crate::folder_policy::MAX_POLICIES
        {
            return false;
        } else {
            policies.insert(name, policy);
        }
        true
    })
    .await;
    match result {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => reply(StatusCode::BAD_REQUEST, "at most 200 folders with a policy"),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "preferences unavailable"),
    }
}

/// Change the stored folder policies in one locked transaction, so concurrent
/// changes are not lost; a row that cannot be read is never overwritten.
/// `change` returns false to write nothing.
pub(super) async fn update_policies(
    pool: &sqlx::PgPool,
    address: &str,
    change: impl FnOnce(&mut BTreeMap<String, crate::folder_policy::FolderPolicy>) -> bool,
) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    // A row to lock even on the first write, so two first writes serialize.
    sqlx::query(
        "INSERT INTO rmail.server_settings(key, value) VALUES($1, '{}'::jsonb)
         ON CONFLICT (key) DO NOTHING",
    )
    .bind(prefs_key(address))
    .execute(&mut *tx)
    .await?;
    let stored: Option<Value> =
        sqlx::query_scalar("SELECT value FROM rmail.server_settings WHERE key = $1 FOR UPDATE")
            .bind(prefs_key(address))
            .fetch_optional(&mut *tx)
            .await?;
    let mut policies = match stored.and_then(|mut v| v.get_mut("folder_policies").map(Value::take))
    {
        Some(value) => {
            serde_json::from_value(value).map_err(|error| sqlx::Error::Decode(error.into()))?
        }
        None => BTreeMap::new(),
    };
    if !change(&mut policies) {
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO rmail.server_settings(key, value) VALUES($1, $2)
         ON CONFLICT (key) DO UPDATE SET value = rmail.server_settings.value || EXCLUDED.value,
            revision = rmail.server_settings.revision + 1, updated_at = CURRENT_TIMESTAMP",
    )
    .bind(prefs_key(address))
    .bind(json!({ "folder_policies": policies }))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// After a folder rename (`to`) or delete (`None`): move or drop the policies
/// as [`crate::folder_policy::follow`] says. (Should this fail, the folder ID
/// in each policy still keeps a new folder of the old name from inheriting it.)
pub(super) async fn follow_policies(
    state: &WebmailState,
    headers: &HeaderMap,
    from: &str,
    to: Option<&str>,
) {
    let (Some(address), Some(pool)) = (state.users.signed_in(headers), &state.pool) else {
        return;
    };
    let (from, to) = (from.to_owned(), to.map(str::to_owned));
    let result = update_policies(pool, &address, move |policies| {
        crate::folder_policy::follow(policies, &from, to.as_deref())
    })
    .await;
    if result.is_err() {
        eprintln!("rmail: folder policies of {address} not updated after a folder change");
    }
}

#[derive(Deserialize)]
pub(super) struct TrustedRequest {
    pub(super) sender: String,
    pub(super) trusted: bool,
}

/// Add or remove one trusted sender (address or `@domain`).
pub(super) async fn set_trusted(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<TrustedRequest>,
) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let Some(pool) = &state.pool else {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "preferences unavailable");
    };
    let Some(entry) = trusted_entry(&request.sender) else {
        return reply(
            StatusCode::BAD_REQUEST,
            "enter an address (name@example.com) or a domain (@example.com)",
        );
    };
    let Ok(mut tx) = pool.begin().await else {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "preferences unavailable");
    };
    let key = prefs_key(&address);
    if sqlx::query(
        "INSERT INTO rmail.server_settings(key, value) VALUES($1, '{}'::jsonb)
         ON CONFLICT (key) DO NOTHING",
    )
    .bind(&key)
    .execute(&mut *tx)
    .await
    .is_err()
    {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "preferences unavailable");
    }
    let stored: Result<Option<Value>, _> =
        sqlx::query_scalar("SELECT value FROM rmail.server_settings WHERE key = $1 FOR UPDATE")
            .bind(&key)
            .fetch_optional(&mut *tx)
            .await;
    let Ok(stored) = stored else {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "preferences unavailable");
    };
    let mut prefs: Prefs = match stored {
        Some(value) => match serde_json::from_value(value) {
            Ok(prefs) => prefs,
            Err(_) => return reply(StatusCode::SERVICE_UNAVAILABLE, "preferences unavailable"),
        },
        None => Prefs::default(),
    };
    prefs.trusted_senders.retain(|t| *t != entry);
    if request.trusted {
        if prefs.trusted_senders.len() >= MAX_TRUSTED_SENDERS {
            return reply(StatusCode::BAD_REQUEST, "at most 1000 trusted senders");
        }
        prefs.trusted_senders.push(entry);
    }
    if sqlx::query(
        "INSERT INTO rmail.server_settings(key, value) VALUES($1, $2)
         ON CONFLICT (key) DO UPDATE SET value = rmail.server_settings.value || EXCLUDED.value,
            revision = rmail.server_settings.revision + 1, updated_at = CURRENT_TIMESTAMP",
    )
    .bind(&key)
    .bind(json!({ "trusted_senders": prefs.trusted_senders }))
    .execute(&mut *tx)
    .await
    .is_err()
    {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "preferences unavailable");
    }
    match tx.commit().await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "preferences unavailable"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizers_handle_comments_styles_and_self_closing_drop_tags() {
        let nav = "<!-- <meta x=\"a>b\"> --><style>.a{content:'<link x=\"1'}</style><meta name=\"x\"><p>keep</p>";
        let stripped = strip_navigation_tags(nav);
        assert!(stripped.contains("<p>keep</p>"));
        assert!(!stripped.contains("<meta name=\"x\">"));
        let cleaned = sanitize_html(
            "<p>before</p><svg/><iframe/></iframe><style>x</styles>y</style><p>after</p>",
        );
        assert!(cleaned.contains("<p>before</p>"));
        assert!(cleaned.contains("<p>after</p>"));
        assert!(!cleaned.contains("<svg"));
        assert!(!cleaned.contains("<iframe"));
        // Only svg/math honor `/>`; an unclosed <iframe/> swallows trailing content.
        assert!(!sanitize_html("<p>a</p><iframe/><p>leaked</p>").contains("leaked"));

        // Domain 6 #1/#2: --!>, RCDATA, <style onload>, and obfuscated/data URLs.
        let bang =
            "<!-- --!><meta http-equiv=\"refresh\" content=\"0;url=https://t.example/\"> -->ok";
        assert!(
            !strip_navigation_tags(bang)
                .to_ascii_lowercase()
                .contains("<meta")
        );
        let fwd_xss = concat!(
            "<!-- --!><script>alert(1)</script> -->",
            "<title><!--</title><script>alert(2)</script>--></title>",
            "<textarea><style></textarea><script>alert(3)</script></style>",
            "<style onload=\"alert(4)\">p{color:red}</style>",
            "<a href=\"&#106;avascript:alert(5)\">x</a>",
            "<a href=\"java&#x09;script:alert(6)\">y</a>",
            "<a href=\"\x01javascript:alert(7)\">z</a>",
            "<a href=\"data:text/html,<script>alert(8)</script>\">d</a>",
            "<a href=\"https://example.com/?a=1&b=2\">ok</a>",
        );
        let safe = sanitize_forwarded_html(fwd_xss);
        assert!(!safe.to_ascii_lowercase().contains("<script"), "{safe}");
        assert!(!safe.to_ascii_lowercase().contains("onload"), "{safe}");
        assert!(!safe.to_ascii_lowercase().contains("javascript"), "{safe}");
        assert!(
            !safe.to_ascii_lowercase().contains("data:text/html"),
            "{safe}"
        );
        assert!(safe.contains("<style>p{color:red}</style>"), "{safe}");
        assert!(safe.contains("https://example.com/?a=1&b=2"), "{safe}");
    }
}
