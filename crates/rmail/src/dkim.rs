//! DKIM signing for submitted mail (RFC 6376 relaxed/relaxed canonicalization,
//! RSA-SHA256, and Ed25519-SHA256 from RFC 8463).
//!
//! Keys use the Haraka `dkim_sign` layout, so imported keys
//! sign unchanged: `<DKIM_KEY_DIR>/<domain>/private` (PEM, PKCS#1 or PKCS#8)
//! and `<DKIM_KEY_DIR>/<domain>/selector`. The signing domain is the domain of
//! the `From:` header so the signature aligns for DMARC.

use std::path::PathBuf;

use crate::smtp_checks::valid_hostname;

use base64::Engine as _;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, RSA_PKCS1_SHA256, RsaKeyPair};
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::pem::PemObject;
use sha2::{Digest, Sha256};

/// Header fields signed when present, each listed once more in `h=` than it
/// occurs (RFC 6376 8.15), so a field of that name added later (a second
/// `From:`, another `Content-Type:`) breaks the signature. An absent field
/// is listed only when in [`OVERSIGNED_IF_ABSENT`]: a later hop may add a
/// missing `Message-ID:` or `Date:` without breaking the signature.
const SIGNED_HEADERS: &[&str] = &[
    "from",
    "to",
    "cc",
    "subject",
    "date",
    "message-id",
    "reply-to",
    "in-reply-to",
    "references",
    "mime-version",
    "content-type",
    "content-transfer-encoding",
];
/// Signed (and then over-signed) only when present: mailing lists add their
/// own, which must not break the signature of a message that had none.
const SIGNED_IF_PRESENT: [&str; 3] = ["sender", "list-unsubscribe", "list-unsubscribe-post"];
/// Locked out even when absent: adding one changes who the mail appears to
/// come from, who answers go to, or what it says.
const OVERSIGNED_IF_ABSENT: [&str; 4] = ["from", "reply-to", "cc", "subject"];
const MAX_KEY_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DkimError {
    /// The key file is unreadable or not a supported private key.
    InvalidKey,
    /// The selector file is missing or malformed.
    InvalidSelector,
    /// The message has no header section to sign.
    InvalidMessage,
    Signing,
}

impl std::fmt::Display for DkimError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "dkim: {self:?}")
    }
}

impl std::error::Error for DkimError {}

pub enum DkimKey {
    Rsa(RsaKeyPair),
    Ed25519(Ed25519KeyPair),
}

impl DkimKey {
    pub fn from_pem(pem: &[u8]) -> Result<Self, DkimError> {
        match PrivateKeyDer::from_pem_slice(pem).map_err(|_| DkimError::InvalidKey)? {
            PrivateKeyDer::Pkcs1(der) => RsaKeyPair::from_der(der.secret_pkcs1_der())
                .map(Self::Rsa)
                .map_err(|_| DkimError::InvalidKey),
            PrivateKeyDer::Pkcs8(der) => {
                let der = der.secret_pkcs8_der();
                RsaKeyPair::from_pkcs8(der)
                    .map(Self::Rsa)
                    .or_else(|_| Ed25519KeyPair::from_pkcs8_maybe_unchecked(der).map(Self::Ed25519))
                    .map_err(|_| DkimError::InvalidKey)
            }
            _ => Err(DkimError::InvalidKey),
        }
    }

    fn algorithm(&self) -> &'static str {
        match self {
            Self::Rsa(_) => "rsa-sha256",
            Self::Ed25519(_) => "ed25519-sha256",
        }
    }

    pub(crate) fn sign(&self, data: &[u8]) -> Result<Vec<u8>, DkimError> {
        match self {
            Self::Rsa(key) => {
                let mut signature = vec![0; key.public().modulus_len()];
                key.sign(
                    &RSA_PKCS1_SHA256,
                    &SystemRandom::new(),
                    data,
                    &mut signature,
                )
                .map_err(|_| DkimError::Signing)?;
                Ok(signature)
            }
            // RFC 8463: Ed25519 signs the SHA-256 hash of the header data.
            Self::Ed25519(key) => Ok(key.sign(&Sha256::digest(data)).as_ref().to_vec()),
        }
    }
}

/// Signs with the key of the message's `From:` domain, when one exists.
pub struct DkimSigner {
    dir: PathBuf,
    required: bool,
}

impl DkimSigner {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            required: false,
        }
    }

    /// `DKIM_REQUIRED`: a signing failure defers the message instead of
    /// sending it unsigned.
    pub fn with_required(mut self, required: bool) -> Self {
        self.required = required;
        self
    }

    pub fn is_required(&self) -> bool {
        self.required
    }

    /// Returns the message with a `DKIM-Signature` prepended, or `None` when
    /// no key is configured for the `From:` domain.
    // shortcut: key files are read per message (small, page-cached); cache by mtime if this shows up in profiles.
    pub fn sign(&self, message: &[u8], now: u64) -> Result<Option<Vec<u8>>, DkimError> {
        let Some(domain) = from_domain(message) else {
            return Ok(None);
        };
        let Some((key, selector)) = self.load(&domain)? else {
            return Ok(None);
        };
        let header = signature_header(message, &domain, &selector, &key, now)?;
        let mut signed = header.into_bytes();
        signed.extend_from_slice(message);
        Ok(Some(signed))
    }

    /// Every domain directory with a `private` key and whether it can sign:
    /// `(domain, Ok(selector) | Err(why))`, sorted. Logged at startup so a
    /// broken or missing key shows up before mail leaves unsigned.
    pub fn check_all(&self) -> Vec<(String, Result<String, DkimError>)> {
        let mut found: Vec<_> = std::fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| entry.path().join("private").is_file())
            .map(|entry| {
                let domain = entry.file_name().to_string_lossy().to_ascii_lowercase();
                let result = self.load(&domain).and_then(|loaded| {
                    loaded
                        .map(|(_, selector)| selector)
                        .ok_or(DkimError::InvalidKey)
                });
                (domain, result)
            })
            .collect();
        found.sort_by(|a, b| a.0.cmp(&b.0));
        found
    }

    /// Key and selector for `domain`; `None` when it has no key.
    fn load(&self, domain: &str) -> Result<Option<(DkimKey, String)>, DkimError> {
        // A trailing dot would name a different key directory.
        if domain.ends_with('.') || !valid_hostname(domain) {
            return Ok(None);
        }
        let dir = self.dir.join(domain);
        let Ok(meta) = std::fs::metadata(dir.join("private")) else {
            return Ok(None);
        };
        if meta.len() > MAX_KEY_BYTES {
            return Err(DkimError::InvalidKey);
        }
        let key = std::fs::read(dir.join("private")).map_err(|_| DkimError::InvalidKey)?;
        let key = DkimKey::from_pem(&key)?;
        let selector = std::fs::read_to_string(dir.join("selector"))
            .map_err(|_| DkimError::InvalidSelector)?;
        let selector = selector.trim();
        if selector.is_empty()
            || selector.len() > 63
            || !selector
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        {
            return Err(DkimError::InvalidSelector);
        }
        Ok(Some((key, selector.to_owned())))
    }
}

/// Build the complete `DKIM-Signature: ...\r\n` header line.
pub fn signature_header(
    message: &[u8],
    domain: &str,
    selector: &str,
    key: &DkimKey,
    now: u64,
) -> Result<String, DkimError> {
    let (headers, body) = split_message(message).ok_or(DkimError::InvalidMessage)?;
    let body_hash =
        base64::engine::general_purpose::STANDARD.encode(relaxed_body_hash(body));
    let count = |name: &str| {
        headers
            .iter()
            .filter(|field| field_name(field).eq_ignore_ascii_case(name))
            .count()
    };
    if count("from") == 0 {
        return Err(DkimError::InvalidMessage);
    }
    let mut names: Vec<&str> = Vec::new();
    for name in SIGNED_HEADERS.iter().copied().chain(SIGNED_IF_PRESENT) {
        let present = count(name);
        if present > 0 || OVERSIGNED_IF_ABSENT.contains(&name) {
            names.extend(std::iter::repeat_n(name, present + 1));
        }
    }
    let unsigned = format!(
        "DKIM-Signature: v=1; a={}; c=relaxed/relaxed; d={domain}; s={selector};\r\n\tt={now}; h={};\r\n\tbh={body_hash};\r\n\tb=",
        key.algorithm(),
        folded_names(&names)
    );
    let data = header_hash_input(&headers, &names, &unsigned);
    let signature = base64::engine::general_purpose::STANDARD.encode(key.sign(&data)?);
    Ok(format!("{unsigned}{signature}\r\n"))
}

/// `h=` names joined by `:`, folded before a name once a line passes about
/// 70 bytes: a message with many repeated fields must not push the field
/// past the 998-byte line limit (RFC 5322 2.1.1).
fn folded_names(names: &[&str]) -> String {
    let mut out = String::new();
    let mut line = 0;
    for (index, name) in names.iter().enumerate() {
        if index > 0 {
            out.push(':');
            line += 1;
            if line + name.len() > 70 {
                out.push_str("\r\n\t");
                line = 1;
            }
        }
        out.push_str(name);
        line += name.len();
    }
    out
}

/// Canonical header data: the selected fields (bottom-up per name) followed
/// by the signature field itself with an empty `b=` and no trailing CRLF.
pub(crate) fn header_hash_input(headers: &[&str], names: &[&str], signature: &str) -> Vec<u8> {
    header_input(headers, names, signature, true)
}

/// [`header_hash_input`] with relaxed or simple (fields as they are)
/// header canonicalization.
fn header_input(headers: &[&str], names: &[&str], signature: &str, relaxed: bool) -> Vec<u8> {
    let canonical = |field: &str| {
        if relaxed {
            relaxed_header(field)
        } else {
            field.to_owned()
        }
    };
    let mut used = vec![false; headers.len()];
    let mut data = Vec::new();
    for name in names {
        // Each listing consumes the next unused instance from the bottom;
        // a missing instance contributes nothing (over-signing).
        if let Some(index) = (0..headers.len())
            .rev()
            .find(|&i| !used[i] && field_name(headers[i]).eq_ignore_ascii_case(name.trim()))
        {
            used[index] = true;
            data.extend_from_slice(canonical(headers[index]).as_bytes());
            data.extend_from_slice(b"\r\n");
        }
    }
    data.extend_from_slice(canonical(signature.trim_end_matches("\r\n")).as_bytes());
    data
}

/// Header fields (with folding, without the final CRLF) and the body.
pub(crate) fn split_message(message: &[u8]) -> Option<(Vec<&str>, &[u8])> {
    let end = message.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&message[..end]).ok()?;
    let body = &message[end + 4..];
    let mut fields: Vec<&str> = Vec::new();
    let mut start = 0;
    let mut offset = 0usize;
    for line in head.split("\r\n") {
        if offset > 0 && !line.starts_with([' ', '\t']) {
            fields.push(&head[start..offset - 2]);
            start = offset;
        }
        offset += line.len() + 2;
    }
    fields.push(&head[start..]);
    Some((fields, body))
}

fn field_name(field: &str) -> &str {
    field
        .split_once(':')
        .map_or("", |(name, _)| name.trim_end())
}

/// RFC 6376 3.4.2 relaxed header canonicalization (no trailing CRLF).
pub(crate) fn relaxed_header(field: &str) -> String {
    let (name, value) = field.split_once(':').unwrap_or((field, ""));
    let unfolded = value.replace("\r\n", "");
    let mut out = name.trim_end().to_ascii_lowercase();
    out.push(':');
    let mut space = false;
    for c in unfolded.trim_matches([' ', '\t']).chars() {
        if c == ' ' || c == '\t' {
            space = true;
        } else {
            if space {
                out.push(' ');
                space = false;
            }
            out.push(c);
        }
    }
    out
}

/// Streaming RFC 6376 3.4.4 relaxed body SHA-256 without copying the body.
pub(crate) fn relaxed_body_hash(body: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let mut empty_lines = 0usize;
    let mut line_buf = Vec::new();
    let mut rest = body;
    while !rest.is_empty() {
        let (raw_line, next) = match memchr::memchr(b'\n', rest) {
            Some(at) => (&rest[..at], &rest[at + 1..]),
            None => (rest, &[][..]),
        };
        rest = next;
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        line_buf.clear();
        let mut space = false;
        for &b in line {
            if b == b' ' || b == b'\t' {
                space = true;
            } else {
                if space {
                    line_buf.push(b' ');
                    space = false;
                }
                line_buf.push(b);
            }
        }
        if line_buf.is_empty() {
            empty_lines += 1;
        } else {
            for _ in 0..empty_lines {
                hasher.update(b"\r\n");
            }
            empty_lines = 0;
            hasher.update(&line_buf);
            hasher.update(b"\r\n");
        }
    }
    hasher.finalize().into()
}

/// Streaming RFC 6376 3.4.3 simple body SHA-256 without copying the body.
fn simple_body_hash(body: &[u8]) -> [u8; 32] {
    let mut trimmed = body;
    while trimmed.ends_with(b"\r\n\r\n") {
        trimmed = &trimmed[..trimmed.len() - 2];
    }
    let mut hasher = Sha256::new();
    hasher.update(trimmed);
    if !trimmed.ends_with(b"\r\n") {
        hasher.update(b"\r\n");
    }
    hasher.finalize().into()
}

/// RFC 6376 3.4.4 relaxed body canonicalization.
#[cfg(test)]
pub(crate) fn relaxed_body(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len());
    let mut lines: Vec<&[u8]> = body.split(|&b| b == b'\n').collect();
    // A body ending in CRLF yields a final empty piece; it is not a line.
    if lines.last().is_some_and(|line| line.is_empty()) {
        lines.pop();
    }
    for line in lines {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let mut space = false;
        let mut text = Vec::with_capacity(line.len());
        for &b in line {
            if b == b' ' || b == b'\t' {
                space = true;
            } else {
                if space {
                    text.push(b' ');
                    space = false;
                }
                text.push(b);
            }
        }
        out.extend_from_slice(&text);
        out.extend_from_slice(b"\r\n");
    }
    // Ignore all empty lines at the end of the body.
    while out.ends_with(b"\r\n\r\n") {
        out.truncate(out.len() - 2);
    }
    if out == b"\r\n" {
        out.clear();
    }
    out
}

/// Value of tag `name` in a `tag=value; ...` list, whitespace removed.
pub(crate) fn tag_value(list: &str, name: &str) -> Option<String> {
    list.split(';').find_map(|tag| {
        let (key, value) = tag.split_once('=')?;
        (key.trim() == name).then(|| value.chars().filter(|c| !c.is_whitespace()).collect())
    })
}

/// Tag `name` of the message's first header field when it is a `DKIM-Signature`.
pub(crate) fn signature_tag(message: &[u8], name: &str) -> Option<String> {
    let (headers, _) = split_message(message)?;
    let field = headers.first()?;
    if !field_name(field).eq_ignore_ascii_case("dkim-signature") {
        return None;
    }
    tag_value(field.split_once(':')?.1, name)
}

/// Verify the first `DKIM-Signature` of `message` with the key of one
/// published DKIM TXT `record` (untrusted input). `Err` says why it does
/// not verify.
pub(crate) fn verify_with_record(message: &[u8], record: &str) -> Result<(), &'static str> {
    verify_field(message, 0, record)
}

/// RFC 6376 3.4.3 simple body canonicalization.
#[cfg(test)]
fn simple_body(body: &[u8]) -> Vec<u8> {
    let mut out = body.to_vec();
    while out.ends_with(b"\r\n\r\n") {
        out.truncate(out.len() - 2);
    }
    if !out.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// Verify the `DKIM-Signature` that is header field number `at` of
/// `message` (simple or relaxed canonicalization, sha256, no `l=`) with the
/// key of one published DKIM TXT `record`.
pub(crate) fn verify_field(message: &[u8], at: usize, record: &str) -> Result<(), &'static str> {
    let (headers, body) = split_message(message).ok_or("the message has no header")?;
    let field = *headers
        .get(at)
        .filter(|field| field_name(field).eq_ignore_ascii_case("dkim-signature"))
        .ok_or("the message has no DKIM signature")?;
    let list = field.split_once(':').map_or("", |(_, value)| value);
    // RFC 6376 3.2: a tag list naming a tag twice is invalid.
    let mut seen = std::collections::HashSet::new();
    if !list
        .split(';')
        .filter_map(|tag| tag.split_once('='))
        .all(|(key, _)| seen.insert(key.trim().to_owned()))
    {
        return Err("the signature names a tag twice");
    }
    let tag = |name| tag_value(list, name);
    let algorithm = tag("a").ok_or("the message has no DKIM signature")?;
    // RFC 6376 6.1.1: an expired signature does not verify.
    if let Some(expiry) = tag("x") {
        let expiry: u64 = expiry
            .parse()
            .map_err(|_| "the signature expiry (x=) is invalid")?;
        if expiry < crate::util::unix_now() {
            return Err("the signature has expired (x=)");
        }
    }
    // A partial body signature would let anything be appended.
    if tag("l").is_some() {
        return Err("partial body signatures (l=) are not accepted");
    }
    let canonicalization = tag("c").unwrap_or_else(|| "simple/simple".to_owned());
    let (header_c, body_c) = canonicalization
        .split_once('/')
        .unwrap_or((canonicalization.as_str(), "simple"));
    let relaxed = match header_c {
        "relaxed" => true,
        "simple" => false,
        _ => return Err("unsupported canonicalization"),
    };
    let body_hash_bytes = match body_c {
        "relaxed" => relaxed_body_hash(body),
        "simple" => simple_body_hash(body),
        _ => return Err("unsupported canonicalization"),
    };
    let body_hash = base64::engine::general_purpose::STANDARD.encode(body_hash_bytes);
    if tag("bh").as_deref() != Some(body_hash.as_str()) {
        return Err("the body hash does not match");
    }
    let names = tag("h").ok_or("the signature lists no header fields")?;
    let names: Vec<&str> = names.split(':').collect();
    // RFC 6376 5.4: the From field must be signed.
    if !names.iter().any(|name| name.eq_ignore_ascii_case("from")) {
        return Err("the signature does not cover From");
    }
    let signature = base64::engine::general_purpose::STANDARD
        .decode(tag("b").ok_or("the signature has no b= value")?)
        .map_err(|_| "the signature is not base64")?;
    // The signature field with its b= value removed (a `b=` that starts a tag).
    let start = field
        .match_indices("b=")
        .find(|(i, _)| *i > 0 && matches!(field.as_bytes()[i - 1], b' ' | b'\t' | b'\n' | b';'))
        .ok_or("the signature has no b= value")?
        .0
        + 2;
    let end = field[start..].find(';').map_or(field.len(), |i| start + i);
    let unsigned = format!("{}{}", &field[..start], &field[end..]);
    let others: Vec<&str> = headers
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != at)
        .map(|(_, field)| *field)
        .collect();
    let data = header_input(&others, &names, &unsigned, relaxed);

    let kind = tag_value(record, "k").unwrap_or_else(|| "rsa".to_owned());
    // RFC 6376 3.6.1: h= in the key record lists the hashes it may be used with.
    if tag_value(record, "h")
        .is_some_and(|h| !h.split(':').any(|h| h.eq_ignore_ascii_case("sha256")))
    {
        return Err("the published key does not allow sha256 (h=)");
    }
    let key = tag_value(record, "p").ok_or("the record has no p= key")?;
    if key.is_empty() {
        return Err("the published key is revoked (empty p=)");
    }
    let key = base64::engine::general_purpose::STANDARD
        .decode(key)
        .map_err(|_| "the published key is not base64")?;
    use ring::signature::{ED25519, RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY};
    let verified = match (algorithm.as_str(), kind.as_str()) {
        ("rsa-sha256", "rsa") => {
            use rsa::pkcs1::{DecodeRsaPublicKey, EncodeRsaPublicKey};
            use rsa::pkcs8::DecodePublicKey;
            // p= is a SubjectPublicKeyInfo (or, from some tools, a bare
            // RSAPublicKey); ring wants the bare RSAPublicKey.
            let public = rsa::PublicKey::from_public_key_der(&key)
                .or_else(|_| rsa::PublicKey::from_pkcs1_der(&key))
                .ok()
                .and_then(|public| public.to_pkcs1_der().ok())
                .ok_or("the published RSA key cannot be read")?;
            ring::signature::UnparsedPublicKey::new(
                &RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
                public.as_bytes(),
            )
            .verify(&data, &signature)
        }
        ("ed25519-sha256", "ed25519") => ring::signature::UnparsedPublicKey::new(&ED25519, &key)
            .verify(&Sha256::digest(&data), &signature),
        _ => return Err("the published key type does not match the signature algorithm"),
    };
    verified.map_err(|_| "the published key does not verify the signature")
}

/// Lower-case domain of the (first) `From:` header address, only when it is a
/// valid hostname (it becomes a key directory name).
pub(crate) fn from_domain(message: &[u8]) -> Option<String> {
    let address = from_address(message)?;
    let domain = address.rsplit_once('@')?.1;
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    valid_hostname(domain).then(|| domain.to_owned())
}

/// Number of `From:` header fields (RFC 5322 allows exactly one).
pub(crate) fn from_count(message: &[u8]) -> usize {
    split_message(message).map_or(0, |(headers, _)| {
        headers
            .iter()
            .filter(|field| field_name(field).eq_ignore_ascii_case("from"))
            .count()
    })
}

/// Unfolded value of the (first) `From:` header: the one webmail and IMAP
/// display, so policy checks act on the sender the reader sees.
pub(crate) fn first_from_value(message: &[u8]) -> Option<String> {
    let (headers, _) = split_message(message)?;
    let field = headers
        .iter()
        .find(|field| field_name(field).eq_ignore_ascii_case("from"))?;
    Some(field.split_once(':')?.1.replace("\r\n", ""))
}

/// True when the (first) `From:` names more than one mailbox or a group: a `,`
/// or `:` outside quoted strings, comments and angle brackets, or an
/// unterminated quote, comment or angle bracket. Such a From could show one
/// address to the reader while another one is checked or signed.
///
/// Text after the angle-addr (`<a@ok.example> b@victim.example`) counts too:
/// it is no part of one mailbox and a reader may show it. Only submission
/// refuses on this; inbound checks still match the angle-addr.
pub(crate) fn from_has_multiple_mailboxes(message: &[u8]) -> bool {
    first_from_value(message).is_some_and(|value| {
        !single_mailbox(&value) || addr_spec_parts(&value).is_some_and(|(_, trailing)| trailing)
    })
}

fn single_mailbox(value: &str) -> bool {
    let (mut quoted, mut escaped, mut comment, mut angle) = (false, false, 0usize, false);
    let mut closed = false;
    let mut saw_at_outside = false;
    for c in value.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' if quoted || comment > 0 => escaped = true,
            '"' if comment == 0 => quoted = !quoted,
            '(' if !quoted => comment += 1,
            ')' if !quoted && comment > 0 => comment -= 1,
            '@' if !quoted && comment == 0 && !angle => saw_at_outside = true,
            // A second angle-addr (`A <a@x> B <b@y>`) is a second mailbox.
            '<' if !quoted && comment == 0 && closed => return false,
            // Unquoted `@` in display name before `<...>` confuses readers.
            '<' if !quoted && comment == 0 && saw_at_outside => return false,
            '<' if !quoted && comment == 0 => angle = true,
            '>' if !quoted && comment == 0 && angle => {
                angle = false;
                closed = true;
            }
            '>' if !quoted && comment == 0 => angle = false,
            ',' | ':' if !quoted && comment == 0 && !angle => return false,
            _ => {}
        }
    }
    !quoted && comment == 0 && !angle
}

/// The addr-spec of one mailbox: the angle-addr outside quoted strings and
/// comments, or else the whole comment-free value, which must then be one
/// token. Brackets inside a display name or comment are text, so
/// `"A <x@y>" <z@w>` and `z@w (A <x@y>)` both yield `z@w`.
pub(crate) fn addr_spec(value: &str) -> Option<String> {
    addr_spec_parts(value).map(|(address, _)| address)
}

/// [`addr_spec`] and whether non-comment text follows the angle-addr.
fn addr_spec_parts(value: &str) -> Option<(String, bool)> {
    let mut trailing = false;
    let (mut quoted, mut escaped, mut comment) = (false, false, 0usize);
    let (mut bare, mut angle, mut in_angle) = (String::new(), None::<String>, false);
    for c in value.chars() {
        let keep = if escaped {
            escaped = false;
            comment == 0
        } else {
            match c {
                '\\' if quoted || comment > 0 => {
                    escaped = true;
                    comment == 0
                }
                '"' if comment == 0 => {
                    quoted = !quoted;
                    true
                }
                '(' if !quoted => {
                    comment += 1;
                    false
                }
                ')' if !quoted && comment > 0 => {
                    comment -= 1;
                    false
                }
                '<' if !quoted && comment == 0 => {
                    if angle.is_some() {
                        return None; // two angle-addrs: which one would a reader see?
                    }
                    angle = Some(String::new());
                    in_angle = true;
                    false
                }
                '>' if !quoted && comment == 0 && in_angle => {
                    in_angle = false;
                    false
                }
                _ => comment == 0,
            }
        };
        if keep {
            match angle.as_mut() {
                Some(inner) if in_angle => inner.push(c),
                Some(_) if !c.is_whitespace() => {
                    trailing = true;
                    bare.push(c);
                }
                _ => bare.push(c),
            }
        }
    }
    if let Some(inner) = angle {
        return Some((inner, trailing));
    }
    let bare = bare.trim();
    (!bare.contains(char::is_whitespace)).then(|| (bare.to_owned(), false))
}

/// Lower-case address of the (first) `From:` header, if it names exactly one
/// mailbox (see [`from_has_multiple_mailboxes`]).
pub(crate) fn from_address(message: &[u8]) -> Option<String> {
    let value = first_from_value(message)?;
    if !single_mailbox(&value) {
        return None;
    }
    let address = addr_spec(&value)?.trim().to_ascii_lowercase();
    let (local, domain) = address.rsplit_once('@')?;
    (!local.is_empty() && !domain.is_empty()).then_some(address)
}

/// Every lower-case address token of every `From:` field, as mail clients
/// read it: block checks use it, so a header [`from_address`] refuses (raw
/// 8-bit bytes, no blank line, several mailboxes) cannot hide a sender.
/// Never use it to trust a sender.
pub(crate) fn from_addresses(message: &[u8]) -> Vec<String> {
    crate::mime::header_fields(crate::mime::split(message).0)
        .iter()
        .filter(|(name, _)| name == "from")
        .flat_map(|(_, value)| {
            value.split(|c: char| c.is_whitespace() || "<>,;:()\"[]".contains(c))
        })
        .filter(|token| token.contains('@'))
        .map(str::to_ascii_lowercase)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_with_text_after_the_angle_addr_or_two_angle_addrs_is_refused() {
        let from = |value: &str| format!("From: {value}\r\nSubject: s\r\n\r\nb\r\n").into_bytes();
        assert_eq!(
            from_address(&from("Alice <alice@ok.example>")).as_deref(),
            Some("alice@ok.example")
        );
        assert_eq!(
            from_address(&from("<alice@ok.example> (comment)  ")).as_deref(),
            Some("alice@ok.example")
        );
        // Submission refuses text after the angle-addr ...
        assert!(from_has_multiple_mailboxes(&from(
            "<alice@ok.example> admin@victim.example"
        )));
        assert!(from_has_multiple_mailboxes(&from(
            "<alice@ok.example> \"x\""
        )));
        assert!(!from_has_multiple_mailboxes(&from(
            "<alice@ok.example> (c)"
        )));
        // ... while inbound checks (rules, block lists) still see the
        // angle-addr, so a block on it cannot be dodged this way.
        assert_eq!(
            from_address(&from("<spam@bad.example> x")).as_deref(),
            Some("spam@bad.example")
        );
        assert!(from_has_multiple_mailboxes(&from(
            "A <a@ok.example> B <b@victim.example>"
        )));
        assert!(!from_has_multiple_mailboxes(&from(
            "\"A <x@y>\" <a@ok.example>"
        )));
    }

    #[test]
    fn lenient_from_addresses_survive_what_the_strict_parser_refuses() {
        for message in [
            &b"X-Raw: \xff\r\nFrom: Spam <spam@bad.example>\r\n\r\nb\r\n"[..],
            b"From: a@ok.example, Spam <SPAM@bad.example>\r\n\r\nb\r\n",
            b"From: spam@bad.example\r\nSubject: headers only\r\n",
        ] {
            assert_eq!(from_address(message), None);
            assert!(from_addresses(message).contains(&"spam@bad.example".to_owned()));
        }
    }

    #[test]
    fn check_all_reports_each_key_directory() {
        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join("good.test");
        std::fs::create_dir_all(&good).unwrap();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(pkcs8.as_ref())
        );
        std::fs::write(good.join("private"), pem).unwrap();
        std::fs::write(good.join("selector"), "s1\n").unwrap();
        let bad = dir.path().join("bad.test");
        std::fs::create_dir_all(&bad).unwrap();
        std::fs::write(bad.join("private"), "garbage").unwrap();
        std::fs::create_dir_all(dir.path().join("nokey.test")).unwrap();
        let report = DkimSigner::new(dir.path()).check_all();
        assert_eq!(
            report,
            vec![
                ("bad.test".to_owned(), Err(DkimError::InvalidKey)),
                ("good.test".to_owned(), Ok("s1".to_owned())),
            ]
        );
    }
    use ring::signature::{
        ED25519, RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY, UnparsedPublicKey,
    };

    /// Independent check: verify a signed message's first DKIM-Signature.
    fn verify(message: &[u8], public_key: &[u8], rsa: bool) -> bool {
        assert!(!from_has_multiple_mailboxes(
            b"From: \"a@b\" <alice@example.test>\r\n\r\nbody"
        ));
        assert!(from_has_multiple_mailboxes(
            b"From: spoof@evil.test <alice@example.test>\r\n\r\nbody"
        ));
        let (headers, body) = split_message(message).unwrap();
        let signature = headers[0];
        let tags: std::collections::HashMap<String, String> = signature
            .split_once(':')
            .unwrap()
            .1
            .replace("\r\n", "")
            .split(';')
            .filter_map(|tag| {
                let (k, v) = tag.split_once('=')?;
                Some((
                    k.trim().to_owned(),
                    v.chars().filter(|c| !c.is_whitespace()).collect(),
                ))
            })
            .collect();
        let bh =
            base64::engine::general_purpose::STANDARD.encode(Sha256::digest(relaxed_body(body)));
        if tags["bh"] != bh {
            return false;
        }
        let names: Vec<&str> = tags["h"].split(':').collect();
        // The signature field with its b= value removed.
        let b_start = signature
            .match_indices("b=")
            .find(|(i, _)| {
                *i > 0 && matches!(signature.as_bytes()[i - 1], b' ' | b'\t' | b'\n' | b';')
            })
            .unwrap()
            .0
            + 2;
        let b_end = signature[b_start..]
            .find(';')
            .map_or(signature.len(), |i| b_start + i);
        let unsigned = format!("{}{}", &signature[..b_start], &signature[b_end..]);
        let data = header_hash_input(&headers[1..], &names, &unsigned);
        let sig = base64::engine::general_purpose::STANDARD
            .decode(&tags["b"])
            .unwrap();
        if rsa {
            UnparsedPublicKey::new(&RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY, public_key)
                .verify(&data, &sig)
                .is_ok()
        } else {
            UnparsedPublicKey::new(&ED25519, public_key)
                .verify(&Sha256::digest(&data), &sig)
                .is_ok()
        }
    }

    const RFC8463_BODY: &str = "From: Joe SixPack <joe@football.example.com>\r\nTo: Suzie Q <suzie@shopping.example.net>\r\nSubject: Is dinner ready?\r\nDate: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)\r\nMessage-ID: <20030712040037.46341.5F8J@football.example.com>\r\n\r\nHi.\r\n\r\nWe lost the game.  Are you hungry yet?\r\n\r\nJoe.\r\n\r\n";
    const RFC8463_ED25519_SIG: &str = "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed;\r\n d=football.example.com; i=@football.example.com;\r\n q=dns/txt; s=brisbane; t=1528637909; h=from : to :\r\n subject : date : message-id : from : subject : date;\r\n bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;\r\n b=/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11Bus\r\n Fa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==\r\n";
    const RFC8463_RSA_SIG: &str = "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;\r\n d=football.example.com; i=@football.example.com;\r\n q=dns/txt; s=test; t=1528637909; h=from : to : subject :\r\n date : message-id : from : subject : date;\r\n bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;\r\n b=F45dVWDfMbQDGHJFlXUNB2HKfbCeLRyhDXgFpEL8GwpsRe0IeIixNTe3\r\n DhCVlUrSjV4BwcVcOF6+FF3Zo9Rpo1tFOeS9mPYQTnGdaSGsgeefOsk2Jz\r\n dA+L10TeYt9BgDfQNZtKdN1WO//KgIqXP7OdEFE4LjFYNcUxZQ4FADY+8=\r\n";
    const RFC8463_ED25519_PUB: &str = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
    const RFC8463_ED25519_SEED: &str = "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=";
    // SubjectPublicKeyInfo from the RFC; ring wants the inner RSAPublicKey.
    const RFC8463_RSA_SPKI: &str = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWRiGs5V6NpP3idY6Wk08a5qhdR6wy5bdOKb2jLQiY/J16JYi0Qvx/byYzCNb3W91y3FutACDfzwQ/BC/e/8uBsCR+yz1Lxj+PL6lHvqMKrM3rG4hstT5QjvHO9PzoxZyVYLzBfO2EeC3Ip3G+2kryOTIKT+l/K4w3QIDAQAB";

    fn b64(value: &str) -> Vec<u8> {
        base64::engine::general_purpose::STANDARD
            .decode(value)
            .unwrap()
    }

    #[test]
    fn canonicalization_verifies_the_rfc8463_reference_signatures() {
        let ed = format!("{RFC8463_ED25519_SIG}{RFC8463_BODY}");
        assert!(verify(ed.as_bytes(), &b64(RFC8463_ED25519_PUB), false));
        let rsa = format!("{RFC8463_RSA_SIG}{RFC8463_BODY}");
        // Skip the 22-byte SPKI prefix of a 1024-bit key to get RSAPublicKey.
        assert!(verify(rsa.as_bytes(), &b64(RFC8463_RSA_SPKI)[22..], true));
        // A changed body breaks the reference signature.
        let tampered = rsa.replace("hungry", "Hungry");
        assert!(!verify(
            tampered.as_bytes(),
            &b64(RFC8463_RSA_SPKI)[22..],
            true
        ));
    }

    #[test]
    fn signer_output_verifies_and_oversigns_from() {
        let seed = b64(RFC8463_ED25519_SEED);
        let key = DkimKey::Ed25519(
            Ed25519KeyPair::from_seed_and_public_key(&seed, &b64(RFC8463_ED25519_PUB)).unwrap(),
        );
        let message = "Received: from x\r\n\tby y; now\r\nFrom: Joe <joe@football.example.com>\r\nTo: a@b.example\r\nSubject:   folded\r\n  subject \r\n\r\nbody  text \r\n\r\n\r\n";
        let header = signature_header(
            message.as_bytes(),
            "football.example.com",
            "brisbane",
            &key,
            1,
        )
        .unwrap();
        assert!(
            header.contains("h=from:from:to:to:cc:subject:subject:reply-to;"),
            "{header}"
        );
        assert!(header.lines().all(|line| line.len() < 998));
        let signed = format!("{header}{message}");
        assert!(verify(signed.as_bytes(), &b64(RFC8463_ED25519_PUB), false));
        // Adding a second From header (an injection) breaks it.
        let injected = signed.replace("To: a@b.example", "To: a@b.example\r\nFrom: evil@x.example");
        assert!(!verify(
            injected.as_bytes(),
            &b64(RFC8463_ED25519_PUB),
            false
        ));
        // So does adding the absent Reply-To.
        let injected = signed.replace(
            "To: a@b.example",
            "To: a@b.example\r\nReply-To: evil@x.example",
        );
        assert!(!verify(
            injected.as_bytes(),
            &b64(RFC8463_ED25519_PUB),
            false
        ));
        // Every present signed name is over-signed: a second To breaks it...
        let injected = format!("{header}To: other@x.example\r\n{message}");
        assert!(!verify(
            injected.as_bytes(),
            &b64(RFC8463_ED25519_PUB),
            false
        ));
        // ...while a hop may add a missing Message-ID or Date.
        for added in ["Message-ID: <added@relay.example>", "Date: Sun, 6 Dec 2026"] {
            let added = format!("{header}{added}\r\n{message}");
            assert!(verify(added.as_bytes(), &b64(RFC8463_ED25519_PUB), false));
        }
        // A list may add its own List-Unsubscribe to a message that had none...
        let listed = format!("{header}List-Unsubscribe: <https://l.example/u>\r\n{message}");
        assert!(verify(listed.as_bytes(), &b64(RFC8463_ED25519_PUB), false));
        // ...but one we sent is signed, and a second one breaks the signature.
        let message = format!(
            "List-Unsubscribe: <https://a.example/u>\r\nSender: s@football.example.com\r\n{message}"
        );
        let header = signature_header(
            message.as_bytes(),
            "football.example.com",
            "brisbane",
            &key,
            1,
        )
        .unwrap();
        assert!(
            header
                .replace("\r\n\t", "")
                .contains(":sender:sender:list-unsubscribe:list-unsubscribe;"),
            "{header}"
        );
        assert!(verify(
            format!("{header}{message}").as_bytes(),
            &b64(RFC8463_ED25519_PUB),
            false
        ));
        let injected = format!("{header}List-Unsubscribe: <https://evil.example/u>\r\n{message}");
        assert!(!verify(
            injected.as_bytes(),
            &b64(RFC8463_ED25519_PUB),
            false
        ));
    }

    #[test]
    fn many_repeated_fields_keep_the_signature_lines_short() {
        let key = DkimKey::Ed25519(
            Ed25519KeyPair::from_seed_and_public_key(
                &b64(RFC8463_ED25519_SEED),
                &b64(RFC8463_ED25519_PUB),
            )
            .unwrap(),
        );
        let cc: String = (0..80)
            .map(|n| format!("Cc: person{n}@b.example\r\n"))
            .collect();
        let message = format!("From: joe@football.example.com\r\n{cc}Subject: s\r\n\r\nbody\r\n");
        let header = signature_header(
            message.as_bytes(),
            "football.example.com",
            "brisbane",
            &key,
            1,
        )
        .unwrap();
        let unfolded = header.replace("\r\n\t", "");
        let names = unfolded
            .split("; h=")
            .nth(1)
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        assert_eq!(names.split(':').filter(|name| *name == "cc").count(), 81);
        assert!(header.lines().all(|line| line.len() < 100), "{header}");
        let signed = format!("{header}{message}");
        assert!(verify(signed.as_bytes(), &b64(RFC8463_ED25519_PUB), false));
        let injected = signed.replace("Subject: s", "Cc: evil@x.example\r\nSubject: s");
        assert!(!verify(
            injected.as_bytes(),
            &b64(RFC8463_ED25519_PUB),
            false
        ));
    }

    #[test]
    fn signer_uses_the_haraka_key_layout_and_skips_unknown_domains() {
        let dir = tempfile::tempdir().unwrap();
        let domain = dir.path().join("example.test");
        std::fs::create_dir(&domain).unwrap();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(pkcs8.as_ref())
        );
        std::fs::write(domain.join("private"), pem).unwrap();
        std::fs::write(domain.join("selector"), "mail\n").unwrap();
        let signer = DkimSigner::new(dir.path());
        let message = b"From: \"A\" <a@Example.TEST>\r\nSubject: s\r\n\r\nx\r\n";
        let signed = String::from_utf8(signer.sign(message, 5).unwrap().unwrap()).unwrap();
        assert!(signed.starts_with(
            "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed; d=example.test; s=mail;"
        ));
        let public = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        assert!(verify(
            signed.as_bytes(),
            ring::signature::KeyPair::public_key(&public).as_ref(),
            false
        ));
        assert_eq!(
            signer.sign(b"From: b@other.test\r\n\r\nx\r\n", 5).unwrap(),
            None
        );
        std::fs::write(domain.join("selector"), "bad selector").unwrap();
        assert_eq!(signer.sign(message, 5), Err(DkimError::InvalidSelector));
    }

    #[test]
    fn traversal_from_domains_never_name_a_key_directory() {
        for from in [
            "a@..",
            "a@../x",
            "a@x/../y",
            "a@..x",
            "a@x..y",
            "a@-x.test",
            "a@x\\y",
            "a@.",
        ] {
            let message = format!("From: {from}\r\n\r\nx\r\n");
            assert_eq!(from_domain(message.as_bytes()), None, "{from}");
        }
        assert_eq!(
            from_domain(b"From: a@Mail.Example.TEST.\r\n\r\nx\r\n").as_deref(),
            Some("mail.example.test")
        );
        // A key directory named `..` next to the key root is never read.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("keys");
        std::fs::create_dir(&root).unwrap();
        assert!(matches!(DkimSigner::new(root.clone()).load(".."), Ok(None)));
    }

    // A 2048-bit PKCS#1 key (the format DKIM admin writes) with the header and
    // SPKI produced on the rsa 0.9 tree: a dependency bump must not change them.
    const GOLDEN_RSA_PKCS1: &str = "-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAqNSntGjvsfHA+TRmCeI/Lvv4IO8zFmXpC+E14uv43+OGWTtF
UQEADR7diJxF2jCsAlSjitxwOjLl1qySpjj5hg2qGI/EyD1NJlkU0l4Vg2Moox4R
9Wczr3ZRLU1YbRPZEmzGo5YbZ40UWUS5uGLY7RH/sYAGInfrocwgISK2Cib6VkHv
N84DaHWy7J0RIX2xsZ85nHlp7eYUFGGbMQqfXtML9DiCxmbxV4MwSwauSQcNefUC
TOFRsDU1SSg2m/aa0YcF7dWvBasWdWxks3tbeFC+Z5REVRVng/IQgLFvdN3Bmrkp
vYYZAnsbniCJyaUVYfpDGoz1/xhNBq3n7Hh0LwIDAQABAoIBAAJnY6WKpAyEhjC9
cwdlomxmnCJVu2GH2jY1ItXfzxPa1Fnsz/v8mSi5k0gFFOCgHw85+zJSu9NAUC8C
Lk2jUNtOAPUkqXLCEt8BgCflX91Qu4ierR/ItEHULWYsI57FP0IhZtG9vHQ+82gt
Er3jlbBOcp5X+LiSSEYFQs19QFpiuGHQrIem0VLAWYlv64MIpD4mTG6cJzysRbn7
AltiWdy+fXJUJNHZShpXtnOoTWCX6KTCcFXcyxcksqi0dTNKa/dzrDqYBuew0v7w
t6FaLoMjnzDGE4H5dz9ZOJxxvEmVAKMPg1BPADQ1WfrRsy0AvY90ci1N8HwdqHfz
r2h6Sl0CgYEA5ACBnU6aRXJskURCdI/5BeVP7+8l3D5DWfZcisICnq4352PaxseH
rdm3K+3uqaM9stGa+wet4U5+dlUW8dljGDzb5nHUGiH1sNnZN/p5KWAWQLi/hmTN
uDOSb/e+ed4FUkwNT/rNYE/c/BBPhCsKZ/acsMe5sp91gCEcegRRkvMCgYEAvZAI
rU2BCfw1+E17tXvqTUgaJ6vLSLlPV3ijXh1bYqqywkYhoyg0qPy7QE5SYadd2J9Z
vZBV9PT4QYrspQ+yFCRpRLJxbUMODvee/VElctbJIk4mx+A5yDSZQBUuRCbFeE5R
g4p+nppF7rlQIbi2+tSZd45jY4gMyTzd701uENUCgYEAhtsRzuRN9SOPuYBBOkZp
ySXv2P9/Sjx9g7lm1R+ZgxeSs0bpgMdFpftvDwmlLysBdEHrw+yv2OKfhAgiERw+
M3jTrALJrEdH1bmUdDqu7V0K7G8ZwTjgQMIoLBfBzr0WMq4O9a5nST8Tevd+wLLg
bct8tEb9u/v6+LUc7cKeKScCgYAgL+zJQHfAskqXttBiqH/IT43hXpJN7ulB+QIE
YQe7YTCpPC9J/PG0H/XLnYDvg/OzbJtYTMHLrizZNDWqcVfTg7s8JvCLlO82K2Wb
rcOmFEJiyNJc7f3huMyszOvmNo8hNmsw4rtNQvTM7Dpm/25SePb2Df9iTx+cq/Ej
SQp/YQKBgAbWHHV6LXEa9w0zEqv3ASC/x0AngV63YHJQNRpVlhLwQ1VKENO/eLvu
UMcr+7/oitm31SUBNNE8n7//mZIVbOpwtqVAQkT9Yo6IpH68MeOTullABupYiHFh
0TbTD0M46YHVNM6ZGkUpTZuhnLhRGdNG0LDxQyqqqpFq/e1SYdG4
-----END RSA PRIVATE KEY-----
";
    const GOLDEN_RSA_HEADER: &str = "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.test; s=golden;\r\n\tt=1700000000; h=from:from:to:to:cc:subject:subject:reply-to;\r\n\tbh=Ck5SoRNWUpSR4X0COv7R5ub2pUTtl6xz4dTFz++ji4M=;\r\n\tb=iY9cb4iIOw+FM2kcfZySWBJ13WBBW6T823JzodLw8aeftfLUOWGJiDt+7hk4rV6FLUB7HVLwPq/8NexUKGnn10BWcKCPCj1fgxkllTXsVsNUSArmF6pvPWgDdyYgs3r3G2A429OwOlN7ARkYjW45nC05dKRWRauSgHEfiqgEhDD9/wRvlTZEczTIf7f1oANgbom4d4SurjXoxhMlM2Jv+1qPh3lcewJd2YbCngJIhMpMot4ZuXqkzOURxYgIaTJPasuq/L32Pz63nJOvaolVc5hFDIgLtvyU8KfizGfvHQ6N81vE4q+m+Jqyui1NLL8Hsk2yQ/FX3itVoblfLAPclw==\r\n";
    const GOLDEN_RSA_SPKI: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAqNSntGjvsfHA+TRmCeI/Lvv4IO8zFmXpC+E14uv43+OGWTtFUQEADR7diJxF2jCsAlSjitxwOjLl1qySpjj5hg2qGI/EyD1NJlkU0l4Vg2Moox4R9Wczr3ZRLU1YbRPZEmzGo5YbZ40UWUS5uGLY7RH/sYAGInfrocwgISK2Cib6VkHvN84DaHWy7J0RIX2xsZ85nHlp7eYUFGGbMQqfXtML9DiCxmbxV4MwSwauSQcNefUCTOFRsDU1SSg2m/aa0YcF7dWvBasWdWxks3tbeFC+Z5REVRVng/IQgLFvdN3BmrkpvYYZAnsbniCJyaUVYfpDGoz1/xhNBq3n7Hh0LwIDAQAB";

    #[test]
    fn rsa_signature_and_key_encoding_are_stable() {
        let dir = tempfile::tempdir().unwrap();
        let domain = dir.path().join("example.test");
        std::fs::create_dir(&domain).unwrap();
        std::fs::write(domain.join("private"), GOLDEN_RSA_PKCS1).unwrap();
        std::fs::write(domain.join("selector"), "golden\n").unwrap();
        let message =
            b"From: A <a@example.test>\r\nTo: b@example.test\r\nSubject: s\r\n\r\nbody\r\n";
        let signed = DkimSigner::new(dir.path())
            .sign(message, 1_700_000_000)
            .unwrap()
            .unwrap();
        let header = std::str::from_utf8(&signed[..signed.len() - message.len()]).unwrap();
        assert_eq!(header, GOLDEN_RSA_HEADER);
        use rsa::pkcs1::{DecodeRsaPrivateKey, EncodeRsaPrivateKey, LineEnding};
        use rsa::pkcs8::EncodePublicKey;
        let key = rsa::PrivateKey::from_pkcs1_pem(GOLDEN_RSA_PKCS1).unwrap();
        assert_eq!(
            key.to_pkcs1_pem(LineEnding::LF).unwrap().as_str(),
            GOLDEN_RSA_PKCS1
        );
        let spki = key.to_public_key().to_public_key_der().unwrap();
        let spki = base64::engine::general_purpose::STANDARD.encode(spki.as_bytes());
        assert_eq!(spki, GOLDEN_RSA_SPKI);
        let record = format!("v=DKIM1; k=rsa; p={spki}");
        verify_field(&signed, 0, &record).unwrap();
    }

    #[test]
    fn relaxed_body_rules() {
        assert_eq!(relaxed_body(b""), b"");
        assert_eq!(relaxed_body(b"\r\n\r\n"), b"");
        assert_eq!(relaxed_body(b" a \t b \r\n\r\n"), b" a b\r\n");
        assert_eq!(relaxed_body(b"no newline"), b"no newline\r\n");
        for sample in [
            &b""[..],
            b"\r\n\r\n",
            b" a \t b \r\n\r\n",
            b" a \t b \r\n\r\nc \t\r\n\r\n",
            b"no newline",
            b"  \t  \r\nline\r\n\r\n",
        ] {
            assert_eq!(
                relaxed_body_hash(sample),
                <[u8; 32]>::from(Sha256::digest(relaxed_body(sample)))
            );
            assert_eq!(
                simple_body_hash(sample),
                <[u8; 32]>::from(Sha256::digest(simple_body(sample)))
            );
        }
    }
}
