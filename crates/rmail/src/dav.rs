//! Bounded WebDAV, CalDAV, and CardDAV protocol foundation.
//!
//! This module provides protocol abstractions, a safe XML tokenizer/parser,
//! typed preconditions, a resource store trait, an in-memory test store,
//! and a request engine for WebDAV (RFC 4918), CalDAV (RFC 4791), CardDAV (RFC 6352),
//! and WebDAV Sync (RFC 6578).
//!
//! No network, no filesystem I/O, no unsafe code, and strictly bounded memory.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::str::FromStr;

use md5::{Digest, Md5};

// --- Protocol Size Limits ---

/// Maximum allowed XML/HTTP request body size (1 MiB).
pub const MAX_REQUEST_BODY_SIZE: usize = 1024 * 1024;
/// Maximum allowed generated response size (4 MiB).
pub const MAX_RESPONSE_SIZE: usize = 4 * 1024 * 1024;
/// Maximum XML element nesting depth.
pub const MAX_XML_DEPTH: usize = 32;
/// Maximum number of XML elements parsed in a single document.
pub const MAX_XML_ELEMENTS: usize = 4096;
/// Maximum length of XML tag or attribute name.
pub const MAX_NAME_LEN: usize = 256;
/// Maximum length of XML text content or CDATA.
pub const MAX_TEXT_LEN: usize = 256 * 1024;
/// Maximum length of a property value string.
pub const MAX_PROPERTY_VALUE_LEN: usize = 64 * 1024;
/// Maximum length of a lock token string.
pub const MAX_LOCK_TOKEN_LEN: usize = 256;
/// Maximum length of a Destination URI.
pub const MAX_DESTINATION_LEN: usize = 2048;
/// Maximum length of a resource path.
pub const MAX_PATH_LEN: usize = 2048;
/// Maximum number of hrefs in a multiget request.
pub const MAX_MULTIGET_HREFS: usize = 256;
/// Maximum number of property names in PROPFIND.
pub const MAX_PROPFIND_PROPS: usize = 128;
/// Maximum number of updates in PROPPATCH.
pub const MAX_PROPPATCH_UPDATES: usize = 128;

// --- WebDAV Methods ---

/// WebDAV and HTTP methods supported by the protocol foundation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DavMethod {
    #[default]
    Options,
    Propfind,
    Proppatch,
    Mkcol,
    Get,
    Head,
    Put,
    Delete,
    Copy,
    Move,
    Lock,
    Unlock,
    Report,
}

impl DavMethod {
    /// String representation of the method.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Options => "OPTIONS",
            Self::Propfind => "PROPFIND",
            Self::Proppatch => "PROPPATCH",
            Self::Mkcol => "MKCOL",
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
            Self::Copy => "COPY",
            Self::Move => "MOVE",
            Self::Lock => "LOCK",
            Self::Unlock => "UNLOCK",
            Self::Report => "REPORT",
        }
    }
}

impl fmt::Display for DavMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DavMethod {
    type Err = DavError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "OPTIONS" => Ok(Self::Options),
            "PROPFIND" => Ok(Self::Propfind),
            "PROPPATCH" => Ok(Self::Proppatch),
            "MKCOL" => Ok(Self::Mkcol),
            "GET" => Ok(Self::Get),
            "HEAD" => Ok(Self::Head),
            "PUT" => Ok(Self::Put),
            "DELETE" => Ok(Self::Delete),
            "COPY" => Ok(Self::Copy),
            "MOVE" => Ok(Self::Move),
            "LOCK" => Ok(Self::Lock),
            "UNLOCK" => Ok(Self::Unlock),
            "REPORT" => Ok(Self::Report),
            other => Err(DavError::InvalidMethod(other.to_string())),
        }
    }
}

// --- Status Codes & Errors ---

/// HTTP / WebDAV status codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DavStatus {
    Ok = 200,
    Created = 201,
    NoContent = 204,
    MultiStatus = 207,
    BadRequest = 400,
    Forbidden = 403,
    NotFound = 404,
    MethodNotAllowed = 405,
    Conflict = 409,
    PreconditionFailed = 412,
    PayloadTooLarge = 413,
    UnsupportedMediaType = 415,
    UnprocessableEntity = 422,
    Locked = 423,
    InternalServerError = 500,
}

impl DavStatus {
    /// Numeric HTTP status code.
    pub fn code(&self) -> u16 {
        *self as u16
    }

    /// Standard HTTP reason phrase.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Created => "Created",
            Self::NoContent => "No Content",
            Self::MultiStatus => "Multi-Status",
            Self::BadRequest => "Bad Request",
            Self::Forbidden => "Forbidden",
            Self::NotFound => "Not Found",
            Self::MethodNotAllowed => "Method Not Allowed",
            Self::Conflict => "Conflict",
            Self::PreconditionFailed => "Precondition Failed",
            Self::PayloadTooLarge => "Payload Too Large",
            Self::UnsupportedMediaType => "Unsupported Media Type",
            Self::UnprocessableEntity => "Unprocessable Entity",
            Self::Locked => "Locked",
            Self::InternalServerError => "Internal Server Error",
        }
    }

    /// Full status line representation: `HTTP/1.1 <code > <reason>`.
    pub fn status_line(&self) -> String {
        format!("HTTP/1.1 {} {}", self.code(), self.reason())
    }
}

/// Typed WebDAV and protocol errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DavError {
    InvalidMethod(String),
    InvalidDepth(String),
    InvalidHeader { header: String, reason: String },
    PreconditionFailed(String),
    Locked(String),
    Conflict(String),
    NotFound(String),
    Forbidden(String),
    MethodNotAllowed(String),
    PayloadTooLarge { max: usize, actual: usize },
    UnsupportedMediaType(String),
    XmlError(XmlError),
    Internal(String),
}

impl DavError {
    /// Map error to its corresponding DavStatus.
    pub fn status(&self) -> DavStatus {
        match self {
            Self::InvalidMethod(_) => DavStatus::MethodNotAllowed,
            Self::InvalidDepth(_) | Self::InvalidHeader { .. } => DavStatus::BadRequest,
            Self::PreconditionFailed(_) => DavStatus::PreconditionFailed,
            Self::Locked(_) => DavStatus::Locked,
            Self::Conflict(_) => DavStatus::Conflict,
            Self::NotFound(_) => DavStatus::NotFound,
            Self::Forbidden(_) => DavStatus::Forbidden,
            Self::MethodNotAllowed(_) => DavStatus::MethodNotAllowed,
            Self::PayloadTooLarge { .. } => DavStatus::PayloadTooLarge,
            Self::UnsupportedMediaType(_) => DavStatus::UnsupportedMediaType,
            Self::XmlError(err) => match err {
                XmlError::ExceededMaxBytes { .. } => DavStatus::PayloadTooLarge,
                _ => DavStatus::UnprocessableEntity,
            },
            Self::Internal(_) => DavStatus::InternalServerError,
        }
    }
}

impl fmt::Display for DavError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMethod(m) => write!(f, "Invalid WebDAV method: {m}"),
            Self::InvalidDepth(d) => write!(f, "Invalid Depth header: {d}"),
            Self::InvalidHeader { header, reason } => {
                write!(f, "Invalid header '{header}': {reason}")
            }
            Self::PreconditionFailed(msg) => write!(f, "Precondition failed: {msg}"),
            Self::Locked(msg) => write!(f, "Resource locked: {msg}"),
            Self::Conflict(msg) => write!(f, "Conflict: {msg}"),
            Self::NotFound(msg) => write!(f, "Not found: {msg}"),
            Self::Forbidden(msg) => write!(f, "Forbidden: {msg}"),
            Self::MethodNotAllowed(msg) => write!(f, "Method not allowed: {msg}"),
            Self::PayloadTooLarge { max, actual } => {
                write!(f, "Payload too large: actual {actual} bytes, max {max}")
            }
            Self::UnsupportedMediaType(msg) => write!(f, "Unsupported media type: {msg}"),
            Self::XmlError(e) => write!(f, "XML error: {e}"),
            Self::Internal(msg) => write!(f, "Internal error: {msg}"),
        }
    }
}

impl std::error::Error for DavError {}

impl From<XmlError> for DavError {
    fn from(err: XmlError) -> Self {
        Self::XmlError(err)
    }
}

/// Typed XML tokenizer and parsing errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XmlError {
    ExceededMaxBytes { limit: usize, actual: usize },
    ExceededMaxDepth { limit: usize },
    ExceededMaxElements { limit: usize },
    ExceededMaxNameLength { limit: usize },
    ExceededMaxTextLength { limit: usize },
    UnexpectedEof,
    MalformedTag(String),
    MismatchedClosingTag { expected: String, found: String },
    UnclosedCData,
    UnclosedComment,
    InvalidEntity(String),
    InvalidCharacter(char),
    InvalidNamespace(String),
    EmptyDocument,
}

impl fmt::Display for XmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExceededMaxBytes { limit, actual } => {
                write!(f, "XML body size {actual} exceeded limit {limit}")
            }
            Self::ExceededMaxDepth { limit } => {
                write!(f, "XML depth exceeded limit {limit}")
            }
            Self::ExceededMaxElements { limit } => {
                write!(f, "XML element count exceeded limit {limit}")
            }
            Self::ExceededMaxNameLength { limit } => {
                write!(f, "XML tag or attribute name length exceeded limit {limit}")
            }
            Self::ExceededMaxTextLength { limit } => {
                write!(f, "XML text content length exceeded limit {limit}")
            }
            Self::UnexpectedEof => write!(f, "Unexpected EOF in XML stream"),
            Self::MalformedTag(msg) => write!(f, "Malformed tag: {msg}"),
            Self::MismatchedClosingTag { expected, found } => {
                write!(
                    f,
                    "Mismatched closing tag: expected <{expected}>, found </{found}>"
                )
            }
            Self::UnclosedCData => write!(f, "Unclosed CDATA section"),
            Self::UnclosedComment => write!(f, "Unclosed XML comment"),
            Self::InvalidEntity(ent) => write!(f, "Invalid entity: {ent}"),
            Self::InvalidCharacter(c) => write!(f, "Invalid XML character: {c}"),
            Self::InvalidNamespace(ns) => write!(f, "Invalid or undeclared namespace prefix: {ns}"),
            Self::EmptyDocument => write!(f, "Empty XML document"),
        }
    }
}

impl std::error::Error for XmlError {}

// --- Depth and Header Enums ---

/// WebDAV Depth header (RFC 4918 Section 10.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Depth {
    Zero,
    One,
    Infinity,
}

impl Depth {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Zero => "0",
            Self::One => "1",
            Self::Infinity => "infinity",
        }
    }
}

impl fmt::Display for Depth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Depth {
    type Err = DavError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "0" => Ok(Self::Zero),
            "1" => Ok(Self::One),
            "infinity" => Ok(Self::Infinity),
            other => Err(DavError::InvalidDepth(other.to_string())),
        }
    }
}

/// Request headers parsed for WebDAV semantics.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DavHeaders {
    pub depth: Option<Depth>,
    pub destination: Option<String>,
    pub overwrite: Option<bool>,
    pub if_match: Option<String>,
    pub if_none_match: Option<String>,
    pub lock_token: Option<String>,
    pub if_header: Option<String>,
    pub content_type: Option<String>,
    pub timeout: Option<String>,
}

impl DavHeaders {
    /// Parse overwrite header string ("T" / "F"). Default is true.
    pub fn parse_overwrite(raw: Option<&str>) -> Result<bool, DavError> {
        match raw.map(|s| s.trim()) {
            None => Ok(true),
            Some("T") | Some("t") => Ok(true),
            Some("F") | Some("f") => Ok(false),
            Some(other) => Err(DavError::InvalidHeader {
                header: "Overwrite".to_string(),
                reason: format!("Expected 'T' or 'F', got '{other}'"),
            }),
        }
    }

    /// Parse Destination header. Validates length and returns normalized path.
    pub fn parse_destination(raw: &str) -> Result<String, DavError> {
        let trimmed = raw.trim();
        if trimmed.len() > MAX_DESTINATION_LEN {
            return Err(DavError::PayloadTooLarge {
                max: MAX_DESTINATION_LEN,
                actual: trimmed.len(),
            });
        }
        if trimmed.is_empty() {
            return Err(DavError::InvalidHeader {
                header: "Destination".to_string(),
                reason: "Destination header cannot be empty".to_string(),
            });
        }
        // Extract path component if it is an absolute URI
        let path = if let Some(idx) = trimmed.find("://") {
            let after_scheme = &trimmed[idx + 3..];
            if let Some(slash_idx) = after_scheme.find('/') {
                &after_scheme[slash_idx..]
            } else {
                "/"
            }
        } else {
            trimmed
        };
        normalize_path(path)
    }

    /// Extract lock token from `Lock-Token` header: `<opaquelocktoken:...>`
    pub fn parse_lock_token_header(raw: &str) -> Result<String, DavError> {
        let trimmed = raw.trim();
        if trimmed.len() > MAX_LOCK_TOKEN_LEN {
            return Err(DavError::PayloadTooLarge {
                max: MAX_LOCK_TOKEN_LEN,
                actual: trimmed.len(),
            });
        }
        let token = if trimmed.starts_with('<') && trimmed.ends_with('>') {
            &trimmed[1..trimmed.len() - 1]
        } else {
            trimmed
        };
        if token.is_empty() {
            return Err(DavError::InvalidHeader {
                header: "Lock-Token".to_string(),
                reason: "Empty lock token".to_string(),
            });
        }
        Ok(token.to_string())
    }

    /// Extract all lock tokens and ETags from the `If` header (RFC 4918 Section 10.4).
    pub fn parse_if_tokens(raw: &str) -> Vec<String> {
        let mut tokens = Vec::new();
        let mut in_bracket = false;
        let mut current = String::new();
        for c in raw.chars() {
            match c {
                '<' => {
                    in_bracket = true;
                    current.clear();
                }
                '>' => {
                    if in_bracket {
                        in_bracket = false;
                        if !current.is_empty() {
                            tokens.push(current.clone());
                        }
                    }
                }
                _ => {
                    if in_bracket {
                        current.push(c);
                    }
                }
            }
        }
        tokens
    }

    /// Collect all supplied lock tokens from `lock_token` and `if_header`.
    pub fn all_supplied_tokens(&self) -> HashSet<String> {
        let mut set = HashSet::new();
        if let Some(ref lt) = self.lock_token
            && let Ok(tok) = Self::parse_lock_token_header(lt)
        {
            set.insert(tok);
        }
        if let Some(ref if_hdr) = self.if_header {
            for tok in Self::parse_if_tokens(if_hdr) {
                set.insert(tok);
            }
        }
        set
    }
}

// --- Path Normalization ---

/// Normalize a WebDAV path (must start with '/', removes duplicate slashes, checks bounds).
pub fn normalize_path(path: &str) -> Result<String, DavError> {
    let trimmed = path.trim();
    if trimmed.len() > MAX_PATH_LEN {
        return Err(DavError::PayloadTooLarge {
            max: MAX_PATH_LEN,
            actual: trimmed.len(),
        });
    }
    if !trimmed.starts_with('/') {
        return Err(DavError::InvalidHeader {
            header: "Path".to_string(),
            reason: format!("Path must be absolute, got: '{trimmed}'"),
        });
    }

    let is_dir = trimmed.ends_with('/') && trimmed.len() > 1;
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if parts.pop().is_none() {
                return Err(DavError::InvalidHeader {
                    header: "Path".to_string(),
                    reason: "Path traversal outside root".to_string(),
                });
            }
        } else {
            parts.push(seg);
        }
    }

    let mut out = String::from("/");
    out.push_str(&parts.join("/"));
    if is_dir && !out.ends_with('/') {
        out.push('/');
    }
    Ok(out)
}

// --- XML Tokenizer, Types & Parser ---

/// XML qualified name (namespace URI and local name).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct QName {
    pub namespace: String,
    pub local_name: String,
}

impl QName {
    pub fn new(namespace: impl Into<String>, local_name: impl Into<String>) -> Self {
        Self {
            namespace: namespace.into(),
            local_name: local_name.into(),
        }
    }

    pub fn dav(name: impl Into<String>) -> Self {
        Self::new("DAV:", name)
    }

    pub fn caldav(name: impl Into<String>) -> Self {
        Self::new("urn:ietf:params:xml:ns:caldav", name)
    }

    pub fn carddav(name: impl Into<String>) -> Self {
        Self::new("urn:ietf:params:xml:ns:carddav", name)
    }
}

/// A parsed XML element with bounds checking and namespace resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlElement {
    pub qname: QName,
    pub raw_name: String,
    pub attributes: Vec<(String, String)>,
    pub children: Vec<XmlNode>,
}

impl XmlElement {
    /// Find first child element matching namespace and local name.
    pub fn find_child(&self, namespace: &str, local_name: &str) -> Option<&XmlElement> {
        self.children.iter().find_map(|node| match node {
            XmlNode::Element(el)
                if el.qname.namespace == namespace && el.qname.local_name == local_name =>
            {
                Some(el)
            }
            _ => None,
        })
    }

    /// Iterate over all child elements matching namespace and local name.
    pub fn find_children<'a>(
        &'a self,
        namespace: &'a str,
        local_name: &'a str,
    ) -> impl Iterator<Item = &'a XmlElement> {
        self.children.iter().filter_map(move |node| match node {
            XmlNode::Element(el)
                if el.qname.namespace == namespace && el.qname.local_name == local_name =>
            {
                Some(el)
            }
            _ => None,
        })
    }

    /// Get all child elements.
    pub fn child_elements(&self) -> Vec<&XmlElement> {
        self.children
            .iter()
            .filter_map(|node| match node {
                XmlNode::Element(el) => Some(el),
                _ => None,
            })
            .collect()
    }

    /// Combined text content of all direct text nodes.
    pub fn text_content(&self) -> String {
        let mut out = String::new();
        for node in &self.children {
            if let XmlNode::Text(t) = node {
                out.push_str(t);
            }
        }
        out
    }

    /// Get attribute value by name.
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Node in an XML element tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XmlNode {
    Element(XmlElement),
    Text(String),
}

/// Escapes XML special characters: `&`, `<`, `>`, `"`, `'`.
pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// Decode standard XML entities: `&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`, and numeric entities.
pub fn decode_entities(s: &str) -> Result<String, XmlError> {
    let mut res = String::with_capacity(s.len());
    let mut chars = s.char_indices();
    while let Some((i, c)) = chars.next() {
        if c == '&' {
            let rest = &s[i + 1..];
            if let Some(semi) = rest.find(';') {
                let ent = &rest[..semi];
                match ent {
                    "amp" => res.push('&'),
                    "lt" => res.push('<'),
                    "gt" => res.push('>'),
                    "quot" => res.push('"'),
                    "apos" => res.push('\''),
                    num if num.starts_with('#') => {
                        let code_str = &num[1..];
                        let code = if let Some(hex) = code_str
                            .strip_prefix('x')
                            .or_else(|| code_str.strip_prefix('X'))
                        {
                            u32::from_str_radix(hex, 16)
                        } else {
                            code_str.parse::<u32>()
                        }
                        .map_err(|_| XmlError::InvalidEntity(format!("&{ent};")))?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| XmlError::InvalidEntity(format!("&{ent};")))?;
                        res.push(ch);
                    }
                    other => return Err(XmlError::InvalidEntity(format!("&{other};"))),
                }
                for _ in 0..semi + 1 {
                    chars.next();
                }
            } else {
                return Err(XmlError::InvalidEntity("& (unterminated entity)".into()));
            }
        } else {
            res.push(c);
        }
    }
    Ok(res)
}

#[derive(Debug, PartialEq, Eq)]
enum Token {
    StartTag {
        raw_name: String,
        attributes: Vec<(String, String)>,
        self_closing: bool,
    },
    EndTag {
        raw_name: String,
    },
    Text(String),
    CData(String),
}

/// Tokenize and parse XML input with strict depth, element, and length bounds.
pub fn parse_xml(input: &str) -> Result<XmlElement, XmlError> {
    let bytes = input.as_bytes();
    if bytes.len() > MAX_REQUEST_BODY_SIZE {
        return Err(XmlError::ExceededMaxBytes {
            limit: MAX_REQUEST_BODY_SIZE,
            actual: bytes.len(),
        });
    }
    if input.trim().is_empty() {
        return Err(XmlError::EmptyDocument);
    }

    let tokens = tokenize_xml(input)?;
    build_xml_tree(tokens)
}

fn tokenize_xml(s: &str) -> Result<Vec<Token>, XmlError> {
    let mut tokens = Vec::new();
    let mut pos = 0;
    let len = s.len();

    while pos < len {
        if s[pos..].starts_with("<!--") {
            let end_idx = s[pos + 4..]
                .find("-->")
                .map(|i| pos + 4 + i + 3)
                .ok_or(XmlError::UnclosedComment)?;
            pos = end_idx;
        } else if s[pos..].starts_with("<?") {
            let end_idx = s[pos + 2..]
                .find("?>")
                .map(|i| pos + 2 + i + 2)
                .ok_or(XmlError::UnexpectedEof)?;
            pos = end_idx;
        } else if s[pos..].starts_with("<!DOCTYPE") || s[pos..].starts_with("<!doctype") {
            return Err(XmlError::MalformedTag("DOCTYPE is forbidden".to_string()));
        } else if s[pos..].starts_with("<![CDATA[") {
            let end_idx = s[pos + 9..]
                .find("]]>")
                .map(|i| pos + 9 + i)
                .ok_or(XmlError::UnclosedCData)?;
            let cdata = &s[pos + 9..end_idx];
            if cdata.len() > MAX_TEXT_LEN {
                return Err(XmlError::ExceededMaxTextLength {
                    limit: MAX_TEXT_LEN,
                });
            }
            tokens.push(Token::CData(cdata.to_string()));
            pos = end_idx + 3;
        } else if s[pos..].starts_with("</") {
            let end_idx = s[pos..]
                .find('>')
                .map(|i| pos + i)
                .ok_or(XmlError::UnexpectedEof)?;
            let raw_name = s[pos + 2..end_idx].trim();
            if raw_name.is_empty() || raw_name.contains(|c: char| c.is_whitespace()) {
                return Err(XmlError::MalformedTag(format!(
                    "Invalid end tag: {raw_name}"
                )));
            }
            if raw_name.len() > MAX_NAME_LEN {
                return Err(XmlError::ExceededMaxNameLength {
                    limit: MAX_NAME_LEN,
                });
            }
            tokens.push(Token::EndTag {
                raw_name: raw_name.to_string(),
            });
            pos = end_idx + 1;
        } else if s[pos..].starts_with('<') {
            // Start tag
            let mut in_quote: Option<char> = None;
            let mut end_idx = None;
            for (idx, ch) in s[pos..].char_indices() {
                match in_quote {
                    Some(q) => {
                        if ch == q {
                            in_quote = None;
                        }
                    }
                    None => {
                        if ch == '"' || ch == '\'' {
                            in_quote = Some(ch);
                        } else if ch == '>' {
                            end_idx = Some(pos + idx);
                            break;
                        }
                    }
                }
            }
            let end_pos = end_idx.ok_or(XmlError::UnexpectedEof)?;
            if in_quote.is_some() {
                return Err(XmlError::MalformedTag(
                    "Unterminated attribute quote".into(),
                ));
            }

            let mut tag_content = &s[pos + 1..end_pos];
            let self_closing = if tag_content.trim_end().ends_with('/') {
                tag_content = tag_content.trim_end();
                tag_content = &tag_content[..tag_content.len() - 1];
                true
            } else {
                false
            };

            let tag_content = tag_content.trim();
            if tag_content.is_empty() {
                return Err(XmlError::MalformedTag("Empty tag name".into()));
            }

            // Extract tag name and attributes
            let name_end = tag_content
                .find(|c: char| c.is_whitespace())
                .unwrap_or(tag_content.len());
            let raw_name = &tag_content[..name_end];
            if raw_name.len() > MAX_NAME_LEN {
                return Err(XmlError::ExceededMaxNameLength {
                    limit: MAX_NAME_LEN,
                });
            }

            let attr_str = &tag_content[name_end..].trim();
            let attributes = parse_attributes(attr_str)?;

            tokens.push(Token::StartTag {
                raw_name: raw_name.to_string(),
                attributes,
                self_closing,
            });
            pos = end_pos + 1;
        } else {
            // Text node
            let next_lt = s[pos..].find('<').map(|i| pos + i).unwrap_or(len);
            let text_slice = &s[pos..next_lt];
            if !text_slice.is_empty() {
                let decoded = decode_entities(text_slice)?;
                if decoded.len() > MAX_TEXT_LEN {
                    return Err(XmlError::ExceededMaxTextLength {
                        limit: MAX_TEXT_LEN,
                    });
                }
                tokens.push(Token::Text(decoded));
            }
            pos = next_lt;
        }
    }

    Ok(tokens)
}

fn parse_attributes(mut s: &str) -> Result<Vec<(String, String)>, XmlError> {
    let mut attrs = Vec::new();
    while !s.is_empty() {
        s = s.trim_start();
        if s.is_empty() {
            break;
        }
        let eq_idx = s
            .find('=')
            .ok_or_else(|| XmlError::MalformedTag(format!("Attribute without value: {s}")))?;
        let key = s[..eq_idx].trim();
        if key.is_empty() || key.contains(|c: char| c.is_whitespace()) {
            return Err(XmlError::MalformedTag(format!(
                "Invalid attribute key: {key}"
            )));
        }
        if key.len() > MAX_NAME_LEN {
            return Err(XmlError::ExceededMaxNameLength {
                limit: MAX_NAME_LEN,
            });
        }

        s = s[eq_idx + 1..].trim_start();
        let quote = s
            .chars()
            .next()
            .ok_or_else(|| XmlError::MalformedTag("Missing attribute value quote".into()))?;
        if quote != '"' && quote != '\'' {
            return Err(XmlError::MalformedTag(format!(
                "Attribute value must be quoted, found '{quote}'"
            )));
        }

        let val_end = s[1..]
            .find(quote)
            .map(|i| i + 1)
            .ok_or_else(|| XmlError::MalformedTag("Unclosed attribute quote".into()))?;
        let val_raw = &s[1..val_end];
        let val = decode_entities(val_raw)?;
        if val.len() > MAX_PROPERTY_VALUE_LEN {
            return Err(XmlError::ExceededMaxTextLength {
                limit: MAX_PROPERTY_VALUE_LEN,
            });
        }
        attrs.push((key.to_string(), val));
        s = &s[val_end + 1..];
    }
    Ok(attrs)
}

struct Frame {
    element: XmlElement,
    local_ns: Vec<(String, String)>,
}

fn build_xml_tree(tokens: Vec<Token>) -> Result<XmlElement, XmlError> {
    let mut stack: Vec<Frame> = Vec::new();
    let mut element_count = 0;
    let mut root: Option<XmlElement> = None;

    for token in tokens {
        match token {
            Token::StartTag {
                raw_name,
                attributes,
                self_closing,
            } => {
                element_count += 1;
                if element_count > MAX_XML_ELEMENTS {
                    return Err(XmlError::ExceededMaxElements {
                        limit: MAX_XML_ELEMENTS,
                    });
                }
                if stack.len() + 1 > MAX_XML_DEPTH {
                    return Err(XmlError::ExceededMaxDepth {
                        limit: MAX_XML_DEPTH,
                    });
                }

                // Extract namespaces from attributes
                let mut local_ns = Vec::new();
                for (k, v) in &attributes {
                    if k == "xmlns" {
                        local_ns.push(("".to_string(), v.clone()));
                    } else if let Some(prefix) = k.strip_prefix("xmlns:") {
                        local_ns.push((prefix.to_string(), v.clone()));
                    }
                }

                // Resolve QName
                let qname = resolve_qname(&raw_name, &stack, &local_ns)?;

                let el = XmlElement {
                    qname,
                    raw_name: raw_name.clone(),
                    attributes,
                    children: Vec::new(),
                };

                if self_closing {
                    if stack.is_empty() {
                        if root.is_some() {
                            return Err(XmlError::MalformedTag(
                                "Multiple root elements in document".into(),
                            ));
                        }
                        root = Some(el);
                    } else {
                        let top = stack.last_mut().unwrap();
                        top.element.children.push(XmlNode::Element(el));
                    }
                } else {
                    stack.push(Frame {
                        element: el,
                        local_ns,
                    });
                }
            }
            Token::EndTag { raw_name } => {
                let frame = stack.pop().ok_or_else(|| XmlError::MismatchedClosingTag {
                    expected: "none".to_string(),
                    found: raw_name.clone(),
                })?;
                if frame.element.raw_name != raw_name {
                    return Err(XmlError::MismatchedClosingTag {
                        expected: frame.element.raw_name,
                        found: raw_name,
                    });
                }
                if stack.is_empty() {
                    if root.is_some() {
                        return Err(XmlError::MalformedTag(
                            "Multiple root elements in document".into(),
                        ));
                    }
                    root = Some(frame.element);
                } else {
                    let top = stack.last_mut().unwrap();
                    top.element.children.push(XmlNode::Element(frame.element));
                }
            }
            Token::Text(text) => {
                if let Some(top) = stack.last_mut() {
                    top.element.children.push(XmlNode::Text(text));
                } else if !text.trim().is_empty() {
                    return Err(XmlError::MalformedTag("Text outside root element".into()));
                }
            }
            Token::CData(cdata) => {
                if let Some(top) = stack.last_mut() {
                    top.element.children.push(XmlNode::Text(cdata));
                } else {
                    return Err(XmlError::MalformedTag("CDATA outside root element".into()));
                }
            }
        }
    }

    if !stack.is_empty() {
        return Err(XmlError::UnexpectedEof);
    }

    root.ok_or(XmlError::EmptyDocument)
}

fn resolve_qname(
    raw_name: &str,
    stack: &[Frame],
    local_ns: &[(String, String)],
) -> Result<QName, XmlError> {
    if let Some((prefix, local)) = raw_name.split_once(':') {
        // Look up prefix
        for (p, uri) in local_ns.iter().rev() {
            if p == prefix {
                return Ok(QName::new(uri.clone(), local));
            }
        }
        for frame in stack.iter().rev() {
            for (p, uri) in frame.local_ns.iter().rev() {
                if p == prefix {
                    return Ok(QName::new(uri.clone(), local));
                }
            }
        }
        Err(XmlError::InvalidNamespace(format!(
            "Undeclared prefix: {prefix}"
        )))
    } else {
        // Look up default namespace
        for (p, uri) in local_ns.iter().rev() {
            if p.is_empty() {
                return Ok(QName::new(uri.clone(), raw_name));
            }
        }
        for frame in stack.iter().rev() {
            for (p, uri) in frame.local_ns.iter().rev() {
                if p.is_empty() {
                    return Ok(QName::new(uri.clone(), raw_name));
                }
            }
        }
        // If undeclared and matches typical WebDAV elements, fall back to "DAV:"
        let dav_defaults = [
            "propfind",
            "prop",
            "allprop",
            "propname",
            "propertyupdate",
            "set",
            "remove",
            "multistatus",
            "response",
            "href",
            "propstat",
            "status",
            "lockinfo",
            "lockscope",
            "locktype",
            "exclusive",
            "shared",
            "write",
            "owner",
            "sync-collection",
            "sync-token",
            "sync-level",
            "getetag",
            "getcontenttype",
            "getcontentlength",
            "resourcetype",
            "collection",
            "displayname",
        ];
        if dav_defaults.contains(&raw_name) {
            Ok(QName::dav(raw_name))
        } else {
            Ok(QName::new("", raw_name))
        }
    }
}

// --- WebDAV Properties and Resource Model ---

/// WebDAV property key (namespace and local name).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PropertyName {
    pub namespace: String,
    pub name: String,
}

impl PropertyName {
    pub fn new(namespace: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            namespace: namespace.into(),
            name: name.into(),
        }
    }

    pub fn dav(name: impl Into<String>) -> Self {
        Self::new("DAV:", name)
    }

    pub fn caldav(name: impl Into<String>) -> Self {
        Self::new("urn:ietf:params:xml:ns:caldav", name)
    }

    pub fn carddav(name: impl Into<String>) -> Self {
        Self::new("urn:ietf:params:xml:ns:carddav", name)
    }
}

/// Property value representation for multistatus responses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PropertyValue {
    Empty,
    Text(String),
    Xml(String),
}

/// Kind of DAV resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceKind {
    File,
    Collection,
    Calendar,
    AddressBook,
}

impl ResourceKind {
    pub fn is_collection(&self) -> bool {
        matches!(self, Self::Collection | Self::Calendar | Self::AddressBook)
    }
}

/// Lock scope (RFC 4918 Section 6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockScope {
    Exclusive,
    Shared,
}

/// Lock type (RFC 4918 Section 6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockType {
    Write,
}

/// Active lock information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockInfo {
    pub token: String,
    pub scope: LockScope,
    pub lock_type: LockType,
    pub depth: Depth,
    pub owner: Option<String>,
    pub timeout_seconds: Option<u64>,
}

/// Resource stored in a DAV store.
#[derive(Debug, Clone)]
pub struct DavResource {
    pub path: String,
    pub kind: ResourceKind,
    pub etag: String,
    pub content_type: String,
    pub content: Vec<u8>,
    pub dead_properties: BTreeMap<PropertyName, PropertyValue>,
    pub locks: Vec<LockInfo>,
    pub created_at: String,
    pub last_modified: String,
}

impl DavResource {
    /// Calculate standard MD5 strong ETag for resource content: `"hex"`.
    pub fn compute_etag(content: &[u8]) -> String {
        let mut hasher = Md5::new();
        hasher.update(content);
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(34);
        hex.push('"');
        for b in &digest {
            use std::fmt::Write as _;
            let _ = write!(hex, "{:02x}", b);
        }
        hex.push('"');
        hex
    }
}

// --- Specialized Request Types ---

/// Parsed PROPFIND request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PropfindRequest {
    AllProp,
    PropName,
    Prop(Vec<PropertyName>),
}

impl PropfindRequest {
    pub fn parse_xml(xml: &str) -> Result<Self, DavError> {
        let trimmed = xml.trim();
        if trimmed.is_empty() {
            return Ok(Self::AllProp);
        }
        let root = parse_xml(trimmed)?;
        if root.qname.local_name != "propfind" {
            return Err(DavError::InvalidHeader {
                header: "Body".to_string(),
                reason: format!("Expected <propfind>, got <{}>", root.qname.local_name),
            });
        }

        if root.find_child("DAV:", "allprop").is_some() {
            Ok(Self::AllProp)
        } else if root.find_child("DAV:", "propname").is_some() {
            Ok(Self::PropName)
        } else if let Some(prop_el) = root.find_child("DAV:", "prop") {
            let mut props = Vec::new();
            for child in prop_el.child_elements() {
                if props.len() >= MAX_PROPFIND_PROPS {
                    return Err(DavError::PayloadTooLarge {
                        max: MAX_PROPFIND_PROPS,
                        actual: props.len() + 1,
                    });
                }
                props.push(PropertyName::new(
                    child.qname.namespace.clone(),
                    child.qname.local_name.clone(),
                ));
            }
            Ok(Self::Prop(props))
        } else {
            Ok(Self::AllProp)
        }
    }
}

/// Parsed update operation in PROPPATCH.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PropertyUpdate {
    Set(PropertyName, PropertyValue),
    Remove(PropertyName),
}

/// Parsed PROPPATCH request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProppatchRequest {
    pub updates: Vec<PropertyUpdate>,
}

impl ProppatchRequest {
    pub fn parse_xml(xml: &str) -> Result<Self, DavError> {
        let root = parse_xml(xml)?;
        if root.qname.local_name != "propertyupdate" {
            return Err(DavError::InvalidHeader {
                header: "Body".to_string(),
                reason: format!("Expected <propertyupdate>, got <{}>", root.qname.local_name),
            });
        }

        let mut updates = Vec::new();
        for child in root.child_elements() {
            if child.qname.local_name == "set" {
                if let Some(prop_el) = child.find_child("DAV:", "prop") {
                    for p in prop_el.child_elements() {
                        if updates.len() >= MAX_PROPPATCH_UPDATES {
                            return Err(DavError::PayloadTooLarge {
                                max: MAX_PROPPATCH_UPDATES,
                                actual: updates.len() + 1,
                            });
                        }
                        let name = PropertyName::new(
                            p.qname.namespace.clone(),
                            p.qname.local_name.clone(),
                        );
                        let val = PropertyValue::Text(p.text_content());
                        updates.push(PropertyUpdate::Set(name, val));
                    }
                }
            } else if child.qname.local_name == "remove"
                && let Some(prop_el) = child.find_child("DAV:", "prop")
            {
                for p in prop_el.child_elements() {
                    if updates.len() >= MAX_PROPPATCH_UPDATES {
                        return Err(DavError::PayloadTooLarge {
                            max: MAX_PROPPATCH_UPDATES,
                            actual: updates.len() + 1,
                        });
                    }
                    let name =
                        PropertyName::new(p.qname.namespace.clone(), p.qname.local_name.clone());
                    updates.push(PropertyUpdate::Remove(name));
                }
            }
        }
        Ok(Self { updates })
    }
}

/// Parsed LOCK request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockRequest {
    pub scope: LockScope,
    pub lock_type: LockType,
    pub owner: Option<String>,
}

impl LockRequest {
    pub fn parse_xml(xml: &str) -> Result<Self, DavError> {
        let root = parse_xml(xml)?;
        if root.qname.local_name != "lockinfo" {
            return Err(DavError::InvalidHeader {
                header: "Body".to_string(),
                reason: format!("Expected <lockinfo>, got <{}>", root.qname.local_name),
            });
        }

        let scope = if let Some(scope_el) = root.find_child("DAV:", "lockscope") {
            if scope_el.find_child("DAV:", "shared").is_some() {
                LockScope::Shared
            } else {
                LockScope::Exclusive
            }
        } else {
            LockScope::Exclusive
        };

        let owner = root
            .find_child("DAV:", "owner")
            .map(|el| el.text_content().trim().to_string())
            .filter(|s| !s.is_empty());

        Ok(Self {
            scope,
            lock_type: LockType::Write,
            owner,
        })
    }
}

// --- REPORT Queries (CalDAV / CardDAV / Sync) ---

/// Calendar Query comp-filter (RFC 4791 Section 9.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompFilter {
    pub name: String,
    pub time_range: Option<TimeRangeFilter>,
    pub sub_filters: Vec<CompFilter>,
}

impl CompFilter {
    /// Evaluate whether this ICS calendar string satisfies the filter.
    pub fn matches(&self, ics: &str) -> bool {
        let begin_tag = format!("BEGIN:{}", self.name);
        if !ics.contains(&begin_tag) {
            return false;
        }

        if let Some(ref tr) = self.time_range
            && !tr.matches(ics)
        {
            return false;
        }

        for sub in &self.sub_filters {
            if !sub.matches(ics) {
                return false;
            }
        }

        true
    }
}

/// Calendar Query time-range filter (RFC 4791 Section 9.9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeRangeFilter {
    pub start: Option<String>,
    pub end: Option<String>,
}

impl TimeRangeFilter {
    pub fn matches(&self, ics: &str) -> bool {
        // shortcut: recurrences are not expanded, so any series matches;
        // over-reporting is safe, dropping an event is not.
        if ics
            .lines()
            .any(|l| l.starts_with("RRULE") || l.starts_with("RDATE"))
        {
            return true;
        }
        // DTSTART/DTEND of the first event or task, not of a VTIMEZONE.
        let (mut dtstart, mut dtend, mut inside) = (None, None, false);
        for line in ics.lines() {
            let value = || line.split_once(':').map(|(_, val)| val.trim());
            if line.starts_with("BEGIN:VEVENT") || line.starts_with("BEGIN:VTODO") {
                inside = true;
            } else if line.starts_with("END:VEVENT") || line.starts_with("END:VTODO") {
                break;
            } else if inside && dtstart.is_none() && line.starts_with("DTSTART") {
                dtstart = value();
            } else if inside && dtend.is_none() && line.starts_with("DTEND") {
                dtend = value();
            }
        }
        let Some(ev_start) = dtstart else {
            return true;
        };
        if let Some(ref query_end) = self.end
            && ev_start >= query_end.as_str()
        {
            return false;
        }
        // Without DTEND (DURATION or none) the end is unknown: keep it.
        if let (Some(ev_end), Some(query_start)) = (dtend, &self.start)
            && ev_end < query_start.as_str()
        {
            return false;
        }
        true
    }
}

/// CalDAV calendar-query REPORT (RFC 4791 Section 7.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalendarQuery {
    pub props: Vec<PropertyName>,
    pub comp_filter: Option<CompFilter>,
}

/// CalDAV calendar-multiget REPORT (RFC 4791 Section 7.9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalendarMultiget {
    pub props: Vec<PropertyName>,
    pub hrefs: Vec<String>,
}

/// CardDAV property filter (RFC 6352 Section 10.5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressbookPropFilter {
    pub name: String,
    pub text_match: Option<TextMatchFilter>,
}

impl AddressbookPropFilter {
    pub fn matches(&self, vcf: &str) -> bool {
        for line in vcf.lines() {
            let key = line.split(&[':', ';'][..]).next().unwrap_or("").trim();
            if key.eq_ignore_ascii_case(&self.name) {
                if let Some(ref tm) = self.text_match {
                    let val = line.split_once(':').map(|(_, v)| v).unwrap_or("");
                    if tm.matches(val) {
                        return true;
                    }
                } else {
                    return true;
                }
            }
        }
        false
    }
}

/// CardDAV text-match filter (RFC 6352 Section 10.5.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextMatchFilter {
    pub text: String,
    pub match_type: String, // "contains", "equals", "starts-with", "ends-with"
    pub negate_condition: bool,
}

impl TextMatchFilter {
    pub fn matches(&self, value: &str) -> bool {
        let val_lower = value.to_lowercase();
        let target_lower = self.text.to_lowercase();
        let matched = match self.match_type.as_str() {
            "equals" => val_lower == target_lower,
            "starts-with" => val_lower.starts_with(&target_lower),
            "ends-with" => val_lower.ends_with(&target_lower),
            _ => val_lower.contains(&target_lower),
        };
        if self.negate_condition {
            !matched
        } else {
            matched
        }
    }
}

/// CardDAV addressbook-query REPORT (RFC 6352 Section 8.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressbookQuery {
    pub props: Vec<PropertyName>,
    pub test_all: bool, // true if "allof", false if "anyof"
    pub prop_filters: Vec<AddressbookPropFilter>,
}

impl AddressbookQuery {
    pub fn matches(&self, vcf: &str) -> bool {
        if self.prop_filters.is_empty() {
            return true;
        }
        if self.test_all {
            self.prop_filters.iter().all(|pf| pf.matches(vcf))
        } else {
            self.prop_filters.iter().any(|pf| pf.matches(vcf))
        }
    }
}

/// CardDAV addressbook-multiget REPORT (RFC 6352 Section 8.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressbookMultiget {
    pub props: Vec<PropertyName>,
    pub hrefs: Vec<String>,
}

/// WebDAV Sync collection REPORT (RFC 6578 Section 3.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncCollectionQuery {
    pub sync_token: Option<String>,
    pub sync_level: Depth,
    pub limit: Option<usize>,
    pub props: Vec<PropertyName>,
}

/// Parsed REPORT body variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DavReportQuery {
    CalendarQuery(CalendarQuery),
    CalendarMultiget(CalendarMultiget),
    AddressbookQuery(AddressbookQuery),
    AddressbookMultiget(AddressbookMultiget),
    SyncCollection(SyncCollectionQuery),
}

impl DavReportQuery {
    /// Parse any of the 5 supported REPORT XML bodies.
    pub fn parse_xml(xml: &str) -> Result<Self, DavError> {
        let root = parse_xml(xml)?;
        let name = root.qname.local_name.as_str();
        match name {
            "calendar-query" => Self::parse_calendar_query(&root),
            "calendar-multiget" => Self::parse_calendar_multiget(&root),
            "addressbook-query" => Self::parse_addressbook_query(&root),
            "addressbook-multiget" => Self::parse_addressbook_multiget(&root),
            "sync-collection" => Self::parse_sync_collection(&root),
            other => Err(DavError::UnsupportedMediaType(format!(
                "Unsupported REPORT root element: <{other}>"
            ))),
        }
    }

    fn parse_props(parent: &XmlElement) -> Vec<PropertyName> {
        let mut props = Vec::new();
        if let Some(prop_el) = parent.find_child("DAV:", "prop") {
            for child in prop_el.child_elements() {
                props.push(PropertyName::new(
                    child.qname.namespace.clone(),
                    child.qname.local_name.clone(),
                ));
            }
        }
        props
    }

    fn parse_calendar_query(root: &XmlElement) -> Result<Self, DavError> {
        let props = Self::parse_props(root);
        let comp_filter =
            if let Some(filter_el) = root.find_child("urn:ietf:params:xml:ns:caldav", "filter") {
                filter_el
                    .find_child("urn:ietf:params:xml:ns:caldav", "comp-filter")
                    .map(Self::parse_comp_filter)
            } else {
                None
            };
        Ok(Self::CalendarQuery(CalendarQuery { props, comp_filter }))
    }

    fn parse_comp_filter(el: &XmlElement) -> CompFilter {
        let name = el.attr("name").unwrap_or("").to_string();
        let time_range = el
            .find_child("urn:ietf:params:xml:ns:caldav", "time-range")
            .map(|tr| TimeRangeFilter {
                start: tr.attr("start").map(|s| s.to_string()),
                end: tr.attr("end").map(|s| s.to_string()),
            });

        let mut sub_filters = Vec::new();
        for sub in el.find_children("urn:ietf:params:xml:ns:caldav", "comp-filter") {
            sub_filters.push(Self::parse_comp_filter(sub));
        }

        CompFilter {
            name,
            time_range,
            sub_filters,
        }
    }

    fn parse_calendar_multiget(root: &XmlElement) -> Result<Self, DavError> {
        let props = Self::parse_props(root);
        let mut hrefs = Vec::new();
        for href_el in root.find_children("DAV:", "href") {
            if hrefs.len() >= MAX_MULTIGET_HREFS {
                return Err(DavError::PayloadTooLarge {
                    max: MAX_MULTIGET_HREFS,
                    actual: hrefs.len() + 1,
                });
            }
            let href = href_el.text_content().trim().to_string();
            if !href.is_empty() {
                hrefs.push(normalize_path(&href)?);
            }
        }
        Ok(Self::CalendarMultiget(CalendarMultiget { props, hrefs }))
    }

    fn parse_addressbook_query(root: &XmlElement) -> Result<Self, DavError> {
        let props = Self::parse_props(root);
        let mut test_all = false;
        let mut prop_filters = Vec::new();

        if let Some(filter_el) = root.find_child("urn:ietf:params:xml:ns:carddav", "filter") {
            if let Some(test_attr) = filter_el.attr("test") {
                test_all = test_attr.eq_ignore_ascii_case("allof");
            }
            for pf_el in filter_el.find_children("urn:ietf:params:xml:ns:carddav", "prop-filter") {
                let name = pf_el.attr("name").unwrap_or("").to_string();
                let text_match = pf_el
                    .find_child("urn:ietf:params:xml:ns:carddav", "text-match")
                    .map(|tm_el| {
                        let match_type = tm_el
                            .attr("match-type")
                            .unwrap_or("contains")
                            .to_ascii_lowercase();
                        let negate_condition = tm_el
                            .attr("negate-condition")
                            .map(|v| {
                                v.eq_ignore_ascii_case("yes") || v.eq_ignore_ascii_case("true")
                            })
                            .unwrap_or(false);
                        TextMatchFilter {
                            text: tm_el.text_content(),
                            match_type,
                            negate_condition,
                        }
                    });
                prop_filters.push(AddressbookPropFilter { name, text_match });
            }
        }

        Ok(Self::AddressbookQuery(AddressbookQuery {
            props,
            test_all,
            prop_filters,
        }))
    }

    fn parse_addressbook_multiget(root: &XmlElement) -> Result<Self, DavError> {
        let props = Self::parse_props(root);
        let mut hrefs = Vec::new();
        for href_el in root.find_children("DAV:", "href") {
            if hrefs.len() >= MAX_MULTIGET_HREFS {
                return Err(DavError::PayloadTooLarge {
                    max: MAX_MULTIGET_HREFS,
                    actual: hrefs.len() + 1,
                });
            }
            let href = href_el.text_content().trim().to_string();
            if !href.is_empty() {
                hrefs.push(normalize_path(&href)?);
            }
        }
        Ok(Self::AddressbookMultiget(AddressbookMultiget {
            props,
            hrefs,
        }))
    }

    fn parse_sync_collection(root: &XmlElement) -> Result<Self, DavError> {
        let sync_token = root
            .find_child("DAV:", "sync-token")
            .map(|el| el.text_content().trim().to_string())
            .filter(|s| !s.is_empty());

        let sync_level = root
            .find_child("DAV:", "sync-level")
            .map(|el| el.text_content().trim().to_string())
            .and_then(|s| s.parse::<Depth>().ok())
            .unwrap_or(Depth::One);

        let limit = root
            .find_child("DAV:", "limit")
            .and_then(|lim| lim.find_child("DAV:", "nresults"))
            .and_then(|nr| nr.text_content().trim().parse::<usize>().ok());

        let props = Self::parse_props(root);

        Ok(Self::SyncCollection(SyncCollectionQuery {
            sync_token,
            sync_level,
            limit,
            props,
        }))
    }
}

// --- Multi-Status Response Generation ---

/// A property stat entry in a Multi-Status response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Propstat {
    pub properties: BTreeMap<PropertyName, PropertyValue>,
    pub status: DavStatus,
}

/// A single response node inside `<D:multistatus>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SingleResponse {
    pub href: String,
    pub propstats: Vec<Propstat>,
    pub status: Option<DavStatus>,
}

/// Generated WebDAV Multi-Status XML container (RFC 4918 Section 14.16).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MultistatusResponse {
    pub responses: Vec<SingleResponse>,
    pub sync_token: Option<String>,
}

impl MultistatusResponse {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_response(&mut self, response: SingleResponse) {
        self.responses.push(response);
    }

    /// Render standard XML response with XML escaping and response size bounding.
    pub fn to_xml(&self) -> Result<String, DavError> {
        let mut out = String::with_capacity(1024);
        out.push_str("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
        out.push_str("<D:multistatus xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\" xmlns:CARD=\"urn:ietf:params:xml:ns:carddav\">\n");

        if let Some(ref token) = self.sync_token {
            out.push_str(&format!(
                "  <D:sync-token>{}</D:sync-token>\n",
                xml_escape(token)
            ));
        }

        for resp in &self.responses {
            out.push_str("  <D:response>\n");
            out.push_str(&format!(
                "    <D:href>{}</D:href>\n",
                xml_escape(&resp.href)
            ));

            if let Some(status) = resp.status {
                out.push_str(&format!(
                    "    <D:status>HTTP/1.1 {} {}</D:status>\n",
                    status.code(),
                    status.reason()
                ));
            }

            for ps in &resp.propstats {
                out.push_str("    <D:propstat>\n");
                out.push_str("      <D:prop>\n");
                for (pname, val) in &ps.properties {
                    let prefix = match pname.namespace.as_str() {
                        "DAV:" => "D",
                        "urn:ietf:params:xml:ns:caldav" => "C",
                        "urn:ietf:params:xml:ns:carddav" => "CARD",
                        _ => "",
                    };

                    match val {
                        PropertyValue::Empty => {
                            if prefix.is_empty() {
                                out.push_str(&format!(
                                    "        <{} xmlns=\"{}\"/>\n",
                                    xml_escape(&pname.name),
                                    xml_escape(&pname.namespace)
                                ));
                            } else {
                                out.push_str(&format!(
                                    "        <{}:{}/>\n",
                                    prefix,
                                    xml_escape(&pname.name)
                                ));
                            }
                        }
                        PropertyValue::Text(txt) => {
                            if prefix.is_empty() {
                                out.push_str(&format!(
                                    "        <{} xmlns=\"{}\">{}</{}>\n",
                                    xml_escape(&pname.name),
                                    xml_escape(&pname.namespace),
                                    xml_escape(txt),
                                    xml_escape(&pname.name)
                                ));
                            } else {
                                out.push_str(&format!(
                                    "        <{}:{}>{}</{}:{}>\n",
                                    prefix,
                                    xml_escape(&pname.name),
                                    xml_escape(txt),
                                    prefix,
                                    xml_escape(&pname.name)
                                ));
                            }
                        }
                        PropertyValue::Xml(raw_xml) => {
                            if prefix.is_empty() {
                                out.push_str(&format!(
                                    "        <{} xmlns=\"{}\">{}</{}>\n",
                                    xml_escape(&pname.name),
                                    xml_escape(&pname.namespace),
                                    raw_xml,
                                    xml_escape(&pname.name)
                                ));
                            } else {
                                out.push_str(&format!(
                                    "        <{}:{}>{}</{}:{}>\n",
                                    prefix,
                                    xml_escape(&pname.name),
                                    raw_xml,
                                    prefix,
                                    xml_escape(&pname.name)
                                ));
                            }
                        }
                    }
                }
                out.push_str("      </D:prop>\n");
                out.push_str(&format!(
                    "      <D:status>HTTP/1.1 {} {}</D:status>\n",
                    ps.status.code(),
                    ps.status.reason()
                ));
                out.push_str("    </D:propstat>\n");
            }

            out.push_str("  </D:response>\n");

            if out.len() > MAX_RESPONSE_SIZE {
                return Err(DavError::PayloadTooLarge {
                    max: MAX_RESPONSE_SIZE,
                    actual: out.len(),
                });
            }
        }

        out.push_str("</D:multistatus>");
        if out.len() > MAX_RESPONSE_SIZE {
            return Err(DavError::PayloadTooLarge {
                max: MAX_RESPONSE_SIZE,
                actual: out.len(),
            });
        }
        Ok(out)
    }
}

// --- Precondition Evaluators ---

/// Precondition evaluation utilities returning typed 412/423/409 outcomes.
pub struct Preconditions;

impl Preconditions {
    /// Evaluate `If-Match` header.
    /// Fails with 412 Precondition Failed if resource does not exist or ETag doesn't match.
    pub fn check_if_match(
        existing_resource: Option<&DavResource>,
        if_match: Option<&str>,
    ) -> Result<(), DavError> {
        let Some(header) = if_match.map(|s| s.trim()).filter(|s| !s.is_empty()) else {
            return Ok(());
        };

        let Some(res) = existing_resource else {
            return Err(DavError::PreconditionFailed(
                "If-Match: resource does not exist".to_string(),
            ));
        };

        if header == "*" {
            return Ok(());
        }

        let etags = parse_etags(header);
        let res_clean = clean_etag(&res.etag);
        if etags.iter().any(|e| clean_etag(e) == res_clean) {
            Ok(())
        } else {
            Err(DavError::PreconditionFailed(format!(
                "If-Match: ETag '{}' did not match header '{}'",
                res.etag, header
            )))
        }
    }

    /// Evaluate `If-None-Match` header.
    /// Fails with 412 Precondition Failed if resource matches any provided ETag or '*' on existing resource.
    pub fn check_if_none_match(
        existing_resource: Option<&DavResource>,
        if_none_match: Option<&str>,
    ) -> Result<(), DavError> {
        let Some(header) = if_none_match.map(|s| s.trim()).filter(|s| !s.is_empty()) else {
            return Ok(());
        };

        let Some(res) = existing_resource else {
            return Ok(());
        };

        if header == "*" {
            return Err(DavError::PreconditionFailed(
                "If-None-Match: '*' matches existing resource".to_string(),
            ));
        }

        let etags = parse_etags(header);
        let res_clean = clean_etag(&res.etag);
        if etags.iter().any(|e| clean_etag(e) == res_clean) {
            Err(DavError::PreconditionFailed(format!(
                "If-None-Match: ETag '{}' matched header '{}'",
                res.etag, header
            )))
        } else {
            Ok(())
        }
    }

    /// Evaluate COPY/MOVE overwrite precondition.
    /// Returns 412 Precondition Failed if destination exists and overwrite is false.
    pub fn check_overwrite(
        destination_exists: bool,
        overwrite: Option<bool>,
    ) -> Result<(), DavError> {
        if destination_exists && overwrite == Some(false) {
            Err(DavError::PreconditionFailed(
                "Destination resource exists and Overwrite is 'F'".to_string(),
            ))
        } else {
            Ok(())
        }
    }

    /// Evaluate lock preconditions for state-modifying operations.
    /// Returns 423 Locked if target has active locks not satisfied by provided tokens.
    pub fn check_lock(
        resource: &DavResource,
        supplied_tokens: &HashSet<String>,
    ) -> Result<(), DavError> {
        for lock in &resource.locks {
            if !supplied_tokens.contains(&lock.token) {
                return Err(DavError::Locked(format!(
                    "Resource '{}' is locked with token <{}>",
                    resource.path, lock.token
                )));
            }
        }
        Ok(())
    }
}

fn parse_etags(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn clean_etag(etag: &str) -> &str {
    let mut s = etag.trim();
    if let Some(stripped) = s.strip_prefix("W/") {
        s = stripped;
    }
    if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

// --- DavStore Trait ---

/// Resource store trait representing WebDAV/CalDAV/CardDAV storage.
pub trait DavStore: Send + Sync {
    /// Retrieve a resource by path.
    fn get_resource(&self, path: &str) -> Result<Option<DavResource>, DavError>;

    /// Create or overwrite a file resource.
    fn put_resource(
        &mut self,
        path: &str,
        content_type: &str,
        content: Vec<u8>,
    ) -> Result<DavResource, DavError>;

    /// Create a collection (or calendar, addressbook).
    fn create_collection(
        &mut self,
        path: &str,
        kind: ResourceKind,
    ) -> Result<DavResource, DavError>;

    /// Delete a resource and (if collection) all descendant resources.
    fn delete_resource(&mut self, path: &str) -> Result<(), DavError>;

    /// List resources matching the given path and Depth.
    fn list_resources(&self, path: &str, depth: Depth) -> Result<Vec<DavResource>, DavError>;

    /// Set a dead property on a resource.
    fn set_dead_property(
        &mut self,
        path: &str,
        name: PropertyName,
        value: PropertyValue,
    ) -> Result<(), DavError>;

    /// Remove a dead property on a resource.
    fn remove_dead_property(&mut self, path: &str, name: &PropertyName) -> Result<bool, DavError>;

    /// Add an active lock to a resource.
    fn add_lock(&mut self, path: &str, lock: LockInfo) -> Result<(), DavError>;

    /// Remove a lock by token. Returns true if removed, false if not found.
    fn remove_lock(&mut self, path: &str, token: &str) -> Result<bool, DavError>;

    /// Copy resource from `src` to `dst`. Returns true if created new, false if overwritten.
    fn copy_resource(
        &mut self,
        src: &str,
        dst: &str,
        depth: Depth,
        overwrite: bool,
    ) -> Result<bool, DavError>;

    /// Move resource from `src` to `dst`. Returns true if created new, false if overwritten.
    fn move_resource(&mut self, src: &str, dst: &str, overwrite: bool) -> Result<bool, DavError>;

    /// Current sync-token for collection.
    fn get_sync_token(&self, path: &str) -> Result<String, DavError>;
}

// --- In-Memory Test Store ---

/// Deterministic in-memory WebDAV/CalDAV/CardDAV store for testing.
#[derive(Debug, Clone)]
pub struct InMemoryDavStore {
    resources: BTreeMap<String, DavResource>,
    sync_counters: BTreeMap<String, u64>,
}

impl Default for InMemoryDavStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryDavStore {
    pub fn new() -> Self {
        let mut store = Self {
            resources: BTreeMap::new(),
            sync_counters: BTreeMap::new(),
        };
        // Initialize root collection
        let root = DavResource {
            path: "/".to_string(),
            kind: ResourceKind::Collection,
            etag: DavResource::compute_etag(b"root"),
            content_type: "httpd/unix-directory".to_string(),
            content: Vec::new(),
            dead_properties: BTreeMap::new(),
            locks: Vec::new(),
            created_at: "2026-11-08T00:00:00Z".to_string(),
            last_modified: "Sun, 08 Nov 2026 00:00:00 GMT".to_string(),
        };
        store.resources.insert("/".to_string(), root);
        store.sync_counters.insert("/".to_string(), 1);
        store
    }

    fn parent_path(path: &str) -> &str {
        let trimmed = path.trim_end_matches('/');
        if let Some(idx) = trimmed.rfind('/') {
            if idx == 0 { "/" } else { &path[..=idx] }
        } else {
            "/"
        }
    }

    fn bump_sync(&mut self, path: &str) {
        let parent = Self::parent_path(path).to_string();
        let counter = self.sync_counters.entry(parent).or_insert(1);
        *counter += 1;
    }
}

impl DavStore for InMemoryDavStore {
    fn get_resource(&self, path: &str) -> Result<Option<DavResource>, DavError> {
        let norm = normalize_path(path)?;
        if let Some(res) = self.resources.get(&norm) {
            return Ok(Some(res.clone()));
        }
        // Try with or without trailing slash
        let alt = if norm.ends_with('/') {
            norm.trim_end_matches('/').to_string()
        } else {
            format!("{norm}/")
        };
        Ok(self.resources.get(&alt).cloned())
    }

    fn put_resource(
        &mut self,
        path: &str,
        content_type: &str,
        content: Vec<u8>,
    ) -> Result<DavResource, DavError> {
        let norm = normalize_path(path)?;
        if norm == "/" {
            return Err(DavError::MethodNotAllowed(
                "Cannot PUT to root collection".to_string(),
            ));
        }

        // Verify parent collection exists
        let parent = Self::parent_path(&norm);
        let parent_res = self.get_resource(parent)?;
        match parent_res {
            Some(p) if p.kind.is_collection() => {}
            Some(_) => {
                return Err(DavError::Conflict(format!(
                    "Parent '{parent}' is not a collection"
                )));
            }
            None => {
                return Err(DavError::Conflict(format!(
                    "Parent collection '{parent}' does not exist"
                )));
            }
        }

        // Existing resource cannot be a collection
        if let Some(existing) = self.get_resource(&norm)?
            && existing.kind.is_collection()
        {
            return Err(DavError::MethodNotAllowed(format!(
                "Resource '{norm}' is a collection"
            )));
        }

        let (dead_properties, locks) = if let Some(existing) = self.resources.get(&norm) {
            (existing.dead_properties.clone(), existing.locks.clone())
        } else {
            (BTreeMap::new(), Vec::new())
        };

        let etag = DavResource::compute_etag(&content);
        let resource = DavResource {
            path: norm.clone(),
            kind: ResourceKind::File,
            etag,
            content_type: content_type.to_string(),
            content,
            dead_properties,
            locks,
            created_at: "2026-11-08T00:00:00Z".to_string(),
            last_modified: "Sun, 08 Nov 2026 00:00:00 GMT".to_string(),
        };

        self.bump_sync(&norm);
        self.resources.insert(norm, resource.clone());
        Ok(resource)
    }

    fn create_collection(
        &mut self,
        path: &str,
        kind: ResourceKind,
    ) -> Result<DavResource, DavError> {
        let mut norm = normalize_path(path)?;
        if !norm.ends_with('/') {
            norm.push('/');
        }

        if self.resources.contains_key(&norm) {
            return Err(DavError::MethodNotAllowed(format!(
                "Collection '{norm}' already exists"
            )));
        }

        // Verify parent collection exists
        let parent = Self::parent_path(&norm);
        let parent_res = self.get_resource(parent)?;
        match parent_res {
            Some(p) if p.kind.is_collection() => {}
            Some(_) => {
                return Err(DavError::Conflict(format!(
                    "Parent '{parent}' is not a collection"
                )));
            }
            None => {
                return Err(DavError::Conflict(format!(
                    "Parent collection '{parent}' does not exist"
                )));
            }
        }

        let resource = DavResource {
            path: norm.clone(),
            kind,
            etag: DavResource::compute_etag(norm.as_bytes()),
            content_type: "httpd/unix-directory".to_string(),
            content: Vec::new(),
            dead_properties: BTreeMap::new(),
            locks: Vec::new(),
            created_at: "2026-11-08T00:00:00Z".to_string(),
            last_modified: "Sun, 08 Nov 2026 00:00:00 GMT".to_string(),
        };

        self.bump_sync(&norm);
        self.resources.insert(norm.clone(), resource.clone());
        self.sync_counters.insert(norm, 1);
        Ok(resource)
    }

    fn delete_resource(&mut self, path: &str) -> Result<(), DavError> {
        let norm = normalize_path(path)?;
        let res = self
            .get_resource(&norm)?
            .ok_or_else(|| DavError::NotFound(format!("Resource '{norm}' not found")))?;

        let target_path = res.path.clone();
        if target_path == "/" {
            return Err(DavError::Forbidden(
                "Cannot delete root collection".to_string(),
            ));
        }

        if res.kind.is_collection() {
            let prefix = if target_path.ends_with('/') {
                target_path.clone()
            } else {
                format!("{target_path}/")
            };
            self.resources.retain(|k, _| !k.starts_with(&prefix));
        }
        self.resources.remove(&target_path);
        self.bump_sync(&target_path);
        Ok(())
    }

    fn list_resources(&self, path: &str, depth: Depth) -> Result<Vec<DavResource>, DavError> {
        let norm = normalize_path(path)?;
        let root_res = self
            .get_resource(&norm)?
            .ok_or_else(|| DavError::NotFound(format!("Resource '{norm}' not found")))?;

        if depth == Depth::Zero || !root_res.kind.is_collection() {
            return Ok(vec![root_res]);
        }

        let prefix = if root_res.path.ends_with('/') {
            root_res.path.clone()
        } else {
            format!("{}/", root_res.path)
        };

        let mut results = vec![root_res];
        for (k, v) in &self.resources {
            if k == &prefix || !k.starts_with(&prefix) {
                continue;
            }
            let sub = &k[prefix.len()..];
            let is_immediate_child = if let Some(slash_idx) = sub.find('/') {
                slash_idx == sub.len() - 1
            } else {
                true
            };

            match depth {
                Depth::One => {
                    if is_immediate_child {
                        results.push(v.clone());
                    }
                }
                Depth::Infinity => {
                    results.push(v.clone());
                }
                Depth::Zero => {}
            }
        }

        Ok(results)
    }

    fn set_dead_property(
        &mut self,
        path: &str,
        name: PropertyName,
        value: PropertyValue,
    ) -> Result<(), DavError> {
        let norm = normalize_path(path)?;
        let res = self
            .resources
            .get_mut(&norm)
            .ok_or_else(|| DavError::NotFound(format!("Resource '{norm}' not found")))?;
        res.dead_properties.insert(name, value);
        Ok(())
    }

    fn remove_dead_property(&mut self, path: &str, name: &PropertyName) -> Result<bool, DavError> {
        let norm = normalize_path(path)?;
        let res = self
            .resources
            .get_mut(&norm)
            .ok_or_else(|| DavError::NotFound(format!("Resource '{norm}' not found")))?;
        Ok(res.dead_properties.remove(name).is_some())
    }

    fn add_lock(&mut self, path: &str, lock: LockInfo) -> Result<(), DavError> {
        let norm = normalize_path(path)?;
        if let Some(res) = self.resources.get_mut(&norm) {
            res.locks.push(lock);
            Ok(())
        } else {
            // Lock-null resource creation
            let res = DavResource {
                path: norm.clone(),
                kind: ResourceKind::File,
                etag: DavResource::compute_etag(b""),
                content_type: "application/octet-stream".to_string(),
                content: Vec::new(),
                dead_properties: BTreeMap::new(),
                locks: vec![lock],
                created_at: "2026-11-08T00:00:00Z".to_string(),
                last_modified: "Sun, 08 Nov 2026 00:00:00 GMT".to_string(),
            };
            self.resources.insert(norm, res);
            Ok(())
        }
    }

    fn remove_lock(&mut self, path: &str, token: &str) -> Result<bool, DavError> {
        let norm = normalize_path(path)?;
        let res = self
            .resources
            .get_mut(&norm)
            .ok_or_else(|| DavError::NotFound(format!("Resource '{norm}' not found")))?;
        let initial_len = res.locks.len();
        res.locks.retain(|l| l.token != token);
        Ok(res.locks.len() < initial_len)
    }

    fn copy_resource(
        &mut self,
        src: &str,
        dst: &str,
        depth: Depth,
        overwrite: bool,
    ) -> Result<bool, DavError> {
        let norm_src = normalize_path(src)?;
        let norm_dst = normalize_path(dst)?;

        if norm_src == norm_dst {
            return Err(DavError::Forbidden(
                "Source and destination cannot be identical".to_string(),
            ));
        }

        let src_res = self
            .get_resource(&norm_src)?
            .ok_or_else(|| DavError::NotFound(format!("Source '{norm_src}' not found")))?;

        // Check destination parent exists
        let dst_parent = Self::parent_path(&norm_dst);
        let parent_res = self.get_resource(dst_parent)?;
        match parent_res {
            Some(p) if p.kind.is_collection() => {}
            _ => {
                return Err(DavError::Conflict(format!(
                    "Destination parent collection '{dst_parent}' does not exist"
                )));
            }
        }

        let dst_exists = self.get_resource(&norm_dst)?.is_some();
        Preconditions::check_overwrite(dst_exists, Some(overwrite))?;

        if dst_exists {
            self.delete_resource(&norm_dst)?;
        }

        let list = self.list_resources(&norm_src, depth)?;
        let src_prefix = src_res.path.clone();

        for item in list {
            let rel = item.path.strip_prefix(&src_prefix).unwrap_or("");
            let new_path = format!("{}{}", norm_dst.trim_end_matches('/'), rel);
            let mut copy_item = item.clone();
            copy_item.path = new_path.clone();
            copy_item.locks.clear();
            self.resources.insert(new_path, copy_item);
        }

        self.bump_sync(&norm_dst);
        Ok(!dst_exists)
    }

    fn move_resource(&mut self, src: &str, dst: &str, overwrite: bool) -> Result<bool, DavError> {
        let norm_src = normalize_path(src)?;
        let norm_dst = normalize_path(dst)?;

        if norm_dst.starts_with(&norm_src) && norm_dst != norm_src {
            return Err(DavError::Conflict(
                "Cannot move collection into its own descendant".to_string(),
            ));
        }

        let created_new = self.copy_resource(src, dst, Depth::Infinity, overwrite)?;
        self.delete_resource(src)?;
        Ok(created_new)
    }

    fn get_sync_token(&self, path: &str) -> Result<String, DavError> {
        let norm = normalize_path(path)?;
        let counter = self.sync_counters.get(&norm).copied().unwrap_or(1);
        Ok(format!("http://rmail.local/sync/{counter}"))
    }
}

// --- DavEngine (Protocol Request Handler) ---

/// Inbound protocol request for the DAV engine.
#[derive(Debug, Clone, Default)]
pub struct DavRequest {
    pub method: DavMethod,
    pub path: String,
    pub headers: DavHeaders,
    pub body: Vec<u8>,
}

/// Outbound protocol response produced by the DAV engine.
#[derive(Debug, Clone)]
pub struct DavResponse {
    pub status: DavStatus,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl DavResponse {
    pub fn new(status: DavStatus) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    pub fn with_header(mut self, name: impl Into<String>, val: impl Into<String>) -> Self {
        self.headers.push((name.into(), val.into()));
        self
    }

    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    pub fn get_header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// WebDAV / CalDAV / CardDAV request processor.
pub struct DavEngine<S: DavStore> {
    pub store: S,
}

impl<S: DavStore> DavEngine<S> {
    pub fn new(store: S) -> Self {
        Self { store }
    }

    /// Process a DAV request and return a DavResponse, handling typed errors.
    pub fn handle(&mut self, request: &DavRequest) -> DavResponse {
        match self.execute(request) {
            Ok(resp) => resp,
            Err(err) => {
                let status = err.status();
                let mut resp = DavResponse::new(status);
                resp.headers
                    .push(("Content-Type".into(), "text/plain; charset=utf-8".into()));
                resp.body = format!("{err}").into_bytes();
                resp
            }
        }
    }

    /// Execute a DAV request or return a typed `DavError`.
    pub fn execute(&mut self, req: &DavRequest) -> Result<DavResponse, DavError> {
        if req.body.len() > MAX_REQUEST_BODY_SIZE {
            return Err(DavError::PayloadTooLarge {
                max: MAX_REQUEST_BODY_SIZE,
                actual: req.body.len(),
            });
        }

        match req.method {
            DavMethod::Options => self.handle_options(),
            DavMethod::Propfind => self.handle_propfind(req),
            DavMethod::Proppatch => self.handle_proppatch(req),
            DavMethod::Mkcol => self.handle_mkcol(req),
            DavMethod::Get => self.handle_get(req, false),
            DavMethod::Head => self.handle_get(req, true),
            DavMethod::Put => self.handle_put(req),
            DavMethod::Delete => self.handle_delete(req),
            DavMethod::Copy => self.handle_copy(req),
            DavMethod::Move => self.handle_move(req),
            DavMethod::Lock => self.handle_lock(req),
            DavMethod::Unlock => self.handle_unlock(req),
            DavMethod::Report => self.handle_report(req),
        }
    }

    fn handle_options(&self) -> Result<DavResponse, DavError> {
        Ok(DavResponse::new(DavStatus::Ok)
            .with_header(
                "Allow",
                "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, PROPFIND, PROPPATCH, COPY, MOVE, LOCK, UNLOCK, REPORT",
            )
            .with_header("DAV", "1, 2, calendar-access, addressbook, sync-collection")
            .with_header("MS-Author-Via", "DAV"))
    }

    fn handle_propfind(&self, req: &DavRequest) -> Result<DavResponse, DavError> {
        let depth = req.headers.depth.unwrap_or(Depth::Infinity);
        let body_str = std::str::from_utf8(&req.body).map_err(|_| DavError::InvalidHeader {
            header: "Body".into(),
            reason: "Body is not valid UTF-8".into(),
        })?;
        let propfind_req = PropfindRequest::parse_xml(body_str)?;

        let resources = self.store.list_resources(&req.path, depth)?;
        let mut ms = MultistatusResponse::new();

        for res in resources {
            let single = build_propfind_response(&res, &propfind_req);
            ms.add_response(single);
        }

        let xml = ms.to_xml()?;
        Ok(DavResponse::new(DavStatus::MultiStatus)
            .with_header("Content-Type", "application/xml; charset=utf-8")
            .with_body(xml.into_bytes()))
    }

    fn handle_proppatch(&mut self, req: &DavRequest) -> Result<DavResponse, DavError> {
        let norm = normalize_path(&req.path)?;
        let res = self
            .store
            .get_resource(&norm)?
            .ok_or_else(|| DavError::NotFound(format!("Resource '{norm}' not found")))?;

        let tokens = req.headers.all_supplied_tokens();
        Preconditions::check_lock(&res, &tokens)?;

        let body_str = std::str::from_utf8(&req.body).map_err(|_| DavError::InvalidHeader {
            header: "Body".into(),
            reason: "Body is not valid UTF-8".into(),
        })?;
        let proppatch_req = ProppatchRequest::parse_xml(body_str)?;

        let mut ok_props = BTreeMap::new();
        for update in proppatch_req.updates {
            match update {
                PropertyUpdate::Set(name, val) => {
                    self.store.set_dead_property(&norm, name.clone(), val)?;
                    ok_props.insert(name, PropertyValue::Empty);
                }
                PropertyUpdate::Remove(name) => {
                    self.store.remove_dead_property(&norm, &name)?;
                    ok_props.insert(name, PropertyValue::Empty);
                }
            }
        }

        let mut ms = MultistatusResponse::new();
        ms.add_response(SingleResponse {
            href: norm,
            propstats: vec![Propstat {
                properties: ok_props,
                status: DavStatus::Ok,
            }],
            status: None,
        });

        let xml = ms.to_xml()?;
        Ok(DavResponse::new(DavStatus::MultiStatus)
            .with_header("Content-Type", "application/xml; charset=utf-8")
            .with_body(xml.into_bytes()))
    }

    fn handle_mkcol(&mut self, req: &DavRequest) -> Result<DavResponse, DavError> {
        if !req.body.is_empty() {
            return Err(DavError::UnsupportedMediaType(
                "MKCOL body not supported".to_string(),
            ));
        }
        self.store
            .create_collection(&req.path, ResourceKind::Collection)?;
        Ok(DavResponse::new(DavStatus::Created))
    }

    fn handle_get(&self, req: &DavRequest, head_only: bool) -> Result<DavResponse, DavError> {
        let norm = normalize_path(&req.path)?;
        let res = self
            .store
            .get_resource(&norm)?
            .ok_or_else(|| DavError::NotFound(format!("Resource '{norm}' not found")))?;

        Preconditions::check_if_match(Some(&res), req.headers.if_match.as_deref())?;
        Preconditions::check_if_none_match(Some(&res), req.headers.if_none_match.as_deref())?;

        let mut resp = DavResponse::new(DavStatus::Ok)
            .with_header("Content-Type", res.content_type.clone())
            .with_header("ETag", res.etag.clone())
            .with_header("Content-Length", res.content.len().to_string())
            .with_header("Last-Modified", res.last_modified.clone());

        if !head_only {
            resp.body = res.content;
        }
        Ok(resp)
    }

    fn handle_put(&mut self, req: &DavRequest) -> Result<DavResponse, DavError> {
        let norm = normalize_path(&req.path)?;
        let existing = self.store.get_resource(&norm)?;

        Preconditions::check_if_match(existing.as_ref(), req.headers.if_match.as_deref())?;
        Preconditions::check_if_none_match(
            existing.as_ref(),
            req.headers.if_none_match.as_deref(),
        )?;

        let tokens = req.headers.all_supplied_tokens();
        if let Some(ref res) = existing {
            Preconditions::check_lock(res, &tokens)?;
        }

        let ct = req
            .headers
            .content_type
            .as_deref()
            .unwrap_or("application/octet-stream");
        let created = self.store.put_resource(&norm, ct, req.body.clone())?;

        let status = if existing.is_some() {
            DavStatus::NoContent
        } else {
            DavStatus::Created
        };

        Ok(DavResponse::new(status).with_header("ETag", created.etag))
    }

    fn handle_delete(&mut self, req: &DavRequest) -> Result<DavResponse, DavError> {
        let norm = normalize_path(&req.path)?;
        let res = self
            .store
            .get_resource(&norm)?
            .ok_or_else(|| DavError::NotFound(format!("Resource '{norm}' not found")))?;

        Preconditions::check_if_match(Some(&res), req.headers.if_match.as_deref())?;
        Preconditions::check_if_none_match(Some(&res), req.headers.if_none_match.as_deref())?;

        let tokens = req.headers.all_supplied_tokens();
        Preconditions::check_lock(&res, &tokens)?;

        self.store.delete_resource(&norm)?;
        Ok(DavResponse::new(DavStatus::NoContent))
    }

    fn handle_copy(&mut self, req: &DavRequest) -> Result<DavResponse, DavError> {
        let dst_header =
            req.headers
                .destination
                .as_deref()
                .ok_or_else(|| DavError::InvalidHeader {
                    header: "Destination".into(),
                    reason: "Destination header is required for COPY".into(),
                })?;
        let dst = DavHeaders::parse_destination(dst_header)?;
        let depth = req.headers.depth.unwrap_or(Depth::Infinity);
        if depth == Depth::One {
            return Err(DavError::InvalidDepth(
                "Depth 1 is not allowed on COPY".into(),
            ));
        }

        let overwrite = req.headers.overwrite.unwrap_or(true);
        let created_new = self
            .store
            .copy_resource(&req.path, &dst, depth, overwrite)?;

        let status = if created_new {
            DavStatus::Created
        } else {
            DavStatus::NoContent
        };
        Ok(DavResponse::new(status))
    }

    fn handle_move(&mut self, req: &DavRequest) -> Result<DavResponse, DavError> {
        let dst_header =
            req.headers
                .destination
                .as_deref()
                .ok_or_else(|| DavError::InvalidHeader {
                    header: "Destination".into(),
                    reason: "Destination header is required for MOVE".into(),
                })?;
        let dst = DavHeaders::parse_destination(dst_header)?;

        if let Some(depth) = req.headers.depth
            && depth != Depth::Infinity
        {
            return Err(DavError::InvalidDepth(
                "MOVE requires Depth: infinity".into(),
            ));
        }

        let norm_src = normalize_path(&req.path)?;
        if let Some(src_res) = self.store.get_resource(&norm_src)? {
            let tokens = req.headers.all_supplied_tokens();
            Preconditions::check_lock(&src_res, &tokens)?;
        }

        let overwrite = req.headers.overwrite.unwrap_or(true);
        let created_new = self.store.move_resource(&norm_src, &dst, overwrite)?;

        let status = if created_new {
            DavStatus::Created
        } else {
            DavStatus::NoContent
        };
        Ok(DavResponse::new(status))
    }

    fn handle_lock(&mut self, req: &DavRequest) -> Result<DavResponse, DavError> {
        let norm = normalize_path(&req.path)?;
        let existing = self.store.get_resource(&norm)?;

        let depth = req.headers.depth.unwrap_or(Depth::Infinity);
        let body_str = std::str::from_utf8(&req.body).map_err(|_| DavError::InvalidHeader {
            header: "Body".into(),
            reason: "Body is not valid UTF-8".into(),
        })?;

        let lock_req = if body_str.trim().is_empty() {
            // Lock refresh
            LockRequest {
                scope: LockScope::Exclusive,
                lock_type: LockType::Write,
                owner: None,
            }
        } else {
            LockRequest::parse_xml(body_str)?
        };

        let supplied = req.headers.all_supplied_tokens();
        if let Some(ref res) = existing {
            // Check if already locked exclusively
            for l in &res.locks {
                if l.scope == LockScope::Exclusive && !supplied.contains(&l.token) {
                    return Err(DavError::Locked(format!(
                        "Resource '{norm}' is already locked with token <{}>",
                        l.token
                    )));
                }
            }
        }

        // Generate opaque lock token
        let token_hash = DavResource::compute_etag(
            format!("{}-{:?}", norm, existing.as_ref().map(|r| &r.etag)).as_bytes(),
        );
        let token = format!("opaquelocktoken:{}", clean_etag(&token_hash));

        let lock_info = LockInfo {
            token: token.clone(),
            scope: lock_req.scope,
            lock_type: lock_req.lock_type,
            depth,
            owner: lock_req.owner.clone(),
            timeout_seconds: Some(3600),
        };

        let is_new = existing.is_none();
        self.store.add_lock(&norm, lock_info)?;

        let lock_xml = format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
            <D:prop xmlns:D=\"DAV:\">\n  \
              <D:lockdiscovery>\n    \
                <D:activelock>\n      \
                  <D:locktype><D:write/></D:locktype>\n      \
                  <D:lockscope><D:{scope}/></D:lockscope>\n      \
                  <D:depth>{depth}</D:depth>\n      \
                  <D:owner>{owner}</D:owner>\n      \
                  <D:timeout>Second-3600</D:timeout>\n      \
                  <D:locktoken><D:href>{token}</D:href></D:locktoken>\n      \
                  <D:lockroot><D:href>{norm}</D:href></D:lockroot>\n    \
                </D:activelock>\n  \
              </D:lockdiscovery>\n\
            </D:prop>",
            scope = if lock_req.scope == LockScope::Shared {
                "shared"
            } else {
                "exclusive"
            },
            depth = depth.as_str(),
            owner = lock_req.owner.as_deref().unwrap_or(""),
            token = token,
            norm = norm,
        );

        let status = if is_new {
            DavStatus::Created
        } else {
            DavStatus::Ok
        };
        Ok(DavResponse::new(status)
            .with_header("Lock-Token", format!("<{token}>"))
            .with_header("Content-Type", "application/xml; charset=utf-8")
            .with_body(lock_xml.into_bytes()))
    }

    fn handle_unlock(&mut self, req: &DavRequest) -> Result<DavResponse, DavError> {
        let token_header =
            req.headers
                .lock_token
                .as_deref()
                .ok_or_else(|| DavError::InvalidHeader {
                    header: "Lock-Token".into(),
                    reason: "Lock-Token header is required for UNLOCK".into(),
                })?;
        let token = DavHeaders::parse_lock_token_header(token_header)?;
        let norm = normalize_path(&req.path)?;

        let removed = self.store.remove_lock(&norm, &token)?;
        if !removed {
            return Err(DavError::Conflict(format!(
                "Lock token <{token}> not found on '{norm}'"
            )));
        }

        Ok(DavResponse::new(DavStatus::NoContent))
    }

    fn handle_report(&self, req: &DavRequest) -> Result<DavResponse, DavError> {
        let norm = normalize_path(&req.path)?;
        let _ = self
            .store
            .get_resource(&norm)?
            .ok_or_else(|| DavError::NotFound(format!("Resource '{norm}' not found")))?;

        let body_str = std::str::from_utf8(&req.body).map_err(|_| DavError::InvalidHeader {
            header: "Body".into(),
            reason: "Body is not valid UTF-8".into(),
        })?;
        let report_query = DavReportQuery::parse_xml(body_str)?;

        let mut ms = MultistatusResponse::new();
        match report_query {
            DavReportQuery::CalendarQuery(cq) => {
                let resources = self.store.list_resources(&norm, Depth::One)?;
                for res in resources {
                    if res.kind.is_collection() {
                        continue;
                    }
                    let ics = String::from_utf8_lossy(&res.content);
                    let matched = cq
                        .comp_filter
                        .as_ref()
                        .map(|f| f.matches(&ics))
                        .unwrap_or(true);
                    if matched {
                        ms.add_response(build_custom_prop_response(&res, &cq.props, Some(&ics)));
                    }
                }
            }
            DavReportQuery::CalendarMultiget(cm) => {
                for href in cm.hrefs {
                    if let Some(res) = self.store.get_resource(&href)? {
                        let ics = String::from_utf8_lossy(&res.content);
                        ms.add_response(build_custom_prop_response(&res, &cm.props, Some(&ics)));
                    } else {
                        ms.add_response(SingleResponse {
                            href,
                            propstats: Vec::new(),
                            status: Some(DavStatus::NotFound),
                        });
                    }
                }
            }
            DavReportQuery::AddressbookQuery(aq) => {
                let resources = self.store.list_resources(&norm, Depth::One)?;
                for res in resources {
                    if res.kind.is_collection() {
                        continue;
                    }
                    let vcf = String::from_utf8_lossy(&res.content);
                    if aq.matches(&vcf) {
                        ms.add_response(build_custom_prop_response(&res, &aq.props, Some(&vcf)));
                    }
                }
            }
            DavReportQuery::AddressbookMultiget(am) => {
                for href in am.hrefs {
                    if let Some(res) = self.store.get_resource(&href)? {
                        let vcf = String::from_utf8_lossy(&res.content);
                        ms.add_response(build_custom_prop_response(&res, &am.props, Some(&vcf)));
                    } else {
                        ms.add_response(SingleResponse {
                            href,
                            propstats: Vec::new(),
                            status: Some(DavStatus::NotFound),
                        });
                    }
                }
            }
            DavReportQuery::SyncCollection(sc) => {
                let sync_token = self.store.get_sync_token(&norm)?;
                ms.sync_token = Some(sync_token);
                let resources = self.store.list_resources(&norm, sc.sync_level)?;
                let limit = sc.limit.unwrap_or(usize::MAX);
                for res in resources.into_iter().take(limit) {
                    ms.add_response(build_custom_prop_response(&res, &sc.props, None));
                }
            }
        }

        let xml = ms.to_xml()?;
        Ok(DavResponse::new(DavStatus::MultiStatus)
            .with_header("Content-Type", "application/xml; charset=utf-8")
            .with_body(xml.into_bytes()))
    }
}

// --- Response Helpers ---

fn get_live_property(res: &DavResource, name: &PropertyName) -> Option<PropertyValue> {
    if name.namespace == "DAV:" {
        match name.name.as_str() {
            "getetag" => Some(PropertyValue::Text(res.etag.clone())),
            "getcontenttype" => Some(PropertyValue::Text(res.content_type.clone())),
            "getcontentlength" => {
                if res.kind.is_collection() {
                    None
                } else {
                    Some(PropertyValue::Text(res.content.len().to_string()))
                }
            }
            "resourcetype" => match res.kind {
                ResourceKind::File => Some(PropertyValue::Empty),
                ResourceKind::Collection => {
                    Some(PropertyValue::Xml("<D:collection/>".to_string()))
                }
                ResourceKind::Calendar => Some(PropertyValue::Xml(
                    "<D:collection/><C:calendar xmlns:C=\"urn:ietf:params:xml:ns:caldav\"/>"
                        .to_string(),
                )),
                ResourceKind::AddressBook => Some(PropertyValue::Xml(
                    "<D:collection/><CARD:addressbook xmlns:CARD=\"urn:ietf:params:xml:ns:carddav\"/>"
                        .to_string(),
                )),
            },
            "displayname" => {
                let display = res.path.trim_end_matches('/').split('/').next_back().unwrap_or("");
                Some(PropertyValue::Text(display.to_string()))
            }
            "creationdate" => Some(PropertyValue::Text(res.created_at.clone())),
            "getlastmodified" => Some(PropertyValue::Text(res.last_modified.clone())),
            _ => None,
        }
    } else {
        None
    }
}

fn build_propfind_response(res: &DavResource, req: &PropfindRequest) -> SingleResponse {
    let mut ok_props = BTreeMap::new();
    let mut not_found_props = BTreeMap::new();

    match req {
        PropfindRequest::AllProp => {
            let standard_props = [
                PropertyName::dav("getetag"),
                PropertyName::dav("getcontenttype"),
                PropertyName::dav("getcontentlength"),
                PropertyName::dav("resourcetype"),
                PropertyName::dav("displayname"),
                PropertyName::dav("creationdate"),
                PropertyName::dav("getlastmodified"),
            ];
            for p in &standard_props {
                if let Some(val) = get_live_property(res, p) {
                    ok_props.insert(p.clone(), val);
                }
            }
            for (k, v) in &res.dead_properties {
                ok_props.insert(k.clone(), v.clone());
            }
        }
        PropfindRequest::PropName => {
            let standard_props = [
                PropertyName::dav("getetag"),
                PropertyName::dav("getcontenttype"),
                PropertyName::dav("getcontentlength"),
                PropertyName::dav("resourcetype"),
                PropertyName::dav("displayname"),
                PropertyName::dav("creationdate"),
                PropertyName::dav("getlastmodified"),
            ];
            for p in &standard_props {
                if get_live_property(res, p).is_some() {
                    ok_props.insert(p.clone(), PropertyValue::Empty);
                }
            }
            for k in res.dead_properties.keys() {
                ok_props.insert(k.clone(), PropertyValue::Empty);
            }
        }
        PropfindRequest::Prop(requested) => {
            for p in requested {
                if let Some(val) = get_live_property(res, p) {
                    ok_props.insert(p.clone(), val);
                } else if let Some(val) = res.dead_properties.get(p) {
                    ok_props.insert(p.clone(), val.clone());
                } else {
                    not_found_props.insert(p.clone(), PropertyValue::Empty);
                }
            }
        }
    }

    let mut propstats = Vec::new();
    if !ok_props.is_empty() {
        propstats.push(Propstat {
            properties: ok_props,
            status: DavStatus::Ok,
        });
    }
    if !not_found_props.is_empty() {
        propstats.push(Propstat {
            properties: not_found_props,
            status: DavStatus::NotFound,
        });
    }

    SingleResponse {
        href: res.path.clone(),
        propstats,
        status: None,
    }
}

fn build_custom_prop_response(
    res: &DavResource,
    requested: &[PropertyName],
    data_content: Option<&str>,
) -> SingleResponse {
    let mut ok_props = BTreeMap::new();
    let mut not_found_props = BTreeMap::new();

    for p in requested {
        if (p.namespace == "urn:ietf:params:xml:ns:caldav" && p.name == "calendar-data")
            || (p.namespace == "urn:ietf:params:xml:ns:carddav" && p.name == "address-data")
        {
            if let Some(data) = data_content {
                ok_props.insert(p.clone(), PropertyValue::Text(data.to_string()));
            } else {
                ok_props.insert(
                    p.clone(),
                    PropertyValue::Text(String::from_utf8_lossy(&res.content).to_string()),
                );
            }
        } else if let Some(val) = get_live_property(res, p) {
            ok_props.insert(p.clone(), val);
        } else if let Some(val) = res.dead_properties.get(p) {
            ok_props.insert(p.clone(), val.clone());
        } else {
            not_found_props.insert(p.clone(), PropertyValue::Empty);
        }
    }

    // Default to at least etag if no props requested
    if requested.is_empty() {
        ok_props.insert(
            PropertyName::dav("getetag"),
            PropertyValue::Text(res.etag.clone()),
        );
    }

    let mut propstats = Vec::new();
    if !ok_props.is_empty() {
        propstats.push(Propstat {
            properties: ok_props,
            status: DavStatus::Ok,
        });
    }
    if !not_found_props.is_empty() {
        propstats.push(Propstat {
            properties: not_found_props,
            status: DavStatus::NotFound,
        });
    }

    SingleResponse {
        href: res.path.clone(),
        propstats,
        status: None,
    }
}

#[cfg(test)]
mod tests {
    use super::TimeRangeFilter;

    fn week_2026() -> TimeRangeFilter {
        TimeRangeFilter {
            start: Some("20260302T000000Z".into()),
            end: Some("20260309T000000Z".into()),
        }
    }

    #[test]
    fn time_range_keeps_series_and_events_without_dtend() {
        let weekly = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:w\r\nDTSTART:20250106T100000Z\r\n\
            DTEND:20250106T110000Z\r\nRRULE:FREQ=WEEKLY\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        assert!(week_2026().matches(weekly));

        // VTIMEZONE first: its DTSTART (1970) must not be read as the event's.
        let zoned = "BEGIN:VCALENDAR\r\nBEGIN:VTIMEZONE\r\nTZID:Europe/Vienna\r\n\
            BEGIN:STANDARD\r\nDTSTART:19701025T030000\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n\
            BEGIN:VEVENT\r\nUID:z\r\nDTSTART;TZID=Europe/Vienna:20260304T100000\r\n\
            DURATION:PT1H\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        assert!(week_2026().matches(zoned));
        let later = zoned.replace("20260304T100000", "20260401T100000");
        assert!(!week_2026().matches(&later));

        let past = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:p\r\nDTSTART:20250106T100000Z\r\n\
            DTEND:20250106T110000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        assert!(!week_2026().matches(past));
    }
}
