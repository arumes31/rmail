//! Bounded XML parsing and the CalDAV/CardDAV/WebDAV Sync REPORT bodies
//! (RFC 4791, RFC 6352, RFC 6578) that [`crate::dav_server`] serves.
//!
//! No network, no filesystem I/O, no unsafe code, and strictly bounded memory.

use std::fmt;
use std::str::FromStr;

// --- Protocol Size Limits ---

/// Maximum allowed XML/HTTP request body size (1 MiB).
pub const MAX_REQUEST_BODY_SIZE: usize = 1024 * 1024;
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
/// Maximum length of a resource path.
pub const MAX_PATH_LEN: usize = 2048;
/// Maximum number of hrefs in a multiget request.
pub const MAX_MULTIGET_HREFS: usize = 256;

/// Typed WebDAV and protocol errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DavError {
    InvalidDepth(String),
    InvalidHeader { header: String, reason: String },
    PayloadTooLarge { max: usize, actual: usize },
    UnsupportedMediaType(String),
    XmlError(XmlError),
}

impl fmt::Display for DavError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDepth(d) => write!(f, "Invalid Depth header: {d}"),
            Self::InvalidHeader { header, reason } => {
                write!(f, "Invalid header '{header}': {reason}")
            }
            Self::PayloadTooLarge { max, actual } => {
                write!(f, "Payload too large: actual {actual} bytes, max {max}")
            }
            Self::UnsupportedMediaType(msg) => write!(f, "Unsupported media type: {msg}"),
            Self::XmlError(e) => write!(f, "XML error: {e}"),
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
        } else if s
            .get(pos..pos + 9)
            .is_some_and(|p| p.eq_ignore_ascii_case("<!DOCTYPE"))
        {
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
        let lines = crate::itip::unfold(ics);
        // shortcut: recurrences are not expanded, so any series matches;
        // over-reporting is safe, dropping an event is not.
        if lines
            .iter()
            .any(|l| l.starts_with("RRULE") || l.starts_with("RDATE"))
        {
            return true;
        }
        // The value of such a line, a `TZID=` local time as UTC like the
        // query's bounds. None (empty or unknown zone): the event is kept.
        let utc = |line: &str| -> Option<String> {
            let (head, value) = line.split_once(':')?;
            let value = value.trim();
            if value.is_empty() {
                return None;
            }
            let params = head.split_once(';').map_or("", |(_, p)| p);
            let Some(tzid) = crate::freebusy::tzid_param(params) else {
                return Some(value.to_owned());
            };
            let zone = crate::ical_tz::file_zone(ics, tzid)?;
            crate::ical_tz::instant_in(value, &zone).map(crate::ical_tz::utc_value)
        };
        let block_matches = |dtstart: Option<&str>, dtend: Option<&str>| {
            let Some(ev_start) = dtstart.and_then(utc) else {
                return true;
            };
            if let Some(ref query_end) = self.end
                && ev_start.as_str() >= query_end.as_str()
            {
                return false;
            }
            // Without DTEND (DURATION or none) the end is unknown: keep it.
            if let (Some(ev_end), Some(query_start)) = (dtend.and_then(utc), &self.start)
                && ev_end.as_str() < query_start.as_str()
            {
                return false;
            }
            true
        };
        let (mut dtstart, mut dtend, mut inside, mut saw_block) = (None, None, false, false);
        for line in &lines {
            if line.eq_ignore_ascii_case("BEGIN:VEVENT")
                || line.eq_ignore_ascii_case("BEGIN:VTODO")
            {
                inside = true;
                saw_block = true;
                dtstart = None;
                dtend = None;
            } else if line.eq_ignore_ascii_case("END:VEVENT")
                || line.eq_ignore_ascii_case("END:VTODO")
            {
                if inside && block_matches(dtstart, dtend) {
                    return true;
                }
                inside = false;
            } else if inside && dtstart.is_none() && line.starts_with("DTSTART") {
                dtstart = Some(line.as_str());
            } else if inside && dtend.is_none() && line.starts_with("DTEND") {
                dtend = Some(line.as_str());
            }
        }
        !saw_block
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
        for line in crate::itip::unfold(vcf) {
            let raw_key = line.split(&[':', ';'][..]).next().unwrap_or("").trim();
            let key = raw_key.rsplit('.').next().unwrap_or(raw_key);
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
    /// CALDAV:free-busy-query (RFC 4791 7.10): the time range asked for.
    FreeBusyQuery(TimeRangeFilter),
}

impl DavReportQuery {
    /// Parse any of the 6 supported REPORT XML bodies.
    pub fn parse_xml(xml: &str) -> Result<Self, DavError> {
        let root = parse_xml(xml)?;
        let name = root.qname.local_name.as_str();
        match name {
            "calendar-query" => Self::parse_calendar_query(&root),
            "calendar-multiget" => Self::parse_calendar_multiget(&root),
            "addressbook-query" => Self::parse_addressbook_query(&root),
            "addressbook-multiget" => Self::parse_addressbook_multiget(&root),
            "sync-collection" => Self::parse_sync_collection(&root),
            "free-busy-query" => Ok(Self::FreeBusyQuery(TimeRangeFilter {
                start: root
                    .find_child("urn:ietf:params:xml:ns:caldav", "time-range")
                    .and_then(|tr| tr.attr("start"))
                    .map(str::to_owned),
                end: root
                    .find_child("urn:ietf:params:xml:ns:caldav", "time-range")
                    .and_then(|tr| tr.attr("end"))
                    .map(str::to_owned),
            })),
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
        // 08:00 on the 9th in Auckland is 19:00 UTC on the 8th: inside the week.
        let ahead = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:a\r\n\
            DTSTART;TZID=Pacific/Auckland:20260309T080000\r\n\
            DTEND;TZID=Pacific/Auckland:20260309T090000\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        assert!(week_2026().matches(ahead));
        // A zone nobody knows: kept, not guessed.
        assert!(week_2026().matches(&later.replace("Europe/Vienna", "Nowhere/Else")));

        let past = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:p\r\nDTSTART:20250106T100000Z\r\n\
            DTEND:20250106T110000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        assert!(!week_2026().matches(past));
    }
}
