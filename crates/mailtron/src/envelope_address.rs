//! Envelope grammar adapted from @haraka/email-address 3.1.6 (MIT).
//! See LICENSES/haraka-email-address-MIT.txt for the upstream notice.
//!
//! This is the bounded string constructor, before SMTP command preprocessing.
//! Header grammar, SMTPUTF8 negotiation and authorization are separate stages.
use crate::envelope_idna;

/// Explicit grammar profile; neither option claims an effective live default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeProfile {
    Strict,
    Postel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeErrorKind {
    PathTooLong,
    LocalPartTooLong,
    DomainTooLong,
    LabelTooLong,
    InvalidSyntax,
    InvalidLiteral,
    InvalidIdn,
}

/// Bounded error metadata, without copying or exposing the supplied address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeError {
    kind: EnvelopeErrorKind,
    position: Option<usize>,
}

impl EnvelopeError {
    pub fn kind(&self) -> EnvelopeErrorKind {
        self.kind
    }

    /// Grammar offset in UTF-16 code units, matching the JavaScript cursor.
    pub fn position(&self) -> Option<usize> {
        self.position
    }

    fn limit(kind: EnvelopeErrorKind) -> Self {
        Self {
            kind,
            position: None,
        }
    }
}

impl std::fmt::Display for EnvelopeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "envelope address: {:?}", self.kind)
    }
}

impl std::error::Error for EnvelopeError {}

/// Parsed envelope data. Its presence is not an SMTP acceptance or send-as grant.
pub struct EnvelopeAddress {
    original: String,
    user: String,
    host: String,
    original_host: Option<String>,
    is_utf8: bool,
}

impl EnvelopeAddress {
    pub fn original(&self) -> &str {
        &self.original
    }

    pub fn user(&self) -> &str {
        &self.user
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn original_host(&self) -> Option<&str> {
        self.original_host.as_deref()
    }

    pub fn is_utf8(&self) -> bool {
        self.is_utf8
    }

    pub fn is_null(&self) -> bool {
        self.user.is_empty()
    }

    /// Envelope rendering, with either original or converted domain spelling.
    pub fn format(&self, ascii_domain: bool) -> String {
        if self.is_null() {
            return "<>".to_owned();
        }
        let host = if ascii_domain {
            &self.host
        } else {
            self.original_host.as_deref().unwrap_or(&self.host)
        };
        if host.is_empty() {
            format!("<{}>", self.user)
        } else {
            format!("<{}@{host}>", self.user)
        }
    }
}

/// Parse the reference string-constructor grammar within its original limits.
///
/// No trimming occurs. Strict paths/local parts are limited to 256/64 UTF-8
/// bytes; Postel raises both to 998. Both retain raw label63/domain255 limits.
/// Null reverse paths and bare postmaster are represented distinctly. Source
/// routes are parsed and discarded from user/host, while original() retains them.
pub fn parse_envelope(
    input: &str,
    profile: EnvelopeProfile,
) -> Result<EnvelopeAddress, EnvelopeError> {
    if input.is_empty() || input == "<>" {
        return Ok(EnvelopeAddress {
            original: input.to_owned(),
            user: String::new(),
            host: String::new(),
            original_host: None,
            is_utf8: false,
        });
    }
    let (max_path, max_local) = match profile {
        EnvelopeProfile::Strict => (256, 64),
        EnvelopeProfile::Postel => (998, 998),
    };
    if input.len() > max_path {
        return Err(EnvelopeError::limit(EnvelopeErrorKind::PathTooLong));
    }
    if matches!(input.to_lowercase().as_str(), "postmaster" | "<postmaster>") {
        return Ok(EnvelopeAddress {
            original: input.to_owned(),
            user: "postmaster".to_owned(),
            host: String::new(),
            original_host: None,
            is_utf8: false,
        });
    }

    let mut cursor = Cursor {
        input,
        pos: 0,
        profile,
    };
    let angle = cursor.peek() == Some('<');
    if angle {
        cursor.advance();
        if cursor.peek() == Some('@') {
            loop {
                cursor.expect('@')?;
                cursor.domain()?;
                if cursor.peek() != Some(',') {
                    break;
                }
                cursor.advance();
            }
            cursor.expect(':')?;
        }
    }
    let user = cursor.local_part()?;
    cursor.expect('@')?;
    let domain = if cursor.peek() == Some('[') {
        cursor.literal()?
    } else {
        cursor.domain()?
    };
    if angle {
        cursor.expect('>')?;
    }
    if cursor.peek().is_some() {
        return Err(cursor.error(EnvelopeErrorKind::InvalidSyntax));
    }
    if user.len() > max_local {
        return Err(EnvelopeError::limit(EnvelopeErrorKind::LocalPartTooLong));
    }
    if domain.len() > 255 {
        return Err(EnvelopeError::limit(EnvelopeErrorKind::DomainTooLong));
    }
    let host = if domain.is_ascii() {
        domain.to_ascii_lowercase()
    } else {
        envelope_idna::to_ascii(domain)
            .ok_or_else(|| EnvelopeError::limit(EnvelopeErrorKind::InvalidIdn))?
    };
    Ok(EnvelopeAddress {
        original: input.to_owned(),
        user: user.to_owned(),
        host,
        original_host: Some(domain.to_owned()),
        is_utf8: !user.is_ascii() || !domain.is_ascii(),
    })
}

struct Cursor<'a> {
    input: &'a str,
    pos: usize,
    profile: EnvelopeProfile,
}

impl<'a> Cursor<'a> {
    fn peek(&self) -> Option<char> {
        self.input[self.pos..].chars().next()
    }

    fn advance(&mut self) {
        if let Some(ch) = self.peek() {
            self.pos += ch.len_utf8();
        }
    }

    fn error(&self, kind: EnvelopeErrorKind) -> EnvelopeError {
        EnvelopeError {
            kind,
            position: Some(self.input[..self.pos].encode_utf16().count()),
        }
    }

    fn expect(&mut self, ch: char) -> Result<(), EnvelopeError> {
        if self.peek() != Some(ch) {
            return Err(self.error(EnvelopeErrorKind::InvalidSyntax));
        }
        self.advance();
        Ok(())
    }

    fn atom(&mut self) -> Result<(), EnvelopeError> {
        let start = self.pos;
        while self.peek().is_some_and(is_atext) {
            self.advance();
        }
        if self.pos == start {
            return Err(self.error(EnvelopeErrorKind::InvalidSyntax));
        }
        Ok(())
    }

    fn local_part(&mut self) -> Result<&'a str, EnvelopeError> {
        let start = self.pos;
        if self.peek() == Some('"') {
            self.advance();
            loop {
                match self.peek() {
                    Some('"') => {
                        self.advance();
                        break;
                    }
                    Some('\\') => {
                        let next = self.input[self.pos + 1..].chars().next();
                        if !next.is_some_and(|ch| (' '..='~').contains(&ch)) {
                            return Err(self.error(EnvelopeErrorKind::InvalidSyntax));
                        }
                        self.pos += 2; // Both backslash and quoted pair are ASCII.
                    }
                    Some(ch) if !ch.is_ascii() || (' '..='~').contains(&ch) => self.advance(),
                    _ => return Err(self.error(EnvelopeErrorKind::InvalidSyntax)),
                }
            }
        } else {
            self.atom()?;
            while self.peek() == Some('.') {
                self.advance();
                self.atom()?;
            }
        }
        Ok(&self.input[start..self.pos])
    }

    fn domain(&mut self) -> Result<&'a str, EnvelopeError> {
        let start = self.pos;
        self.label()?;
        while self.peek() == Some('.') {
            self.advance();
            self.label()?;
        }
        Ok(&self.input[start..self.pos])
    }

    fn label(&mut self) -> Result<(), EnvelopeError> {
        if !self.peek().is_some_and(is_let_dig) {
            return Err(self.error(EnvelopeErrorKind::InvalidSyntax));
        }
        let start = self.pos;
        self.advance();
        let mut last_end = self.pos;
        while let Some(ch) = self.peek() {
            if ch != '-' && !is_let_dig(ch) {
                break;
            }
            self.advance();
            if ch != '-' {
                last_end = self.pos;
            }
        }
        // The sticky source regex leaves trailing hyphens for the caller.
        self.pos = last_end;
        if self.pos - start > 63 {
            return Err(self.error(EnvelopeErrorKind::LabelTooLong));
        }
        Ok(())
    }

    fn literal(&mut self) -> Result<&'a str, EnvelopeError> {
        let start = self.pos;
        self.advance();
        let body_start = self.pos;
        while let Some(ch) = self.peek() {
            if ch == ']' {
                break;
            }
            if !('!'..='~').contains(&ch) || matches!(ch, '[' | '\\') {
                return Err(self.error(EnvelopeErrorKind::InvalidLiteral));
            }
            self.advance();
        }
        if self.peek() != Some(']') {
            return Err(self.error(EnvelopeErrorKind::InvalidLiteral));
        }
        let body = &self.input[body_start..self.pos];
        self.advance();
        if !valid_literal(body, self.profile) {
            self.pos = start;
            return Err(self.error(EnvelopeErrorKind::InvalidLiteral));
        }
        Ok(&self.input[start..self.pos])
    }
}

fn is_atext(ch: char) -> bool {
    !ch.is_ascii() || ch.is_ascii_alphanumeric() || "!#$%&'*+-/=?^_`{|}~".contains(ch)
}

fn is_let_dig(ch: char) -> bool {
    !ch.is_ascii() || ch.is_ascii_alphanumeric()
}

fn valid_ipv4(body: &str) -> bool {
    let parts: Vec<_> = body.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.bytes().all(|byte| byte.is_ascii_digit())
                && (part.len() == 1 || !part.starts_with('0'))
                && part.parse::<u8>().is_ok()
        })
}

pub(crate) fn valid_literal(body: &str, profile: EnvelopeProfile) -> bool {
    if valid_ipv4(body) {
        return true;
    }
    let Some((tag, content)) = body.split_once(':') else {
        return false;
    };
    if tag.is_empty()
        || !tag.as_bytes()[0].is_ascii_alphanumeric()
        || !tag.as_bytes()[tag.len() - 1].is_ascii_alphanumeric()
        || !tag
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        || content.is_empty()
    {
        return false;
    }
    if profile == EnvelopeProfile::Strict && tag.eq_ignore_ascii_case("ipv6") {
        valid_ipv6(content)
    } else {
        true
    }
}

fn valid_ipv6(input: &str) -> bool {
    if input.is_empty() {
        return false;
    }
    if let Some(first) = input.find("::")
        && input[first + 2..].contains("::")
    {
        return false;
    }
    let body = if let Some(dot) = input.find('.') {
        let Some(separator) = input[..dot].rfind(':') else {
            return false;
        };
        if !valid_ipv4(&input[separator + 1..]) {
            return false;
        }
        format!("{}0:0", &input[..separator + 1])
    } else {
        input.to_owned()
    };
    let hex_group = |group: &str| {
        !group.is_empty() && group.len() <= 4 && group.bytes().all(|ch| ch.is_ascii_hexdigit())
    };
    if let Some((left, right)) = body.split_once("::") {
        let groups: Vec<_> = [left, right]
            .into_iter()
            .filter(|side| !side.is_empty())
            .flat_map(|side| side.split(':'))
            .collect();
        // The installed parser requires at least TWO implicit zero groups.
        groups.len() <= 6 && groups.into_iter().all(hex_group)
    } else {
        let groups: Vec<_> = body.split(':').collect();
        groups.len() == 8 && groups.into_iter().all(hex_group)
    }
}
