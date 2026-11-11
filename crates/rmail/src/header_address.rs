//! RFC-5322 header grammar adapted from @haraka/email-address 3.1.6 (MIT).
//! Upstream notice: LICENSES/haraka-email-address-MIT.txt.
//!
//! Parses data within explicit budgets; does not authorize a sender or a wire
//! header. Display text retains JavaScript UTF-16, including ill-formed output
//! which the copied parser can create from a well-formed input.
mod value;
pub use value::{HeaderGroup, HeaderItem, HeaderMailbox, HeaderText};

use crate::envelope_address::{EnvelopeProfile, valid_literal};
use crate::envelope_idna::{self, DomainConversionError};
use std::sync::Arc;
use value::{has_ctrl, trim_ecma};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HeaderStart {
    #[default]
    AddressList,
    Address,
    Mailbox,
    Sender,
    MailboxList,
    From,
    ReplyTo,
    Group,
    AngleAddr,
}

#[derive(Debug, Clone, Copy)]
pub struct HeaderOptions {
    pub postel: bool,
    pub allow_at_in_display_name: bool,
    pub allow_comma_in_display_name: bool,
    pub start_at: HeaderStart,
}

impl Default for HeaderOptions {
    fn default() -> Self {
        Self {
            postel: false,
            allow_at_in_display_name: true,
            allow_comma_in_display_name: false,
            start_at: HeaderStart::AddressList,
        }
    }
}

/// Caller-selected resource policy, distinct from source grammar limits.
#[derive(Debug, Clone, Copy)]
pub struct HeaderLimits {
    pub max_input_bytes: usize,
    pub max_items: usize,
    pub max_comment_depth: usize,
    pub max_work: usize,
}

impl Default for HeaderLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 65_536,
            max_items: 4_096,
            max_comment_depth: 1_024,
            max_work: 8_000_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderErrorKind {
    EmptyInput,
    NoResults,
    InvalidSyntax,
    InvalidLiteral,
    LabelTooLong,
    InvalidIdn,
    ControlCharacter,
    LimitExceeded,
    InvalidUnicode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderField {
    User,
    Host,
    OriginalHost,
    Phrase,
    Comment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderError {
    kind: HeaderErrorKind,
    position: Option<usize>,
    field: Option<HeaderField>,
}

impl HeaderError {
    pub fn kind(&self) -> HeaderErrorKind {
        self.kind
    }
    pub fn position(&self) -> Option<usize> {
        self.position
    }
    pub fn field(&self) -> Option<HeaderField> {
        self.field
    }

    fn plain(kind: HeaderErrorKind) -> Self {
        Self {
            kind,
            position: None,
            field: None,
        }
    }

    fn control(field: HeaderField, position: Option<usize>) -> Self {
        Self {
            kind: HeaderErrorKind::ControlCharacter,
            position,
            field: Some(field),
        }
    }
}

impl std::fmt::Display for HeaderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "header address: {:?}", self.kind)
    }
}
impl std::error::Error for HeaderError {}

/// Parse the string-value contract of Haraka's generic `parseHeader` alias.
/// Positions refer to ECMAScript-trimmed UTF-16, not the original UTF-8 bytes.
pub fn parse_header(
    input: &str,
    options: HeaderOptions,
    limits: HeaderLimits,
) -> Result<Vec<HeaderItem>, HeaderError> {
    for (value, ceiling) in [
        (limits.max_input_bytes, 1_048_576),
        (limits.max_items, 65_536),
        (limits.max_comment_depth, 65_536),
        (limits.max_work, 64_000_000),
    ] {
        if value == 0 || value > ceiling {
            return Err(HeaderError::plain(HeaderErrorKind::LimitExceeded));
        }
    }
    if input.len() > limits.max_input_bytes {
        return Err(HeaderError::plain(HeaderErrorKind::LimitExceeded));
    }
    let units: Vec<u16> = input.encode_utf16().collect();
    let input = trim_ecma(&units);
    if input.is_empty() {
        return Err(HeaderError::plain(HeaderErrorKind::EmptyInput));
    }
    let mut cursor = Cursor {
        input,
        pos: 0,
        options,
        limits,
        items: 0,
        work: limits.max_work,
    };
    cursor.spend(input.len())?;
    let result = match options.start_at {
        HeaderStart::Address => vec![cursor.address()?],
        HeaderStart::Mailbox | HeaderStart::Sender => vec![HeaderItem::Mailbox(cursor.mailbox()?)],
        HeaderStart::Group => vec![HeaderItem::Group(cursor.group()?)],
        HeaderStart::AngleAddr => {
            let spec = cursor.angle_addr(None)?;
            vec![HeaderItem::Mailbox(cursor.finish(
                spec,
                Vec::new(),
                Vec::new(),
            )?)]
        }
        _ => cursor.address_list()?,
    };
    cursor.skip_cfws(None)?;
    if !cursor.done() {
        return Err(cursor.error(HeaderErrorKind::InvalidSyntax));
    }
    if result.is_empty() {
        return Err(HeaderError::plain(HeaderErrorKind::NoResults));
    }
    Ok(result)
}

struct Cursor<'a> {
    input: &'a [u16],
    pos: usize,
    options: HeaderOptions,
    limits: HeaderLimits,
    items: usize,
    work: usize,
}

struct Spec {
    user: Vec<u16>,
    domain: Vec<u16>,
}
struct Word {
    text: Vec<u16>,
    raw: Vec<u16>,
    quoted: bool,
}
#[derive(Clone, Copy)]
enum Run {
    Atext,
    Qtext,
}

impl Run {
    fn accepts(self, scalar: u32) -> bool {
        if scalar >= 128 {
            return true;
        }
        let ch = scalar as u8;
        match self {
            Self::Atext => ch.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&ch),
            Self::Qtext => matches!(ch, 0x20..=0x21 | 0x23..=0x5b | 0x5d..=0x7e),
        }
    }
}

fn high(unit: u16) -> bool {
    (0xd800..=0xdbff).contains(&unit)
}
fn low(unit: u16) -> bool {
    (0xdc00..=0xdfff).contains(&unit)
}
fn let_dig(unit: u16) -> bool {
    unit >= 128 || (unit as u8).is_ascii_alphanumeric()
}
fn fws(unit: u16) -> bool {
    matches!(unit, 9 | 10 | 13 | 32)
}

impl Cursor<'_> {
    fn peek(&self) -> Option<u16> {
        self.input.get(self.pos).copied()
    }
    fn done(&self) -> bool {
        self.pos >= self.input.len()
    }
    fn error(&self, kind: HeaderErrorKind) -> HeaderError {
        HeaderError {
            kind,
            position: Some(self.pos),
            field: None,
        }
    }
    fn spend(&mut self, count: usize) -> Result<(), HeaderError> {
        self.work = self
            .work
            .checked_sub(count)
            .ok_or_else(|| HeaderError::plain(HeaderErrorKind::LimitExceeded))?;
        Ok(())
    }
    fn consume(&mut self, count: usize) -> Result<(), HeaderError> {
        self.spend(count)?;
        self.pos += count;
        Ok(())
    }
    fn expect(&mut self, ch: u8) -> Result<(), HeaderError> {
        if self.peek() != Some(u16::from(ch)) {
            return Err(self.error(HeaderErrorKind::InvalidSyntax));
        }
        self.consume(1)
    }
    fn claim_item(&mut self) -> Result<(), HeaderError> {
        if self.items == self.limits.max_items {
            return Err(HeaderError::plain(HeaderErrorKind::LimitExceeded));
        }
        self.items += 1;
        Ok(())
    }
    fn utf8(&mut self, units: &[u16]) -> Result<String, HeaderError> {
        self.spend(units.len())?;
        String::from_utf16(units).map_err(|_| HeaderError::plain(HeaderErrorKind::InvalidUnicode))
    }
    fn run(&mut self, class: Run) -> Result<Option<Vec<u16>>, HeaderError> {
        let mut start = self.pos;
        // Unicode sticky regexes in V8 back up to the pair's leading unit.
        if self.peek().is_some_and(low) && start > 0 && high(self.input[start - 1]) {
            start -= 1;
        }
        let mut end = start;
        while let Some(&unit) = self.input.get(end) {
            let (scalar, width) = if high(unit) && self.input.get(end + 1).copied().is_some_and(low)
            {
                (
                    0x10000 + ((u32::from(unit) - 0xd800) << 10) + u32::from(self.input[end + 1])
                        - 0xdc00,
                    2,
                )
            } else {
                (u32::from(unit), 1)
            };
            if !class.accepts(scalar) {
                break;
            }
            self.spend(width)?;
            end += width;
        }
        if end == start {
            return Ok(None);
        }
        self.pos = end;
        Ok(Some(self.input[start..end].to_vec()))
    }
    fn skip_cfws(&mut self, mut sink: Option<&mut Vec<Vec<u16>>>) -> Result<(), HeaderError> {
        while !self.done() {
            if self.peek().is_some_and(fws) {
                while self.peek().is_some_and(fws) {
                    self.consume(1)?;
                }
            } else if self.peek() == Some(40) {
                let comment = self.comment()?;
                if !comment.is_empty()
                    && let Some(sink) = sink.as_mut()
                {
                    sink.push(comment);
                }
            } else {
                break;
            }
        }
        Ok(())
    }
    fn comment(&mut self) -> Result<Vec<u16>, HeaderError> {
        self.expect(b'(')?;
        let start = self.pos;
        let mut depth = 1usize;
        while !self.done() {
            match self.peek() {
                Some(92) => self.consume(2)?,
                Some(40) => {
                    depth += 1;
                    if depth > self.limits.max_comment_depth {
                        return Err(HeaderError::plain(HeaderErrorKind::LimitExceeded));
                    }
                    self.consume(1)?;
                }
                Some(41) => {
                    depth -= 1;
                    if depth == 0 {
                        let end = self.pos;
                        self.consume(1)?;
                        let body = &self.input[start..end];
                        if has_ctrl(body) {
                            return Err(HeaderError::control(HeaderField::Comment, Some(self.pos)));
                        }
                        return Ok(trim_ecma(body).to_vec());
                    }
                    self.consume(1)?;
                }
                _ => self.consume(1)?,
            }
        }
        Err(self.error(HeaderErrorKind::InvalidSyntax))
    }
    fn quoted(&mut self) -> Result<Word, HeaderError> {
        let start = self.pos;
        self.expect(b'"')?;
        let mut text = Vec::new();
        loop {
            match self.peek() {
                None => return Err(self.error(HeaderErrorKind::InvalidSyntax)),
                Some(34) => {
                    self.consume(1)?;
                    return Ok(Word {
                        text,
                        raw: self.input[start..self.pos].to_vec(),
                        quoted: true,
                    });
                }
                Some(92) => {
                    self.consume(1)?;
                    let unit = self
                        .peek()
                        .ok_or_else(|| self.error(HeaderErrorKind::InvalidSyntax))?;
                    text.push(unit);
                    self.consume(1)?;
                }
                Some(unit) if fws(unit) => {
                    while self.peek().is_some_and(fws) {
                        self.consume(1)?;
                    }
                    if !text.is_empty() && text.last() != Some(&32) {
                        text.push(32);
                    }
                }
                _ => {
                    let run = self
                        .run(Run::Qtext)?
                        .ok_or_else(|| self.error(HeaderErrorKind::InvalidSyntax))?;
                    text.extend(run);
                }
            }
        }
    }
    fn display_atom(&mut self) -> Result<Vec<u16>, HeaderError> {
        let start = self.pos;
        loop {
            if self.run(Run::Atext)?.is_some() {
                continue;
            }
            if (self.options.allow_at_in_display_name && self.peek() == Some(64))
                || (self.options.allow_comma_in_display_name && self.peek() == Some(44))
            {
                self.consume(1)?;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(self.error(HeaderErrorKind::InvalidSyntax));
        }
        Ok(self.input[start..self.pos].to_vec())
    }
    fn phrase(&mut self, mut sink: Option<&mut Vec<Vec<u16>>>) -> Result<Vec<u16>, HeaderError> {
        self.skip_cfws(sink.as_deref_mut())?;
        let mut words = Vec::new();
        let mut last_word = false;
        while !self.done() {
            self.skip_cfws(sink.as_deref_mut())?;
            let ch = self.peek();
            let word = ch.is_some_and(|unit| Run::Atext.accepts(u32::from(unit)))
                || (ch == Some(64) && self.options.allow_at_in_display_name)
                || (ch == Some(44) && self.options.allow_comma_in_display_name);
            if ch == Some(34) || word {
                let text = if ch == Some(34) {
                    self.quoted()?.text
                } else {
                    self.display_atom()?
                };
                words.push(text);
                last_word = true;
            } else if ch == Some(46) && last_word {
                self.consume(1)?;
                words.push(vec![46]);
                last_word = false;
            } else {
                break;
            }
        }
        if words.is_empty() {
            return Err(self.error(HeaderErrorKind::InvalidSyntax));
        }
        let mut result = Vec::new();
        for word in words {
            if word == [46] {
                if result.last() == Some(&32) {
                    result.pop();
                }
                result.push(46);
            } else {
                if !result.is_empty() && result.last() != Some(&46) {
                    result.push(32);
                }
                result.extend(word);
            }
        }
        Ok(result)
    }
    fn local_word(&mut self) -> Result<Word, HeaderError> {
        if self.peek() == Some(34) {
            return self.quoted();
        }
        let raw = self
            .run(Run::Atext)?
            .ok_or_else(|| self.error(HeaderErrorKind::InvalidSyntax))?;
        Ok(Word {
            text: Vec::new(),
            raw,
            quoted: false,
        })
    }
    fn local(&mut self, mut sink: Option<&mut Vec<Vec<u16>>>) -> Result<Vec<u16>, HeaderError> {
        self.skip_cfws(sink.as_deref_mut())?;
        let first = self.local_word()?;
        if first.quoted && !self.options.postel {
            return Ok(first.raw);
        }
        let mut raw = first.raw;
        loop {
            let before = self.pos;
            let mut scratch = Vec::new();
            self.skip_cfws(Some(&mut scratch))?;
            if self.peek() != Some(46) {
                self.pos = before;
                break;
            }
            if let Some(sink) = sink.as_mut() {
                sink.extend(scratch);
            }
            self.consume(1)?;
            self.skip_cfws(sink.as_deref_mut())?;
            let next = if self.options.postel {
                self.local_word()?.raw
            } else {
                self.run(Run::Atext)?
                    .ok_or_else(|| self.error(HeaderErrorKind::InvalidSyntax))?
            };
            raw.push(46);
            raw.extend(next);
        }
        Ok(raw)
    }
    fn label(&mut self) -> Result<Option<Vec<u16>>, HeaderError> {
        let start = self.pos;
        if !self.peek().is_some_and(let_dig) {
            return Ok(None);
        }
        self.consume(1)?;
        let mut end = self.pos;
        while let Some(unit) = self.peek() {
            if !let_dig(unit) && !matches!(unit, 45 | 95) {
                break;
            }
            self.consume(1)?;
            if unit != 45 {
                end = self.pos;
            }
        }
        self.pos = end;
        let label = self.input[start..end].to_vec();
        if self.utf8(&label)?.len() > 63 {
            return Err(self.error(HeaderErrorKind::LabelTooLong));
        }
        Ok(Some(label))
    }
    fn domain(&mut self, mut sink: Option<&mut Vec<Vec<u16>>>) -> Result<Vec<u16>, HeaderError> {
        self.skip_cfws(sink.as_deref_mut())?;
        if self.peek() == Some(91) {
            return self.literal();
        }
        let mut domain = Vec::new();
        loop {
            let Some(label) = self.label()? else {
                if domain.is_empty() {
                    return Err(self.error(HeaderErrorKind::InvalidSyntax));
                }
                break;
            };
            domain.extend(label);
            let before = self.pos;
            let mut scratch = Vec::new();
            self.skip_cfws(Some(&mut scratch))?;
            if self.peek() == Some(46) {
                if let Some(sink) = sink.as_mut() {
                    sink.extend(scratch);
                }
                self.consume(1)?;
                domain.push(46);
                self.skip_cfws(sink.as_deref_mut())?;
            } else {
                self.pos = before;
                break;
            }
        }
        Ok(domain)
    }
    fn literal(&mut self) -> Result<Vec<u16>, HeaderError> {
        let start = self.pos;
        self.consume(1)?;
        let body_start = self.pos;
        while let Some(unit) = self.peek() {
            if unit == 93 {
                break;
            }
            if !(33..=126).contains(&unit) || matches!(unit, 91 | 92) {
                return Err(self.error(HeaderErrorKind::InvalidLiteral));
            }
            self.consume(1)?;
        }
        if self.peek() != Some(93) {
            return Err(self.error(HeaderErrorKind::InvalidLiteral));
        }
        let body = self.utf8(&self.input[body_start..self.pos])?;
        self.consume(1)?;
        let profile = if self.options.postel {
            EnvelopeProfile::Postel
        } else {
            EnvelopeProfile::Strict
        };
        if !valid_literal(&body, profile) {
            self.pos = start;
            return Err(self.error(HeaderErrorKind::InvalidLiteral));
        }
        Ok(self.input[start..self.pos].to_vec())
    }
    fn addr_spec(&mut self, mut sink: Option<&mut Vec<Vec<u16>>>) -> Result<Spec, HeaderError> {
        let user = self.local(sink.as_deref_mut())?;
        self.skip_cfws(sink.as_deref_mut())?;
        self.expect(b'@')?;
        self.skip_cfws(sink.as_deref_mut())?;
        let domain = self.domain(sink)?;
        Ok(Spec { user, domain })
    }
    fn angle_addr(&mut self, mut sink: Option<&mut Vec<Vec<u16>>>) -> Result<Spec, HeaderError> {
        self.skip_cfws(sink.as_deref_mut())?;
        self.expect(b'<')?;
        self.skip_cfws(sink.as_deref_mut())?;
        if self.peek() == Some(64) {
            while self.peek() == Some(64) {
                self.consume(1)?;
                self.domain(sink.as_deref_mut())?;
                self.skip_cfws(sink.as_deref_mut())?;
                if self.peek() == Some(44) {
                    self.consume(1)?;
                    self.skip_cfws(sink.as_deref_mut())?;
                } else {
                    break;
                }
            }
            self.skip_cfws(sink.as_deref_mut())?;
            self.expect(b':')?;
            self.skip_cfws(sink.as_deref_mut())?;
        }
        let spec = self.addr_spec(sink.as_deref_mut())?;
        self.skip_cfws(sink)?;
        self.expect(b'>')?;
        Ok(spec)
    }
    fn lookahead(&mut self, group: bool) -> Result<bool, HeaderError> {
        let mut index = self.pos;
        let mut depth = 0i32;
        while index < self.input.len() {
            self.spend(1)?;
            let ch = self.input[index];
            if ch == 40 {
                depth += 1;
                index += 1;
                continue;
            }
            if ch == 41 {
                depth -= 1;
                index += 1;
                continue;
            }
            if depth > 0 {
                index += if ch == 92 { 2 } else { 1 };
                continue;
            }
            if ch == 34 {
                index += 1;
                while index < self.input.len() && self.input[index] != 34 {
                    self.spend(1)?;
                    if self.input[index] == 92 {
                        index += 1;
                    }
                    index += 1;
                }
                index += 1;
                continue;
            }
            if group {
                if ch == 58 {
                    return Ok(true);
                }
                if matches!(ch, 60 | 64 | 44 | 59) {
                    return Ok(false);
                }
            } else {
                if ch == 60 {
                    return Ok(true);
                }
                if matches!(ch, 59 | 58) || (ch == 44 && !self.options.allow_comma_in_display_name)
                {
                    return Ok(false);
                }
            }
            index += 1;
        }
        Ok(false)
    }
    fn mailbox(&mut self) -> Result<HeaderMailbox, HeaderError> {
        let mut sink = Vec::new();
        self.skip_cfws(Some(&mut sink))?;
        if self.lookahead(false)? {
            let start = self.pos;
            let phrase = if self.peek() != Some(60) {
                self.phrase(Some(&mut sink))?
            } else {
                Vec::new()
            };
            self.skip_cfws(Some(&mut sink))?;
            if self.peek() != Some(60) {
                self.pos = start;
                sink.clear();
                let spec = self.addr_spec(Some(&mut sink))?;
                self.skip_cfws(Some(&mut sink))?;
                return self.finish(spec, Vec::new(), sink);
            }
            let spec = self.angle_addr(Some(&mut sink))?;
            self.skip_cfws(Some(&mut sink))?;
            self.finish(spec, phrase, sink)
        } else {
            let spec = self.addr_spec(Some(&mut sink))?;
            self.skip_cfws(Some(&mut sink))?;
            self.finish(spec, Vec::new(), sink)
        }
    }
    fn finish(
        &mut self,
        spec: Spec,
        phrase: Vec<u16>,
        comments: Vec<Vec<u16>>,
    ) -> Result<HeaderMailbox, HeaderError> {
        self.claim_item()?;
        let user = self.utf8(&spec.user)?;
        let original_host = self.utf8(&spec.domain)?;
        let host = if original_host.is_ascii() {
            original_host.to_ascii_lowercase()
        } else {
            envelope_idna::to_ascii_header(&original_host, &mut self.work).map_err(|err| {
                HeaderError::plain(match err {
                    DomainConversionError::InvalidIdn => HeaderErrorKind::InvalidIdn,
                    DomainConversionError::LimitExceeded => HeaderErrorKind::LimitExceeded,
                })
            })?
        };
        let mut joined = Vec::new();
        for comment in comments.into_iter().filter(|comment| !comment.is_empty()) {
            if !joined.is_empty() {
                joined.push(32);
            }
            joined.extend(comment);
        }
        let comment_units = trim_ecma(&joined);
        if has_ctrl(&spec.user) {
            return Err(HeaderError::control(HeaderField::User, None));
        }
        for (field, value) in [
            (HeaderField::Host, &host),
            (HeaderField::OriginalHost, &original_host),
        ] {
            if value.bytes().any(|byte| byte <= 31 || byte == 127) {
                return Err(HeaderError::control(field, None));
            }
        }
        for (field, units) in [
            (HeaderField::Phrase, phrase.as_slice()),
            (HeaderField::Comment, comment_units),
        ] {
            if has_ctrl(units) {
                return Err(HeaderError::control(field, None));
            }
        }
        let comment = self.utf8(comment_units)?;
        Ok(HeaderMailbox {
            original: format!("{user}@{original_host}"),
            is_utf8: !user.is_ascii() || !original_host.is_ascii(),
            user,
            host,
            original_host,
            comment,
            phrase: HeaderText::new(phrase),
            group_phrase: None,
        })
    }
    fn skip_null(&mut self) -> Result<(), HeaderError> {
        loop {
            self.skip_cfws(None)?;
            if self.peek() != Some(44) {
                break;
            }
            self.consume(1)?;
        }
        Ok(())
    }
    fn group(&mut self) -> Result<HeaderGroup, HeaderError> {
        self.claim_item()?;
        let phrase = self.phrase(None)?;
        self.skip_cfws(None)?;
        self.expect(b':')?;
        if self.options.postel {
            self.skip_null()?;
        } else {
            self.skip_cfws(None)?;
        }
        let mut members = Vec::new();
        if self.peek() != Some(59) {
            members.push(self.mailbox()?);
            loop {
                self.skip_cfws(None)?;
                if self.peek() != Some(44) {
                    break;
                }
                self.consume(1)?;
                if self.options.postel {
                    self.skip_null()?;
                } else {
                    self.skip_cfws(None)?;
                }
                if self.peek() == Some(59) || self.done() {
                    break;
                }
                members.push(self.mailbox()?);
            }
        }
        self.skip_cfws(None)?;
        self.expect(b';')?;
        self.skip_cfws(None)?;
        let phrase = Arc::new(HeaderText::new(phrase));
        for member in &mut members {
            member.group_phrase = Some(Arc::clone(&phrase));
        }
        Ok(HeaderGroup { phrase, members })
    }
    fn address(&mut self) -> Result<HeaderItem, HeaderError> {
        if self.lookahead(true)? {
            Ok(HeaderItem::Group(self.group()?))
        } else {
            Ok(HeaderItem::Mailbox(self.mailbox()?))
        }
    }
    fn address_list(&mut self) -> Result<Vec<HeaderItem>, HeaderError> {
        let mut items = Vec::new();
        if self.options.postel {
            self.skip_null()?;
        }
        if self.done() {
            return Ok(items);
        }
        items.push(self.address()?);
        loop {
            self.skip_cfws(None)?;
            if self.peek() != Some(44) {
                break;
            }
            self.consume(1)?;
            if self.options.postel {
                self.skip_null()?;
            }
            if self.done() {
                break;
            }
            items.push(self.address()?);
        }
        Ok(items)
    }
}
