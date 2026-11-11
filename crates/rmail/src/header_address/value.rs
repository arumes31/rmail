//! Header values and formatting adapted from @haraka/email-address 3.1.6 (MIT).
//! See LICENSES/haraka-email-address-MIT.txt for the upstream notice.
//!
//! Formatting preserves the source's UTF-16 data, including isolated surrogates
//! and group phrase controls. These values are not authorization or wire grants.

use std::string::FromUtf16Error;
use std::sync::Arc;

/// JavaScript string data; UTF-8 projection is intentionally fallible.
pub struct HeaderText {
    pub(super) units: Vec<u16>,
}

impl HeaderText {
    pub(super) fn new(units: Vec<u16>) -> Self {
        Self { units }
    }

    /// Decoder-owned values are admitted only after a bounded output check.
    /// Isolated UTF16 units remain valid data, not a UTF8 repair request.
    pub(crate) fn from_decoder_units(units: Vec<u16>, maximum: usize) -> Option<Self> {
        (units.len() <= maximum).then_some(Self { units })
    }

    pub fn as_utf16(&self) -> &[u16] {
        &self.units
    }

    pub fn to_utf8(&self) -> Result<String, FromUtf16Error> {
        String::from_utf16(&self.units)
    }
}

/// Parsed header mailbox data, with containing group phrase when applicable.
pub struct HeaderMailbox {
    pub(super) original: String,
    pub(super) user: String,
    pub(super) host: String,
    pub(super) original_host: String,
    pub(super) comment: String,
    pub(super) is_utf8: bool,
    pub(super) phrase: HeaderText,
    pub(super) group_phrase: Option<Arc<HeaderText>>,
}

impl HeaderMailbox {
    pub fn original(&self) -> &str {
        &self.original
    }

    pub fn user(&self) -> &str {
        &self.user
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn original_host(&self) -> &str {
        &self.original_host
    }

    pub fn comment(&self) -> &str {
        &self.comment
    }

    pub fn is_utf8(&self) -> bool {
        self.is_utf8
    }

    pub fn phrase(&self) -> &HeaderText {
        &self.phrase
    }

    pub fn group_phrase(&self) -> Option<&HeaderText> {
        self.group_phrase.as_deref()
    }

    /// Bare address using the source spelling of the domain.
    pub fn address(&self) -> String {
        if self.user.is_empty() {
            return String::new();
        }
        let host = self.source_host();
        if host.is_empty() {
            self.user.clone()
        } else {
            format!("{}@{host}", self.user)
        }
    }

    /// Exact source header rendering as UTF-16 data, before wire admission.
    pub fn format(&self, ascii_domain: bool) -> HeaderText {
        if self.user.is_empty() {
            return HeaderText::new(vec![b'<' as u16, b'>' as u16]);
        }
        let host = if ascii_domain {
            self.host.as_str()
        } else {
            self.source_host()
        };
        let email = if host.is_empty() {
            self.user.clone()
        } else {
            format!("{}@{host}", self.user)
        };
        let mut parts: Vec<Vec<u16>> = Vec::new();
        if !self.phrase.units.is_empty() {
            parts.push(format_phrase(&self.phrase.units));
            if !email.is_empty() {
                let mut angle = vec![b'<' as u16];
                angle.extend(email.encode_utf16());
                angle.push(b'>' as u16);
                parts.push(angle);
            }
        } else if !email.is_empty() {
            parts.push(email.encode_utf16().collect());
        }
        if !self.comment.is_empty() {
            parts.push(format_comment(&self.comment));
        }
        let mut output = Vec::new();
        for (index, part) in parts.into_iter().enumerate() {
            if index != 0 {
                output.push(b' ' as u16);
            }
            output.extend(part);
        }
        HeaderText::new(output)
    }

    fn source_host(&self) -> &str {
        if self.original_host.is_empty() {
            &self.host
        } else {
            &self.original_host
        }
    }
}

/// Ordered mailbox group, retaining its source phrase without a cyclic graph.
pub struct HeaderGroup {
    pub(super) phrase: Arc<HeaderText>,
    pub(super) members: Vec<HeaderMailbox>,
}

impl HeaderGroup {
    pub fn phrase(&self) -> &HeaderText {
        &self.phrase
    }

    pub fn members(&self) -> &[HeaderMailbox] {
        &self.members
    }

    /// Source Group.format ignores its argument and uses member.format().
    pub fn format(&self, _ascii_domain: bool) -> HeaderText {
        let mut output = self.phrase.units.clone();
        output.push(b':' as u16);
        for (index, member) in self.members.iter().enumerate() {
            if index != 0 {
                output.push(b',' as u16);
            }
            output.extend(member.format(false).units);
        }
        output.push(b';' as u16);
        HeaderText::new(output)
    }
}

/// Top-level document order, preserving the distinction between groups/mailboxes.
pub enum HeaderItem {
    Mailbox(HeaderMailbox),
    Group(HeaderGroup),
}

impl HeaderItem {
    pub fn format(&self, ascii_domain: bool) -> HeaderText {
        match self {
            Self::Mailbox(mailbox) => mailbox.format(ascii_domain),
            Self::Group(group) => group.format(ascii_domain),
        }
    }
}

/// ECMAScript trim set; deliberately excludes U+0085 and includes U+FEFF.
pub(super) fn trim_ecma(units: &[u16]) -> &[u16] {
    let start = units
        .iter()
        .position(|&unit| !is_ecma_space(unit))
        .unwrap_or(units.len());
    let end = units
        .iter()
        .rposition(|&unit| !is_ecma_space(unit))
        .map_or(start, |index| index + 1);
    &units[start..end]
}

pub(super) fn has_ctrl(units: &[u16]) -> bool {
    units.iter().any(|&unit| unit <= 0x1f || unit == 0x7f)
}

fn is_ecma_space(unit: u16) -> bool {
    crate::ecma_string::is_whitespace(u32::from(unit))
}

fn phrase_safe_unit(unit: u16) -> bool {
    matches!(unit, 0x0030..=0x0039 | 0x0041..=0x005a | 0x0061..=0x007a)
        || matches!(
            unit,
            0x002d
                | 0x005f
                | 0x0020
                | 0x0021
                | 0x0023
                | 0x0024
                | 0x0025
                | 0x0026
                | 0x0027
                | 0x002a
                | 0x002b
                | 0x002f
                | 0x003d
                | 0x003f
                | 0x005e
                | 0x0060
                | 0x007b
                | 0x007c
                | 0x007d
                | 0x007e
        )
}

fn format_phrase(phrase: &[u16]) -> Vec<u16> {
    // Parsed mailbox fields have already passed the source's control check.
    // Its regex tests trimmed data but returns the original spelling unchanged.
    let trimmed = trim_ecma(phrase);
    if !trimmed.is_empty() && trimmed.iter().all(|&unit| phrase_safe_unit(unit)) {
        return phrase.to_vec();
    }
    let mut output = vec![b'"' as u16];
    for &unit in phrase {
        if unit == b'\\' as u16 || unit == b'"' as u16 {
            output.push(b'\\' as u16);
        }
        output.push(unit);
    }
    output.push(b'"' as u16);
    output
}

fn format_comment(comment: &str) -> Vec<u16> {
    let units: Vec<u16> = comment.encode_utf16().collect();
    let trimmed = trim_ecma(&units);
    if trimmed.is_empty() {
        return Vec::new();
    }
    let safe = safe_comment_content(trimmed);
    let mut output = vec![b'(' as u16];
    for &unit in trimmed {
        if !safe && matches!(unit, 0x005c | 0x0028 | 0x0029) {
            output.push(b'\\' as u16);
        }
        output.push(unit);
    }
    output.push(b')' as u16);
    output
}

fn safe_comment_content(units: &[u16]) -> bool {
    let mut depth = 0usize;
    let mut index = 0usize;
    while index < units.len() {
        match units[index] {
            0x005c => {
                if index + 1 >= units.len() {
                    return false;
                }
                index += 2;
                continue;
            }
            0x0028 => depth += 1,
            0x0029 => {
                if depth == 0 {
                    return false;
                }
                depth -= 1;
            }
            _ => {}
        }
        index += 1;
    }
    depth == 0
}
