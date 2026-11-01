//! Cumulative raw storage adapted from haraka-email-message 1.4.4 (MIT).
//! See LICENSES/haraka-email-message-MIT.txt for the upstream notice.
//!
//! This projects raw Header.parse storage only. It does not run the eager
//! decoder, frame DATA, certify decoder completion or grant mail permissions.
use crate::ecma_string;
use std::{borrow::Cow, collections::HashMap};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawHeaderLimits {
    pub max_input_bytes: usize,
    /// Supplied strings, including empty strings, before physical splitting.
    pub max_input_lines: usize,
    /// Retained headers + unsafe headers + an optional orphan property.
    pub max_entries: usize,
    pub max_values: usize,
    /// All stored text, including field names and the additional From join.
    /// A text budget, not an allocator-capacity or process-wide RSS guarantee.
    pub max_output_bytes: usize,
    pub work_units: usize,
}

impl Default for RawHeaderLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 65_536,
            max_input_lines: 4_096,
            max_entries: 4_096,
            max_values: 8_192,
            max_output_bytes: 262_144,
            work_units: 8_000_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawHeaderError {
    InvalidLimits,
    LimitExceeded,
}

impl std::fmt::Display for RawHeaderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "raw header storage: {self:?}")
    }
}

impl std::error::Error for RawHeaderError {}

/// Raw text can contain credentials and controls; no displaying traits.
pub struct RawField {
    name: String,
    values: Vec<String>,
}

impl RawField {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn values(&self) -> &[String] {
        &self.values
    }
}

/// A raw projection, deliberately without a decoder-completion assertion.
#[derive(Default)]
pub struct RawHeaders {
    state: State,
}

#[derive(Default)]
struct State {
    header_list: Vec<String>,
    invalid_headers: Option<Vec<String>>,
    orphan: Option<String>,
    fields: Vec<RawField>,
    order: Vec<usize>,
    from_index: Option<usize>,
    from_joined: String,
    text_bytes: usize,
    value_count: usize,
}

impl RawHeaders {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn header_list(&self) -> &[String] {
        &self.state.header_list
    }

    /// JS Object.keys order: canonical array indices, then insertion order.
    pub fn fields(&self) -> impl ExactSizeIterator<Item = &RawField> {
        self.state
            .order
            .iter()
            .map(|&index| &self.state.fields[index])
    }

    pub fn invalid_headers(&self) -> Option<&[String]> {
        self.state.invalid_headers.as_deref()
    }

    /// The source's own array property -1, not an ordinary list element.
    pub fn orphan_continuation(&self) -> Option<&str> {
        self.state.orphan.as_deref()
    }

    pub fn from_values(&self) -> Option<&[String]> {
        self.state
            .from_index
            .map(|index| self.state.fields[index].values.as_slice())
    }

    pub fn from_joined(&self) -> &str {
        &self.state.from_joined
    }

    /// Append physical input and reprocess ALL retained headers, like source.
    /// Existing raw values are not cleared, including on an empty input call.
    /// Local resource failures leave the previous raw state unchanged.
    pub fn parse_raw(
        &mut self,
        lines: &[&str],
        limits: RawHeaderLimits,
    ) -> Result<(), RawHeaderError> {
        self.parse_raw_costed(lines, limits).map(|_| ())
    }

    pub(crate) fn parse_raw_costed(
        &mut self,
        lines: &[&str],
        limits: RawHeaderLimits,
    ) -> Result<usize, RawHeaderError> {
        validate(limits)?;
        if lines.len() > limits.max_input_lines
            || self.state.entries() > limits.max_entries
            || self.state.value_count > limits.max_values
            || self.state.text_bytes > limits.max_output_bytes
        {
            return Err(RawHeaderError::LimitExceeded);
        }
        let input_bytes = lines.iter().try_fold(0usize, |sum, line| {
            sum.checked_add(line.len())
                .filter(|&bytes| bytes <= limits.max_input_bytes)
                .ok_or(RawHeaderError::LimitExceeded)
        })?;
        // Hard caps bound every operand before this arithmetic, also on 32-bit.
        let preflight = 32 * (input_bytes + self.state.text_bytes)
            + 64 * (lines.len()
                + self.state.entries()
                + self.state.value_count
                + self.state.fields.len()
                + 1);
        if preflight > limits.work_units {
            return Err(RawHeaderError::LimitExceeded);
        }
        let remaining_work = limits.work_units - preflight;
        let mut next = self.state.duplicate();
        for &line in lines {
            next.add_physical(line, limits)?;
        }
        let mut index: HashMap<String, usize> = next
            .fields
            .iter()
            .enumerate()
            .map(|(index, field)| (field.name.clone(), index))
            .collect();
        // Moving this vector retains its text accounting while entries move
        // back to header_list or into invalid_headers, without another copy.
        let pending = std::mem::take(&mut next.header_list);
        for header in pending {
            let parsed = field_parts(&header);
            let original_name = parsed.map_or_else(|| normalized_name(&header), |(name, _)| name);
            if ecma_string::lowercase_utf8_len(original_name) > limits.max_output_bytes {
                return Err(RawHeaderError::LimitExceeded);
            }
            let name = ecma_string::lowercase(original_name);
            if matches!(
                name.as_str(),
                "." | ".." | "__proto__" | "constructor" | "prototype"
            ) {
                next.invalid_headers
                    .get_or_insert_with(Vec::new)
                    .push(header);
                continue;
            }
            if let Some((_, value)) = parsed {
                if next.value_count >= limits.max_values {
                    return Err(RawHeaderError::LimitExceeded);
                }
                let field_index = if let Some(&field_index) = index.get(&name) {
                    field_index
                } else {
                    next.add_text(name.len(), limits)?;
                    let field_index = next.fields.len();
                    if name == "from" {
                        next.from_index = Some(field_index);
                    }
                    index.insert(name.clone(), field_index);
                    next.fields.push(RawField {
                        name,
                        values: Vec::new(),
                    });
                    field_index
                };
                next.add_text(value.len(), limits)?;
                next.fields[field_index].values.push(value.to_owned());
                next.value_count += 1;
            }
            next.header_list.push(header);
        }
        next.join_from(limits)?;
        let k = next.fields.len();
        let sort_work = 16 * k * (usize::BITS - k.leading_zeros()) as usize;
        if sort_work > remaining_work {
            return Err(RawHeaderError::LimitExceeded);
        }
        let keys: Vec<_> = next
            .fields
            .iter()
            .enumerate()
            .map(|(index, field)| match array_index(&field.name) {
                Some(number) => (0u8, number, index),
                None => (1u8, 0, index),
            })
            .collect();
        next.order = (0..k).collect();
        next.order.sort_unstable_by_key(|&index| keys[index]);
        self.state = next;
        Ok(preflight + sort_work)
    }
}

impl State {
    fn entries(&self) -> usize {
        self.header_list.len()
            + self.invalid_headers.as_ref().map_or(0, Vec::len)
            + usize::from(self.orphan.is_some())
    }

    fn duplicate(&self) -> Self {
        Self {
            header_list: self.header_list.clone(),
            invalid_headers: self.invalid_headers.clone(),
            orphan: self.orphan.clone(),
            fields: self
                .fields
                .iter()
                .map(|field| RawField {
                    name: field.name.clone(),
                    values: field.values.clone(),
                })
                .collect(),
            order: self.order.clone(),
            from_index: self.from_index,
            from_joined: self.from_joined.clone(),
            text_bytes: self.text_bytes,
            value_count: self.value_count,
        }
    }

    fn add_text(&mut self, bytes: usize, limits: RawHeaderLimits) -> Result<(), RawHeaderError> {
        if bytes > limits.max_output_bytes - self.text_bytes {
            return Err(RawHeaderError::LimitExceeded);
        }
        self.text_bytes += bytes;
        Ok(())
    }

    fn add_physical(&mut self, line: &str, limits: RawHeaderLimits) -> Result<(), RawHeaderError> {
        let bare_cr = line
            .bytes()
            .enumerate()
            .filter(|&(i, byte)| byte == b'\r' && line.as_bytes().get(i + 1) != Some(&b'\n'))
            .count();
        let expanded_len = line.len() + 2 * bare_cr;
        if expanded_len > limits.max_output_bytes - self.text_bytes {
            return Err(RawHeaderError::LimitExceeded);
        }
        let expanded = if bare_cr == 0 {
            Cow::Borrowed(line)
        } else {
            let mut expanded = String::with_capacity(expanded_len);
            for (index, c) in line.char_indices() {
                expanded.push(c);
                if c == '\r' && line.as_bytes().get(index + 1) != Some(&b'\n') {
                    expanded.push_str("\n ");
                }
            }
            Cow::Owned(expanded)
        };
        for piece in expanded.split_inclusive('\n') {
            if piece.is_empty() {
                continue;
            }
            let continuation = matches!(piece.as_bytes()[0], b' ' | b'\t');
            if continuation && !self.header_list.is_empty() {
                self.add_text(piece.len(), limits)?;
                self.header_list
                    .last_mut()
                    .expect("nonempty header list")
                    .push_str(piece);
            } else if continuation {
                if self.orphan.is_none() {
                    if self.entries() >= limits.max_entries {
                        return Err(RawHeaderError::LimitExceeded);
                    }
                    self.add_text(9 + piece.len(), limits)?;
                    self.orphan = Some(format!("undefined{piece}"));
                } else {
                    self.add_text(piece.len(), limits)?;
                    self.orphan
                        .as_mut()
                        .expect("existing orphan property")
                        .push_str(piece);
                }
            } else {
                if self.entries() >= limits.max_entries {
                    return Err(RawHeaderError::LimitExceeded);
                }
                self.add_text(piece.len(), limits)?;
                self.header_list.push(piece.to_owned());
            }
        }
        Ok(())
    }

    fn join_from(&mut self, limits: RawHeaderLimits) -> Result<(), RawHeaderError> {
        let Some(index) = self.from_index else {
            return Ok(());
        };
        let values = &self.fields[index].values;
        let length = values.iter().map(String::len).sum::<usize>() + values.len().saturating_sub(1);
        let without_join = self.text_bytes - self.from_joined.len();
        if length > limits.max_output_bytes - without_join {
            return Err(RawHeaderError::LimitExceeded);
        }
        let mut joined = String::with_capacity(length);
        for (index, value) in values.iter().enumerate() {
            if index != 0 {
                joined.push('\n');
            }
            joined.push_str(value);
        }
        self.from_joined = joined;
        self.text_bytes = without_join + length;
        Ok(())
    }
}

fn field_parts(header: &str) -> Option<(&str, &str)> {
    let (name, rest) = header.split_once(':')?;
    if name.chars().any(is_space) {
        return None;
    }
    Some((name, rest.trim_start_matches(is_space)))
}

fn normalized_name(header: &str) -> &str {
    let first = header.split('\n').next().unwrap_or("");
    let first = first.strip_suffix('\r').unwrap_or(first);
    first.split(':').next().unwrap_or("").trim_matches(is_space)
}

fn is_space(c: char) -> bool {
    ecma_string::is_whitespace(c as u32)
}

fn array_index(name: &str) -> Option<u32> {
    if name.is_empty() || (name.len() > 1 && name.starts_with('0')) {
        return None;
    }
    let mut value = 0u32;
    for byte in name.bytes() {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u32::from(byte - b'0'))?;
    }
    (value != u32::MAX).then_some(value)
}

pub(crate) fn validate(limits: RawHeaderLimits) -> Result<(), RawHeaderError> {
    if limits.max_input_bytes == 0
        || limits.max_input_bytes > 1_048_576
        || limits.max_input_lines == 0
        || limits.max_input_lines > 65_536
        || limits.max_entries == 0
        || limits.max_entries > 65_536
        || limits.max_values == 0
        || limits.max_values > 131_072
        || limits.max_output_bytes == 0
        || limits.max_output_bytes > 8_388_608
        || limits.work_units == 0
        || limits.work_units > 64_000_000
    {
        return Err(RawHeaderError::InvalidLimits);
    }
    Ok(())
}
