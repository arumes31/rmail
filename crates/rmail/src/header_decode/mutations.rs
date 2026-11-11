//! Ordered Header.add/add_end/remove, with source-chain completion.
//! Syntax, encoding and state remain Rust-owned; codecs are primitive only.
use super::{
    DecodedHeaderField, HeaderDecodeError, HeaderDecodePhase, HeaderDecodeSession,
    HeaderMutationWork, decode_value, encode,
};
use crate::{
    ecma_string,
    header_address::HeaderText,
    raw_headers::{RawHeaderLimits, RawHeaderPlacement, RawMutationReceipt},
};

const MAX_KEY_BYTES: usize = 65_536;
const MAX_INPUT_UNITS: usize = 1_048_576;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderPlacement {
    Prepend,
    Append,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderMutationOutcome {
    Applied,
    RefusedUnsafe,
    Unchanged,
}

impl From<HeaderPlacement> for RawHeaderPlacement {
    fn from(value: HeaderPlacement) -> Self {
        match value {
            HeaderPlacement::Prepend => Self::Prepend,
            HeaderPlacement::Append => Self::Append,
        }
    }
}

enum Value<'a> {
    Utf8(&'a str),
    Units(&'a [u16]),
}

impl HeaderDecodeSession {
    pub async fn add_header(
        &mut self,
        key: &str,
        value: &str,
        placement: HeaderPlacement,
    ) -> Result<HeaderMutationOutcome, HeaderDecodeError> {
        self.add_value(key, Value::Utf8(value), placement, u64::MAX)
            .await
    }
    pub async fn add_header_units(
        &mut self,
        key: &str,
        value: &[u16],
        placement: HeaderPlacement,
    ) -> Result<HeaderMutationOutcome, HeaderDecodeError> {
        self.add_value(key, Value::Units(value), placement, u64::MAX)
            .await
    }
    pub fn remove_header(&mut self, key: &str) -> Result<HeaderMutationOutcome, HeaderDecodeError> {
        self.remove_header_costed(key, u64::MAX)
    }
    pub fn raw_values_snapshot(&self, key: &str) -> Result<Vec<String>, HeaderDecodeError> {
        if key.len() > MAX_KEY_BYTES {
            return Err(HeaderDecodeError::LimitExceeded);
        }
        let key = ecma_string::lowercase(key);
        Ok(self
            .raw
            .fields()
            .find(|field| field.name() == key)
            .map_or_else(Vec::new, |field| field.values().to_vec()))
    }
    pub fn raw_lines_snapshot(&self) -> Result<Vec<String>, HeaderDecodeError> {
        // The entire owned raw store is already bounded by validated limits.
        Ok(self.raw.header_list().to_vec())
    }
    pub(crate) fn mutation_cursor(&self) -> u64 {
        self.mutation_cursor
    }
    pub(crate) fn last_mutation_work(&self) -> Option<HeaderMutationWork> {
        self.mutation_work
    }
    pub(crate) async fn add_header_costed(
        &mut self,
        key: &str,
        value: &str,
        placement: HeaderPlacement,
        cap: u64,
    ) -> Result<HeaderMutationOutcome, HeaderDecodeError> {
        self.add_value(key, Value::Utf8(value), placement, cap)
            .await
    }
    pub(crate) async fn add_header_units_costed(
        &mut self,
        key: &str,
        value: &[u16],
        placement: HeaderPlacement,
        cap: u64,
    ) -> Result<HeaderMutationOutcome, HeaderDecodeError> {
        self.add_value(key, Value::Units(value), placement, cap)
            .await
    }
    fn begin_mutation(&mut self) -> Result<HeaderDecodePhase, HeaderDecodeError> {
        if !matches!(
            self.phase,
            HeaderDecodePhase::Ready | HeaderDecodePhase::Complete
        ) {
            return Err(HeaderDecodeError::InvalidState);
        }
        self.mutation_cursor = self
            .mutation_cursor
            .checked_add(1)
            .ok_or(HeaderDecodeError::LimitExceeded)?;
        self.mutation_work = None;
        self.budget.start_parse(self.limits.parse_timeout);
        Ok(self.phase)
    }
    async fn add_value(
        &mut self,
        key: &str,
        value: Value<'_>,
        placement: HeaderPlacement,
        cap: u64,
    ) -> Result<HeaderMutationOutcome, HeaderDecodeError> {
        let before = self.begin_mutation()?;
        self.phase = HeaderDecodePhase::Decoding;
        let result = match tokio::time::timeout(
            self.limits.parse_timeout,
            self.add_inner(key, value, placement, cap),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(HeaderDecodeError::CodecTimeout),
        };
        self.phase = match result {
            Ok(HeaderMutationOutcome::RefusedUnsafe) => before,
            Ok(_) => HeaderDecodePhase::Complete,
            Err(_) => HeaderDecodePhase::Failed,
        };
        result
    }
    async fn add_inner(
        &mut self,
        key: &str,
        value: Value<'_>,
        placement: HeaderPlacement,
        cap: u64,
    ) -> Result<HeaderMutationOutcome, HeaderDecodeError> {
        let Some((display, lower)) = self.prepare_key(key)? else {
            self.budget.charge(0)?;
            return Ok(HeaderMutationOutcome::RefusedUnsafe);
        };
        // Source ignores the value entirely when the name is refused.
        let units;
        let input = match value {
            Value::Units(value) => value,
            Value::Utf8(value) => {
                if value.len() > 4 * MAX_INPUT_UNITS {
                    return Err(HeaderDecodeError::LimitExceeded);
                }
                self.budget.charge(8 * value.len() as u64 + 32)?;
                let count = value.encode_utf16().count();
                if count > MAX_INPUT_UNITS {
                    return Err(HeaderDecodeError::LimitExceeded);
                }
                units = value.encode_utf16().collect::<Vec<_>>();
                &units
            }
        };
        let prepared = encode::prepare_value(input, &mut self.budget)?;
        let revision = self.next_mutation_revision()?;
        let receipt = self
            .raw
            .mutation_add_map(
                &lower,
                &prepared,
                placement.into(),
                self.mutation_limits(cap),
            )
            .map_err(|_| HeaderDecodeError::LimitExceeded)?;
        self.revision = revision;
        self.book_mutation_work(receipt)?;
        // The source creates the decoded key before evaluating decode_header.
        let index = self.ensure_mutation_field(&lower)?;
        if self.values >= self.limits.max_decoded_values {
            return Err(HeaderDecodeError::LimitExceeded);
        }
        let factory = self
            .factory
            .as_ref()
            .ok_or(HeaderDecodeError::InvalidState)?
            .clone();
        let mut worker = factory.lease(self.limits.codec_timeout).await?;
        let content_type = self
            .raw
            .fields()
            .find(|field| field.name() == "content-type")
            .map(|field| field.values());
        let output = decode_value(
            &prepared,
            content_type,
            &mut None,
            &mut self.budget,
            &mut worker,
            self.limits.codec_timeout,
        )
        .await?;
        let new_units = self
            .units
            .checked_add(output.len())
            .filter(|&n| n <= self.limits.max_decoded_units)
            .ok_or(HeaderDecodeError::LimitExceeded)?;
        let output = HeaderText::from_decoder_units(output, self.limits.max_value_units)
            .ok_or(HeaderDecodeError::LimitExceeded)?;
        self.budget
            .charge(8 * self.decoded[index].values.len() as u64 + 32)?;
        match placement {
            HeaderPlacement::Prepend => self.decoded[index].values.insert(0, output),
            HeaderPlacement::Append => self.decoded[index].values.push(output),
        }
        self.values += 1;
        self.units = new_units;
        let receipt = self
            .raw
            .mutation_add_line(
                &display,
                &prepared,
                placement.into(),
                self.mutation_limits(cap),
            )
            .map_err(|_| HeaderDecodeError::LimitExceeded)?;
        self.book_mutation_work(receipt)?;
        self.budget.charge(0)?;
        Ok(HeaderMutationOutcome::Applied)
    }
    pub(crate) fn remove_header_costed(
        &mut self,
        key: &str,
        cap: u64,
    ) -> Result<HeaderMutationOutcome, HeaderDecodeError> {
        let before = self.begin_mutation()?;
        self.phase = HeaderDecodePhase::Decoding;
        let result = self.remove_inner(key, cap);
        self.phase = match result {
            Ok(HeaderMutationOutcome::Unchanged) => before,
            Ok(_) => HeaderDecodePhase::Complete,
            Err(_) => HeaderDecodePhase::Failed,
        };
        result
    }
    fn remove_inner(
        &mut self,
        key: &str,
        cap: u64,
    ) -> Result<HeaderMutationOutcome, HeaderDecodeError> {
        if key.len() > MAX_KEY_BYTES {
            return Err(HeaderDecodeError::LimitExceeded);
        }
        self.budget
            .charge(32 * key.len() as u64 + 64 * (self.decoded.len() as u64 + 1))?;
        let lower = ecma_string::lowercase(key);
        let decoded_index = self.index.get(&lower).copied();
        // Reserve all decoded deletion/index work before any raw commit.
        if let Some(index) = decoded_index {
            self.budget
                .charge(32 * self.decoded[index].values.len() as u64 + 32)?;
        }
        let revision = self.next_mutation_revision()?;
        let receipt = self
            .raw
            .mutation_remove(&lower, self.mutation_limits(cap))
            .map_err(|_| HeaderDecodeError::LimitExceeded)?;
        let changed = receipt.changed || decoded_index.is_some();
        if changed {
            self.revision = revision;
        }
        // No fallible allocation or await separates the raw/decoded deletion.
        if let Some(index) = decoded_index {
            let field = self.decoded.remove(index);
            self.values -= field.values.len();
            self.units -= field
                .values
                .iter()
                .map(|value| value.as_utf16().len())
                .sum::<usize>();
            self.index.remove(&lower);
            for (new_index, field) in self.decoded.iter().enumerate() {
                *self
                    .index
                    .get_mut(&field.name)
                    .expect("existing decoded index") = new_index;
            }
            self.order.retain(|&i| i != index);
            for i in &mut self.order {
                if *i > index {
                    *i -= 1;
                }
            }
        }
        self.book_mutation_work(receipt)?;
        self.budget.charge(0)?;
        Ok(if changed {
            HeaderMutationOutcome::Applied
        } else {
            HeaderMutationOutcome::Unchanged
        })
    }
    fn next_mutation_revision(&self) -> Result<u64, HeaderDecodeError> {
        self.revision
            .checked_add(1)
            .ok_or(HeaderDecodeError::LimitExceeded)
    }
    fn mutation_limits(&self, cap: u64) -> RawHeaderLimits {
        let spent = self.mutation_work.map_or(0, |work| work.work_units as u64);
        RawHeaderLimits {
            work_units: self.limits.raw_headers.work_units.min(
                usize::try_from(cap.saturating_sub(spent).min(self.budget.remaining()))
                    .unwrap_or(usize::MAX),
            ),
            ..self.limits.raw_headers
        }
    }
    fn book_mutation_work(&mut self, receipt: RawMutationReceipt) -> Result<(), HeaderDecodeError> {
        let previous = self.mutation_work.map_or(0, |work| work.work_units);
        self.mutation_work = Some(HeaderMutationWork {
            cursor: self.mutation_cursor,
            work_units: previous
                .checked_add(receipt.work_units)
                .ok_or(HeaderDecodeError::LimitExceeded)?,
        });
        self.budget.charge(receipt.work_units as u64)
    }
    fn prepare_key(&mut self, key: &str) -> Result<Option<(String, String)>, HeaderDecodeError> {
        if key.len() > MAX_KEY_BYTES {
            return Err(HeaderDecodeError::LimitExceeded);
        }
        self.budget.charge(64 * key.len() as u64 + 128)?;
        let source = if key.is_empty() {
            "X-Haraka-Blank"
        } else {
            key
        };
        let display: String = source.chars().filter(|&c| c != '\r' && c != '\n').collect();
        let first = display.split(':').next().unwrap_or("");
        let normalized = ecma_string::lowercase(
            first.trim_matches(|c: char| ecma_string::is_whitespace(c as u32)),
        );
        if matches!(
            normalized.as_str(),
            "." | ".." | "__proto__" | "constructor" | "prototype"
        ) {
            return Ok(None);
        }
        let lower = ecma_string::lowercase(&display);
        Ok(Some((display, lower)))
    }
    fn ensure_mutation_field(&mut self, key: &str) -> Result<usize, HeaderDecodeError> {
        if let Some(&index) = self.index.get(key) {
            return Ok(index);
        }
        self.budget
            .charge(64 * (self.decoded.len() as u64 + 1) + 8 * key.len() as u64 + 32)?;
        let index = self.decoded.len();
        let field = DecodedHeaderField {
            name: key.to_owned(),
            values: Vec::new(),
            array_index: ecma_string::array_index(key),
        };
        let order_key = field.order_key(index);
        let position = self
            .order
            .partition_point(|&i| self.decoded[i].order_key(i) < order_key);
        self.decoded.push(field);
        self.index.insert(key.to_owned(), index);
        self.order.insert(position, index);
        Ok(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header_decode::{HeaderDecodeLimits, budget::DecodeBudget};
    use crate::raw_headers::RawHeaders;
    use std::collections::HashMap;

    #[tokio::test]
    async fn unsafe_refusal_observes_expiry_after_admitted_key_work() {
        let limits = HeaderDecodeLimits::default();
        // A genuine Ready state, with no worker or completion substituted.
        // Unsafe names must return before any worker lease is needed.
        let mut session = HeaderDecodeSession {
            factory: None,
            limits,
            budget: DecodeBudget::new(limits).unwrap(),
            raw: RawHeaders::new(),
            decoded: Vec::new(),
            index: HashMap::new(),
            order: Vec::new(),
            values: 0,
            units: 0,
            revision: 0,
            raw_commit: None,
            mutation_cursor: 0,
            mutation_work: None,
            phase: HeaderDecodePhase::Ready,
        };
        session.budget.expire_after_next_admission();
        assert_eq!(
            session
                .add_header("__proto__", "ignored", HeaderPlacement::Append)
                .await,
            Err(HeaderDecodeError::CodecTimeout)
        );
        assert_eq!(session.phase(), HeaderDecodePhase::Failed);
        assert_eq!(session.revision(), 0);
        assert!(session.raw_headers().header_list().is_empty());
        assert_eq!(session.raw_headers().fields().count(), 0);
        assert!(session.completion().is_none());
    }
}
