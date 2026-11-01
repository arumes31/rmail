//! Private ordered raw mutations for the haraka-email-message 1.4.4 adapter.
//! Source header.js SHA256:
//! 982e04c4e67b8c0b9aeb34e2b704361cdd74c8cd85db6385baff8517f29e4479.
//! See LICENSES/haraka-email-message-MIT.txt. The session owns key/value
//! preparation, unsafe-name checks, decoded mutations and completion.

use super::{RawField, RawHeaderError, RawHeaderLimits, RawHeaders, State, validate};
use crate::ecma_string;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RawHeaderPlacement {
    Prepend,
    Append,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RawMutationReceipt {
    pub(crate) changed: bool,
    pub(crate) work_units: usize,
}

impl RawHeaders {
    /// Commit only the prepared raw map value. Input bytes count key + value;
    /// the source's decoded operation and final list insertion occur later.
    pub(crate) fn mutation_add_map(
        &mut self,
        key_lower: &str,
        value: &str,
        placement: RawHeaderPlacement,
        limits: RawHeaderLimits,
    ) -> Result<RawMutationReceipt, RawHeaderError> {
        let input_bytes = key_lower
            .len()
            .checked_add(value.len())
            .ok_or(RawHeaderError::LimitExceeded)?;
        // Account for a possible new key without scanning the old map before
        // its work is admitted. This deterministic upper bound is the receipt.
        let sort_keys = self
            .state
            .fields
            .len()
            .checked_add(1)
            .ok_or(RawHeaderError::LimitExceeded)?;
        let work_units = preflight(&self.state, input_bytes, sort_keys, limits)?;
        if self.state.value_count >= limits.max_values {
            return Err(RawHeaderError::LimitExceeded);
        }
        let existing = self
            .state
            .fields
            .iter()
            .position(|field| field.name == key_lower);
        let new_name = if existing.is_none() {
            key_lower.len()
        } else {
            0
        };
        let cache_growth = if key_lower == "from" {
            value
                .len()
                .checked_add(usize::from(existing.is_some()))
                .ok_or(RawHeaderError::LimitExceeded)?
        } else {
            0
        };
        let growth = new_name
            .checked_add(value.len())
            .and_then(|n| n.checked_add(cache_growth))
            .ok_or(RawHeaderError::LimitExceeded)?;
        output_growth(&self.state, growth, limits)?;

        let mut next = self.state.duplicate();
        let index = if let Some(index) = existing {
            index
        } else {
            next.fields.push(RawField {
                name: key_lower.to_owned(),
                values: Vec::new(),
            });
            next.fields.len() - 1
        };
        let values = &mut next.fields[index].values;
        match placement {
            RawHeaderPlacement::Prepend => values.insert(0, value.to_owned()),
            RawHeaderPlacement::Append => values.push(value.to_owned()),
        }
        next.value_count += 1;
        next.text_bytes += new_name + value.len();
        repair_from(&mut next, limits)?;
        repair_order(&mut next);
        self.state = next;
        Ok(RawMutationReceipt {
            changed: true,
            work_units,
        })
    }

    /// Commit only one prepared list element, exactly `key: value\n`.
    /// max_input_bytes counts that complete formatted element, including the
    /// separator and final LF. Embedded folds remain inside the same element.
    pub(crate) fn mutation_add_line(
        &mut self,
        display_key: &str,
        value: &str,
        placement: RawHeaderPlacement,
        limits: RawHeaderLimits,
    ) -> Result<RawMutationReceipt, RawHeaderError> {
        let line_bytes = display_key
            .len()
            .checked_add(value.len())
            .and_then(|n| n.checked_add(3))
            .ok_or(RawHeaderError::LimitExceeded)?;
        let work_units = preflight(&self.state, line_bytes, 0, limits)?;
        if self.state.entries() >= limits.max_entries {
            return Err(RawHeaderError::LimitExceeded);
        }
        output_growth(&self.state, line_bytes, limits)?;
        let mut next = self.state.duplicate();
        let mut line = String::with_capacity(line_bytes);
        line.push_str(display_key);
        line.push_str(": ");
        line.push_str(value);
        line.push('\n');
        match placement {
            RawHeaderPlacement::Prepend => next.header_list.insert(0, line),
            RawHeaderPlacement::Append => next.header_list.push(line),
        }
        next.text_bytes += line_bytes;
        self.state = next;
        Ok(RawMutationReceipt {
            changed: true,
            work_units,
        })
    }

    /// Remove the exact prepared map key and source-matching indexed list
    /// entries. Invalid-header diagnostics and the orphan -1 property survive.
    /// Local resource failure is atomic even though source map deletion comes
    /// before its recursive list walk. Input bytes count the supplied key.
    pub(crate) fn mutation_remove(
        &mut self,
        key_lower: &str,
        limits: RawHeaderLimits,
    ) -> Result<RawMutationReceipt, RawHeaderError> {
        let work_units = preflight(
            &self.state,
            key_lower.len(),
            self.state.fields.len(),
            limits,
        )?;
        let existing = self
            .state
            .fields
            .iter()
            .position(|field| field.name == key_lower);
        let prefix_units = key_lower.encode_utf16().count() + 1;
        let remove: Vec<_> = self
            .state
            .header_list
            .iter()
            .map(|line| prefix_matches(line, key_lower, prefix_units))
            .collect();
        let changed = existing.is_some() || remove.iter().any(|&remove| remove);
        if !changed {
            return Ok(RawMutationReceipt {
                changed: false,
                work_units,
            });
        }
        let mut next = self.state.duplicate();
        if let Some(index) = existing {
            let field = next.fields.remove(index);
            let bytes = field.name.len() + field.values.iter().map(String::len).sum::<usize>();
            next.text_bytes = next
                .text_bytes
                .checked_sub(bytes)
                .ok_or(RawHeaderError::LimitExceeded)?;
            next.value_count = next
                .value_count
                .checked_sub(field.values.len())
                .ok_or(RawHeaderError::LimitExceeded)?;
        }
        let mut index = 0;
        let mut removed_bytes = 0;
        next.header_list.retain(|line| {
            let discard = remove[index];
            index += 1;
            if discard {
                removed_bytes += line.len();
            }
            !discard
        });
        next.text_bytes = next
            .text_bytes
            .checked_sub(removed_bytes)
            .ok_or(RawHeaderError::LimitExceeded)?;
        repair_from(&mut next, limits)?;
        repair_order(&mut next);
        self.state = next;
        Ok(RawMutationReceipt {
            changed: true,
            work_units,
        })
    }
}

fn preflight(
    state: &State,
    input_bytes: usize,
    sort_keys: usize,
    limits: RawHeaderLimits,
) -> Result<usize, RawHeaderError> {
    validate(limits)?;
    if input_bytes > limits.max_input_bytes
        || state.entries() > limits.max_entries
        || state.value_count > limits.max_values
        || state.fields.len() > limits.max_values
        || state.text_bytes > limits.max_output_bytes
    {
        return Err(RawHeaderError::LimitExceeded);
    }
    // Validated hard caps bound every operand on 32-bit targets too. The
    // admitted metadata includes one logical operation and a prospective key.
    let scan = 32 * (input_bytes + state.text_bytes)
        + 64 * (state.entries() + state.value_count + state.fields.len() + 2);
    let sort = 16 * sort_keys * (usize::BITS - sort_keys.leading_zeros()) as usize;
    let cost = scan
        .checked_add(sort)
        .ok_or(RawHeaderError::LimitExceeded)?;
    if cost > limits.work_units {
        return Err(RawHeaderError::LimitExceeded);
    }
    Ok(cost)
}

fn output_growth(
    state: &State,
    growth: usize,
    limits: RawHeaderLimits,
) -> Result<(), RawHeaderError> {
    state
        .text_bytes
        .checked_add(growth)
        .filter(|&n| n <= limits.max_output_bytes)
        .ok_or(RawHeaderError::LimitExceeded)
        .map(|_| ())
}

fn repair_from(state: &mut State, limits: RawHeaderLimits) -> Result<(), RawHeaderError> {
    state.text_bytes = state
        .text_bytes
        .checked_sub(state.from_joined.len())
        .ok_or(RawHeaderError::LimitExceeded)?;
    state.from_joined.clear();
    state.from_index = state.fields.iter().position(|field| field.name == "from");
    state.join_from(limits)
}

fn repair_order(state: &mut State) {
    let keys: Vec<_> = state
        .fields
        .iter()
        .enumerate()
        .map(|(index, field)| {
            ecma_string::array_index(&field.name)
                .map_or((1u8, 0, index), |number| (0u8, number, index))
        })
        .collect();
    state.order = (0..keys.len()).collect();
    state.order.sort_unstable_by_key(|&index| keys[index]);
}

fn prefix_matches(line: &str, key_lower: &str, wanted_units: usize) -> bool {
    let mut units = 0;
    let mut end = line.len();
    for (offset, ch) in line.char_indices() {
        units += ch.len_utf16();
        if units > wanted_units {
            // substring split an astral pair. Its unpaired surrogate survives
            // JS lowercase, so it cannot equal our wellformed UTF8 key + ':'.
            return false;
        }
        if units == wanted_units {
            end = offset + ch.len_utf8();
            break;
        }
    }
    let prefix = &line[..end];
    if prefix.is_ascii() {
        return prefix
            .strip_suffix(':')
            .is_some_and(|name| name.eq_ignore_ascii_case(key_lower));
    }
    // A match must have exactly this UTF8 length. Avoid allocating a Unicode
    // lowercase expansion for mismatches; matching temporaries are bounded by
    // the admitted key bytes plus the one literal colon, not old header length.
    if ecma_string::lowercase_utf8_len(prefix) != key_lower.len() + 1 {
        return false;
    }
    ecma_string::lowercase(prefix).strip_suffix(':') == Some(key_lower)
}

#[cfg(test)]
mod tests {
    use super::{RawHeaderPlacement, RawMutationReceipt};
    use crate::raw_headers::{RawHeaderError, RawHeaderLimits, RawHeaders};

    #[derive(Debug, PartialEq, Eq)]
    struct Snapshot {
        list: Vec<String>,
        fields: Vec<(String, Vec<String>)>,
        invalid: Option<Vec<String>>,
        orphan: Option<String>,
        from: Option<Vec<String>>,
        joined: String,
        metrics: (usize, usize, usize),
    }

    fn snapshot(raw: &RawHeaders) -> Snapshot {
        Snapshot {
            list: raw.header_list().to_vec(),
            fields: raw
                .fields()
                .map(|field| (field.name().to_owned(), field.values().to_vec()))
                .collect(),
            invalid: raw.invalid_headers().map(<[String]>::to_vec),
            orphan: raw.orphan_continuation().map(str::to_owned),
            from: raw.from_values().map(<[String]>::to_vec),
            joined: raw.from_joined().to_owned(),
            metrics: (
                raw.state.text_bytes,
                raw.state.value_count,
                raw.state.entries(),
            ),
        }
    }

    fn metrics(raw: &RawHeaders) {
        let fields: Vec<_> = raw.fields().collect();
        let value_count: usize = fields.iter().map(|field| field.values().len()).sum();
        let field_bytes: usize = fields
            .iter()
            .map(|field| field.name().len() + field.values().iter().map(String::len).sum::<usize>())
            .sum();
        let text_bytes = raw.header_list().iter().map(String::len).sum::<usize>()
            + raw
                .invalid_headers()
                .unwrap_or(&[])
                .iter()
                .map(String::len)
                .sum::<usize>()
            + raw.orphan_continuation().map_or(0, str::len)
            + field_bytes
            + raw.from_joined().len();
        assert_eq!(
            raw.state.text_bytes, text_bytes,
            "all owned raw text is booked"
        );
        assert_eq!(raw.state.value_count, value_count);
        assert_eq!(
            raw.state.entries(),
            raw.header_list().len()
                + raw.invalid_headers().map_or(0, <[String]>::len)
                + usize::from(raw.orphan_continuation().is_some())
        );
    }

    fn append(raw: &mut RawHeaders, key: &str, display: &str, value: &str) {
        let map = raw
            .mutation_add_map(
                key,
                value,
                RawHeaderPlacement::Append,
                RawHeaderLimits::default(),
            )
            .unwrap();
        assert!(map.changed && map.work_units > 0);
        let line = raw
            .mutation_add_line(
                display,
                value,
                RawHeaderPlacement::Append,
                RawHeaderLimits::default(),
            )
            .unwrap();
        assert!(line.changed && line.work_units > 0);
        metrics(raw);
    }

    fn baseline() -> RawHeaders {
        let mut raw = RawHeaders::new();
        append(&mut raw, "from", "From", "first");
        raw
    }

    #[test]
    fn raw_map_commit_is_independent_of_the_later_list_commit() {
        let mut raw = RawHeaders::new();
        raw.mutation_add_map(
            "from",
            "first",
            RawHeaderPlacement::Append,
            RawHeaderLimits::default(),
        )
        .unwrap();
        assert!(raw.header_list().is_empty());
        assert_eq!(raw.from_values().unwrap(), &["first"]);
        assert_eq!(raw.from_joined(), "first");
        metrics(&raw);
        // A decoder can fail here: the map survives without a list insertion.
        raw.mutation_add_map(
            "from",
            "new",
            RawHeaderPlacement::Prepend,
            RawHeaderLimits::default(),
        )
        .unwrap();
        assert_eq!(raw.from_values().unwrap(), &["new", "first"]);
        assert_eq!(raw.from_joined(), "new\nfirst");
        assert!(raw.header_list().is_empty());
        metrics(&raw);
        raw.mutation_add_line(
            "From",
            "new",
            RawHeaderPlacement::Prepend,
            RawHeaderLimits::default(),
        )
        .unwrap();
        assert_eq!(raw.header_list(), &["From: new\n"]);
        assert_eq!(raw.from_values().unwrap(), &["new", "first"]);
        assert_eq!(raw.state.value_count, 2);
        metrics(&raw);
    }

    #[test]
    fn helpers_preserve_prepared_names_values_and_literal_list_format() {
        let mut raw = RawHeaders::new();
        append(&mut raw, " subject ", " Subject ", "v\r\n\tfold");
        assert_eq!(raw.fields().next().unwrap().name(), " subject ");
        assert_eq!(raw.fields().next().unwrap().values(), &["v\r\n\tfold"]);
        assert_eq!(raw.header_list(), &[" Subject : v\r\n\tfold\n"]);
        raw.mutation_remove("subject", RawHeaderLimits::default())
            .unwrap();
        assert_eq!(raw.fields().next().unwrap().name(), " subject ");
        assert_eq!(raw.header_list().len(), 1);
        let removed = raw
            .mutation_remove(" subject ", RawHeaderLimits::default())
            .unwrap();
        assert!(removed.changed);
        assert!(raw.header_list().is_empty() && raw.fields().len() == 0);
        append(&mut raw, "", "", "");
        assert_eq!(raw.fields().next().unwrap().name(), "");
        assert_eq!(raw.fields().next().unwrap().values(), &[""]);
        assert_eq!(raw.header_list(), &[": \n"]);
        assert!(
            raw.mutation_remove("", RawHeaderLimits::default())
                .unwrap()
                .changed
        );
        assert!(raw.header_list().is_empty() && raw.fields().len() == 0);
        metrics(&raw);
    }

    #[test]
    fn remove_uses_utf16_prefix_length_and_keeps_the_lowercase_expansion_quirk() {
        let mut raw = RawHeaders::new();
        append(&mut raw, "i\u{307}", "İ", "v");
        assert!(
            raw.mutation_remove("i\u{307}", RawHeaderLimits::default())
                .unwrap()
                .changed
        );
        assert_eq!(raw.fields().len(), 0);
        assert_eq!(raw.header_list(), &["İ: v\n"]);
        assert!(
            !raw.mutation_remove("i\u{307}", RawHeaderLimits::default())
                .unwrap()
                .changed
        );
        // A prefix ending inside a pair must not become a lossy replacement.
        raw.mutation_add_line(
            "😀😀",
            "v",
            RawHeaderPlacement::Append,
            RawHeaderLimits::default(),
        )
        .unwrap();
        assert!(
            !raw.mutation_remove("xx", RawHeaderLimits::default())
                .unwrap()
                .changed
        );
        metrics(&raw);
    }

    #[test]
    fn remove_can_change_only_the_list_when_the_actual_mapkey_contains_a_colon() {
        let mut raw = RawHeaders::new();
        append(&mut raw, "from:x", "From:X", "v");
        assert!(raw.from_values().is_none());
        assert!(
            raw.mutation_remove("from", RawHeaderLimits::default())
                .unwrap()
                .changed
        );
        assert!(raw.header_list().is_empty());
        assert_eq!(raw.fields().next().unwrap().name(), "from:x");
        assert_eq!(raw.fields().next().unwrap().values(), &["v"]);
        assert!(raw.from_values().is_none());
        assert_eq!(raw.from_joined(), "");
        metrics(&raw);
    }

    #[test]
    fn delete_and_readd_preserve_js_key_order_and_value_placement() {
        let mut raw = RawHeaders::new();
        for key in ["z", "10", "2", "a", "00"] {
            raw.mutation_add_map(
                key,
                "old",
                RawHeaderPlacement::Append,
                RawHeaderLimits::default(),
            )
            .unwrap();
        }
        assert_eq!(
            raw.fields().map(|field| field.name()).collect::<Vec<_>>(),
            ["2", "10", "z", "a", "00"]
        );
        raw.mutation_remove("z", RawHeaderLimits::default())
            .unwrap();
        raw.mutation_remove("2", RawHeaderLimits::default())
            .unwrap();
        raw.mutation_add_map(
            "z",
            "again",
            RawHeaderPlacement::Append,
            RawHeaderLimits::default(),
        )
        .unwrap();
        raw.mutation_add_map(
            "2",
            "again",
            RawHeaderPlacement::Append,
            RawHeaderLimits::default(),
        )
        .unwrap();
        raw.mutation_add_map(
            "a",
            "new",
            RawHeaderPlacement::Prepend,
            RawHeaderLimits::default(),
        )
        .unwrap();
        assert_eq!(
            raw.fields().map(|field| field.name()).collect::<Vec<_>>(),
            ["2", "10", "a", "00", "z"]
        );
        assert_eq!(
            raw.fields()
                .find(|field| field.name() == "a")
                .unwrap()
                .values(),
            &["new", "old"]
        );
        assert!(raw.header_list().is_empty());
        metrics(&raw);
    }

    #[test]
    fn removal_preserves_unsafe_diagnostics_and_orphan_property_and_repairs_from_cache() {
        let mut raw = RawHeaders::new();
        raw.parse_raw(
            &[
                " orphan\n",
                "__proto__:bad\n",
                "X:y\n",
                "From:first\n",
                "from:second\n",
            ],
            RawHeaderLimits::default(),
        )
        .unwrap();
        let invalid = raw.invalid_headers().unwrap().to_vec();
        let orphan = raw.orphan_continuation().unwrap().to_owned();
        raw.mutation_remove("x", RawHeaderLimits::default())
            .unwrap();
        assert_eq!(raw.from_values().unwrap(), &["first\n", "second\n"]);
        assert_eq!(raw.from_joined(), "first\n\nsecond\n");
        metrics(&raw);
        raw.mutation_remove("from", RawHeaderLimits::default())
            .unwrap();
        assert!(raw.from_values().is_none());
        assert_eq!(raw.from_joined(), "");
        assert!(raw.header_list().is_empty());
        for key in ["__proto__", "-1", "missing"] {
            let receipt = raw
                .mutation_remove(key, RawHeaderLimits::default())
                .unwrap();
            assert!(!receipt.changed && receipt.work_units > 0);
        }
        assert_eq!(raw.invalid_headers().unwrap(), invalid);
        assert_eq!(raw.orphan_continuation().unwrap(), orphan);
        raw.mutation_add_map(
            "from",
            "",
            RawHeaderPlacement::Append,
            RawHeaderLimits::default(),
        )
        .unwrap();
        assert_eq!(raw.from_values().unwrap(), &[""]);
        assert_eq!(raw.from_joined(), "");
        metrics(&raw);
    }

    fn operation(
        raw: &mut RawHeaders,
        kind: u8,
        limits: RawHeaderLimits,
    ) -> Result<RawMutationReceipt, RawHeaderError> {
        match kind {
            0 => raw.mutation_add_map("x-new", "value", RawHeaderPlacement::Prepend, limits),
            1 => raw.mutation_add_line("X-New", "value", RawHeaderPlacement::Prepend, limits),
            2 => raw.mutation_remove("from", limits),
            _ => raw.mutation_remove("missing", limits),
        }
    }

    #[test]
    fn work_receipt_is_an_exact_replay_boundary_and_failures_are_atomic() {
        let defaults = RawHeaderLimits::default();
        for kind in 0..4 {
            let mut reference = baseline();
            let receipt = operation(&mut reference, kind, defaults).unwrap();
            assert!(receipt.work_units > 1 && receipt.work_units <= defaults.work_units);
            let expected = snapshot(&reference);
            let mut exact = baseline();
            let exact_receipt = operation(
                &mut exact,
                kind,
                RawHeaderLimits {
                    work_units: receipt.work_units,
                    ..defaults
                },
            )
            .unwrap();
            assert_eq!(exact_receipt.changed, receipt.changed);
            assert_eq!(exact_receipt.work_units, receipt.work_units);
            assert_eq!(snapshot(&exact), expected);
            let mut short = baseline();
            let before = snapshot(&short);
            assert!(matches!(
                operation(
                    &mut short,
                    kind,
                    RawHeaderLimits {
                        work_units: receipt.work_units - 1,
                        ..defaults
                    }
                ),
                Err(RawHeaderError::LimitExceeded)
            ));
            assert_eq!(snapshot(&short), before);
            metrics(&short);
        }
    }

    #[test]
    fn input_output_and_value_limits_preflight_without_losing_the_prior_commit() {
        let defaults = RawHeaderLimits::default();
        for kind in 0..4 {
            let mut raw = baseline();
            let before = snapshot(&raw);
            let below_existing_text = raw.state.text_bytes - 1;
            assert!(matches!(
                operation(
                    &mut raw,
                    kind,
                    RawHeaderLimits {
                        max_input_bytes: 1,
                        ..defaults
                    }
                ),
                Err(RawHeaderError::LimitExceeded)
            ));
            assert_eq!(snapshot(&raw), before);
            assert!(matches!(
                operation(
                    &mut raw,
                    kind,
                    RawHeaderLimits {
                        work_units: 0,
                        ..defaults
                    }
                ),
                Err(RawHeaderError::InvalidLimits)
            ));
            assert_eq!(snapshot(&raw), before);
            assert!(matches!(
                operation(
                    &mut raw,
                    kind,
                    RawHeaderLimits {
                        max_output_bytes: below_existing_text,
                        ..defaults
                    }
                ),
                Err(RawHeaderError::LimitExceeded)
            ));
            assert_eq!(snapshot(&raw), before);
        }
        let mut raw = baseline();
        let before = snapshot(&raw);
        assert!(matches!(
            raw.mutation_add_map(
                "from",
                "second",
                RawHeaderPlacement::Append,
                RawHeaderLimits {
                    max_values: 1,
                    ..defaults
                }
            ),
            Err(RawHeaderError::LimitExceeded)
        ));
        assert_eq!(snapshot(&raw), before);
        assert!(matches!(
            raw.mutation_add_line(
                "X",
                "v",
                RawHeaderPlacement::Append,
                RawHeaderLimits {
                    max_output_bytes: raw.state.text_bytes,
                    ..defaults
                }
            ),
            Err(RawHeaderError::LimitExceeded)
        ));
        assert_eq!(snapshot(&raw), before);
    }

    #[test]
    fn fields_do_not_consume_list_entry_slots_and_failed_line_add_keeps_its_map() {
        let defaults = RawHeaderLimits::default();
        let limits = RawHeaderLimits {
            max_entries: 1,
            max_values: 2,
            ..defaults
        };
        let mut raw = RawHeaders::new();
        raw.mutation_add_map("x", "one", RawHeaderPlacement::Append, limits)
            .unwrap();
        raw.mutation_add_map("y", "two", RawHeaderPlacement::Append, limits)
            .unwrap();
        assert_eq!(raw.fields().len(), 2);
        assert_eq!(raw.state.entries(), 0);
        raw.mutation_add_line("X", "one", RawHeaderPlacement::Append, limits)
            .unwrap();
        let before = snapshot(&raw);
        assert!(matches!(
            raw.mutation_add_line("Y", "two", RawHeaderPlacement::Append, limits),
            Err(RawHeaderError::LimitExceeded)
        ));
        assert_eq!(snapshot(&raw), before);
        assert_eq!(
            raw.fields()
                .find(|field| field.name() == "y")
                .unwrap()
                .values(),
            &["two"]
        );
        metrics(&raw);
    }
}
