//! Binary ports of haraka-message-stream 2.0.8's three MIT transforms.
//! Source hashes and original license are recorded with the MessageStream
//! reference closure. Limits bound logical owned buffers, not allocator RSS.
use super::{LineEndings, StreamError, TransformLimits, TransformOptions};
use std::{mem::size_of, ops::Range};

struct Resources {
    limits: TransformLimits,
    input: u64,
    output: u64,
    work: u64,
    poisoned: bool,
}
impl Resources {
    fn new(limits: TransformLimits) -> Result<Self, StreamError> {
        if limits.max_buffer_bytes == 0
            || limits.max_buffer_bytes > isize::MAX as usize
            || limits.max_input_bytes == 0
            || limits.max_output_bytes == 0
            || limits.work_units == 0
        {
            return Err(StreamError::InvalidLimits);
        }
        Ok(Self {
            limits,
            input: 0,
            output: 0,
            work: 0,
            poisoned: false,
        })
    }
    fn begin(&mut self, incoming: usize, retained: usize) -> Result<(), StreamError> {
        if self.poisoned {
            return Err(StreamError::InvalidState);
        }
        self.input = self
            .input
            .checked_add(incoming as u64)
            .filter(|n| *n <= self.limits.max_input_bytes)
            .ok_or(StreamError::Resource)?;
        let charge = (incoming as u64)
            .checked_add(retained as u64)
            .and_then(|n| n.checked_mul(4))
            .and_then(|n| n.checked_add(32))
            .ok_or(StreamError::Resource)?;
        self.charge(charge)
    }
    fn charge(&mut self, units: u64) -> Result<(), StreamError> {
        self.work = self
            .work
            .checked_add(units)
            .filter(|n| *n <= self.limits.work_units)
            .ok_or(StreamError::Resource)?;
        Ok(())
    }
    fn output(
        &mut self,
        bytes: usize,
        events: usize,
        other_owned: usize,
    ) -> Result<(), StreamError> {
        let metadata = events
            .checked_mul(size_of::<Vec<u8>>())
            .ok_or(StreamError::Resource)?;
        let memory = bytes
            .checked_add(metadata)
            .and_then(|n| n.checked_add(other_owned))
            .ok_or(StreamError::Resource)?;
        if memory > self.limits.max_buffer_bytes {
            return Err(StreamError::Resource);
        }
        self.output = self
            .output
            .checked_add(bytes as u64)
            .filter(|n| *n <= self.limits.max_output_bytes)
            .ok_or(StreamError::Resource)?;
        self.charge(
            (events as u64)
                .checked_mul(16)
                .ok_or(StreamError::Resource)?,
        )
    }
    fn end_result<T>(&mut self, result: Result<T, StreamError>) -> Result<T, StreamError> {
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
}

fn empty_with_capacity<T>(capacity: usize) -> Result<Vec<T>, StreamError> {
    let mut result = Vec::new();
    result
        .try_reserve_exact(capacity)
        .map_err(|_| StreamError::Resource)?;
    Ok(result)
}

/// Two borrowed inputs avoid a transient full-size concatenation allocation.
struct Joined<'a> {
    first: &'a [u8],
    second: &'a [u8],
    length: usize,
}
impl<'a> Joined<'a> {
    fn new(first: &'a [u8], second: &'a [u8]) -> Result<Self, StreamError> {
        Ok(Self {
            first,
            second,
            length: first
                .len()
                .checked_add(second.len())
                .ok_or(StreamError::Resource)?,
        })
    }
    fn at(&self, index: usize) -> u8 {
        if index < self.first.len() {
            self.first[index]
        } else {
            self.second[index - self.first.len()]
        }
    }
    fn append(&self, range: Range<usize>, destination: &mut Vec<u8>) {
        if range.start < self.first.len() {
            destination
                .extend_from_slice(&self.first[range.start..range.end.min(self.first.len())]);
        }
        if range.end > self.first.len() {
            destination.extend_from_slice(
                &self.second
                    [range.start.saturating_sub(self.first.len())..range.end - self.first.len()],
            );
        }
    }
    fn copy(&self, range: Range<usize>, capacity: usize) -> Result<Vec<u8>, StreamError> {
        let mut result = empty_with_capacity(capacity)?;
        self.append(range, &mut result);
        Ok(result)
    }
}

/// Source ChunkEmitter preserves its final full chunk until another byte or end.
/// finish resets storage and allows reuse; cumulative resource budgets remain.
pub struct ChunkEmitter {
    buffer_size: usize,
    pending: Vec<u8>,
    active: bool,
    resources: Resources,
}
impl ChunkEmitter {
    pub fn new(buffer_size: usize, limits: TransformLimits) -> Result<Self, StreamError> {
        let resources = Resources::new(limits)?;
        // JS parseInt(0) || 65536 selects the source default.
        let buffer_size = if buffer_size == 0 {
            65_536
        } else {
            buffer_size
        };
        if buffer_size > resources.limits.max_buffer_bytes {
            return Err(StreamError::InvalidLimits);
        }
        Ok(Self {
            buffer_size,
            pending: Vec::new(),
            active: false,
            resources,
        })
    }
    pub fn feed(&mut self, input: &[u8]) -> Result<Vec<Vec<u8>>, StreamError> {
        let result = self.feed_inner(input);
        self.resources.end_result(result)
    }
    fn feed_inner(&mut self, input: &[u8]) -> Result<Vec<Vec<u8>>, StreamError> {
        // Existing pending bytes stay in place. Only a capacity increase copies
        // them, and that relocation is admitted separately below.
        self.resources.begin(input.len(), 0)?;
        let joined_len = self
            .pending
            .len()
            .checked_add(input.len())
            .ok_or(StreamError::Resource)?;
        // fill first appends input, THEN adds input.length again for this test.
        let active = self.active
            || joined_len
                .checked_add(input.len())
                .ok_or(StreamError::Resource)?
                > self.buffer_size;
        let events = if active && joined_len != 0 {
            (joined_len - 1) / self.buffer_size
        } else {
            0
        };
        let emitted = events
            .checked_mul(self.buffer_size)
            .ok_or(StreamError::Resource)?;
        let retained = joined_len - emitted;
        let old_capacity = self.pending.capacity();
        let required = if active { self.buffer_size } else { retained };
        let capacity = if required > old_capacity {
            // Before Source activates its fixed buffer, geometric growth keeps
            // many short fill() calls linear as well. Active buffers retain the
            // full Source capacity even when only their tail contains data.
            required.max(old_capacity.saturating_mul(2).min(self.buffer_size))
        } else {
            old_capacity
        };
        let grows = capacity > old_capacity;
        let final_capacity = if events == 0 {
            capacity
        } else {
            // The first pending allocation moves into the first output event;
            // all following events and the retained tail use full-size buffers.
            emitted
                .checked_add(self.buffer_size)
                .and_then(|n| n.checked_add(capacity - self.buffer_size))
                .ok_or(StreamError::Resource)?
        };
        let growth_peak = if grows {
            old_capacity
                .checked_add(capacity)
                .ok_or(StreamError::Resource)?
        } else {
            old_capacity
        };
        let peak = final_capacity.max(growth_peak);
        self.resources.output(
            emitted,
            events,
            peak.checked_sub(emitted).ok_or(StreamError::Resource)?,
        )?;
        // Each event moves its full buffer and allocates the next one. Charge
        // all allocation capacity and the sole possible old-byte relocation
        // before allocating metadata or payload. begin() already charges the
        // incoming-byte copy; no work is charged for merely retaining bytes.
        let allocated = emitted
            .checked_add(if grows { capacity } else { 0 })
            .and_then(|n| n.checked_add(if grows { self.pending.len() } else { 0 }))
            .ok_or(StreamError::Resource)?;
        self.resources.charge(allocated as u64)?;
        let mut output = empty_with_capacity(events)?;
        if grows {
            let mut pending = empty_with_capacity(capacity)?;
            pending.extend_from_slice(&self.pending);
            self.pending = pending;
        }
        let mut remaining = input;
        for _ in 0..events {
            let count = self.buffer_size - self.pending.len();
            self.pending.extend_from_slice(&remaining[..count]);
            remaining = &remaining[count..];
            output.push(std::mem::take(&mut self.pending));
            self.pending = empty_with_capacity(self.buffer_size)?;
        }
        self.pending.extend_from_slice(remaining);
        self.active = active;
        Ok(output)
    }
    pub fn finish(&mut self) -> Result<Vec<Vec<u8>>, StreamError> {
        let result = self.finish_inner();
        self.resources.end_result(result)
    }
    fn finish_inner(&mut self) -> Result<Vec<Vec<u8>>, StreamError> {
        self.resources.begin(0, 0)?;
        let events = usize::from(!self.pending.is_empty());
        // The retained allocation is moved, not duplicated.
        self.resources.output(
            self.pending.len(),
            events,
            self.pending.capacity() - self.pending.len(),
        )?;
        let mut output = empty_with_capacity(events)?;
        if events != 0 {
            output.push(std::mem::take(&mut self.pending));
        } else {
            self.pending = Vec::new();
        }
        self.active = false;
        Ok(output)
    }
}

/// Source HeaderSkipper's size check includes the WHOLE incoming chunk before
/// it searches for the header/body separator. A missing separator drops EOF.
pub struct HeaderSkipper {
    remainder: Vec<u8>,
    eoh: bool,
    finished: bool,
    resources: Resources,
}
impl HeaderSkipper {
    pub fn new(limits: TransformLimits) -> Result<Self, StreamError> {
        Ok(Self {
            remainder: Vec::new(),
            eoh: false,
            finished: false,
            resources: Resources::new(limits)?,
        })
    }
    pub fn feed(&mut self, input: &[u8]) -> Result<Vec<u8>, StreamError> {
        let result = self.feed_inner(input);
        self.resources.end_result(result)
    }
    fn feed_inner(&mut self, input: &[u8]) -> Result<Vec<u8>, StreamError> {
        if self.finished {
            return Err(StreamError::InvalidState);
        }
        self.resources.begin(input.len(), self.remainder.len())?;
        let joined = Joined::new(&self.remainder, input)?;
        if self.eoh {
            self.resources
                .output(input.len(), 0, self.remainder.len())?;
            return joined.copy(0..joined.length, joined.length);
        }
        if joined.length > 1_048_576 {
            return Err(StreamError::HeaderSize);
        }
        let mut start = 0;
        let mut body = None;
        for end in 0..joined.length {
            if joined.at(end) == b'\n' {
                if end == start || (end == start + 1 && joined.at(start) == b'\r') {
                    body = Some(end + 1);
                    break;
                }
                start = end + 1;
            }
        }
        if let Some(body) = body {
            let length = joined.length - body;
            self.resources.output(length, 0, self.remainder.len())?;
            let output = joined.copy(body..joined.length, length)?;
            self.remainder = Vec::new();
            self.eoh = true;
            Ok(output)
        } else {
            let retained = joined.length - start;
            self.resources.output(
                0,
                0,
                retained
                    .checked_add(self.remainder.len())
                    .ok_or(StreamError::Resource)?,
            )?;
            self.remainder = joined.copy(start..joined.length, retained)?;
            Ok(Vec::new())
        }
    }
    pub fn finish(&mut self) -> Result<Vec<u8>, StreamError> {
        let result = (|| {
            if self.finished {
                return Err(StreamError::InvalidState);
            }
            self.resources.begin(0, self.remainder.len())?;
            self.resources.output(0, 0, self.remainder.len())?;
            self.remainder = Vec::new();
            self.finished = true;
            Ok(Vec::new())
        })();
        self.resources.end_result(result)
    }
}

/// Binary per-line replay transform, including unterminated EOF, ending Dot
/// and clamd framing. CrLf means preserve bytes; only Lf removes terminal CR.
pub struct LineTransformer {
    options: TransformOptions,
    remainder: Vec<u8>,
    finished: bool,
    resources: Resources,
}
impl LineTransformer {
    pub fn new(options: TransformOptions, limits: TransformLimits) -> Result<Self, StreamError> {
        Ok(Self {
            options,
            remainder: Vec::new(),
            finished: false,
            resources: Resources::new(limits)?,
        })
    }
    pub fn feed(&mut self, input: &[u8]) -> Result<Vec<Vec<u8>>, StreamError> {
        let result = self.feed_inner(input);
        self.resources.end_result(result)
    }
    fn line_shape(&self, joined: &Joined<'_>, range: Range<usize>) -> (Range<usize>, bool) {
        let mut start = range.start;
        if self.options.dot_stuffed
            && range.end - start >= 2
            && joined.at(start) == b'.'
            && joined.at(start + 1) == b'.'
        {
            start += 1;
        }
        let strip_cr = matches!(self.options.line_endings, LineEndings::Lf)
            && range.end - start >= 2
            && joined.at(range.end - 1) == b'\n'
            && joined.at(range.end - 2) == b'\r';
        (start..range.end, strip_cr)
    }
    fn line_length(&self, joined: &Joined<'_>, range: Range<usize>) -> Result<usize, StreamError> {
        let (range, strip_cr) = self.line_shape(joined, range);
        let bytes = range.end - range.start - usize::from(strip_cr);
        if self.options.clamd_style {
            u32::try_from(bytes).map_err(|_| StreamError::Resource)?;
            bytes.checked_add(4).ok_or(StreamError::Resource)
        } else {
            Ok(bytes)
        }
    }
    fn make_line(&self, joined: &Joined<'_>, range: Range<usize>) -> Result<Vec<u8>, StreamError> {
        let capacity = self.line_length(joined, range.clone())?;
        let (range, strip_cr) = self.line_shape(joined, range);
        let length = range.end - range.start - usize::from(strip_cr);
        let mut output = empty_with_capacity(capacity)?;
        if self.options.clamd_style {
            output.extend_from_slice(&(length as u32).to_be_bytes());
        }
        if strip_cr {
            joined.append(range.start..range.end - 2, &mut output);
            output.push(b'\n');
        } else {
            joined.append(range, &mut output);
        }
        Ok(output)
    }
    fn feed_inner(&mut self, input: &[u8]) -> Result<Vec<Vec<u8>>, StreamError> {
        if self.finished {
            return Err(StreamError::InvalidState);
        }
        self.resources.begin(input.len(), self.remainder.len())?;
        let joined = Joined::new(&self.remainder, input)?;
        let mut start = 0;
        let mut events = 0usize;
        let mut bytes = 0usize;
        for end in 0..joined.length {
            if joined.at(end) == b'\n' {
                bytes = bytes
                    .checked_add(self.line_length(&joined, start..end + 1)?)
                    .ok_or(StreamError::Resource)?;
                events = events.checked_add(1).ok_or(StreamError::Resource)?;
                start = end + 1;
            }
        }
        let retained = joined.length - start;
        self.resources.output(
            bytes,
            events,
            self.remainder
                .len()
                .checked_add(retained)
                .ok_or(StreamError::Resource)?,
        )?;
        let mut output = empty_with_capacity(events)?;
        start = 0;
        for end in 0..joined.length {
            if joined.at(end) == b'\n' {
                output.push(self.make_line(&joined, start..end + 1)?);
                start = end + 1;
            }
        }
        self.remainder = joined.copy(start..joined.length, retained)?;
        Ok(output)
    }
    pub fn finish(&mut self) -> Result<Vec<Vec<u8>>, StreamError> {
        let result = self.finish_inner();
        self.resources.end_result(result)
    }
    fn finish_inner(&mut self) -> Result<Vec<Vec<u8>>, StreamError> {
        if self.finished {
            return Err(StreamError::InvalidState);
        }
        self.resources.begin(0, self.remainder.len())?;
        let joined = Joined::new(&self.remainder, &[])?;
        let ending: &[u8] = if matches!(self.options.line_endings, LineEndings::Lf) {
            b".\n"
        } else {
            b".\r\n"
        };
        let framing = if self.options.clamd_style { 4 } else { 0 };
        let mut events = usize::from(!self.remainder.is_empty());
        let mut bytes = if events != 0 {
            self.line_length(&joined, 0..joined.length)?
        } else {
            0
        };
        if self.options.ending_dot {
            events += 1;
            bytes = bytes
                .checked_add(ending.len() + framing)
                .ok_or(StreamError::Resource)?;
        }
        if self.options.clamd_style {
            events += 1;
            bytes = bytes.checked_add(4).ok_or(StreamError::Resource)?;
        }
        self.resources.output(bytes, events, self.remainder.len())?;
        let mut output = empty_with_capacity(events)?;
        if !self.remainder.is_empty() {
            output.push(self.make_line(&joined, 0..joined.length)?);
        }
        if self.options.ending_dot {
            let mut line = empty_with_capacity(ending.len() + framing)?;
            if self.options.clamd_style {
                line.extend_from_slice(&(ending.len() as u32).to_be_bytes());
            }
            line.extend_from_slice(ending);
            output.push(line);
        }
        if self.options.clamd_style {
            let mut terminator = empty_with_capacity(4)?;
            terminator.extend_from_slice(&[0; 4]);
            output.push(terminator);
        }
        self.remainder = Vec::new();
        self.finished = true;
        Ok(output)
    }
}
