use super::*;
use crate::header_decode::{CharsetBranch, DecodedHeaderField, EncodedCharset};
use base64::Engine;

impl BodyTree {
    /// Observe the existing bounded raw header owner. Root headers live in the
    /// supplied collector; child headers live in this tree. Callers must supply
    /// their same message's collector; this borrowed view is no ownership,
    /// completion, DATA acknowledgment or attachment-policy proof.
    pub(crate) fn observed_content_type<'a>(
        &'a self,
        id: PartId,
        root: &'a DecodedDataHeaderCollector,
    ) -> Result<Option<ObservedContentType<'a>>, BodyError> {
        let part = self.parts.get(id).ok_or(BodyError::InvalidState)?;
        let raw = if id == self.root() {
            root.raw_headers()
        } else if let Some(headers) = &part.headers {
            headers.raw_headers()
        } else {
            return Ok(None);
        };
        Ok(raw
            .fields()
            .find(|field| field.name() == "content-type")
            .map(|field| ObservedContentType {
                values: field.values(),
            }))
    }

    pub(super) fn check_time(&self) -> Result<(), BodyError> {
        if self
            .budget
            .deadline
            .is_some_and(|end| tokio::time::Instant::now() >= end)
        {
            Err(BodyError::Codec(HeaderDecodeError::CodecTimeout))
        } else {
            Ok(())
        }
    }
    fn charge(&mut self, units: u64) -> Result<(), BodyError> {
        self.budget.charge(units)
    }
    fn begin_control(&mut self) -> Result<(), BodyError> {
        if self.poisoned {
            return Err(BodyError::InvalidState);
        }
        self.budget.temporary = 0;
        self.budget.deadline =
            tokio::time::Instant::now().checked_add(self.factory.limits.operation_timeout);
        if self.budget.deadline.is_none() {
            self.poisoned = true;
            return Err(BodyError::InvalidProfile);
        }
        if let Err(e) = self.charge(32) {
            self.poisoned = true;
            return Err(e);
        }
        Ok(())
    }
    pub(super) fn begin(&mut self, input: usize) -> Result<(), BodyError> {
        if self.poisoned {
            return Err(BodyError::InvalidState);
        }
        self.begin_control()?;
        if let Err(error) = self.charge(
            (self.parts.len() as u64)
                .checked_mul(16)
                .ok_or(BodyError::Resource)?,
        ) {
            self.abort();
            return Err(error);
        }
        if self.is_paused() {
            return Err(BodyError::Paused);
        }
        self.admit_input(input)
    }
    pub(super) fn begin_end(&mut self, input: usize) -> Result<(), BodyError> {
        self.begin_control()?;
        self.admit_input(input)
    }
    fn admit_input(&mut self, input: usize) -> Result<(), BodyError> {
        let result = (|| {
            self.budget.input = self
                .budget
                .input
                .checked_add(input as u64)
                .filter(|&n| n <= self.factory.limits.max_input_bytes)
                .ok_or(BodyError::Resource)?;
            self.charge((input as u64).checked_mul(8).ok_or(BodyError::Resource)?)
        })();
        if result.is_err() {
            self.abort();
        }
        result
    }
    pub(super) fn synchronous<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, BodyError>,
    ) -> Result<T, BodyError> {
        self.begin_control()?;
        let result = f(self);
        let checked = self.check_time();
        if checked.is_err() || result.is_err() {
            self.abort();
        }
        checked?;
        result
    }
    fn stored(&mut self) -> Result<usize, BodyError> {
        let budget = &mut self.budget;
        budget.charge(16)?;
        let mut size = self
            .parts
            .len()
            .checked_mul(std::mem::size_of::<Part>())
            .and_then(|n| n.checked_add(self.owner_config_bytes))
            .ok_or(BodyError::Resource)?;
        let mut add = |n: usize| -> Result<(), BodyError> {
            size = size.checked_add(n).ok_or(BodyError::Resource)?;
            Ok(())
        };
        for (part_id, p) in self.parts.iter().enumerate() {
            budget.charge(64)?;
            add(p.encoded.len())?;
            add(p.attach_buffer.len())?;
            add(p
                .body_text
                .len()
                .checked_mul(2)
                .ok_or(BodyError::Resource)?)?;
            add(p
                .accumulator
                .len()
                .checked_mul(2)
                .ok_or(BodyError::Resource)?)?;
            for value in [&p.encoding, &p.ct, &p.boundary].into_iter().flatten() {
                budget.charge(16)?;
                add(value.len().checked_mul(2).ok_or(BodyError::Resource)?)?;
            }
            add(p
                .children
                .len()
                .checked_mul(std::mem::size_of::<PartId>())
                .ok_or(BodyError::Resource)?)?;
            add(p
                .filters
                .len()
                .checked_mul(std::mem::size_of::<Filter>())
                .ok_or(BodyError::Resource)?)?;
            for filter in &p.filters {
                budget.charge(16)?;
                if let Filter::Banner(b) = filter
                    && part_id == 0
                {
                    add(b
                        .text
                        .len()
                        .checked_add(b.html.len())
                        .and_then(|n| n.checked_mul(2))
                        .ok_or(BodyError::Resource)?)?;
                }
            }
            for line in &p.header_lines {
                budget.charge(16)?;
                add(line.len() + std::mem::size_of::<String>())?;
            }
            if let Some(header) = &p.headers {
                budget.charge(16)?;
                for line in header.raw_headers().header_list() {
                    budget.charge(16)?;
                    add(line.len() + std::mem::size_of::<String>())?;
                }
                for field in header.raw_headers().fields() {
                    budget.charge(16)?;
                    add(field.name().len())?;
                    for value in field.values() {
                        budget.charge(16)?;
                        add(value.len() + std::mem::size_of::<String>())?;
                    }
                }
                for field in header.decoded_fields() {
                    budget.charge(16)?;
                    add(field.name().len())?;
                    for value in field.values() {
                        budget.charge(16)?;
                        add(value
                            .as_utf16()
                            .len()
                            .checked_mul(2)
                            .ok_or(BodyError::Resource)?)?;
                    }
                }
            }
            if let Some(a) = &p.attachment {
                budget.charge(16)?;
                add(a.buffered)?;
                add(a
                    .queue
                    .len()
                    .checked_mul(std::mem::size_of::<Vec<u8>>())
                    .ok_or(BodyError::Resource)?)?;
            }
        }
        add(self
            .events
            .len()
            .checked_mul(std::mem::size_of::<BodyEvent>())
            .ok_or(BodyError::Resource)?)?;
        for e in &self.events {
            budget.charge(16)?;
            match e {
                BodyEvent::AttachmentStart {
                    content_type,
                    filename,
                    ..
                } => add(content_type
                    .len()
                    .checked_add(filename.len())
                    .and_then(|n| n.checked_mul(2))
                    .ok_or(BodyError::Resource)?)?,
                BodyEvent::AttachmentData { data, .. } => add(data.len())?,
                _ => {}
            }
        }
        Ok(size)
    }
    fn available(&mut self) -> Result<usize, BodyError> {
        self.factory
            .limits
            .max_buffer_bytes
            .checked_sub(self.stored()?)
            .and_then(|n| n.checked_sub(self.budget.temporary))
            .ok_or(BodyError::Resource)
    }
    pub(super) fn reserve(&mut self, bytes: usize) -> Result<(), BodyError> {
        self.charge(
            (bytes as u64)
                .checked_add((self.parts.len() as u64) * 32)
                .ok_or(BodyError::Resource)?,
        )?;
        if bytes > self.available()? {
            return Err(BodyError::Resource);
        }
        self.budget.temporary = self
            .budget
            .temporary
            .checked_add(bytes)
            .ok_or(BodyError::Resource)?;
        Ok(())
    }
    pub(super) fn admit_config(
        &mut self,
        work: u64,
        resident_bytes: usize,
    ) -> Result<(), BodyError> {
        self.charge(work)?;
        let without_config = self
            .stored()?
            .checked_sub(self.owner_config_bytes)
            .ok_or(BodyError::Resource)?;
        without_config
            .checked_add(resident_bytes)
            .and_then(|n| n.checked_add(self.budget.temporary))
            .filter(|&n| n <= self.factory.limits.max_buffer_bytes)
            .ok_or(BodyError::Resource)?;
        self.owner_config_bytes = resident_bytes;
        Ok(())
    }
    fn release(&mut self, bytes: usize) {
        self.budget.temporary = self.budget.temporary.saturating_sub(bytes);
    }
    fn bytes(&mut self, data: &[u8]) -> Result<Vec<u8>, BodyError> {
        self.reserve(data.len())?;
        let mut out = Vec::new();
        out.try_reserve_exact(data.len())
            .map_err(|_| BodyError::Resource)?;
        out.extend_from_slice(data);
        Ok(out)
    }
    fn units(&mut self, data: &[u8]) -> Result<Vec<u16>, BodyError> {
        let count = text::utf8_units_length(data);
        if count > self.factory.limits.max_text_units {
            return Err(BodyError::Resource);
        }
        self.reserve(count.checked_mul(2).ok_or(BodyError::Resource)?)?;
        text::utf8_units(data)
    }
    fn copy_units(&mut self, data: &[u16]) -> Result<Vec<u16>, BodyError> {
        if data.len() > self.factory.limits.max_text_units {
            return Err(BodyError::Resource);
        }
        self.reserve(data.len().checked_mul(2).ok_or(BodyError::Resource)?)?;
        copy_units(data)
    }
    fn field_length<'a>(
        fields: impl Iterator<Item = &'a DecodedHeaderField>,
        key: &str,
        budget: &mut Budget,
    ) -> Result<usize, BodyError> {
        for field in fields {
            budget.charge(16 + key.len() as u64)?;
            if field.name() != key {
                continue;
            }
            let mut length = field.values().len().saturating_sub(1);
            for value in field.values() {
                budget.charge(16)?;
                length = length
                    .checked_add(value.as_utf16().len())
                    .ok_or(BodyError::Resource)?;
            }
            return Ok(length);
        }
        Ok(0)
    }
    fn join_fields<'a>(
        fields: impl Iterator<Item = &'a DecodedHeaderField>,
        key: &str,
        cap: usize,
        budget: &mut Budget,
    ) -> Result<Vec<u16>, BodyError> {
        for field in fields {
            budget.charge(16 + key.len() as u64)?;
            if field.name() != key {
                continue;
            }
            let length = field.values().iter().try_fold(
                field.values().len().saturating_sub(1),
                |n, v| {
                    budget.charge(16)?;
                    n.checked_add(v.as_utf16().len())
                        .filter(|&n| n <= cap)
                        .ok_or(BodyError::Resource)
                },
            )?;
            let mut out = Vec::new();
            out.try_reserve_exact(length)
                .map_err(|_| BodyError::Resource)?;
            for (i, value) in field.values().iter().enumerate() {
                budget.charge(16)?;
                if i != 0 {
                    out.push(10);
                }
                out.extend_from_slice(value.as_utf16());
            }
            return Ok(out);
        }
        Ok(Vec::new())
    }
    fn header(
        &mut self,
        id: PartId,
        root: &DecodedDataHeaderCollector,
        key: &str,
        default: &str,
    ) -> Result<Vec<u16>, BodyError> {
        let cap = self
            .available()?
            .min(self.factory.limits.max_text_units.saturating_mul(2))
            / 2;
        // Admission occurs before the join allocation. Header storage is
        // already bounded by the actual decoder; no UTF16 repair is performed.
        let length = if id == 0 {
            Self::field_length(root.decoded_fields(), key, &mut self.budget)?
        } else if let Some(header) = &self.parts[id].headers {
            Self::field_length(header.decoded_fields(), key, &mut self.budget)?
        } else {
            0
        };
        let length = if length == 0 {
            default.encode_utf16().count()
        } else {
            length
        };
        if length > cap {
            return Err(BodyError::Resource);
        }
        self.reserve(length.checked_mul(2).ok_or(BodyError::Resource)?)?;
        let value = if id == 0 {
            Self::join_fields(root.decoded_fields(), key, cap, &mut self.budget)?
        } else if let Some(header) = &self.parts[id].headers {
            Self::join_fields(header.decoded_fields(), key, cap, &mut self.budget)?
        } else {
            Vec::new()
        };
        if value.is_empty() {
            Ok(text::literal(default))
        } else {
            Ok(value)
        }
    }
    async fn new_child(&mut self, parent: PartId) -> Result<(), BodyError> {
        if self.parts.len() >= self.factory.limits.max_parts {
            return Err(BodyError::Resource);
        }
        let depth = self.parts[parent]
            .depth
            .checked_add(1)
            .ok_or(BodyError::Resource)?;
        let filters_len = self.parts[parent].filters.len();
        self.reserve(
            std::mem::size_of::<Part>()
                + std::mem::size_of::<PartId>()
                + filters_len * std::mem::size_of::<Filter>(),
        )?;
        let filters = self.parts[parent].filters.clone();
        let id = self.parts.len();
        self.parts
            .try_reserve_exact(1)
            .map_err(|_| BodyError::Resource)?;
        self.parts[parent]
            .children
            .try_reserve_exact(1)
            .map_err(|_| BodyError::Resource)?;
        self.parts
            .push(Part::new(BodyState::Headers, depth, filters));
        self.parts[parent].children.push(id);
        self.parts[parent].state = BodyState::Child;
        // Empty child Header storage is represented by its own lazy role; the
        // concrete session is created with the CURRENT global remainder before
        // its single actual parse milestone.
        self.check_time()
    }
    pub(super) async fn more(
        &mut self,
        line: &[u8],
        root: &DecodedDataHeaderCollector,
    ) -> Result<Vec<u8>, BodyError> {
        let mut id = 0;
        loop {
            self.charge(64)?;
            match self.parts[id].state {
                BodyState::Child => {
                    let units = self.units(line)?;
                    let found = self.parts[id]
                        .boundary
                        .as_ref()
                        .and_then(|b| text::boundary(&units, b));
                    if let Some(kind) = found {
                        let child = *self.parts[id]
                            .children
                            .last()
                            .ok_or(BodyError::InvalidState)?;
                        let output = self.end_part(child, line, root).await?;
                        match kind {
                            text::Boundary::Close => self.parts[id].state = BodyState::End,
                            text::Boundary::Open => {
                                self.increment_mime()?;
                                self.new_child(id).await?;
                            }
                        }
                        return Ok(output);
                    }
                    id = *self.parts[id]
                        .children
                        .last()
                        .ok_or(BodyError::InvalidState)?;
                }
                BodyState::Headers => {
                    let units = self.units(line)?;
                    if units.iter().all(|&u| text::whitespace(u)) {
                        self.parse_headers(id).await?;
                        self.parts[id].header_lines = Vec::new();
                        self.parts[id].state = BodyState::Start;
                    } else {
                        let length = text::utf8_len(&units)?;
                        let total = self.parts[id]
                            .header_lines
                            .iter()
                            .map(String::len)
                            .sum::<usize>()
                            .checked_add(length)
                            .ok_or(BodyError::Resource)?;
                        if total
                            > self
                                .factory
                                .limits
                                .header_limits
                                .raw_headers
                                .max_input_bytes
                            || self.parts[id].header_lines.len()
                                >= self
                                    .factory
                                    .limits
                                    .header_limits
                                    .raw_headers
                                    .max_input_lines
                        {
                            return Err(BodyError::Resource);
                        }
                        self.reserve(length + std::mem::size_of::<String>())?;
                        let bytes = text::utf8(&units)?;
                        self.parts[id]
                            .header_lines
                            .try_reserve_exact(1)
                            .map_err(|_| BodyError::Resource)?;
                        self.parts[id]
                            .header_lines
                            .push(String::from_utf8(bytes).expect("UTF8 repair"));
                        self.release(length + std::mem::size_of::<String>());
                    }
                    return self.bytes(line);
                }
                BodyState::Start => {
                    self.start(id, root).await?;
                }
                BodyState::Body => {
                    self.reserve(line.len())?;
                    self.parts[id]
                        .encoded
                        .try_reserve_exact(line.len())
                        .map_err(|_| BodyError::Resource)?;
                    self.parts[id].encoded.extend_from_slice(line);
                    self.release(line.len());
                    return if self.parts[id].filters.is_empty() {
                        self.bytes(line)
                    } else {
                        Ok(Vec::new())
                    };
                }
                BodyState::MultipartPreamble => {
                    let units = self.units(line)?;
                    if self.parts[id].boundary.as_ref().is_some_and(|b| {
                        matches!(text::boundary(&units, b), Some(text::Boundary::Open))
                    }) {
                        self.increment_mime()?;
                        let cap = self
                            .options
                            .max_mime_depth
                            .unwrap_or(self.factory.profile.max_mime_depth);
                        if self.parts[id].depth >= cap {
                            self.parts[id].state = BodyState::End;
                        } else {
                            self.new_child(id).await?;
                        }
                    }
                    return self.bytes(line);
                }
                BodyState::Attachment => {
                    let units = self.units(line)?;
                    let found = self.parts[id]
                        .boundary
                        .as_ref()
                        .and_then(|b| text::boundary(&units, b));
                    if let Some(kind) = found {
                        if matches!(kind, text::Boundary::Open) {
                            self.parts[id].state = BodyState::Headers;
                        }
                        return self.bytes(line);
                    }
                    let decoded = self.decode_transfer(id, line).await?;
                    let size = self.parts[id]
                        .attach_buffer
                        .len()
                        .checked_add(decoded.len())
                        .ok_or(BodyError::Resource)?;
                    if size > self.factory.profile.buffer_bytes {
                        let old = std::mem::take(&mut self.parts[id].attach_buffer);
                        self.emit_attachment_data(id, old)?;
                        if decoded.len() > self.factory.profile.buffer_bytes {
                            self.emit_attachment_data(id, decoded)?;
                        } else {
                            self.parts[id].attach_buffer = decoded;
                        }
                    } else {
                        self.reserve(decoded.len())?;
                        self.parts[id]
                            .attach_buffer
                            .try_reserve_exact(decoded.len())
                            .map_err(|_| BodyError::Resource)?;
                        self.parts[id].attach_buffer.extend_from_slice(&decoded);
                        self.release(decoded.len());
                    }
                    return self.bytes(line);
                }
                BodyState::End => return self.end_part(id, line, root).await,
            }
        }
    }
    fn increment_mime(&mut self) -> Result<(), BodyError> {
        self.mime_count = self.mime_count.checked_add(1).ok_or(BodyError::Resource)?;
        Ok(())
    }
    async fn parse_headers(&mut self, id: PartId) -> Result<(), BodyError> {
        let mut limits = self.factory.limits.header_limits;
        let lines = self.parts[id].header_lines.len();
        self.reserve(lines * std::mem::size_of::<&str>())?;
        let remaining = self.available()?;
        limits.work_units = limits.work_units.min(self.budget.work);
        limits.raw_headers.work_units = limits
            .raw_headers
            .work_units
            .min(usize::try_from(self.budget.work).unwrap_or(usize::MAX));
        limits.max_codec_calls = limits.max_codec_calls.min(
            self.factory
                .limits
                .max_codec_calls
                .saturating_sub(self.budget.calls),
        );
        limits.raw_headers.max_input_bytes = limits.raw_headers.max_input_bytes.min(remaining / 8);
        limits.raw_headers.max_output_bytes =
            limits.raw_headers.max_output_bytes.min(remaining / 8);
        limits.max_decoded_units = limits.max_decoded_units.min(remaining / 8);
        if limits.work_units == 0 || limits.max_codec_calls == 0 || remaining < 8 {
            return Err(BodyError::Resource);
        }
        let left = self
            .deadline()?
            .saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return self.check_time();
        }
        limits.parse_timeout = limits.parse_timeout.min(left);
        limits.codec_timeout = limits.codec_timeout.min(left);
        let session = self
            .factory
            .headers
            .session(limits)
            .await
            .map_err(BodyError::Headers)?;
        self.check_time()?;
        self.parts[id].headers = Some(session);
        let raw_work = self.budget.work;
        let parsed = {
            let part = &mut self.parts[id];
            let lines: Vec<&str> = part.header_lines.iter().map(String::as_str).collect();
            part.headers
                .as_mut()
                .ok_or(BodyError::InvalidState)?
                .parse_headers_costed(&lines, raw_work)
                .await
        };
        self.check_time()?;
        let (work, calls) = self.parts[id]
            .headers
            .as_ref()
            .ok_or(BodyError::InvalidState)?
            .body_resource_usage();
        self.charge(work)?;
        self.budget.calls = self
            .budget
            .calls
            .checked_add(calls)
            .filter(|&n| n <= self.factory.limits.max_codec_calls)
            .ok_or(BodyError::Resource)?;
        parsed.map_err(BodyError::Headers)
    }
    async fn start(
        &mut self,
        id: PartId,
        root: &DecodedDataHeaderCollector,
    ) -> Result<(), BodyError> {
        let ct = self.header(id, root, "content-type", "text/plain")?;
        let cte = self.header(id, root, "content-transfer-encoding", "8bit")?;
        let cd = self.header(id, root, "content-disposition", "")?;
        self.reserve(cte.len().checked_mul(16).ok_or(BodyError::Resource)?)?;
        let lowered = text::lower(&cte)?;
        let enc = text::trim(lowered.rsplit(|&u| u == 10).next().unwrap_or_default());
        self.parts[id].decoder = if enc == text::literal("base64") {
            Decoder::Base64
        } else if enc == text::literal("quoted-printable") {
            Decoder::Qp
        } else {
            Decoder::Bit8
        };
        // All other Source regex matches still miss the dynamic decode_* lookup
        // and select decode_8bit, so the final decoder choice is exact.
        let ct_bytes = ct.len().checked_mul(2).ok_or(BodyError::Resource)?;
        self.parts[id].ct = Some(ct);
        self.release(ct_bytes);
        if (text::starts(self.parts[id].ct.as_deref().unwrap_or_default(), b"text/")
            || text::starts(
                self.parts[id].ct.as_deref().unwrap_or_default(),
                b"message/",
            ))
            && !text::starts(&cd, b"attachment")
        {
            self.parts[id].state = BodyState::Body;
        } else if text::starts(
            self.parts[id].ct.as_deref().unwrap_or_default(),
            b"multipart/",
        ) {
            let size = text::parameter(
                self.parts[id].ct.as_deref().unwrap_or_default(),
                b"boundary",
            )
            .map(text::trim)
            .unwrap_or_default()
            .len();
            self.reserve(size.checked_mul(2).ok_or(BodyError::Resource)?)?;
            let value = copy_units(
                text::parameter(
                    self.parts[id].ct.as_deref().unwrap_or_default(),
                    b"boundary",
                )
                .map(text::trim)
                .unwrap_or_default(),
            )?;
            if value.is_empty() {
                self.parts[id].state = BodyState::Body;
            } else {
                self.parts[id].boundary = Some(value);
                self.parts[id].state = BodyState::MultipartPreamble;
            }
        } else {
            let filename_len = text::parameter(&cd, b"name")
                .or_else(|| {
                    text::parameter(self.parts[id].ct.as_deref().unwrap_or_default(), b"name")
                })
                .unwrap_or_default()
                .len();
            let ct_len = self.parts[id]
                .ct
                .as_ref()
                .ok_or(BodyError::InvalidState)?
                .len();
            if self.options.attachment_events {
                self.reserve(
                    filename_len
                        .checked_add(ct_len)
                        .and_then(|n| n.checked_mul(2))
                        .ok_or(BodyError::Resource)?,
                )?;
            }
            self.parts[id].attachment = Some(Attachment {
                paused: self.options.start_attachments_paused,
                queue: VecDeque::new(),
                buffered: 0,
                deferred_end: false,
                binary: false,
                aborted: false,
            });
            if self.options.attachment_events {
                let filename = copy_units(
                    text::parameter(&cd, b"name")
                        .or_else(|| {
                            text::parameter(
                                self.parts[id].ct.as_deref().unwrap_or_default(),
                                b"name",
                            )
                        })
                        .unwrap_or_default(),
                )?;
                let content_type = copy_units(self.parts[id].ct.as_deref().unwrap_or_default())?;
                self.event(BodyEvent::AttachmentStart {
                    part: id,
                    content_type,
                    filename,
                    state: BodyState::Start,
                })?;
            }
            self.parts[id].state = BodyState::Attachment;
        }
        Ok(())
    }
    fn deadline(&self) -> Result<tokio::time::Instant, BodyError> {
        self.check_time()?;
        self.budget.deadline.ok_or(BodyError::InvalidState)
    }
    pub(super) fn codec_admission(
        &mut self,
        size: usize,
        charset_units: usize,
        encode: bool,
    ) -> Result<(), BodyError> {
        self.budget.calls = self
            .budget
            .calls
            .checked_add(1)
            .filter(|&n| n <= self.factory.limits.max_codec_calls)
            .ok_or(BodyError::Resource)?;
        self.charge(
            (size as u64)
                .checked_mul(if encode { 64 } else { 16 })
                .and_then(|n| {
                    (charset_units as u64)
                        .checked_mul(16)
                        .and_then(|charset| n.checked_add(charset))
                })
                .and_then(|n| n.checked_add(256))
                .ok_or(BodyError::Resource)?,
        )
    }
    async fn decode_transfer(&mut self, id: PartId, bytes: &[u8]) -> Result<Vec<u8>, BodyError> {
        match self.parts[id].decoder {
            Decoder::Bit8 => self.bytes(bytes),
            Decoder::Qp => {
                let units = self.units(bytes)?;
                self.reserve(units.len().checked_mul(5).ok_or(BodyError::Resource)?)?;
                transfer::qp_decode(&units, self.available()?)
            }
            Decoder::Base64 => {
                let units = self.units(bytes)?;
                let count = units.iter().filter(|&&u| !text::whitespace(u)).count();
                let size = self.parts[id]
                    .accumulator
                    .len()
                    .checked_add(count)
                    .ok_or(BodyError::Resource)?;
                self.reserve(
                    size.checked_add(3)
                        .and_then(|n| n.checked_mul(2))
                        .ok_or(BodyError::Resource)?,
                )?;
                let mut input = std::mem::take(&mut self.parts[id].accumulator);
                input
                    .try_reserve_exact(count + 3)
                    .map_err(|_| BodyError::Resource)?;
                input.extend(units.iter().copied().filter(|&u| !text::whitespace(u)));
                let length = input.len() - input.len() % 4;
                if length > 0 {
                    self.parts[id].accumulator = copy_units(&input[length..])?;
                    input.truncate(length);
                } else {
                    while !input.is_empty() && input.len() < 4 {
                        input.push(61);
                    }
                }
                self.codec_admission(input.len(), 0, false)?;
                let cap = self.available()?.min(64 * 1024 * 1024);
                let deadline = self.deadline()?;
                let result = self.codecs.decode_base64(&input, deadline, cap).await;
                self.check_time()?;
                let out = result.map_err(BodyError::Codec)?;
                self.reserve(out.len())?;
                Ok(out)
            }
        }
    }
    pub(super) async fn end_part(
        &mut self,
        id: PartId,
        line: &[u8],
        root: &DecodedDataHeaderCollector,
    ) -> Result<Vec<u8>, BodyError> {
        self.charge(64)?;
        self.end_attachment(id, false)?;
        let ct = self.header(id, root, "content-type", "text/plain")?;
        let cd = self.header(id, root, "content-disposition", "")?;
        let selected = text::charset(&ct);
        let enc = if selected.is_empty() {
            text::literal("UTF-8")
        } else {
            self.copy_units(selected)?
        };
        let encoding = self.copy_units(&enc)?;
        self.parts[id].encoding = Some(encoding);
        if self.parts[id].encoded.is_empty() {
            let empty = self.apply_filters(id, &ct, &enc, &cd, Vec::new()).await?;
            return self.concatenate(&empty, line);
        }
        if !self.parts[id].body_text.is_empty() {
            return self.bytes(line);
        }
        // Move retained input into a temporary role while decoding. It is
        // restored before interpreting the result, including a decoder error.
        let encoded = std::mem::take(&mut self.parts[id].encoded);
        self.budget.temporary = self
            .budget
            .temporary
            .checked_add(encoded.len())
            .ok_or(BodyError::Resource)?;
        let decoded = self.decode_transfer(id, &encoded).await;
        self.release(encoded.len());
        self.parts[id].encoded = encoded;
        self.check_time()?;
        let decoded = decoded?;
        let filtered = if self.parts[id].filters.is_empty() {
            decoded
        } else {
            self.apply_filters(id, &ct, &enc, &cd, decoded).await?
        };
        let output = if self.parts[id].filters.is_empty() {
            self.bytes(line)?
        } else {
            match self.parts[id].decoder {
                Decoder::Qp => {
                    let cap = self.available()?;
                    self.charge(
                        (filtered.len() as u64)
                            .checked_mul(16)
                            .ok_or(BodyError::Resource)?,
                    )?;
                    // Exact length is checked inside the encoder before
                    // its allocation; reserve only the admitted maximum.
                    let encoded = transfer::qp_encode(&filtered, cap)?;
                    self.reserve(encoded.len())?;
                    let wrapped = transfer::qp_wrap(&encoded, self.available()?)?;
                    self.reserve(wrapped.len())?;
                    let units = self.units(line)?;
                    self.reserve(text::utf8_len(&units)?)?;
                    let suffix = text::utf8(&units)?;
                    let mut prefix = wrapped;
                    self.reserve(1)?;
                    prefix
                        .try_reserve_exact(1)
                        .map_err(|_| BodyError::Resource)?;
                    prefix.push(10);
                    self.concatenate(&prefix, &suffix)?
                }
                Decoder::Base64 => {
                    let length = filtered
                        .len()
                        .checked_add(2)
                        .and_then(|n| n.checked_div(3))
                        .and_then(|n| n.checked_mul(4))
                        .ok_or(BodyError::Resource)?;
                    let lines = length
                        .checked_add(75)
                        .and_then(|n| n.checked_div(76))
                        .ok_or(BodyError::Resource)?;
                    self.reserve(
                        length
                            .checked_mul(2)
                            .and_then(|n| n.checked_add(lines))
                            .ok_or(BodyError::Resource)?,
                    )?;
                    let base64 = base64::engine::general_purpose::STANDARD.encode(&filtered);
                    let mut prefix = Vec::new();
                    prefix
                        .try_reserve_exact(length + lines)
                        .map_err(|_| BodyError::Resource)?;
                    for chunk in base64.as_bytes().chunks(76) {
                        prefix.extend_from_slice(chunk);
                        prefix.push(10);
                    }
                    let units = self.units(line)?;
                    self.reserve(text::utf8_len(&units)?)?;
                    let suffix = text::utf8(&units)?;
                    self.concatenate(&prefix, &suffix)?
                }
                Decoder::Bit8 => self.concatenate(&filtered, line)?,
            }
        };
        let other_units = self
            .parts
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != id)
            .try_fold(0usize, |n, (_, p)| {
                n.checked_add(p.body_text.len()).ok_or(BodyError::Resource)
            })?;
        let units_cap = self
            .factory
            .limits
            .max_text_units
            .checked_sub(other_units)
            .ok_or(BodyError::Resource)?;
        let body_text = if text::contains(&enc, b"utf8") || text::contains(&enc, b"utf-8") {
            self.units(&filtered)?
        } else {
            self.codec_admission(filtered.len(), enc.len(), false)?;
            let cap = units_cap.min(self.available()? / 2);
            let deadline = self.deadline()?;
            let result = self
                .codecs
                .decode_charset(&filtered, &enc, deadline, cap)
                .await;
            self.check_time()?;
            let decoded = result.map_err(BodyError::Codec)?;
            if decoded.branch == CharsetBranch::Utf8Fallback {
                let mut broken = text::literal("broken//");
                self.reserve(
                    broken
                        .len()
                        .checked_add(enc.len())
                        .and_then(|n| n.checked_mul(2))
                        .ok_or(BodyError::Resource)?,
                )?;
                broken
                    .try_reserve_exact(enc.len())
                    .map_err(|_| BodyError::Resource)?;
                broken.extend_from_slice(&enc);
                self.parts[id].encoding = Some(broken);
            }
            self.reserve(
                decoded
                    .units
                    .len()
                    .checked_mul(2)
                    .ok_or(BodyError::Resource)?,
            )?;
            decoded.units
        };
        if body_text.len() > units_cap {
            return Err(BodyError::Resource);
        }
        self.parts[id].body_text = body_text;
        Ok(output)
    }
    fn concatenate(&mut self, first: &[u8], second: &[u8]) -> Result<Vec<u8>, BodyError> {
        let length = first
            .len()
            .checked_add(second.len())
            .ok_or(BodyError::Resource)?;
        self.reserve(length)?;
        let mut out = Vec::new();
        out.try_reserve_exact(length)
            .map_err(|_| BodyError::Resource)?;
        out.extend_from_slice(first);
        out.extend_from_slice(second);
        Ok(out)
    }
    async fn apply_filters(
        &mut self,
        id: PartId,
        ct: &[u16],
        enc: &[u16],
        cd: &[u16],
        mut data: Vec<u8>,
    ) -> Result<Vec<u8>, BodyError> {
        let count = self.parts[id].filters.len();
        for i in 0..count {
            self.charge(32 + data.len() as u64)?;
            let filter = self.parts[id].filters[i].clone();
            match filter {
                Filter::Plugin(plugin) => {
                    let mut output = FilterOutput {
                        bytes: Vec::new(),
                        cap: self.available()?,
                        work: self.budget.work,
                        charged: 0,
                        poisoned: false,
                    };
                    let result = plugin.apply(
                        BodyFilterInput {
                            content_type: ct,
                            charset: enc,
                            body: &data,
                            disposition: cd,
                        },
                        &mut output,
                    );
                    self.check_time()?;
                    self.charge(output.charged)?;
                    if output.poisoned {
                        return Err(BodyError::Resource);
                    }
                    if result? == FilterDecision::Replace {
                        self.reserve(output.bytes.len())?;
                        data = output.bytes;
                    }
                }
                Filter::Banner(banners) => {
                    if text::starts(ct, b"text/") && !text::starts(cd, b"attachment") {
                        let html = text::contains(ct, b"text/html");
                        let units = if html { &banners.html } else { &banners.text };
                        self.codec_admission(units.len(), enc.len(), true)?;
                        let cap = self.available()?.min(64 * 1024 * 1024);
                        let deadline = self.deadline()?;
                        let encoded = self.codecs.encode_charset(units, enc, deadline, cap).await;
                        self.check_time()?;
                        // Source banner encoding uses every successful/fallback
                        // byte result; its branch does not change body_encoding.
                        let EncodedCharset {
                            bytes: encoded,
                            branch: _branch,
                        } = encoded.map_err(BodyError::Codec)?;
                        self.reserve(encoded.len())?;
                        let size = data
                            .len()
                            .checked_add(encoded.len())
                            .and_then(|n| n.checked_add(if html { 7 } else { 2 }))
                            .ok_or(BodyError::Resource)?;
                        self.reserve(size)?;
                        let mut next = Vec::new();
                        next.try_reserve_exact(size)
                            .map_err(|_| BodyError::Resource)?;
                        if html {
                            let position = if data.is_empty() {
                                0
                            } else {
                                data.windows(7)
                                    .position(|w| {
                                        w.eq_ignore_ascii_case(b"</body>")
                                            || w.eq_ignore_ascii_case(b"</html>")
                                    })
                                    .unwrap_or(data.len() - 1)
                            };
                            next.extend_from_slice(&data[..position]);
                            next.extend_from_slice(b"<P>");
                            next.extend_from_slice(&encoded);
                            next.extend_from_slice(b"</P>");
                            next.extend_from_slice(&data[position..]);
                        } else {
                            next.extend_from_slice(&data);
                            next.push(10);
                            next.extend_from_slice(&encoded);
                            next.push(10);
                        }
                        data = next;
                    }
                }
            }
        }
        Ok(data)
    }
    fn event(&mut self, event: BodyEvent) -> Result<(), BodyError> {
        if !self.options.attachment_events {
            return Ok(());
        }
        self.budget.events = self
            .budget
            .events
            .checked_add(1)
            .filter(|&n| n <= self.factory.limits.max_events)
            .ok_or(BodyError::Resource)?;
        let payload = match &event {
            BodyEvent::AttachmentStart {
                content_type,
                filename,
                ..
            } => content_type
                .len()
                .checked_add(filename.len())
                .and_then(|n| n.checked_mul(2))
                .ok_or(BodyError::Resource)?,
            BodyEvent::AttachmentData { data, .. } => data.len(),
            _ => 0,
        };
        let size = payload
            .checked_add(std::mem::size_of::<BodyEvent>())
            .ok_or(BodyError::Resource)?;
        self.reserve(size)?;
        self.events
            .try_reserve_exact(1)
            .map_err(|_| BodyError::Resource)?;
        self.events.push(event);
        self.release(size);
        Ok(())
    }
    pub(super) fn attachment_mut(&mut self, id: PartId) -> Result<&mut Attachment, BodyError> {
        self.parts
            .get_mut(id)
            .and_then(|p| p.attachment.as_mut())
            .ok_or(BodyError::InvalidState)
    }
    fn emit_attachment_data(&mut self, id: PartId, data: Vec<u8>) -> Result<(), BodyError> {
        if self.attachment_mut(id)?.aborted {
            return Ok(());
        }
        if self.attachment_mut(id)?.paused {
            let count = self
                .attachment_mut(id)?
                .buffered
                .checked_add(data.len())
                .ok_or(BodyError::Resource)?;
            if count > self.factory.profile.attachment_max_buffered {
                let attachment = self.attachment_mut(id)?;
                attachment.aborted = true;
                attachment.queue.clear();
                attachment.buffered = 0;
                self.event(BodyEvent::AttachmentError { part: id })?;
                return Err(BodyError::Resource);
            }
            self.reserve(
                data.len()
                    .checked_add(std::mem::size_of::<Vec<u8>>())
                    .ok_or(BodyError::Resource)?,
            )?;
            let attachment = self.attachment_mut(id)?;
            attachment
                .queue
                .try_reserve_exact(1)
                .map_err(|_| BodyError::Resource)?;
            attachment.queue.push_back(data);
            attachment.buffered = count;
        } else {
            // Binary mode's Source string is represented losslessly by the
            // same Latin1 byte units in this typed byte callback contract.
            self.event(BodyEvent::AttachmentData { part: id, data })?;
        }
        Ok(())
    }
    pub(super) fn emit_attachment_end(&mut self, id: PartId, force: bool) -> Result<(), BodyError> {
        if self.attachment_mut(id)?.aborted {
            return Ok(());
        }
        if self.attachment_mut(id)?.paused && !force {
            self.attachment_mut(id)?.deferred_end = true;
            return Ok(());
        }
        while let Some(data) = self.attachment_mut(id)?.queue.pop_front() {
            self.attachment_mut(id)?.buffered -= data.len();
            self.event(BodyEvent::AttachmentData { part: id, data })?;
        }
        self.event(BodyEvent::AttachmentEnd { part: id })
    }
    pub(super) fn end_attachment(&mut self, id: PartId, force: bool) -> Result<(), BodyError> {
        if self.parts[id].state != BodyState::Attachment {
            return Ok(());
        }
        if !self.parts[id].attach_buffer.is_empty() {
            let data = std::mem::take(&mut self.parts[id].attach_buffer);
            self.emit_attachment_data(id, data)?;
        }
        self.emit_attachment_end(id, force)
    }
    pub(super) fn resume(&mut self, id: PartId) -> Result<(), BodyError> {
        if self.attachment_mut(id)?.aborted {
            return Ok(());
        }
        self.attachment_mut(id)?.paused = false;
        while let Some(data) = self.attachment_mut(id)?.queue.pop_front() {
            self.attachment_mut(id)?.buffered -= data.len();
            self.emit_attachment_data(id, data)?;
        }
        if self.attachment_mut(id)?.deferred_end {
            self.event(BodyEvent::AttachmentEnd { part: id })?;
        }
        Ok(())
    }
}
