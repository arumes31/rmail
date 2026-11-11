//! Source Transaction's lazy Body binding to the same header/spool owner.
use super::*;
use crate::mime_body::{
    BodyError, BodyEvent, BodyFactory, BodyFilter, BodyOptions, BodyTree, PartId,
};
use std::sync::Arc;

pub(super) struct BodyInput {
    factory: BodyFactory,
    pub(super) tree: Option<BodyTree>,
    enabled: bool,
    options: BodyOptions,
    banner: Option<(Vec<u16>, Vec<u16>)>,
    filters: Vec<Arc<dyn BodyFilter>>,
    config_bytes: usize,
    config_work: u64,
}
impl BodyInput {
    fn resident_config(&self) -> Result<usize, BodyError> {
        let banner = self
            .banner
            .as_ref()
            .map_or(Some(0), |(text, html)| {
                text.capacity()
                    .checked_add(html.capacity())
                    .and_then(|n| n.checked_mul(2))
            })
            .ok_or(BodyError::Resource)?;
        self.filters
            .capacity()
            .checked_mul(std::mem::size_of::<Arc<dyn BodyFilter>>())
            .and_then(|n| n.checked_add(banner))
            .ok_or(BodyError::Resource)
    }
    fn settle_config(&mut self) -> Result<(), BodyError> {
        let resident = self.resident_config()?;
        if let Some(tree) = self.tree.as_mut() {
            tree.admit_owner_config(0, resident)?;
        }
        Ok(())
    }
    fn reserve_config(&mut self, bytes: usize, units: usize) -> Result<(), BodyError> {
        let limits = self.factory.limits();
        if units > limits.max_text_units {
            return Err(BodyError::Resource);
        }
        let total = self
            .config_bytes
            .checked_add(bytes)
            .filter(|&n| n <= limits.max_buffer_bytes)
            .ok_or(BodyError::Resource)?;
        let cost = (bytes as u64).checked_add(32).ok_or(BodyError::Resource)?;
        let peak = self
            .resident_config()?
            .checked_add(bytes)
            .ok_or(BodyError::Resource)?;
        if peak > limits.max_buffer_bytes {
            return Err(BodyError::Resource);
        }
        self.config_work = self
            .config_work
            .checked_sub(cost)
            .ok_or(BodyError::Resource)?;
        if let Some(tree) = self.tree.as_mut() {
            tree.admit_owner_config(cost, peak)?;
        }
        self.config_bytes = total;
        Ok(())
    }
}
impl SenderMessageInput {
    pub async fn from_mail_command_with_body(
        body: &BodyFactory,
        args: &str,
        esmtp: bool,
        settings: SenderInputSettings,
        stream: SenderStreamSettings<'_>,
    ) -> Result<Self, SenderInputError> {
        let stream = PreparedSenderStream::new(stream)?;
        Self::validate_settings(&settings)?;
        let mail = parse_mail_input(args, esmtp, settings.mail)?;
        Self::from_parsed_mail_with_body(body, mail, settings, stream).await
    }

    pub(in crate::submission) async fn from_parsed_mail_with_body(
        body: &BodyFactory,
        mail: ParsedMailCommand,
        settings: SenderInputSettings,
        stream: PreparedSenderStream,
    ) -> Result<Self, SenderInputError> {
        let mut input =
            Self::from_parsed_mail_with_stream(body.headers(), mail, settings, stream).await?;
        input.body = Some(BodyInput {
            factory: body.clone(),
            tree: None,
            enabled: false,
            options: BodyOptions::default(),
            banner: None,
            filters: Vec::new(),
            config_bytes: 0,
            config_work: body.limits().work_units,
        });
        Ok(input)
    }
    fn body_config(&mut self) -> Result<&mut BodyInput, StreamInputError> {
        if !matches!(
            self.headers.phase(),
            DataPhase::Before354 | DataPhase::Receiving | DataPhase::ReferenceReceiving
        ) {
            return Err(StreamInputError::InvalidState);
        }
        self.body.as_mut().ok_or(StreamInputError::InvalidState)
    }
    pub fn body_enabled(&self) -> bool {
        self.body.as_ref().is_some_and(|b| b.enabled)
    }
    pub fn body_metadata(&self) -> Option<&BodyTree> {
        self.body.as_ref().and_then(|b| b.tree.as_ref())
    }
    pub(crate) fn observed_content_type(
        &self,
        part: PartId,
    ) -> Result<Option<crate::mime_body::ObservedContentType<'_>>, StreamInputError> {
        self.body_metadata()
            .ok_or(StreamInputError::InvalidState)?
            .observed_content_type(part, &self.headers)
            .map_err(Into::into)
    }
    pub fn drain_body_events(&mut self) -> Vec<BodyEvent> {
        self.body
            .as_mut()
            .and_then(|b| b.tree.as_mut())
            .map_or_else(Vec::new, BodyTree::drain_events)
    }
    pub(crate) fn drain_attachment_events(&mut self) -> AttachmentEventBatch {
        AttachmentEventBatch {
            identity: self.identity(),
            events: self.drain_body_events(),
        }
    }
    pub fn enable_attachment_events(&mut self) -> Result<(), StreamInputError> {
        let body = self.body_config()?;
        // Source installs attachment hooks when ensure_body constructs its root.
        if body.tree.is_some() {
            return Err(StreamInputError::InvalidState);
        }
        body.enabled = true;
        body.options.attachment_events = true;
        Ok(())
    }
    pub fn set_body_depth_override(&mut self, depth: Option<u32>) -> Result<(), StreamInputError> {
        let body = self.body_config()?;
        if body.tree.is_some() {
            return Err(StreamInputError::InvalidState);
        }
        body.options.max_mime_depth = depth;
        Ok(())
    }
    /// Models a synchronous attachment_start subscriber pausing its stream.
    pub fn set_attachments_start_paused(&mut self, paused: bool) -> Result<(), StreamInputError> {
        let body = self.body_config()?;
        if body.tree.is_some() {
            return Err(StreamInputError::InvalidState);
        }
        body.options.start_attachments_paused = paused;
        Ok(())
    }
    pub fn ensure_body(&mut self) -> Result<(), StreamInputError> {
        let mut pending = PendingMessage {
            input: self,
            done: false,
        };
        pending.input.ensure_body_inner()?;
        pending.done = true;
        Ok(())
    }
    fn ensure_body_inner(&mut self) -> Result<(), StreamInputError> {
        if matches!(
            self.headers.phase(),
            DataPhase::Incomplete
                | DataPhase::Decoding
                | DataPhase::BareLfRejected
                | DataPhase::MimeLimitRejected
        ) {
            return Err(StreamInputError::InvalidState);
        }
        let body = self.body.as_mut().ok_or(StreamInputError::InvalidState)?;
        if body.tree.is_some() {
            return Ok(());
        }
        let mut tree = BodyTree::new_with_owner_config(
            &body.factory,
            body.options,
            body.factory.limits().work_units - body.config_work,
            body.resident_config()?,
        )?;
        if let Some((text, html)) = &body.banner {
            tree.set_banner(text, html)?;
        }
        for filter in &body.filters {
            tree.add_filter(Arc::clone(filter))?;
        }
        body.tree = Some(tree);
        // Root owns the installed configuration from here on.
        body.filters = Vec::new();
        body.banner = None;
        body.settle_config()?;
        Ok(())
    }
    pub fn set_body_banner(
        &mut self,
        text: &[u16],
        html: Option<&[u16]>,
    ) -> Result<(), StreamInputError> {
        let mut pending = PendingMessage {
            input: self,
            done: false,
        };
        let body = pending.input.body_config()?;
        let html_len = if let Some(html) = html.filter(|h| !h.is_empty()) {
            html.len()
        } else {
            text.iter()
                .try_fold(0usize, |len, c| {
                    len.checked_add(if *c == 10 { 6 } else { 1 })
                })
                .ok_or(BodyError::Resource)?
        };
        let units = text
            .len()
            .checked_add(html_len)
            .ok_or(BodyError::Resource)?;
        body.reserve_config(units.checked_mul(2).ok_or(BodyError::Resource)?, units)?;
        let mut html_copy = Vec::new();
        html_copy
            .try_reserve_exact(html_len)
            .map_err(|_| BodyError::Resource)?;
        if let Some(html) = html.filter(|h| !h.is_empty()) {
            html_copy.extend_from_slice(html);
        } else {
            for &c in text {
                if c == 10 {
                    html_copy.extend("<br/>\n".encode_utf16());
                } else {
                    html_copy.push(c);
                }
            }
        }
        let mut text_copy = Vec::new();
        text_copy
            .try_reserve_exact(text.len())
            .map_err(|_| BodyError::Resource)?;
        text_copy.extend_from_slice(text);
        body.banner = Some((text_copy, html_copy));
        body.settle_config()?;
        body.enabled = true;
        pending.done = true;
        Ok(())
    }
    pub fn add_body_filter(&mut self, filter: Arc<dyn BodyFilter>) -> Result<(), StreamInputError> {
        let mut pending = PendingMessage {
            input: self,
            done: false,
        };
        let body = pending.input.body_config()?;
        body.reserve_config(std::mem::size_of::<Arc<dyn BodyFilter>>(), 0)?;
        if let Some(tree) = body.tree.as_mut() {
            tree.add_filter(filter)?;
        } else {
            body.filters
                .try_reserve_exact(1)
                .map_err(|_| BodyError::Resource)?;
            body.filters.push(filter);
        }
        body.settle_config()?;
        body.enabled = true;
        pending.done = true;
        Ok(())
    }
    pub fn set_discard_data(&mut self, discard: bool) -> Result<(), StreamInputError> {
        if !matches!(
            self.headers.phase(),
            DataPhase::Before354 | DataPhase::Receiving | DataPhase::ReferenceReceiving
        ) {
            return Err(StreamInputError::InvalidState);
        }
        self.discard_data = discard;
        Ok(())
    }
    pub fn pause_attachment(&mut self, part: PartId) -> Result<(), StreamInputError> {
        self.control_attachment(part, BodyTree::pause_attachment)
    }
    pub fn resume_attachment(&mut self, part: PartId) -> Result<(), StreamInputError> {
        self.control_attachment(part, BodyTree::resume_attachment)
    }
    pub fn force_attachment_end(&mut self, part: PartId) -> Result<(), StreamInputError> {
        self.control_attachment(part, BodyTree::force_attachment_end)
    }
    pub fn set_attachment_binary(&mut self, part: PartId) -> Result<(), StreamInputError> {
        self.control_attachment(part, BodyTree::set_attachment_binary)
    }
    fn control_attachment(
        &mut self,
        part: PartId,
        f: fn(&mut BodyTree, PartId) -> Result<(), BodyError>,
    ) -> Result<(), StreamInputError> {
        let mut pending = PendingMessage {
            input: self,
            done: false,
        };
        let tree = pending
            .input
            .body
            .as_mut()
            .and_then(|b| b.tree.as_mut())
            .ok_or(StreamInputError::InvalidState)?;
        f(tree, part)?;
        pending.done = true;
        Ok(())
    }
    pub(super) fn check_body_pause(&self) -> Result<(), StreamInputError> {
        if self.body_metadata().is_some_and(BodyTree::is_paused) {
            return Err(BodyError::Paused.into());
        }
        Ok(())
    }
    pub async fn observe_declared_transaction_line(
        &mut self,
        line: &mut [u8],
    ) -> Result<LineDisposition, StreamInputError> {
        if self.stream.is_none() {
            return Err(StreamInputError::InvalidState);
        }
        self.check_body_pause()?;
        let mut pending = PendingMessage {
            input: self,
            done: false,
        };
        let before = pending.input.headers.header_position();
        let disposition = pending
            .input
            .headers
            .observe_declared_transaction_line(line)
            .await?;
        pending
            .input
            .forward_body_line(line, before, disposition)
            .await?;
        pending.done = true;
        Ok(disposition)
    }
    pub async fn finish_declared_transaction(&mut self) -> Result<(), StreamInputError> {
        if self.stream.is_none() {
            return Err(StreamInputError::InvalidState);
        }
        let mut pending = PendingMessage {
            input: self,
            done: false,
        };
        pending.input.finish_body_stream(true).await?;
        pending.done = true;
        Ok(())
    }
    pub(super) async fn forward_body_line(
        &mut self,
        line: &mut [u8],
        before: usize,
        disposition: LineDisposition,
    ) -> Result<(), StreamInputError> {
        if !forwards(disposition) {
            return Ok(());
        }
        if before == 0 {
            if disposition == LineDisposition::Separator && self.body_enabled() {
                self.ensure_body()?;
            }
        } else if self.body_enabled() {
            self.ensure_body()?;
            let start = usize::from(line.first() == Some(&b'.'));
            let mut end = line.len();
            if end >= start + 2 && line[end - 2..] == *b"\r\n" {
                line[end - 2] = b'\n';
                end -= 1;
            }
            let body = self
                .body
                .as_mut()
                .and_then(|b| b.tree.as_mut())
                .ok_or(StreamInputError::InvalidState)?;
            let output = body.parse_more(&line[start..end], &self.headers).await?;
            if output.is_empty() {
                return Ok(());
            }
            let wire = body_wire(
                &output,
                self.body
                    .as_ref()
                    .unwrap()
                    .factory
                    .limits()
                    .max_buffer_bytes,
            )?;
            return self.append_body_output(&wire).await;
        }
        self.append_stream_bytes(line).await
    }
    async fn append_stream_bytes(&mut self, bytes: &[u8]) -> Result<(), StreamInputError> {
        if !self.discard_data {
            self.stream
                .as_mut()
                .ok_or(StreamInputError::InvalidState)?
                .add_line(bytes)
                .await?;
        }
        Ok(())
    }
    async fn append_body_output(&mut self, bytes: &[u8]) -> Result<(), StreamInputError> {
        if !self.discard_data {
            self.stream
                .as_mut()
                .ok_or(StreamInputError::InvalidState)?
                .add_body_buffer(bytes)
                .await?;
        }
        Ok(())
    }
    pub(super) async fn finish_body_stream(
        &mut self,
        declared: bool,
    ) -> Result<(), StreamInputError> {
        let recovery = !self.headers.separator_found() && !self.headers.header_lines().is_empty();
        if declared {
            self.headers.finish_declared_transaction_headers().await?;
        } else {
            self.headers.finish_reference_headers().await?;
        }
        if recovery {
            self.append_stream_bytes(b"\r\n").await?;
            if self.body_enabled() {
                self.ensure_body()?;
                let tree = self
                    .body
                    .as_mut()
                    .and_then(|b| b.tree.as_mut())
                    .ok_or(StreamInputError::InvalidState)?;
                for line in self.headers.reclassified_body_lines() {
                    let _ = tree.parse_more(line.as_bytes(), &self.headers).await?;
                }
            }
            for i in 0..self.headers.reclassified_body_lines().len() {
                let wire = recovery_wire(
                    &self.headers.reclassified_body_lines()[i],
                    self.framed_line_limit,
                )?;
                self.append_stream_bytes(&wire).await?;
            }
        }
        if self.headers.header_position() != 0 && self.body_enabled() {
            let body = self
                .body
                .as_mut()
                .and_then(|b| b.tree.as_mut())
                .ok_or(StreamInputError::InvalidState)?;
            let output = body.parse_end(&[], &self.headers).await?;
            if !output.is_empty() {
                body.force_end()?;
                let wire = body_wire(
                    &output,
                    self.body
                        .as_ref()
                        .unwrap()
                        .factory
                        .limits()
                        .max_buffer_bytes,
                )?;
                self.append_body_output(&wire).await?;
            }
        }
        if !self.discard_data {
            self.stream
                .as_mut()
                .ok_or(StreamInputError::InvalidState)?
                .finish()
                .await?;
        }
        Ok(())
    }
}
fn body_wire(bytes: &[u8], cap: usize) -> Result<Vec<u8>, BodyError> {
    let mut len = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        let extra = (b == b'.' && (i == 0 || bytes[i - 1] == b'\n'))
            || (b == b'\n' && (i == 0 || bytes[i - 1] != b'\r'));
        len = len
            .checked_add(1 + usize::from(extra))
            .filter(|&n| n <= cap)
            .ok_or(BodyError::Resource)?;
    }
    let mut wire = Vec::new();
    wire.try_reserve_exact(len)
        .map_err(|_| BodyError::Resource)?;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'.' && (i == 0 || bytes[i - 1] == b'\n') {
            wire.push(b'.');
        } else if b == b'\n' && (i == 0 || bytes[i - 1] != b'\r') {
            wire.push(b'\r');
        }
        wire.push(b);
    }
    Ok(wire)
}
