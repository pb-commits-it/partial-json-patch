//! Strict-UTF-8 Server-Sent Events (`text/event-stream`) deframer and JSON extractors.
//!
//! Supports:
//! - Mode A (`SsePayloadMode::JsonPerEvent`): one complete independent JSON document per
//!   dispatched SSE `data:` event, tagged with monotone `doc_index: Some(0..)`.
//! - Mode B (`SsePayloadMode::EnvelopePointer`): single logical JSON stream assembled from
//!   string fragments at `value_pointer` with fail-closed `discriminator_pointer` and
//!   singleton-array ambiguity guards.
//! - `SseEofPolicy`: default `StrictError` (application-level fail-closed policy) and opt-in
//!   `DiscardIncompleteTail` (retaining strict UTF-8 failure before discarding unfinished
//!   valid-UTF-8 SSE tails).

use crate::error::{ErrorCode, ErrorLayer, LineTracker, ParseError, PartialOutput, SourceCoords};
use crate::patch::{decode_rfc6901_pointer, BatchPhase, PatchBatch, ReplayError, StreamEvent};
use crate::utf8::{Utf16Step, Utf16StreamDecoder, Utf8Decoder, Utf8Step};
use crate::value::{JsonValue, VerifiedDocument};
use crate::{DuplicateKeyPolicy, NumberMode, OutputMode, ParserConfig, PartialJsonPatcher};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SseEofPolicy {
    /// Application-level fail-closed policy: unfinished SSE lines or undispatched events
    /// at EOF fail with `UnexpectedEof` (`OuterStream`).
    #[default]
    StrictError,
    /// Drops unfinished valid-UTF-8 SSE lines/events at EOF without exposing their bytes
    /// or blessing incomplete inner JSON. Truncated multi-byte UTF-8 still fails closed
    /// with `InvalidUtf8`.
    DiscardIncompleteTail,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScalarDiscriminator {
    Bool(bool),
    Number(String),
    String(String),
}

impl ScalarDiscriminator {
    pub fn from_json_value(val: &JsonValue) -> Option<Self> {
        match val {
            JsonValue::Bool(b) => Some(Self::Bool(*b)),
            JsonValue::Number(n) => {
                let mut buf = Vec::with_capacity(24);
                n.write_canonical(&mut buf);
                Some(Self::Number(
                    String::from_utf8(buf).expect("canonical number is ASCII"),
                ))
            }
            JsonValue::String(s) => Some(Self::String(s.clone())),
            JsonValue::Null | JsonValue::Array(_) | JsonValue::Object(_) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscriminatorRule {
    BindFirstScalar,
    Exact(ScalarDiscriminator),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEnvelopeConfig {
    pub value_pointer: String,
    value_segments: Vec<String>,
    pub discriminator_pointer: Option<String>,
    discriminator_segments: Option<Vec<String>>,
    pub discriminator_rule: DiscriminatorRule,
    pub enforce_singleton_array_steps: bool,
    pub done_sentinel: Option<String>,
    pub eof_policy: SseEofPolicy,
}

impl SseEnvelopeConfig {
    pub fn new(value_pointer: impl Into<String>) -> Result<Self, ReplayError> {
        let vp = value_pointer.into();
        let segs = decode_rfc6901_pointer(&vp)?;
        Ok(Self {
            value_pointer: vp,
            value_segments: segs,
            discriminator_pointer: None,
            discriminator_segments: None,
            discriminator_rule: DiscriminatorRule::BindFirstScalar,
            enforce_singleton_array_steps: true,
            done_sentinel: Some("[DONE]".to_owned()),
            eof_policy: SseEofPolicy::StrictError,
        })
    }

    pub fn openai_tool_calls() -> Self {
        Self::new("/choices/0/delta/tool_calls/0/function/arguments")
            .expect("valid OpenAI RFC 6901 pointer")
            .with_discriminator(
                "/choices/0/delta/tool_calls/0/index",
                DiscriminatorRule::BindFirstScalar,
            )
            .expect("valid OpenAI discriminator pointer")
    }

    pub fn anthropic_content_block() -> Self {
        Self::new("/delta/partial_json")
            .expect("valid Anthropic RFC 6901 pointer")
            .with_discriminator("/index", DiscriminatorRule::BindFirstScalar)
            .expect("valid Anthropic discriminator pointer")
    }

    pub fn with_discriminator(
        mut self,
        pointer: impl Into<String>,
        rule: DiscriminatorRule,
    ) -> Result<Self, ReplayError> {
        let dp = pointer.into();
        let segs = decode_rfc6901_pointer(&dp)?;
        self.discriminator_pointer = Some(dp);
        self.discriminator_segments = Some(segs);
        self.discriminator_rule = rule;
        Ok(self)
    }

    pub fn with_singleton_array_guard(mut self, enforce: bool) -> Self {
        self.enforce_singleton_array_steps = enforce;
        self
    }

    pub fn with_done_sentinel(mut self, sentinel: Option<String>) -> Self {
        self.done_sentinel = sentinel;
        self
    }

    pub fn with_eof_policy(mut self, policy: SseEofPolicy) -> Self {
        self.eof_policy = policy;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsePayloadMode {
    JsonPerEvent {
        done_sentinel: Option<String>,
        eof_policy: SseEofPolicy,
    },
    EnvelopePointer(SseEnvelopeConfig),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedSseDocument {
    pub doc_index: u64,
    pub document: Option<VerifiedDocument>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SsePushOutput {
    pub batches: Vec<PatchBatch>,
    pub events: Vec<StreamEvent>,
    pub completed_documents: Vec<CompletedSseDocument>,
}

impl SsePushOutput {
    fn empty() -> Self {
        Self {
            batches: Vec::new(),
            events: Vec::new(),
            completed_documents: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
struct FusedSseError {
    code: ErrorCode,
    layer: ErrorLayer,
    coords: SourceCoords,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BomStripState {
    AtStreamStart,
    SawEf { start_coords: SourceCoords },
    SawEfBb { start_coords: SourceCoords },
    Done,
}

pub struct SseJsonPatcher {
    inner_cfg: ParserConfig,
    mode: SsePayloadMode,
    inner: PartialJsonPatcher,

    // Outer SSE framing state:
    outer_tracker: LineTracker,
    bom_state: BomStripState,
    sse_utf8: Utf8Decoder,
    utf16_decoder: Utf16StreamDecoder,
    sse_saw_cr: bool,
    line_buf: Vec<u8>,
    sse_line_bytes: usize,
    sse_event_bytes: usize,

    event_has_any_field: bool,
    event_start_coords: SourceCoords,
    outer_event_index: u64,
    event_type: Vec<u8>,
    data_buf: Vec<u8>,
    has_data_line: bool,

    // Mode A / Mode B state:
    next_doc_index: u64,
    bound_discriminator: Option<ScalarDiscriminator>,
    terminal: bool,
    finalized_at_done: Option<(PatchBatch, Vec<StreamEvent>, Option<VerifiedDocument>)>,
    finished: bool,
    fused_error: Option<FusedSseError>,
}

impl SseJsonPatcher {
    pub fn json_per_event(cfg: ParserConfig) -> Self {
        Self::new(
            cfg,
            SsePayloadMode::JsonPerEvent {
                done_sentinel: None,
                eof_policy: SseEofPolicy::StrictError,
            },
        )
    }

    pub fn json_per_event_with_options(
        cfg: ParserConfig,
        done_sentinel: Option<String>,
        eof_policy: SseEofPolicy,
    ) -> Self {
        Self::new(
            cfg,
            SsePayloadMode::JsonPerEvent {
                done_sentinel,
                eof_policy,
            },
        )
    }

    pub fn envelope_pointer(cfg: ParserConfig, env_cfg: SseEnvelopeConfig) -> Self {
        Self::new(cfg, SsePayloadMode::EnvelopePointer(env_cfg))
    }

    pub fn new(cfg: ParserConfig, mode: SsePayloadMode) -> Self {
        let initial_doc_idx = match &mode {
            SsePayloadMode::JsonPerEvent { .. } => Some(0),
            SsePayloadMode::EnvelopePointer(_) => None,
        };
        let inner = PartialJsonPatcher::with_context(
            cfg.clone(),
            ErrorLayer::InnerJson {
                outer_event_index: 0,
                outer_event_offset: 0,
            },
            initial_doc_idx,
        );
        Self {
            inner_cfg: cfg,
            mode,
            inner,
            outer_tracker: LineTracker::new(),
            bom_state: BomStripState::AtStreamStart,
            sse_utf8: Utf8Decoder::new(),
            utf16_decoder: Utf16StreamDecoder::new(),
            sse_saw_cr: false,
            line_buf: Vec::new(),
            sse_line_bytes: 0,
            sse_event_bytes: 0,
            event_has_any_field: false,
            event_start_coords: SourceCoords::initial(),
            outer_event_index: 0,
            event_type: Vec::new(),
            data_buf: Vec::new(),
            has_data_line: false,
            next_doc_index: 0,
            bound_discriminator: None,
            terminal: false,
            finalized_at_done: None,
            finished: false,
            fused_error: None,
        }
    }

    pub fn reset(&mut self) {
        let initial_doc_idx = match &self.mode {
            SsePayloadMode::JsonPerEvent { .. } => Some(0),
            SsePayloadMode::EnvelopePointer(_) => None,
        };
        self.inner.reset_for_doc_index(
            initial_doc_idx,
            ErrorLayer::InnerJson {
                outer_event_index: 0,
                outer_event_offset: 0,
            },
        );
        self.outer_tracker.reset();
        self.bom_state = BomStripState::AtStreamStart;
        self.sse_utf8.reset();
        self.utf16_decoder.reset();
        self.sse_saw_cr = false;
        self.line_buf.clear();
        self.sse_line_bytes = 0;
        self.sse_event_bytes = 0;
        self.event_has_any_field = false;
        self.event_start_coords = SourceCoords::initial();
        self.outer_event_index = 0;
        self.event_type.clear();
        self.data_buf.clear();
        self.has_data_line = false;
        self.next_doc_index = 0;
        self.bound_discriminator = None;
        self.terminal = false;
        self.finalized_at_done = None;
        self.finished = false;
        self.fused_error = None;
    }

    pub fn snapshot_provisional(&self) -> Option<crate::closure::ProvisionalSnapshot> {
        if self.fused_error.is_some() {
            return None;
        }
        match &self.mode {
            SsePayloadMode::JsonPerEvent { .. } => None,
            SsePayloadMode::EnvelopePointer(_) => self.inner.snapshot_provisional(),
        }
    }

    pub fn fused_error_code(&self) -> Option<ErrorCode> {
        self.fused_error.as_ref().map(|f| f.code)
    }

    fn check_not_fused(&self) -> Result<(), ParseError> {
        if let Some(prev) = &self.fused_error {
            return Err(ParseError::new(
                ErrorCode::AlreadyFailed,
                prev.layer,
                prev.coords,
            ));
        }
        if self.finished {
            return Err(ParseError::new(
                ErrorCode::AlreadyFailed,
                ErrorLayer::OuterStream,
                self.outer_tracker.current(),
            ));
        }
        Ok(())
    }

    fn fuse_outer_error(
        &mut self,
        code: ErrorCode,
        coords: SourceCoords,
        partial_batches: &[PatchBatch],
        partial_events: Vec<StreamEvent>,
    ) -> ParseError {
        self.fused_error = Some(FusedSseError {
            code,
            layer: ErrorLayer::OuterStream,
            coords,
        });
        let mut partial_ops = Vec::new();
        for b in partial_batches {
            partial_ops.extend(b.ops.iter().cloned());
        }
        ParseError::new(code, ErrorLayer::OuterStream, coords).with_partial_output(PartialOutput {
            partial_ops,
            partial_events,
        })
    }

    fn fuse_inner_error(
        &mut self,
        mut inner_err: ParseError,
        prior_batches: &[PatchBatch],
        mut prior_events: Vec<StreamEvent>,
    ) -> ParseError {
        self.fused_error = Some(FusedSseError {
            code: inner_err.code,
            layer: inner_err.layer,
            coords: SourceCoords {
                byte_offset: inner_err.byte_offset,
                line: inner_err.line,
                column: inner_err.column,
            },
        });
        let mut combined_ops = Vec::new();
        for b in prior_batches {
            combined_ops.extend(b.ops.iter().cloned());
        }
        combined_ops.extend(inner_err.partial_output.partial_ops);
        prior_events.extend(inner_err.partial_output.partial_events);
        inner_err.partial_output = PartialOutput {
            partial_ops: combined_ops,
            partial_events: prior_events,
        };
        inner_err
    }

    fn feed_post_bom_byte(
        &mut self,
        byte: u8,
        byte_coords: SourceCoords,
        out: &mut SsePushOutput,
    ) -> Result<(), ParseError> {
        if byte == b'\r' {
            if let Some(start) = self.sse_utf8.pending_start_coords() {
                return Err(self.fuse_outer_error(
                    ErrorCode::InvalidUtf8,
                    start,
                    &out.batches,
                    std::mem::take(&mut out.events),
                ));
            }
            self.sse_saw_cr = true;
            self.complete_line(byte_coords, out)?;
            return Ok(());
        }

        if byte == b'\n' {
            if self.sse_saw_cr {
                self.sse_saw_cr = false;
                return Ok(());
            }
            if let Some(start) = self.sse_utf8.pending_start_coords() {
                return Err(self.fuse_outer_error(
                    ErrorCode::InvalidUtf8,
                    start,
                    &out.batches,
                    std::mem::take(&mut out.events),
                ));
            }
            self.complete_line(byte_coords, out)?;
            return Ok(());
        }

        self.sse_saw_cr = false;

        // Step 2: Line and event raw byte caps BEFORE UTF-8 / grammar
        if self.sse_line_bytes + 1 > self.inner_cfg.limits.max_sse_line_bytes {
            return Err(self.fuse_outer_error(
                ErrorCode::MaxSseLineBytesExceeded,
                byte_coords,
                &out.batches,
                std::mem::take(&mut out.events),
            ));
        }

        let is_comment_line = if self.line_buf.is_empty() {
            byte == b':'
        } else {
            self.line_buf[0] == b':'
        };

        if !is_comment_line && self.sse_event_bytes + 1 > self.inner_cfg.limits.max_sse_event_bytes
        {
            return Err(self.fuse_outer_error(
                ErrorCode::MaxSseEventBytesExceeded,
                byte_coords,
                &out.batches,
                std::mem::take(&mut out.events),
            ));
        }

        // Step 3: Strict RFC 3629 UTF-8 validation on all SSE bytes
        if let Utf8Step::Invalid { start_coords } = self.sse_utf8.push_byte(byte, byte_coords) {
            return Err(self.fuse_outer_error(
                ErrorCode::InvalidUtf8,
                start_coords,
                &out.batches,
                std::mem::take(&mut out.events),
            ));
        }

        if !is_comment_line {
            if !self.event_has_any_field && self.line_buf.is_empty() {
                self.event_start_coords = byte_coords;
            }
            self.sse_event_bytes += 1;
        }
        self.sse_line_bytes += 1;
        self.line_buf.push(byte);
        Ok(())
    }

    fn complete_line(
        &mut self,
        _eol_coords: SourceCoords,
        out: &mut SsePushOutput,
    ) -> Result<(), ParseError> {
        self.sse_line_bytes = 0;

        if self.line_buf.is_empty() {
            // Blank line dispatches accumulated event iff >= 1 `data:` line was seen.
            self.sse_event_bytes = 0;
            let should_dispatch = self.has_data_line;
            let ev_start = self.event_start_coords;
            let ev_idx = self.outer_event_index;
            if should_dispatch {
                self.outer_event_index += 1;
            }
            self.event_has_any_field = false;
            self.has_data_line = false;
            let ev_type = std::mem::take(&mut self.event_type);
            let data = std::mem::take(&mut self.data_buf);

            if should_dispatch {
                self.dispatch_event(&ev_type, &data, ev_start, ev_idx, out)?;
            }
            return Ok(());
        }

        if self.line_buf[0] == b':' {
            self.line_buf.clear();
            return Ok(());
        }

        if !self.event_has_any_field {
            self.event_has_any_field = true;
        }

        let line = std::mem::take(&mut self.line_buf);
        let (field, raw_val) = match line.iter().position(|&b| b == b':') {
            Some(colon_idx) => (&line[..colon_idx], &line[colon_idx + 1..]),
            None => (&line[..], &[][..]),
        };
        let val = raw_val.strip_prefix(b" ").unwrap_or(raw_val);

        match field {
            b"data" => {
                if self.has_data_line {
                    self.data_buf.push(b'\n');
                }
                self.has_data_line = true;
                self.data_buf.extend_from_slice(val);
            }
            b"event" => {
                self.event_type.clear();
                self.event_type.extend_from_slice(val);
            }
            _ => {}
        }

        Ok(())
    }

    fn dispatch_event(
        &mut self,
        event_type: &[u8],
        data: &[u8],
        event_start_coords: SourceCoords,
        event_idx: u64,
        out: &mut SsePushOutput,
    ) -> Result<(), ParseError> {
        if self.terminal {
            return Err(self.fuse_outer_error(
                ErrorCode::TrailingBytes,
                event_start_coords,
                &out.batches,
                std::mem::take(&mut out.events),
            ));
        }

        let is_default_message_event = event_type.is_empty() || event_type == b"message";

        match &self.mode {
            SsePayloadMode::JsonPerEvent { done_sentinel, .. } => {
                if is_default_message_event {
                    if let Some(sent) = done_sentinel {
                        if data == sent.as_bytes() {
                            self.terminal = true;
                            return Ok(());
                        }
                    }
                }

                let doc_idx = self.next_doc_index;
                self.next_doc_index += 1;
                let inner_layer = ErrorLayer::InnerJson {
                    outer_event_index: event_idx,
                    outer_event_offset: event_start_coords.byte_offset,
                };
                let prior_emitted = self.inner.cumulative_emitted_bytes();
                self.inner.reset_for_doc_index(Some(doc_idx), inner_layer);
                self.inner.cumulative_emitted_bytes = prior_emitted;

                let push_res = match self.inner.push(data) {
                    Ok(r) => r,
                    Err(e) => {
                        return Err(self.fuse_inner_error(
                            e,
                            &out.batches,
                            std::mem::take(&mut out.events),
                        ));
                    }
                };
                if !push_res.patches.ops.is_empty() {
                    out.batches.push(push_res.patches);
                }
                out.events.extend(push_res.events);

                let (fin_batch, fin_events, verified_doc) = match self.inner.finish_with_events() {
                    Ok(res) => res,
                    Err(e) => {
                        return Err(self.fuse_inner_error(
                            e,
                            &out.batches,
                            std::mem::take(&mut out.events),
                        ));
                    }
                };
                out.batches.push(fin_batch);
                out.events.extend(fin_events);
                out.completed_documents.push(CompletedSseDocument {
                    doc_index: doc_idx,
                    document: verified_doc,
                });
                Ok(())
            }
            SsePayloadMode::EnvelopePointer(env_cfg) => {
                let env_cfg = env_cfg.clone();
                if is_default_message_event {
                    if let Some(sent) = &env_cfg.done_sentinel {
                        if data == sent.as_bytes() {
                            self.terminal = true;
                            self.inner.set_layer(ErrorLayer::InnerJson {
                                outer_event_index: event_idx,
                                outer_event_offset: event_start_coords.byte_offset,
                            });
                            let (fin_batch, fin_events, verified_doc) =
                                match self.inner.finish_with_events() {
                                    Ok(res) => res,
                                    Err(e) => {
                                        return Err(self.fuse_inner_error(
                                            e,
                                            &out.batches,
                                            std::mem::take(&mut out.events),
                                        ));
                                    }
                                };
                            self.finalized_at_done = Some((fin_batch, fin_events, verified_doc));
                            return Ok(());
                        }
                    }
                }

                // Parse envelope strictly as a complete JSON object.
                let env_doc = match parse_strict_envelope_object(data, &self.inner_cfg) {
                    Some(obj) => obj,
                    None => {
                        return Err(self.fuse_outer_error(
                            ErrorCode::InvalidSseEnvelope,
                            event_start_coords,
                            &out.batches,
                            std::mem::take(&mut out.events),
                        ));
                    }
                };

                // Walk `value_pointer` with singleton-array ambiguity checks BEFORE forwarding.
                let fragment_opt = match extract_envelope_string_fragment(
                    &env_doc,
                    &env_cfg.value_segments,
                    env_cfg.enforce_singleton_array_steps,
                ) {
                    Ok(v) => v,
                    Err(code) => {
                        return Err(self.fuse_outer_error(
                            code,
                            event_start_coords,
                            &out.batches,
                            std::mem::take(&mut out.events),
                        ));
                    }
                };

                let Some(fragment_str) = fragment_opt else {
                    // Absent or null `value_pointer` (e.g., role/finish chunk) -> 0-byte no-op.
                    return Ok(());
                };

                // Check discriminator BEFORE forwarding any bytes to `self.inner`.
                if let Some(disc_segs) = &env_cfg.discriminator_segments {
                    let Some(disc_val) = resolve_pointer_value(&env_doc, disc_segs) else {
                        return Err(self.fuse_outer_error(
                            ErrorCode::SseEnvelopeIdentityError,
                            event_start_coords,
                            &out.batches,
                            std::mem::take(&mut out.events),
                        ));
                    };
                    let Some(scalar_disc) = ScalarDiscriminator::from_json_value(disc_val) else {
                        return Err(self.fuse_outer_error(
                            ErrorCode::SseEnvelopeIdentityError,
                            event_start_coords,
                            &out.batches,
                            std::mem::take(&mut out.events),
                        ));
                    };
                    match &env_cfg.discriminator_rule {
                        DiscriminatorRule::BindFirstScalar => match &self.bound_discriminator {
                            None => {
                                self.bound_discriminator = Some(scalar_disc);
                            }
                            Some(bound) if bound != &scalar_disc => {
                                return Err(self.fuse_outer_error(
                                    ErrorCode::SseEnvelopeIdentityError,
                                    event_start_coords,
                                    &out.batches,
                                    std::mem::take(&mut out.events),
                                ));
                            }
                            Some(_) => {}
                        },
                        DiscriminatorRule::Exact(expected) => {
                            if &scalar_disc != expected {
                                return Err(self.fuse_outer_error(
                                    ErrorCode::SseEnvelopeIdentityError,
                                    event_start_coords,
                                    &out.batches,
                                    std::mem::take(&mut out.events),
                                ));
                            }
                        }
                    }
                }

                self.inner.set_layer(ErrorLayer::InnerJson {
                    outer_event_index: event_idx,
                    outer_event_offset: event_start_coords.byte_offset,
                });

                if fragment_str.is_empty() {
                    return Ok(());
                }

                let push_res = match self.inner.push(fragment_str.as_bytes()) {
                    Ok(r) => r,
                    Err(e) => {
                        return Err(self.fuse_inner_error(
                            e,
                            &out.batches,
                            std::mem::take(&mut out.events),
                        ));
                    }
                };
                if !push_res.patches.ops.is_empty() {
                    out.batches.push(push_res.patches);
                }
                out.events.extend(push_res.events);
                Ok(())
            }
        }
    }

    fn feed_outer_byte(&mut self, byte: u8, out: &mut SsePushOutput) -> Result<(), ParseError> {
        // Step 2: Outer raw byte cap counts outer stream bytes fed to push()/push_utf16()
        if self.outer_tracker.bytes_consumed() + 1 > self.inner_cfg.limits.max_total_input_bytes {
            let coords = self.outer_tracker.current();
            return Err(self.fuse_outer_error(
                ErrorCode::MaxInputBytesExceeded,
                coords,
                &out.batches,
                std::mem::take(&mut out.events),
            ));
        }

        let byte_coords = self.outer_tracker.advance(byte);

        match self.bom_state {
            BomStripState::AtStreamStart => {
                if byte == 0xEF {
                    self.bom_state = BomStripState::SawEf {
                        start_coords: byte_coords,
                    };
                    return Ok(());
                }
                self.bom_state = BomStripState::Done;
                self.feed_post_bom_byte(byte, byte_coords, out)?;
            }
            BomStripState::SawEf { start_coords } => {
                if byte == 0xBB {
                    self.bom_state = BomStripState::SawEfBb { start_coords };
                    return Ok(());
                }
                self.bom_state = BomStripState::Done;
                self.feed_post_bom_byte(0xEF, start_coords, out)?;
                self.feed_post_bom_byte(byte, byte_coords, out)?;
            }
            BomStripState::SawEfBb { start_coords } => {
                if byte == 0xBF {
                    // Strip single leading UTF-8 BOM at stream offset 0.
                    self.bom_state = BomStripState::Done;
                    return Ok(());
                }
                self.bom_state = BomStripState::Done;
                let mut second_coords = start_coords;
                second_coords.byte_offset += 1;
                second_coords.column += 1;
                self.feed_post_bom_byte(0xEF, start_coords, out)?;
                self.feed_post_bom_byte(0xBB, second_coords, out)?;
                self.feed_post_bom_byte(byte, byte_coords, out)?;
            }
            BomStripState::Done => {
                self.feed_post_bom_byte(byte, byte_coords, out)?;
            }
        }
        Ok(())
    }

    pub fn push(&mut self, chunk: &[u8]) -> Result<SsePushOutput, ParseError> {
        self.check_not_fused()?;

        if chunk.is_empty() {
            return Ok(SsePushOutput::empty());
        }

        if let Some(high) = self.utf16_decoder.take_pending_high() {
            return Err(self.fuse_outer_error(
                ErrorCode::InvalidUtf8,
                high.coords,
                &[],
                Vec::new(),
            ));
        }

        let mut out = SsePushOutput::empty();
        for &byte in chunk {
            self.feed_outer_byte(byte, &mut out)?;
        }

        Ok(out)
    }

    /// Consumes a chunk of UTF-16 code units incrementally into the SSE stream with
    /// strict surrogate-pair validation, pending-BOM rejection, and exact byte-cap precedence.
    pub fn push_utf16(&mut self, units: &[u16]) -> Result<SsePushOutput, ParseError> {
        self.check_not_fused()?;

        if units.is_empty() {
            return Ok(SsePushOutput::empty());
        }

        match self.bom_state {
            BomStripState::SawEf { start_coords } | BomStripState::SawEfBb { start_coords } => {
                return Err(self.fuse_outer_error(
                    ErrorCode::InvalidUtf8,
                    start_coords,
                    &[],
                    Vec::new(),
                ));
            }
            BomStripState::AtStreamStart | BomStripState::Done => {}
        }
        if let Some(start_coords) = self.sse_utf8.pending_start_coords() {
            return Err(self.fuse_outer_error(
                ErrorCode::InvalidUtf8,
                start_coords,
                &[],
                Vec::new(),
            ));
        }

        let mut out = SsePushOutput::empty();
        let mut utf8_buf = [0u8; 4];

        for &unit in units {
            if self.utf16_decoder.pending_high().is_none()
                && (0xD800..=0xDFFF).contains(&unit)
                && self.outer_tracker.bytes_consumed() + 1
                    > self.inner_cfg.limits.max_total_input_bytes
            {
                let coords = self.outer_tracker.current();
                return Err(self.fuse_outer_error(
                    ErrorCode::MaxInputBytesExceeded,
                    coords,
                    &out.batches,
                    std::mem::take(&mut out.events),
                ));
            }

            let cur_coords = self.outer_tracker.current();
            match self.utf16_decoder.push_unit(unit, cur_coords) {
                Utf16Step::Incomplete => {}
                Utf16Step::Invalid { start_coords } => {
                    return Err(self.fuse_outer_error(
                        ErrorCode::InvalidUtf8,
                        start_coords,
                        &out.batches,
                        std::mem::take(&mut out.events),
                    ));
                }
                Utf16Step::Scalar(ch) => {
                    let encoded = ch.encode_utf8(&mut utf8_buf);
                    for &b in encoded.as_bytes() {
                        self.feed_outer_byte(b, &mut out)?;
                    }
                }
            }
        }

        Ok(out)
    }

    pub fn finish(&mut self) -> Result<(PatchBatch, Option<VerifiedDocument>), ParseError> {
        let (batch, _events, doc) = self.finish_with_events()?;
        Ok((batch, doc))
    }

    pub fn finish_with_events(
        &mut self,
    ) -> Result<(PatchBatch, Vec<StreamEvent>, Option<VerifiedDocument>), ParseError> {
        // 1. AlreadyFailed
        self.check_not_fused()?;

        // 2. Incomplete UTF-16 surrogate or UTF-8 sequence in BOM prefix / SSE line fails closed BEFORE DiscardIncompleteTail
        if let Some(high) = self.utf16_decoder.take_pending_high() {
            return Err(self.fuse_outer_error(
                ErrorCode::InvalidUtf8,
                high.coords,
                &[],
                Vec::new(),
            ));
        }
        match self.bom_state {
            BomStripState::SawEf { start_coords } | BomStripState::SawEfBb { start_coords } => {
                return Err(self.fuse_outer_error(
                    ErrorCode::InvalidUtf8,
                    start_coords,
                    &[],
                    Vec::new(),
                ));
            }
            BomStripState::AtStreamStart | BomStripState::Done => {}
        }
        if let Some(start_coords) = self.sse_utf8.pending_start_coords() {
            return Err(self.fuse_outer_error(
                ErrorCode::InvalidUtf8,
                start_coords,
                &[],
                Vec::new(),
            ));
        }

        // 3. Unfinished SSE line or undispatched event
        let has_unfinished_sse = !self.line_buf.is_empty() || self.event_has_any_field;
        let eof_policy = match &self.mode {
            SsePayloadMode::JsonPerEvent { eof_policy, .. } => *eof_policy,
            SsePayloadMode::EnvelopePointer(c) => c.eof_policy,
        };
        if has_unfinished_sse {
            match eof_policy {
                SseEofPolicy::StrictError => {
                    let eof_coords = self.outer_tracker.current();
                    return Err(self.fuse_outer_error(
                        ErrorCode::UnexpectedEof,
                        eof_coords,
                        &[],
                        Vec::new(),
                    ));
                }
                SseEofPolicy::DiscardIncompleteTail => {
                    self.line_buf.clear();
                    self.sse_line_bytes = 0;
                    self.sse_event_bytes = 0;
                    self.event_has_any_field = false;
                    self.has_data_line = false;
                    self.event_type.clear();
                    self.data_buf.clear();
                }
            }
        }

        // 4 & 5. Finalize inner state per mode
        match &self.mode {
            SsePayloadMode::JsonPerEvent { .. } => {
                self.finished = true;
                // In Mode A, each dispatched event was already finalized with its own
                // `doc_index` and `CompletedSseDocument`. An SSE stream with 0 dispatched
                // JSON events is empty (`UnexpectedEof`).
                if self.next_doc_index == 0 && !self.terminal {
                    let eof_coords = self.outer_tracker.current();
                    return Err(self.fuse_outer_error(
                        ErrorCode::UnexpectedEof,
                        eof_coords,
                        &[],
                        Vec::new(),
                    ));
                }
                let summary_batch = PatchBatch {
                    doc_index: None,
                    seq: None,
                    phase: BatchPhase::Complete,
                    ops: Vec::new(),
                };
                Ok((summary_batch, Vec::new(), None))
            }
            SsePayloadMode::EnvelopePointer(_) => {
                if let Some((batch, events, doc)) = self.finalized_at_done.take() {
                    self.finished = true;
                    return Ok((batch, events, doc));
                }
                let res = match self.inner.finish_with_events() {
                    Ok(r) => r,
                    Err(e) => return Err(self.fuse_inner_error(e, &[], Vec::new())),
                };
                self.finished = true;
                Ok(res)
            }
        }
    }
}

fn parse_strict_envelope_object(
    envelope_bytes: &[u8],
    base_cfg: &ParserConfig,
) -> Option<JsonValue> {
    let mut cfg = ParserConfig {
        output_mode: OutputMode::EventsOnly,
        string_emit_mode: crate::StringEmitMode::Atomic,
        surrogate_policy: base_cfg.surrogate_policy,
        duplicate_keys: DuplicateKeyPolicy::LastWins,
        number_mode: NumberMode::RawLexeme,
        retain_document_tree: true,
        allow_utf8_bom: false,
        limits: base_cfg.limits,
    };
    cfg.limits.max_emitted_bytes = u64::MAX;
    let mut parser = PartialJsonPatcher::new(cfg);
    parser.push(envelope_bytes).ok()?;
    let (_batch, doc) = parser.finish().ok()?;
    let val = doc?.into_value();
    if matches!(val, JsonValue::Object(_)) {
        Some(val)
    } else {
        None
    }
}

fn parse_pointer_array_step(seg: &str) -> Option<usize> {
    if seg == "0" {
        return Some(0);
    }
    let bytes = seg.as_bytes();
    if bytes.is_empty() || !(b'1'..=b'9').contains(&bytes[0]) {
        return None;
    }
    seg.parse::<usize>().ok()
}

fn resolve_pointer_value<'a>(root: &'a JsonValue, segments: &[String]) -> Option<&'a JsonValue> {
    let mut curr = root;
    for seg in segments {
        match curr {
            JsonValue::Object(map) => {
                curr = map.get(seg)?;
            }
            JsonValue::Array(arr) => {
                let idx = parse_pointer_array_step(seg)?;
                curr = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(curr)
}

fn extract_envelope_string_fragment<'a>(
    root: &'a JsonValue,
    segments: &[String],
    enforce_singleton_array_steps: bool,
) -> Result<Option<&'a str>, ErrorCode> {
    let mut curr = root;
    for (depth, seg) in segments.iter().enumerate() {
        let suffix = &segments[depth + 1..];
        match curr {
            JsonValue::Object(map) => match map.get(seg) {
                Some(next) => curr = next,
                None => return Ok(None),
            },
            JsonValue::Array(arr) => {
                let Some(idx) = parse_pointer_array_step(seg) else {
                    return Ok(None);
                };
                if enforce_singleton_array_steps && arr.len() > 1 {
                    // Check if any element in this multi-element array carries a non-null payload
                    // at the remaining suffix (detecting 2 parallel tool_calls in one chunk).
                    let any_active = arr.iter().any(|elem| {
                        matches!(
                            resolve_pointer_value(elem, suffix),
                            Some(v) if !matches!(v, JsonValue::Null)
                        )
                    });
                    if any_active {
                        return Err(ErrorCode::SseEnvelopeIdentityError);
                    }
                }
                match arr.get(idx) {
                    Some(next) => curr = next,
                    None => return Ok(None),
                }
            }
            _ => return Ok(None),
        }
    }

    match curr {
        JsonValue::Null => Ok(None),
        JsonValue::String(s) => Ok(Some(s.as_str())),
        _ => Err(ErrorCode::SsePointerTypeMismatch),
    }
}
