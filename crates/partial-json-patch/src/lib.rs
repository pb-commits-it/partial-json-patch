#![forbid(unsafe_code)]

//! Zero-dependency streaming partial-JSON parser, RFC 6902 diff emitter,
//! syntactic prefix closer, and strict-UTF-8 SSE deframer.
//!
//! ```rust
//! use partial_json_patch::{ParserConfig, PartialJsonPatcher, ReplayEngine, ReplayLimits};
//!
//! let mut patcher = PartialJsonPatcher::new(ParserConfig::default());
//! let mut replay = ReplayEngine::new(ReplayLimits::default());
//! let first = patcher.push(b"{\"msg\":\"hi \xF0\x9F").unwrap();
//! assert!(first.patches.seq.is_some());
//! replay.apply_ops(&first.patches.ops).unwrap();
//! let second = patcher.push(b"\x98\x80\"}").unwrap();
//! replay.apply_ops(&second.patches.ops).unwrap();
//! let (done, doc) = patcher.finish().unwrap();
//! replay.apply_ops(&done.ops).unwrap();
//! assert!(done.is_complete());
//! assert_eq!(replay.document().to_canonical_json(), "{\"msg\":\"hi 😀\"}");
//! assert_eq!(doc.unwrap().to_canonical_json(), "{\"msg\":\"hi 😀\"}");
//! ```

pub mod closure;
pub mod error;
pub mod lexer;
pub mod patch;
pub mod replay;
pub mod rfc_patch;
pub mod schema;
pub mod sse;
pub mod stack;
pub mod utf8;
pub mod value;

use std::collections::{BTreeMap, HashSet};
use std::io::Read;

pub use closure::{ProvisionalRoot, ProvisionalSnapshot};
pub use error::{ErrorCode, ErrorLayer, LineTracker, ParseError, PartialOutput, SourceCoords};
pub use lexer::{NumberMode, SurrogatePolicy};
pub use patch::{
    apply_patch_ops, apply_patch_ops_with_limits, apply_patch_ops_with_shift_limit,
    decode_rfc6901_pointer, ArrayShiftLimit, BatchPhase, ParentSlot, PatchBatch, PatchOp,
    ReplayConfigError, ReplayEngine, ReplayError, ReplayLimits, SplitBatchError, StreamEvent,
    ValueKind, ADD_WIRE_OVERHEAD_BYTES, REPLACE_WIRE_OVERHEAD_BYTES,
};
pub use replay::{for_each_bounded_line, BatchLogReplayer, ReplayOptions};
pub use rfc_patch::{
    apply_full_patch, apply_full_patch_with_shift_limit, apply_merge_patch, cmp_canonical_decimal,
    diff_rfc6902, diff_rfc6902_with_inverse, diff_rfc6902_with_inverse_and_stats,
    diff_rfc6902_with_stats, generate_merge_patch, is_mathematical_integer, json_rfc6902_equals,
    parse_full_patch_json, serialize_full_patch_ops, write_full_patch_ops_json, BidirectionalPatch,
    CanonicalDecimal, DiffOptions, DiffStats, FullPatchEngine, FullPatchError, FullPatchLimits,
    FullPatchOp, FullPatchStats, MergePatchLimits, MergePatchNullPolicy, SignedBigInt,
    DEFAULT_DIFF_MAX_OUTPUT_BYTES,
};
pub use schema::{
    complete_provisional_with_schema, CompletionReport, InFlightState, LiveFrameState, NodeId,
    RetainedValueOverflowPolicy, SchemaError, SchemaEvent, SchemaEventMode, SchemaFinishOutput,
    SchemaLimits, SchemaNode, SchemaPushOutput, SchemaSpec, SchemaStreamTracker,
    SchemaToolCallError, SchemaToolCallPatcher, SchemaTrackerConfig, SchemaValidationMode,
    SchemaViolation, SchemaViolationCode, ANY_NODE_ID, DEFAULT_MAX_COMPLETED_POINTERS,
    DEFAULT_MAX_COMPLETED_POINTER_BYTES, DEFAULT_MAX_EMITTED_SCHEMA_EVENT_BYTES,
};
pub use sse::{
    CompletedSseDocument, DiscriminatorRule, ScalarDiscriminator, SseEnvelopeConfig, SseEofPolicy,
    SseJsonPatcher, SsePayloadMode, SsePushOutput,
};
pub use utf8::{PendingUtf16High, Utf16Step, Utf16StreamDecoder};
pub use value::{JsonNumber, JsonValue, VerifiedDocument};

use closure::{build_provisional_root_with_keys, DomContainer};
use lexer::{is_json_ws, KeywordKind, NumberByteOutcome, NumberLexer, StringLexer, StringStep};
use stack::{ArrState, ContainerFrame, FrameKind, ObjState, PointerTracker};
use utf8::{Utf8Decoder, Utf8Step};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputMode {
    #[default]
    PatchesOnly,
    EventsOnly,
    PatchesAndEvents,
}

impl OutputMode {
    #[inline]
    pub const fn emits_patches(self) -> bool {
        matches!(self, Self::PatchesOnly | Self::PatchesAndEvents)
    }

    #[inline]
    pub const fn emits_events(self) -> bool {
        matches!(self, Self::EventsOnly | Self::PatchesAndEvents)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringEmitMode {
    GeometricCoalesced { min_delta_bytes: usize },
    EveryChunk,
    Atomic,
}

impl Default for StringEmitMode {
    fn default() -> Self {
        Self::GeometricCoalesced {
            min_delta_bytes: 64,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DuplicateKeyPolicy {
    #[default]
    LastWins,
    RejectDuplicate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParserLimits {
    pub max_depth: usize,
    pub max_string_bytes: usize,
    pub max_number_bytes: usize,
    pub max_object_keys: usize,
    pub max_pointer_bytes: usize,
    pub max_total_input_bytes: u64,
    pub max_sse_line_bytes: usize,
    pub max_sse_event_bytes: usize,
    pub max_emitted_bytes: u64,
}

impl Default for ParserLimits {
    fn default() -> Self {
        Self {
            max_depth: 256,
            max_string_bytes: 4_194_304, // 4 MiB decoded UTF-8 bytes per string/key
            max_number_bytes: 4_096,     // 4 KiB raw ASCII bytes per number
            max_object_keys: 65_536,     // 64K member occurrences per object
            max_pointer_bytes: 65_536,   // 64 KiB escaped RFC 6901 UTF-8 bytes
            max_total_input_bytes: 67_108_864, // 64 MiB raw input bytes
            max_sse_line_bytes: 262_144, // 256 KiB per SSE line
            max_sse_event_bytes: 16_777_216, // 16 MiB per SSE event
            max_emitted_bytes: 268_435_456, // 256 MiB cumulative compact wire output
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParserConfig {
    pub output_mode: OutputMode,
    pub string_emit_mode: StringEmitMode,
    pub surrogate_policy: SurrogatePolicy,
    pub duplicate_keys: DuplicateKeyPolicy,
    pub number_mode: NumberMode,
    pub retain_document_tree: bool,
    pub allow_utf8_bom: bool,
    pub limits: ParserLimits,
}

impl Default for ParserConfig {
    fn default() -> Self {
        Self {
            output_mode: OutputMode::default(),
            string_emit_mode: StringEmitMode::default(),
            surrogate_policy: SurrogatePolicy::default(),
            duplicate_keys: DuplicateKeyPolicy::default(),
            number_mode: NumberMode::default(),
            retain_document_tree: true,
            allow_utf8_bom: false,
            limits: ParserLimits::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PushOutput {
    pub patches: PatchBatch,
    pub events: Vec<StreamEvent>,
}

#[derive(Debug, Clone)]
struct ScalarTarget {
    parent_id: Option<u64>,
    slot: ParentSlot,
    is_replace_initial: bool,
}

#[derive(Debug, Clone)]
enum CursorState {
    ExpectRoot,
    ContainerStep,
    InObjectKey,
    InValueString {
        id: u64,
        is_replace_initial: bool,
        l_emit: Option<usize>,
        prev_event_len: usize,
        prev_event_escaped_len: usize,
    },
    InNumber {
        parent_id: Option<u64>,
        slot: ParentSlot,
        is_replace_initial: bool,
    },
    InKeyword {
        kind: KeywordKind,
        pos: usize,
        parent_id: Option<u64>,
        slot: ParentSlot,
        is_replace_initial: bool,
    },
    AfterRoot,
    Finished,
}

#[derive(Debug, Clone)]
struct FusedError {
    code: ErrorCode,
    layer: ErrorLayer,
    coords: SourceCoords,
}

/// Streaming RFC 8259 partial-JSON parser and RFC 6902 diff / `StreamEvent` emitter.
pub struct PartialJsonPatcher {
    cfg: ParserConfig,
    layer: ErrorLayer,
    doc_index: Option<u64>,

    // Grammar state (Sigma_gram):
    line_tracker: LineTracker,
    structural_utf8: Utf8Decoder,
    utf16_decoder: Utf16StreamDecoder,
    cursor: CursorState,
    stack: Vec<ContainerFrame>,
    pointer: PointerTracker,
    key_lexer: StringLexer,
    val_str_lexer: StringLexer,
    num_lexer: NumberLexer,
    dom_stack: Vec<DomContainer>,
    completed_root: Option<JsonValue>,
    fused_error: Option<FusedError>,

    // Emission state (Sigma_emit):
    next_batch_seq: u64,
    next_occurrence_id: u64,
    cumulative_emitted_bytes: u64,
}

impl PartialJsonPatcher {
    pub fn new(cfg: ParserConfig) -> Self {
        Self::with_context(cfg, ErrorLayer::RawJson, None)
    }

    pub(crate) fn with_context(
        cfg: ParserConfig,
        layer: ErrorLayer,
        doc_index: Option<u64>,
    ) -> Self {
        let materialize_ptr = cfg.output_mode.emits_patches();
        Self {
            cfg,
            layer,
            doc_index,
            line_tracker: LineTracker::new(),
            structural_utf8: Utf8Decoder::new(),
            utf16_decoder: Utf16StreamDecoder::new(),
            cursor: CursorState::ExpectRoot,
            stack: Vec::new(),
            pointer: PointerTracker::new(materialize_ptr),
            key_lexer: StringLexer::new(),
            val_str_lexer: StringLexer::new(),
            num_lexer: NumberLexer::new(),
            dom_stack: Vec::new(),
            completed_root: None,
            fused_error: None,
            next_batch_seq: 0,
            next_occurrence_id: 0,
            cumulative_emitted_bytes: 0,
        }
    }

    pub fn config(&self) -> &ParserConfig {
        &self.cfg
    }

    pub(crate) fn set_layer(&mut self, layer: ErrorLayer) {
        self.layer = layer;
    }

    pub fn bytes_consumed(&self) -> u64 {
        self.line_tracker.bytes_consumed()
    }

    pub fn cumulative_emitted_bytes(&self) -> u64 {
        self.cumulative_emitted_bytes
    }

    pub fn fused_error_code(&self) -> Option<ErrorCode> {
        self.fused_error.as_ref().map(|f| f.code)
    }

    pub fn reset(&mut self) {
        let materialize_ptr = self.cfg.output_mode.emits_patches();
        self.line_tracker.reset();
        self.structural_utf8.reset();
        self.utf16_decoder.reset();
        self.cursor = CursorState::ExpectRoot;
        self.stack.clear();
        self.pointer.reset(materialize_ptr);
        self.dom_stack.clear();
        self.completed_root = None;
        self.fused_error = None;
        self.next_batch_seq = 0;
        self.next_occurrence_id = 0;
        self.cumulative_emitted_bytes = 0;
    }

    pub(crate) fn reset_for_doc_index(&mut self, doc_index: Option<u64>, layer: ErrorLayer) {
        self.reset();
        self.doc_index = doc_index;
        self.layer = layer;
    }

    fn check_not_fused(&self) -> Result<(), ParseError> {
        if let Some(prev) = &self.fused_error {
            return Err(ParseError::new(
                ErrorCode::AlreadyFailed,
                prev.layer,
                prev.coords,
            ));
        }
        if matches!(self.cursor, CursorState::Finished) {
            return Err(ParseError::new(
                ErrorCode::AlreadyFailed,
                self.layer,
                self.line_tracker.current(),
            ));
        }
        Ok(())
    }

    fn fuse_error(
        &mut self,
        code: ErrorCode,
        coords: SourceCoords,
        partial_ops: Vec<PatchOp>,
        partial_events: Vec<StreamEvent>,
    ) -> ParseError {
        self.fused_error = Some(FusedError {
            code,
            layer: self.layer,
            coords,
        });
        ParseError::new(code, self.layer, coords).with_partial_output(PartialOutput {
            partial_ops,
            partial_events,
        })
    }

    fn reserve_emitted_bytes(
        &mut self,
        additional: usize,
        coords: SourceCoords,
    ) -> Result<(), (ErrorCode, SourceCoords)> {
        let next = self
            .cumulative_emitted_bytes
            .saturating_add(additional as u64);
        if next > self.cfg.limits.max_emitted_bytes {
            return Err((ErrorCode::MaxEmittedBytesExceeded, coords));
        }
        self.cumulative_emitted_bytes = next;
        Ok(())
    }

    fn mark_parent_key_seen_if_needed(&mut self) {
        if !self.cfg.output_mode.emits_patches() {
            return;
        }
        if let Some(frame) = self.stack.last_mut() {
            if let FrameKind::Object {
                seen_keys,
                active_key: Some(key),
                ..
            } = &mut frame.kind
            {
                if !seen_keys.contains(key) {
                    seen_keys.insert(key.clone());
                }
            }
        }
    }

    fn attach_dom_value(&mut self, val: JsonValue) {
        if !self.cfg.retain_document_tree {
            return;
        }
        if let Some(top_dom) = self.dom_stack.last_mut() {
            match top_dom {
                DomContainer::Object(map) => {
                    let key = match &self.stack.last().expect("matching stack frame").kind {
                        FrameKind::Object {
                            active_key: Some(k),
                            ..
                        } => k.to_string(),
                        _ => unreachable!("Object DomContainer matches Object FrameKind"),
                    };
                    map.insert(key, val);
                }
                DomContainer::Array(items) => {
                    items.push(val);
                }
            }
        } else {
            self.completed_root = Some(val);
        }
    }

    fn advance_after_completed_value(&mut self) {
        if let Some(frame) = self.stack.last_mut() {
            match &mut frame.kind {
                FrameKind::Object {
                    state, active_key, ..
                } => {
                    *state = ObjState::AfterValue;
                    *active_key = None;
                }
                FrameKind::Array { state, next_index } => {
                    *state = ArrState::AfterValue;
                    *next_index += 1;
                }
            }
            self.cursor = CursorState::ContainerStep;
        } else {
            self.cursor = CursorState::AfterRoot;
        }
    }

    fn emit_atomic_scalar(
        &mut self,
        target: ScalarTarget,
        val: JsonValue,
        coords: SourceCoords,
        ops_out: &mut Vec<PatchOp>,
        events_out: &mut Vec<StreamEvent>,
    ) -> Result<(), (ErrorCode, SourceCoords)> {
        let ScalarTarget {
            parent_id,
            slot,
            is_replace_initial,
        } = target;
        let id = self.next_occurrence_id;
        let val_wire_len =
            if self.cfg.output_mode.emits_events() || self.cfg.output_mode.emits_patches() {
                val.canonical_utf8_len()
            } else {
                0
            };

        let event_wire = if self.cfg.output_mode.emits_events() {
            StreamEvent::scalar_complete_wire_len(id, parent_id, slot.wire_len(), val_wire_len)
        } else {
            0
        };
        let patch_wire = if self.cfg.output_mode.emits_patches() {
            PatchOp::wire_len_parts(
                is_replace_initial,
                self.pointer.json_escaped_len(),
                val_wire_len,
            )
        } else {
            0
        };

        // Preflight check across active channels (`Events` then `Patches` against shared counter).
        self.reserve_emitted_bytes(event_wire + patch_wire, coords)?;
        self.next_occurrence_id += 1;

        if self.cfg.output_mode.emits_events() {
            events_out.push(StreamEvent::ScalarComplete {
                id,
                parent_id,
                slot,
                value: val.clone(),
            });
        }

        if self.cfg.output_mode.emits_patches() {
            let path = self.pointer.current_path().to_owned();
            let op_val = if self.cfg.retain_document_tree {
                val.clone()
            } else {
                val
            };
            if is_replace_initial {
                ops_out.push(PatchOp::Replace {
                    path,
                    value: op_val,
                });
            } else {
                self.mark_parent_key_seen_if_needed();
                ops_out.push(PatchOp::Add {
                    path,
                    value: op_val,
                });
            }
            if self.cfg.retain_document_tree {
                // Retrieve cloned value from last pushed PatchOp for DOM without extra clone if desired:
                let dom_val = ops_out.last().expect("just pushed").value().clone();
                self.attach_dom_value(dom_val);
            }
        } else if self.cfg.retain_document_tree {
            self.attach_dom_value(val);
        }

        self.advance_after_completed_value();
        Ok(())
    }

    fn start_value(
        &mut self,
        ch: char,
        coords: SourceCoords,
        ops_out: &mut Vec<PatchOp>,
        events_out: &mut Vec<StreamEvent>,
    ) -> Result<(), (ErrorCode, SourceCoords)> {
        // Step 3: Grammar validity of value starter FIRST.
        let is_valid_starter = matches!(ch, '{' | '[' | '"' | '-' | '0'..='9' | 't' | 'f' | 'n');
        if !is_valid_starter {
            return Err((ErrorCode::UnexpectedByte, coords));
        }

        // Step 4: Container depth cap & array pointer cap.
        if matches!(ch, '{' | '[') && self.stack.len() + 1 > self.cfg.limits.max_depth {
            return Err((ErrorCode::MaxDepthExceeded, coords));
        }

        let (parent_id, slot, is_replace_initial) = if let Some(frame) = self.stack.last() {
            let pid = Some(frame.id);
            match &frame.kind {
                FrameKind::Object {
                    seen_keys,
                    active_key: Some(key),
                    ..
                } => {
                    let is_rep = seen_keys.contains(key);
                    (pid, ParentSlot::ObjectKey(key.clone()), is_rep)
                }
                FrameKind::Array { next_index, .. } => {
                    let idx = *next_index;
                    let base_rfc = frame.base_rfc6901_len;
                    let base_jesc = frame.base_json_escaped_len;
                    let base_buf = frame.base_buf_len;
                    let cand_len = self.pointer.candidate_index_len(base_rfc, idx);
                    if cand_len > self.cfg.limits.max_pointer_bytes {
                        return Err((ErrorCode::MaxPointerBytesExceeded, coords));
                    }
                    self.pointer
                        .set_index_segment(base_rfc, base_jesc, base_buf, idx);
                    (pid, ParentSlot::ArrayIndex(idx), false)
                }
                _ => unreachable!("start_value called without active Object key or Array"),
            }
        } else {
            (None, ParentSlot::Root, false)
        };

        match ch {
            '{' | '[' => {
                let is_obj = ch == '{';
                let id = self.next_occurrence_id;
                let vkind = if is_obj {
                    ValueKind::Object
                } else {
                    ValueKind::Array
                };
                let event_wire = if self.cfg.output_mode.emits_events() {
                    StreamEvent::value_start_wire_len(id, parent_id, slot.wire_len(), vkind)
                } else {
                    0
                };
                let patch_wire = if self.cfg.output_mode.emits_patches() {
                    // Empty `{}` or `[]` canonical value length is 2 bytes.
                    PatchOp::wire_len_parts(is_replace_initial, self.pointer.json_escaped_len(), 2)
                } else {
                    0
                };

                self.reserve_emitted_bytes(event_wire + patch_wire, coords)?;
                self.next_occurrence_id += 1;

                if self.cfg.output_mode.emits_events() {
                    events_out.push(StreamEvent::ValueStart {
                        id,
                        parent_id,
                        slot,
                        kind: vkind,
                    });
                }

                if self.cfg.output_mode.emits_patches() {
                    let path = self.pointer.current_path().to_owned();
                    let empty_val = if is_obj {
                        JsonValue::empty_object()
                    } else {
                        JsonValue::empty_array()
                    };
                    if is_replace_initial {
                        ops_out.push(PatchOp::Replace {
                            path,
                            value: empty_val,
                        });
                    } else {
                        self.mark_parent_key_seen_if_needed();
                        ops_out.push(PatchOp::Add {
                            path,
                            value: empty_val,
                        });
                    }
                }

                let frame_kind = if is_obj {
                    FrameKind::Object {
                        state: ObjState::ExpectKeyOrEnd,
                        member_count: 0,
                        parsed_keys: HashSet::new(),
                        seen_keys: HashSet::new(),
                        active_key: None,
                        active_key_open_coords: SourceCoords::initial(),
                    }
                } else {
                    FrameKind::Array {
                        state: ArrState::ExpectValueOrEnd,
                        next_index: 0,
                    }
                };

                self.stack.push(ContainerFrame {
                    id,
                    base_rfc6901_len: self.pointer.rfc6901_len(),
                    base_json_escaped_len: self.pointer.json_escaped_len(),
                    base_buf_len: self.pointer.buf_len(),
                    kind: frame_kind,
                });

                if self.cfg.retain_document_tree {
                    self.dom_stack.push(if is_obj {
                        DomContainer::Object(BTreeMap::new())
                    } else {
                        DomContainer::Array(Vec::new())
                    });
                }

                self.cursor = CursorState::ContainerStep;
                Ok(())
            }
            '"' => {
                let id = self.next_occurrence_id;
                let event_wire = if self.cfg.output_mode.emits_events() {
                    StreamEvent::value_start_wire_len(
                        id,
                        parent_id,
                        slot.wire_len(),
                        ValueKind::String,
                    )
                } else {
                    0
                };
                self.reserve_emitted_bytes(event_wire, coords)?;
                self.next_occurrence_id += 1;

                if self.cfg.output_mode.emits_events() {
                    events_out.push(StreamEvent::ValueStart {
                        id,
                        parent_id,
                        slot,
                        kind: ValueKind::String,
                    });
                }

                self.val_str_lexer.begin(coords);
                self.cursor = CursorState::InValueString {
                    id,
                    is_replace_initial,
                    l_emit: None,
                    prev_event_len: 0,
                    prev_event_escaped_len: 0,
                };
                Ok(())
            }
            '-' | '0'..='9' => {
                self.num_lexer
                    .begin(ch as u8, coords, self.cfg.limits.max_number_bytes)?;
                self.cursor = CursorState::InNumber {
                    parent_id,
                    slot,
                    is_replace_initial,
                };
                Ok(())
            }
            't' => {
                self.cursor = CursorState::InKeyword {
                    kind: KeywordKind::True,
                    pos: 1,
                    parent_id,
                    slot,
                    is_replace_initial,
                };
                Ok(())
            }
            'f' => {
                self.cursor = CursorState::InKeyword {
                    kind: KeywordKind::False,
                    pos: 1,
                    parent_id,
                    slot,
                    is_replace_initial,
                };
                Ok(())
            }
            'n' => {
                self.cursor = CursorState::InKeyword {
                    kind: KeywordKind::Null,
                    pos: 1,
                    parent_id,
                    slot,
                    is_replace_initial,
                };
                Ok(())
            }
            _ => unreachable!(),
        }
    }

    fn close_top_container(
        &mut self,
        coords: SourceCoords,
        events_out: &mut Vec<StreamEvent>,
    ) -> Result<(), (ErrorCode, SourceCoords)> {
        let top_id = self.stack.last().expect("container on stack").id;
        let event_wire = if self.cfg.output_mode.emits_events() {
            StreamEvent::value_end_wire_len(top_id)
        } else {
            0
        };
        self.reserve_emitted_bytes(event_wire, coords)?;

        if self.cfg.output_mode.emits_events() {
            events_out.push(StreamEvent::ValueEnd { id: top_id });
        }

        let popped = self.stack.pop().expect("container on stack");
        self.pointer.truncate_to(
            popped.base_rfc6901_len,
            popped.base_json_escaped_len,
            popped.base_buf_len,
        );

        if self.cfg.retain_document_tree {
            let dom = self.dom_stack.pop().expect("matching DomContainer");
            let val = match dom {
                DomContainer::Object(m) => JsonValue::Object(m),
                DomContainer::Array(a) => JsonValue::Array(a),
            };
            self.attach_dom_value(val);
        }

        // Restore pointer to parent's base and advance parent container:
        if let Some(parent) = self.stack.last() {
            self.pointer.truncate_to(
                parent.base_rfc6901_len,
                parent.base_json_escaped_len,
                parent.base_buf_len,
            );
        } else {
            self.pointer.truncate_to(0, 0, 0);
        }
        self.advance_after_completed_value();
        Ok(())
    }

    fn process_structural_byte(
        &mut self,
        byte: u8,
        byte_coords: SourceCoords,
        ops_out: &mut Vec<PatchOp>,
        events_out: &mut Vec<StreamEvent>,
    ) -> Result<(), (ErrorCode, SourceCoords)> {
        let (ch, start_coords) = match self.structural_utf8.push_byte(byte, byte_coords) {
            Utf8Step::Incomplete => return Ok(()),
            Utf8Step::Invalid { start_coords } => {
                return Err((ErrorCode::InvalidUtf8, start_coords));
            }
            Utf8Step::Scalar { ch, start_coords } => (ch, start_coords),
        };

        if ch == '\u{FEFF}'
            && start_coords.byte_offset == 0
            && self.cfg.allow_utf8_bom
            && matches!(self.cursor, CursorState::ExpectRoot)
        {
            return Ok(());
        }

        if ch.is_ascii() && is_json_ws(ch as u8) {
            return Ok(());
        }

        match self.cursor {
            CursorState::ExpectRoot => self.start_value(ch, start_coords, ops_out, events_out),
            CursorState::AfterRoot => Err((ErrorCode::TrailingBytes, start_coords)),
            CursorState::ContainerStep => {
                let top = self.stack.last_mut().expect("ContainerStep requires stack");
                let base_rfc = top.base_rfc6901_len;
                let base_jesc = top.base_json_escaped_len;
                let base_buf = top.base_buf_len;

                match &mut top.kind {
                    FrameKind::Object {
                        state,
                        member_count,
                        active_key_open_coords,
                        ..
                    } => match *state {
                        ObjState::ExpectKeyOrEnd => {
                            if ch == '}' {
                                self.close_top_container(start_coords, events_out)
                            } else if ch == '"' {
                                if *member_count + 1 > self.cfg.limits.max_object_keys {
                                    return Err((ErrorCode::MaxObjectKeysExceeded, start_coords));
                                }
                                *member_count += 1;
                                *active_key_open_coords = start_coords;
                                self.key_lexer.begin(start_coords);
                                self.cursor = CursorState::InObjectKey;
                                Ok(())
                            } else {
                                Err((ErrorCode::UnexpectedByte, start_coords))
                            }
                        }
                        ObjState::ExpectKeyAfterComma => {
                            if ch == '}' {
                                Err((ErrorCode::TrailingComma, start_coords))
                            } else if ch == '"' {
                                if *member_count + 1 > self.cfg.limits.max_object_keys {
                                    return Err((ErrorCode::MaxObjectKeysExceeded, start_coords));
                                }
                                *member_count += 1;
                                *active_key_open_coords = start_coords;
                                self.key_lexer.begin(start_coords);
                                self.cursor = CursorState::InObjectKey;
                                Ok(())
                            } else {
                                Err((ErrorCode::UnexpectedByte, start_coords))
                            }
                        }
                        ObjState::ExpectColon => {
                            if ch == ':' {
                                *state = ObjState::ExpectValue;
                                Ok(())
                            } else {
                                Err((ErrorCode::UnexpectedByte, start_coords))
                            }
                        }
                        ObjState::ExpectValue => {
                            self.start_value(ch, start_coords, ops_out, events_out)
                        }
                        ObjState::AfterValue => {
                            if ch == ',' {
                                *state = ObjState::ExpectKeyAfterComma;
                                self.pointer.truncate_to(base_rfc, base_jesc, base_buf);
                                Ok(())
                            } else if ch == '}' {
                                self.close_top_container(start_coords, events_out)
                            } else {
                                Err((ErrorCode::UnexpectedByte, start_coords))
                            }
                        }
                    },
                    FrameKind::Array { state, .. } => match *state {
                        ArrState::ExpectValueOrEnd => {
                            if ch == ']' {
                                self.close_top_container(start_coords, events_out)
                            } else {
                                self.start_value(ch, start_coords, ops_out, events_out)
                            }
                        }
                        ArrState::ExpectValueAfterComma => {
                            if ch == ']' {
                                Err((ErrorCode::TrailingComma, start_coords))
                            } else {
                                self.start_value(ch, start_coords, ops_out, events_out)
                            }
                        }
                        ArrState::AfterValue => {
                            if ch == ',' {
                                *state = ArrState::ExpectValueAfterComma;
                                self.pointer.truncate_to(base_rfc, base_jesc, base_buf);
                                Ok(())
                            } else if ch == ']' {
                                self.close_top_container(start_coords, events_out)
                            } else {
                                Err((ErrorCode::UnexpectedByte, start_coords))
                            }
                        }
                    },
                }
            }
            _ => unreachable!("process_structural_byte called in non-structural state"),
        }
    }

    fn process_byte(
        &mut self,
        byte: u8,
        byte_coords: SourceCoords,
        ops_out: &mut Vec<PatchOp>,
        events_out: &mut Vec<StreamEvent>,
    ) -> Result<(), (ErrorCode, SourceCoords)> {
        match &self.cursor {
            CursorState::ExpectRoot | CursorState::ContainerStep | CursorState::AfterRoot => {
                self.process_structural_byte(byte, byte_coords, ops_out, events_out)
            }
            CursorState::InObjectKey => {
                match self.key_lexer.push_byte(
                    byte,
                    byte_coords,
                    self.cfg.surrogate_policy,
                    self.cfg.limits.max_string_bytes,
                ) {
                    StringStep::Incomplete => Ok(()),
                    StringStep::Error { code, coords } => Err((code, coords)),
                    StringStep::Closed => {
                        let key_box: Box<str> = self.key_lexer.decoded_str().into();
                        let top = self.stack.last_mut().expect("Object on stack");
                        let base_rfc = top.base_rfc6901_len;
                        let base_jesc = top.base_json_escaped_len;
                        let base_buf = top.base_buf_len;

                        let FrameKind::Object {
                            state,
                            parsed_keys,
                            active_key,
                            active_key_open_coords,
                            ..
                        } = &mut top.kind
                        else {
                            unreachable!("InObjectKey requires Object frame");
                        };

                        let open_coords = *active_key_open_coords;
                        let is_new = parsed_keys.insert(key_box.clone());
                        if !is_new && self.cfg.duplicate_keys == DuplicateKeyPolicy::RejectDuplicate
                        {
                            return Err((ErrorCode::DuplicateObjectKey, open_coords));
                        }

                        // Step 4: MaxPointerBytesExceeded checked at key's closing `"` in every OutputMode
                        let cand_len = self.pointer.candidate_key_len(base_rfc, &key_box);
                        if cand_len > self.cfg.limits.max_pointer_bytes {
                            return Err((ErrorCode::MaxPointerBytesExceeded, byte_coords));
                        }

                        *active_key = Some(key_box.clone());
                        *state = ObjState::ExpectColon;
                        self.pointer
                            .set_key_segment(base_rfc, base_jesc, base_buf, &key_box);
                        self.cursor = CursorState::ContainerStep;
                        Ok(())
                    }
                }
            }
            CursorState::InValueString {
                id,
                is_replace_initial,
                l_emit,
                prev_event_len,
                prev_event_escaped_len,
            } => {
                let id = *id;
                let is_replace_initial = *is_replace_initial;
                let l_emit = *l_emit;
                let prev_event_len = *prev_event_len;
                let prev_event_escaped_len = *prev_event_escaped_len;

                match self.val_str_lexer.push_byte(
                    byte,
                    byte_coords,
                    self.cfg.surrogate_policy,
                    self.cfg.limits.max_string_bytes,
                ) {
                    StringStep::Incomplete => Ok(()),
                    StringStep::Error { code, coords } => Err((code, coords)),
                    StringStep::Closed => {
                        let l_dec = self.val_str_lexer.decoded_len();
                        let total_esc_len = self.val_str_lexer.decoded_escaped_len();

                        let need_append_event =
                            self.cfg.output_mode.emits_events() && l_dec > prev_event_len;
                        let append_wire = if need_append_event {
                            StreamEvent::string_append_wire_len(
                                id,
                                total_esc_len - prev_event_escaped_len,
                            )
                        } else {
                            0
                        };
                        let end_wire = if self.cfg.output_mode.emits_events() {
                            StreamEvent::value_end_wire_len(id)
                        } else {
                            0
                        };

                        // Close rule: emit if l_emit == None OR l_emit == Some(k) with l_dec > k.
                        let patch_decision: Option<bool> = if self.cfg.output_mode.emits_patches() {
                            match l_emit {
                                None => Some(is_replace_initial),
                                Some(k) if l_dec > k => Some(true),
                                Some(_) => None,
                            }
                        } else {
                            None
                        };

                        let patch_wire = match patch_decision {
                            Some(is_rep) => PatchOp::wire_len_parts(
                                is_rep,
                                self.pointer.json_escaped_len(),
                                2 + total_esc_len,
                            ),
                            None => 0,
                        };

                        self.reserve_emitted_bytes(
                            append_wire + end_wire + patch_wire,
                            byte_coords,
                        )?;

                        if self.cfg.output_mode.emits_events() {
                            if need_append_event {
                                let delta = self.val_str_lexer.decoded_str()[prev_event_len..l_dec]
                                    .to_owned();
                                events_out.push(StreamEvent::StringAppend { id, delta });
                            }
                            events_out.push(StreamEvent::ValueEnd { id });
                        }

                        if let Some(is_rep) = patch_decision {
                            let path = self.pointer.current_path().to_owned();
                            let s_val =
                                JsonValue::String(self.val_str_lexer.decoded_str().to_owned());
                            if is_rep {
                                ops_out.push(PatchOp::Replace { path, value: s_val });
                            } else {
                                self.mark_parent_key_seen_if_needed();
                                ops_out.push(PatchOp::Add { path, value: s_val });
                            }
                        }

                        if self.cfg.retain_document_tree {
                            let s_dom =
                                JsonValue::String(self.val_str_lexer.decoded_str().to_owned());
                            self.attach_dom_value(s_dom);
                        }

                        if let Some(parent) = self.stack.last() {
                            self.pointer.truncate_to(
                                parent.base_rfc6901_len,
                                parent.base_json_escaped_len,
                                parent.base_buf_len,
                            );
                        } else {
                            self.pointer.truncate_to(0, 0, 0);
                        }
                        self.advance_after_completed_value();
                        Ok(())
                    }
                }
            }
            CursorState::InNumber {
                parent_id,
                slot,
                is_replace_initial,
            } => {
                let (ch, start_coords) = match self.structural_utf8.push_byte(byte, byte_coords) {
                    Utf8Step::Incomplete => return Ok(()),
                    Utf8Step::Invalid { start_coords } => {
                        return Err((ErrorCode::InvalidUtf8, start_coords));
                    }
                    Utf8Step::Scalar { ch, start_coords } => (ch, start_coords),
                };
                if !ch.is_ascii() {
                    return Err((ErrorCode::InvalidNumber, start_coords));
                }
                let ascii_byte = ch as u8;
                match self.num_lexer.push_byte(
                    ascii_byte,
                    start_coords,
                    self.cfg.limits.max_number_bytes,
                ) {
                    NumberByteOutcome::Consumed => Ok(()),
                    NumberByteOutcome::Error { code, coords } => Err((code, coords)),
                    NumberByteOutcome::TerminatedByDelimiter => {
                        let parent_id = *parent_id;
                        let slot = slot.clone();
                        let is_replace_initial = *is_replace_initial;
                        let num = self.num_lexer.finalize(self.cfg.number_mode)?;
                        self.emit_atomic_scalar(
                            ScalarTarget {
                                parent_id,
                                slot,
                                is_replace_initial,
                            },
                            JsonValue::Number(num),
                            start_coords,
                            ops_out,
                            events_out,
                        )?;
                        if let Some(parent) = self.stack.last() {
                            self.pointer.truncate_to(
                                parent.base_rfc6901_len,
                                parent.base_json_escaped_len,
                                parent.base_buf_len,
                            );
                        } else {
                            self.pointer.truncate_to(0, 0, 0);
                        }
                        // Now process the delimiter byte in the post-value structural state.
                        self.process_structural_byte(ascii_byte, start_coords, ops_out, events_out)
                    }
                }
            }
            CursorState::InKeyword {
                kind,
                pos,
                parent_id,
                slot,
                is_replace_initial,
            } => {
                let (ch, start_coords) = match self.structural_utf8.push_byte(byte, byte_coords) {
                    Utf8Step::Incomplete => return Ok(()),
                    Utf8Step::Invalid { start_coords } => {
                        return Err((ErrorCode::InvalidUtf8, start_coords));
                    }
                    Utf8Step::Scalar { ch, start_coords } => (ch, start_coords),
                };
                let kind = *kind;
                let pos = *pos;
                let target = kind.target_bytes();
                if !ch.is_ascii() || (ch as u8) != target[pos] {
                    return Err((ErrorCode::InvalidLiteral, start_coords));
                }
                if pos + 1 < target.len() {
                    if let CursorState::InKeyword { pos: p_mut, .. } = &mut self.cursor {
                        *p_mut += 1;
                    }
                    return Ok(());
                }

                let parent_id = *parent_id;
                let slot = slot.clone();
                let is_replace_initial = *is_replace_initial;
                let val = match kind {
                    KeywordKind::True => JsonValue::Bool(true),
                    KeywordKind::False => JsonValue::Bool(false),
                    KeywordKind::Null => JsonValue::Null,
                };
                self.emit_atomic_scalar(
                    ScalarTarget {
                        parent_id,
                        slot,
                        is_replace_initial,
                    },
                    val,
                    start_coords,
                    ops_out,
                    events_out,
                )?;
                if let Some(parent) = self.stack.last() {
                    self.pointer.truncate_to(
                        parent.base_rfc6901_len,
                        parent.base_json_escaped_len,
                        parent.base_buf_len,
                    );
                } else {
                    self.pointer.truncate_to(0, 0, 0);
                }
                Ok(())
            }
            CursorState::Finished => unreachable!(),
        }
    }

    fn flush_open_string_end_of_push(
        &mut self,
        force_idle_flush: bool,
        ops_out: &mut Vec<PatchOp>,
        events_out: &mut Vec<StreamEvent>,
    ) -> Result<(), (ErrorCode, SourceCoords)> {
        let CursorState::InValueString {
            id,
            is_replace_initial,
            l_emit,
            prev_event_len,
            prev_event_escaped_len,
        } = &self.cursor
        else {
            return Ok(());
        };

        let id = *id;
        let is_replace_initial = *is_replace_initial;
        let cur_l_emit = *l_emit;
        let cur_prev_ev_len = *prev_event_len;
        let cur_prev_ev_esc = *prev_event_escaped_len;

        let l_dec = self.val_str_lexer.decoded_len();
        let total_esc_len = self.val_str_lexer.decoded_escaped_len();
        let flush_coords = self.line_tracker.current();

        let need_event = self.cfg.output_mode.emits_events() && l_dec > cur_prev_ev_len;
        let event_wire = if need_event {
            StreamEvent::string_append_wire_len(id, total_esc_len - cur_prev_ev_esc)
        } else {
            0
        };

        // Determine if patch channel emits an open-string preview/update:
        let patch_decision: Option<bool> = if self.cfg.output_mode.emits_patches() {
            if force_idle_flush {
                match cur_l_emit {
                    None => Some(is_replace_initial),
                    Some(k) if l_dec > k => Some(true),
                    Some(_) => None,
                }
            } else {
                match self.cfg.string_emit_mode {
                    StringEmitMode::Atomic => None,
                    StringEmitMode::EveryChunk => match cur_l_emit {
                        None => Some(is_replace_initial),
                        Some(k) if l_dec > k => Some(true),
                        Some(_) => None,
                    },
                    StringEmitMode::GeometricCoalesced { min_delta_bytes } => {
                        let min_d = min_delta_bytes.max(1);
                        match cur_l_emit {
                            None => {
                                if l_dec > 0 {
                                    Some(is_replace_initial)
                                } else {
                                    None
                                }
                            }
                            Some(k) => {
                                let ceil_half = k.div_ceil(2);
                                let threshold = min_d.max(ceil_half);
                                if l_dec.saturating_sub(k) >= threshold {
                                    Some(true)
                                } else {
                                    None
                                }
                            }
                        }
                    }
                }
            }
        } else {
            None
        };

        let patch_wire = match patch_decision {
            Some(is_rep) => {
                PatchOp::wire_len_parts(is_rep, self.pointer.json_escaped_len(), 2 + total_esc_len)
            }
            None => 0,
        };

        if event_wire == 0 && patch_wire == 0 && !need_event && patch_decision.is_none() {
            return Ok(());
        }

        self.reserve_emitted_bytes(event_wire + patch_wire, flush_coords)?;

        if need_event {
            let delta = self.val_str_lexer.decoded_str()[cur_prev_ev_len..l_dec].to_owned();
            events_out.push(StreamEvent::StringAppend { id, delta });
        }

        if let Some(is_rep) = patch_decision {
            let path = self.pointer.current_path().to_owned();
            let s_val = JsonValue::String(self.val_str_lexer.decoded_str().to_owned());
            if is_rep {
                ops_out.push(PatchOp::Replace { path, value: s_val });
            } else {
                self.mark_parent_key_seen_if_needed();
                ops_out.push(PatchOp::Add { path, value: s_val });
            }
        }

        if let CursorState::InValueString {
            l_emit: l_emit_mut,
            prev_event_len: pev_mut,
            prev_event_escaped_len: pesc_mut,
            ..
        } = &mut self.cursor
        {
            if need_event {
                *pev_mut = l_dec;
                *pesc_mut = total_esc_len;
            }
            if patch_decision.is_some() {
                *l_emit_mut = Some(l_dec);
            }
        }

        Ok(())
    }

    fn build_provisional_batch(&mut self, ops: Vec<PatchOp>) -> PatchBatch {
        let seq = if !ops.is_empty() {
            let s = self.next_batch_seq;
            self.next_batch_seq += 1;
            Some(s)
        } else {
            None
        };
        PatchBatch {
            doc_index: self.doc_index,
            seq,
            phase: BatchPhase::Provisional,
            ops,
        }
    }

    /// Consumes a chunk of UTF-8 JSON bytes incrementally without re-scanning prior prefixes.
    pub fn push(&mut self, chunk: &[u8]) -> Result<PushOutput, ParseError> {
        // Step 1: AlreadyFailed guard
        self.check_not_fused()?;

        if chunk.is_empty() {
            return Ok(PushOutput {
                patches: PatchBatch::empty_provisional(self.doc_index),
                events: Vec::new(),
            });
        }

        if let Some(high) = self.utf16_decoder.take_pending_high() {
            return Err(self.fuse_error(
                ErrorCode::InvalidUtf8,
                high.coords,
                Vec::new(),
                Vec::new(),
            ));
        }

        let mut ops_out = Vec::new();
        let mut events_out = Vec::new();

        for &byte in chunk {
            self.feed_single_byte(byte, &mut ops_out, &mut events_out)?;
        }

        // End-of-push open-string schedule check (runs only if all bytes in `chunk` succeeded)
        if let Err((code, err_coords)) =
            self.flush_open_string_end_of_push(false, &mut ops_out, &mut events_out)
        {
            return Err(self.fuse_error(code, err_coords, ops_out, events_out));
        }

        Ok(PushOutput {
            patches: self.build_provisional_batch(ops_out),
            events: events_out,
        })
    }

    fn feed_single_byte(
        &mut self,
        byte: u8,
        ops_out: &mut Vec<PatchOp>,
        events_out: &mut Vec<StreamEvent>,
    ) -> Result<(), ParseError> {
        // Step 2: Raw input byte cap BEFORE advancing grammar
        if self.line_tracker.bytes_consumed() + 1 > self.cfg.limits.max_total_input_bytes {
            let coords = self.line_tracker.current();
            return Err(self.fuse_error(
                ErrorCode::MaxInputBytesExceeded,
                coords,
                std::mem::take(ops_out),
                std::mem::take(events_out),
            ));
        }

        let byte_coords = self.line_tracker.advance(byte);
        if let Err((code, err_coords)) = self.process_byte(byte, byte_coords, ops_out, events_out) {
            return Err(self.fuse_error(
                code,
                err_coords,
                std::mem::take(ops_out),
                std::mem::take(events_out),
            ));
        }
        Ok(())
    }

    fn pending_byte_utf8_coords(&self) -> Option<SourceCoords> {
        match &self.cursor {
            CursorState::InObjectKey => self.key_lexer.pending_utf8_coords(),
            CursorState::InValueString { .. } => self.val_str_lexer.pending_utf8_coords(),
            _ => self.structural_utf8.pending_start_coords(),
        }
    }

    /// Consumes a chunk of UTF-16 code units incrementally with strict surrogate-pair
    /// reassembly across chunk boundaries and zero `U+FFFD` invention.
    pub fn push_utf16(&mut self, units: &[u16]) -> Result<PushOutput, ParseError> {
        // Step 1: AlreadyFailed guard
        self.check_not_fused()?;

        if units.is_empty() {
            return Ok(PushOutput {
                patches: PatchBatch::empty_provisional(self.doc_index),
                events: Vec::new(),
            });
        }

        if let Some(start_coords) = self.pending_byte_utf8_coords() {
            return Err(self.fuse_error(
                ErrorCode::InvalidUtf8,
                start_coords,
                Vec::new(),
                Vec::new(),
            ));
        }

        let mut ops_out = Vec::new();
        let mut events_out = Vec::new();
        let mut utf8_buf = [0u8; 4];

        for &unit in units {
            // Step 2 > Step 3 precedence: check max_total_input_bytes BEFORE buffering
            // a high surrogate or rejecting a lone low surrogate.
            if self.utf16_decoder.pending_high().is_none()
                && (0xD800..=0xDFFF).contains(&unit)
                && self.line_tracker.bytes_consumed() + 1 > self.cfg.limits.max_total_input_bytes
            {
                let coords = self.line_tracker.current();
                return Err(self.fuse_error(
                    ErrorCode::MaxInputBytesExceeded,
                    coords,
                    ops_out,
                    events_out,
                ));
            }

            let cur_coords = self.line_tracker.current();
            match self.utf16_decoder.push_unit(unit, cur_coords) {
                Utf16Step::Incomplete => {}
                Utf16Step::Invalid { start_coords } => {
                    return Err(self.fuse_error(
                        ErrorCode::InvalidUtf8,
                        start_coords,
                        ops_out,
                        events_out,
                    ));
                }
                Utf16Step::Scalar(ch) => {
                    let encoded = ch.encode_utf8(&mut utf8_buf);
                    for &b in encoded.as_bytes() {
                        self.feed_single_byte(b, &mut ops_out, &mut events_out)?;
                    }
                }
            }
        }

        if let Err((code, err_coords)) =
            self.flush_open_string_end_of_push(false, &mut ops_out, &mut events_out)
        {
            return Err(self.fuse_error(code, err_coords, ops_out, events_out));
        }

        Ok(PushOutput {
            patches: self.build_provisional_batch(ops_out),
            events: events_out,
        })
    }

    /// Caller-driven idle flush for open string leaves under `GeometricCoalesced` / `Atomic`.
    pub fn flush_pending(&mut self) -> Result<PushOutput, ParseError> {
        self.check_not_fused()?;
        let mut ops_out = Vec::new();
        let mut events_out = Vec::new();
        if let Err((code, err_coords)) =
            self.flush_open_string_end_of_push(true, &mut ops_out, &mut events_out)
        {
            return Err(self.fuse_error(code, err_coords, ops_out, events_out));
        }
        Ok(PushOutput {
            patches: self.build_provisional_batch(ops_out),
            events: events_out,
        })
    }

    /// Computes an on-demand detached syntactic RFC 8259 prefix closure (`O(|prefix|)`).
    /// Returns `None` if `retain_document_tree == false`.
    pub fn snapshot_provisional(&self) -> Option<ProvisionalSnapshot> {
        if !self.cfg.retain_document_tree || self.fused_error.is_some() {
            return None;
        }
        let open_val_str = match &self.cursor {
            CursorState::InValueString { .. } => Some(self.val_str_lexer.decoded_str()),
            _ => None,
        };
        let frame_keys: Vec<Option<&str>> = self
            .stack
            .iter()
            .map(|f| match &f.kind {
                FrameKind::Object { active_key, .. } => active_key.as_deref(),
                FrameKind::Array { .. } => None,
            })
            .collect();

        let root = build_provisional_root_with_keys(
            self.completed_root.as_ref(),
            &self.dom_stack,
            &frame_keys,
            open_val_str,
        );
        Some(ProvisionalSnapshot {
            root,
            bytes_consumed: self.bytes_consumed(),
        })
    }

    /// Returns the RFC 6901 pointer of an in-flight value (as soon as an object
    /// property's `:` / value starts, or while any scalar/string leaf is open).
    pub(crate) fn current_in_flight_pointer(&self) -> Option<String> {
        let in_scalar = matches!(
            self.cursor,
            CursorState::InValueString { .. }
                | CursorState::InNumber { .. }
                | CursorState::InKeyword { .. }
        );
        if self.stack.is_empty() {
            return if in_scalar { Some(String::new()) } else { None };
        }

        let last_idx = self.stack.len() - 1;
        let top_has_active = match &self.stack[last_idx].kind {
            FrameKind::Object {
                state, active_key, ..
            } => active_key.is_some() && (*state == ObjState::ExpectValue || in_scalar),
            FrameKind::Array { .. } => in_scalar,
        };
        if !top_has_active {
            return None;
        }

        let mut ptr = String::new();
        for frame in &self.stack {
            match &frame.kind {
                FrameKind::Object {
                    active_key: Some(k),
                    ..
                } => {
                    patch::append_rfc6901_key_segment(k, &mut ptr);
                }
                FrameKind::Array { next_index, .. } => {
                    ptr.push('/');
                    ptr.push_str(&next_index.to_string());
                }
                _ => return None,
            }
        }
        Some(ptr)
    }

    /// Finalizes the JSON stream at EOF (five-step EOF finalization order).
    pub fn finish(&mut self) -> Result<(PatchBatch, Option<VerifiedDocument>), ParseError> {
        let (batch, _events, doc) = self.finish_with_events()?;
        Ok((batch, doc))
    }

    /// Finalizes the JSON stream returning final `PatchBatch`, any terminal `StreamEvent`s
    /// (e.g. root number finalized at EOF), and `Option<VerifiedDocument>`.
    pub fn finish_with_events(
        &mut self,
    ) -> Result<(PatchBatch, Vec<StreamEvent>, Option<VerifiedDocument>), ParseError> {
        // 1. AlreadyFailed
        self.check_not_fused()?;

        // 2. Incomplete UTF-16 surrogate or multi-byte UTF-8 sequence -> InvalidUtf8
        if let Some(high) = self.utf16_decoder.take_pending_high() {
            return Err(self.fuse_error(
                ErrorCode::InvalidUtf8,
                high.coords,
                Vec::new(),
                Vec::new(),
            ));
        }
        if let Some(start_coords) = self.pending_byte_utf8_coords() {
            return Err(self.fuse_error(
                ErrorCode::InvalidUtf8,
                start_coords,
                Vec::new(),
                Vec::new(),
            ));
        }

        let eof_coords = self.line_tracker.current();
        let mut ops_out = Vec::new();
        let mut events_out = Vec::new();

        // 4. Accepting root number terminated by EOF
        if self.stack.is_empty() {
            if let CursorState::InNumber {
                parent_id,
                slot,
                is_replace_initial,
            } = &self.cursor
            {
                if self.num_lexer.is_accepting() {
                    let parent_id = *parent_id;
                    let slot = slot.clone();
                    let is_replace_initial = *is_replace_initial;
                    let num = match self.num_lexer.finalize(self.cfg.number_mode) {
                        Ok(n) => n,
                        Err((code, start_coords)) => {
                            return Err(self.fuse_error(code, start_coords, ops_out, events_out));
                        }
                    };
                    if let Err((code, err_coords)) = self.emit_atomic_scalar(
                        ScalarTarget {
                            parent_id,
                            slot,
                            is_replace_initial,
                        },
                        JsonValue::Number(num),
                        eof_coords,
                        &mut ops_out,
                        &mut events_out,
                    ) {
                        return Err(self.fuse_error(code, err_coords, ops_out, events_out));
                    }
                }
            }
        }

        // 5. Any unclosed string/escape/surrogate, non-accepting number, non-empty stack, or empty/ws-only stream
        if !self.stack.is_empty() || !matches!(self.cursor, CursorState::AfterRoot) {
            return Err(self.fuse_error(ErrorCode::UnexpectedEof, eof_coords, ops_out, events_out));
        }

        self.cursor = CursorState::Finished;
        let seq = self.next_batch_seq;
        self.next_batch_seq += 1;

        let batch = PatchBatch {
            doc_index: self.doc_index,
            seq: Some(seq),
            phase: BatchPhase::Complete,
            ops: ops_out,
        };
        let verified = if self.cfg.retain_document_tree {
            Some(VerifiedDocument::new(self.completed_root.take().expect(
                "AfterRoot with retain_document_tree has completed_root",
            )))
        } else {
            None
        };

        Ok((batch, events_out, verified))
    }
}

/// Outcome of streaming syntactic prefix closure via [`close_syntactic_reader`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosureOutcome {
    pub snapshot: ProvisionalSnapshot,
    pub complete: bool,
}

/// Streams a reader in bounded 4 KiB chunks into [`PartialJsonPatcher`] without
/// unbounded buffering, returning either the finalized verified root (`complete: true`)
/// or the syntactic prefix closure (`complete: false`) on truncated prefixes.
///
/// Any syntax, invalid-UTF-8 (non-EOF-tail), or resource-limit error fails closed.
pub fn close_syntactic_reader<R: Read>(
    mut reader: R,
    mut cfg: ParserConfig,
) -> Result<ClosureOutcome, ParseError> {
    cfg.output_mode = OutputMode::EventsOnly;
    cfg.retain_document_tree = true;
    cfg.limits.max_emitted_bytes = u64::MAX;

    let mut patcher = PartialJsonPatcher::new(cfg);
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                patcher.push(&buf[..n])?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                return Err(ParseError::new(
                    ErrorCode::UnexpectedByte,
                    ErrorLayer::RawJson,
                    patcher.line_tracker.current(),
                ));
            }
        }
    }

    let snap = patcher
        .snapshot_provisional()
        .expect("retain_document_tree is true");
    let total_bytes = patcher.bytes_consumed();

    match patcher.finish() {
        Ok((_, Some(verified))) => Ok(ClosureOutcome {
            snapshot: ProvisionalSnapshot {
                root: ProvisionalRoot::Value(verified.into_value()),
                bytes_consumed: total_bytes,
            },
            complete: true,
        }),
        Ok((_, None)) => unreachable!("retain_document_tree is true"),
        Err(err) => {
            let is_truncated_prefix = matches!(err.code, ErrorCode::UnexpectedEof)
                || (matches!(err.code, ErrorCode::InvalidUtf8)
                    && err.byte_offset.saturating_add(3) >= total_bytes);
            if is_truncated_prefix {
                Ok(ClosureOutcome {
                    snapshot: snap,
                    complete: false,
                })
            } else {
                Err(err)
            }
        }
    }
}

/// Convenience helper computing syntactic prefix closure of a UTF-8 JSON byte slice,
/// sharing the exact implementation and limits of [`close_syntactic_reader`].
pub fn close_syntactic(input: &[u8], cfg: ParserConfig) -> Result<ProvisionalSnapshot, ParseError> {
    let outcome = close_syntactic_reader(input, cfg)?;
    Ok(outcome.snapshot)
}
