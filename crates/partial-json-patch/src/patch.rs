//! RFC 6901 JSON Pointer encoding/decoding, RFC 6902 PatchOp & PatchBatch wire
//! accounting, typed StreamEvent channel, batch splitting, and bounded replay.

use core::fmt;

use crate::value::{
    ascii_u64_len, ascii_usize_len, json_escaped_content_len, write_json_escaped_str,
    write_u64_ascii, write_usize_ascii_helper, JsonValue,
};

/// Fixed compact UTF-8 JSON wire overhead for `{"op":"add","path":"","value":}` (including braces).
pub const ADD_WIRE_OVERHEAD_BYTES: usize = 31;

/// Fixed compact UTF-8 JSON wire overhead for `{"op":"replace","path":"","value":}` (including braces).
pub const REPLACE_WIRE_OVERHEAD_BYTES: usize = 35;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatchOp {
    Add { path: String, value: JsonValue },
    Replace { path: String, value: JsonValue },
}

impl PatchOp {
    #[inline]
    pub const fn wire_len_parts(
        is_replace: bool,
        json_escaped_path_len: usize,
        canonical_value_len: usize,
    ) -> usize {
        let base = if is_replace {
            REPLACE_WIRE_OVERHEAD_BYTES
        } else {
            ADD_WIRE_OVERHEAD_BYTES
        };
        base + json_escaped_path_len + canonical_value_len
    }

    pub fn wire_len(&self) -> usize {
        match self {
            Self::Add { path, value } => Self::wire_len_parts(
                false,
                json_escaped_content_len(path),
                value.canonical_utf8_len(),
            ),
            Self::Replace { path, value } => Self::wire_len_parts(
                true,
                json_escaped_content_len(path),
                value.canonical_utf8_len(),
            ),
        }
    }

    pub fn path(&self) -> &str {
        match self {
            Self::Add { path, .. } | Self::Replace { path, .. } => path,
        }
    }

    pub fn value(&self) -> &JsonValue {
        match self {
            Self::Add { value, .. } | Self::Replace { value, .. } => value,
        }
    }

    pub fn write_canonical_json(&self, out: &mut Vec<u8>) {
        let before = out.len();
        match self {
            Self::Add { path, value } => {
                out.extend_from_slice(b"{\"op\":\"add\",\"path\":");
                write_json_escaped_str(path, out);
                out.extend_from_slice(b",\"value\":");
                value.write_canonical_json(out);
                out.push(b'}');
            }
            Self::Replace { path, value } => {
                out.extend_from_slice(b"{\"op\":\"replace\",\"path\":");
                write_json_escaped_str(path, out);
                out.extend_from_slice(b",\"value\":");
                value.write_canonical_json(out);
                out.push(b'}');
            }
        }
        debug_assert_eq!(out.len() - before, self.wire_len());
    }

    pub fn to_canonical_json(&self) -> String {
        let mut out = Vec::with_capacity(self.wire_len());
        self.write_canonical_json(&mut out);
        String::from_utf8(out).expect("PatchOp JSON is valid UTF-8")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchPhase {
    Provisional,
    Complete,
}

impl BatchPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Provisional => "provisional",
            Self::Complete => "complete",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchBatch {
    pub doc_index: Option<u64>,
    pub seq: Option<u64>,
    pub phase: BatchPhase,
    pub ops: Vec<PatchOp>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SplitBatchError {
    SingleItemExceedsLineCap {
        item_and_frame_bytes: usize,
        max_line_bytes: usize,
    },
}

impl PatchBatch {
    pub fn empty_provisional(doc_index: Option<u64>) -> Self {
        Self {
            doc_index,
            seq: None,
            phase: BatchPhase::Provisional,
            ops: Vec::new(),
        }
    }

    #[inline]
    pub const fn is_complete(&self) -> bool {
        matches!(self.phase, BatchPhase::Complete)
    }

    pub fn envelope_overhead_bytes(doc_index: Option<u64>, seq: u64, phase: BatchPhase) -> usize {
        // {"doc_index":<d>,"seq":<s>,"phase":"provisional|complete","ops":[]}
        let doc_part = match doc_index {
            Some(d) => 13 + ascii_u64_len(d) + 1, // "doc_index":<d>,
            None => 0,
        };
        let phase_len = phase.as_str().len();
        // { + doc_part + "seq": (6) + seq_len + ,"phase":" (10) + phase_len + ","ops":[] (10) + } (1)
        1 + doc_part + 6 + ascii_u64_len(seq) + 10 + phase_len + 10 + 1
    }

    pub fn write_canonical_ndjson(&self, out: &mut Vec<u8>) {
        let seq_val = self.seq.unwrap_or(0);
        out.push(b'{');
        if let Some(d) = self.doc_index {
            out.extend_from_slice(b"\"doc_index\":");
            write_u64_ascii(d, out);
            out.push(b',');
        }
        out.extend_from_slice(b"\"seq\":");
        write_u64_ascii(seq_val, out);
        out.extend_from_slice(b",\"phase\":\"");
        out.extend_from_slice(self.phase.as_str().as_bytes());
        out.extend_from_slice(b"\",\"ops\":[");
        for (idx, op) in self.ops.iter().enumerate() {
            if idx > 0 {
                out.push(b',');
            }
            op.write_canonical_json(out);
        }
        out.extend_from_slice(b"]}");
    }

    pub fn to_canonical_ndjson(&self) -> String {
        let mut out = Vec::new();
        self.write_canonical_ndjson(&mut out);
        String::from_utf8(out).expect("PatchBatch NDJSON is valid UTF-8")
    }

    /// Splits a batch on `PatchOp` item boundaries so every serialized NDJSON line
    /// (including trailing `\n`) fits within `max_line_bytes`.
    pub fn write_bounded_ndjson_lines(
        &self,
        max_line_bytes: usize,
        next_seq: &mut u64,
        out_lines: &mut Vec<Vec<u8>>,
    ) -> Result<(), SplitBatchError> {
        if self.ops.is_empty() && self.phase == BatchPhase::Provisional {
            return Ok(());
        }

        if self.ops.is_empty() && self.phase == BatchPhase::Complete {
            let seq = *next_seq;
            let needed =
                Self::envelope_overhead_bytes(self.doc_index, seq, BatchPhase::Complete) + 1;
            if needed > max_line_bytes {
                return Err(SplitBatchError::SingleItemExceedsLineCap {
                    item_and_frame_bytes: needed,
                    max_line_bytes,
                });
            }
            *next_seq += 1;
            let batch = PatchBatch {
                doc_index: self.doc_index,
                seq: Some(seq),
                phase: BatchPhase::Complete,
                ops: Vec::new(),
            };
            let mut line = Vec::with_capacity(needed);
            batch.write_canonical_ndjson(&mut line);
            line.push(b'\n');
            out_lines.push(line);
            return Ok(());
        }

        let op_lens: Vec<usize> = self.ops.iter().map(PatchOp::wire_len).collect();
        let mut idx = 0usize;
        while idx < self.ops.len() {
            let seq = *next_seq;
            // Conservative upper bound uses Provisional ("provisional" = 11B >= "complete" = 8B)
            let prov_env =
                Self::envelope_overhead_bytes(self.doc_index, seq, BatchPhase::Provisional) + 1;
            let comp_env =
                Self::envelope_overhead_bytes(self.doc_index, seq, BatchPhase::Complete) + 1;

            let min_for_first = if idx + 1 == self.ops.len() && self.phase == BatchPhase::Complete {
                comp_env + op_lens[idx]
            } else {
                prov_env + op_lens[idx]
            };
            if min_for_first > max_line_bytes {
                return Err(SplitBatchError::SingleItemExceedsLineCap {
                    item_and_frame_bytes: min_for_first,
                    max_line_bytes,
                });
            }

            let mut end = idx + 1;
            let mut ops_bytes = op_lens[idx];
            while end < self.ops.len() {
                let candidate_ops_bytes = ops_bytes + 1 + op_lens[end];
                let env_needed = if end + 1 == self.ops.len() && self.phase == BatchPhase::Complete
                {
                    comp_env
                } else {
                    prov_env
                };
                if env_needed + candidate_ops_bytes <= max_line_bytes {
                    ops_bytes = candidate_ops_bytes;
                    end += 1;
                } else {
                    break;
                }
            }

            let slice_phase = if end == self.ops.len() {
                self.phase
            } else {
                BatchPhase::Provisional
            };
            *next_seq += 1;

            let sub = PatchBatch {
                doc_index: self.doc_index,
                seq: Some(seq),
                phase: slice_phase,
                ops: self.ops[idx..end].to_vec(),
            };
            let exact_env = Self::envelope_overhead_bytes(self.doc_index, seq, slice_phase) + 1;
            let mut line = Vec::with_capacity(exact_env + ops_bytes);
            sub.write_canonical_ndjson(&mut line);
            line.push(b'\n');
            debug_assert!(line.len() <= max_line_bytes);
            out_lines.push(line);

            idx = end;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParentSlot {
    Root,
    ObjectKey(Box<str>),
    ArrayIndex(usize),
}

impl ParentSlot {
    #[inline]
    pub fn wire_len(&self) -> usize {
        match self {
            Self::Root => 15,                                       // {"kind":"root"}
            Self::ObjectKey(k) => 23 + json_escaped_content_len(k), // {"kind":"key","key":"..."}
            Self::ArrayIndex(i) => 25 + ascii_usize_len(*i),        // {"kind":"index","index":...}
        }
    }

    #[inline]
    pub const fn wire_len_parts_root() -> usize {
        15
    }

    #[inline]
    pub const fn wire_len_parts_key(json_escaped_key_len: usize) -> usize {
        23 + json_escaped_key_len
    }

    #[inline]
    pub const fn wire_len_parts_index(index: usize) -> usize {
        25 + ascii_usize_len(index)
    }

    pub fn write_canonical_json(&self, out: &mut Vec<u8>) {
        let before = out.len();
        match self {
            Self::Root => out.extend_from_slice(b"{\"kind\":\"root\"}"),
            Self::ObjectKey(k) => {
                out.extend_from_slice(b"{\"kind\":\"key\",\"key\":");
                write_json_escaped_str(k, out);
                out.push(b'}');
            }
            Self::ArrayIndex(i) => {
                out.extend_from_slice(b"{\"kind\":\"index\",\"index\":");
                write_usize_ascii_helper(*i, out);
                out.push(b'}');
            }
        }
        debug_assert_eq!(out.len() - before, self.wire_len());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueKind {
    Object,
    Array,
    String,
}

impl ValueKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Object => "object",
            Self::Array => "array",
            Self::String => "string",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamEvent {
    ValueStart {
        id: u64,
        parent_id: Option<u64>,
        slot: ParentSlot,
        kind: ValueKind,
    },
    StringAppend {
        id: u64,
        delta: String,
    },
    ScalarComplete {
        id: u64,
        parent_id: Option<u64>,
        slot: ParentSlot,
        value: JsonValue,
    },
    ValueEnd {
        id: u64,
    },
}

impl StreamEvent {
    #[inline]
    pub const fn parent_id_wire_len(parent_id: Option<u64>) -> usize {
        match parent_id {
            Some(pid) => ascii_u64_len(pid),
            None => 4, // null
        }
    }

    #[inline]
    pub const fn value_start_wire_len(
        id: u64,
        parent_id: Option<u64>,
        slot_wire_len: usize,
        kind: ValueKind,
    ) -> usize {
        // {"kind":"start","id":<id>,"parent_id":<pid>,"slot":<slot>,"value_kind":"<kind>"}
        59 + ascii_u64_len(id)
            + Self::parent_id_wire_len(parent_id)
            + slot_wire_len
            + kind.as_str().len()
    }

    #[inline]
    pub const fn string_append_wire_len(id: u64, json_escaped_delta_len: usize) -> usize {
        // {"kind":"append","id":<id>,"delta":"<delta>"}
        34 + ascii_u64_len(id) + json_escaped_delta_len
    }

    #[inline]
    pub const fn scalar_complete_wire_len(
        id: u64,
        parent_id: Option<u64>,
        slot_wire_len: usize,
        canonical_value_len: usize,
    ) -> usize {
        // {"kind":"scalar","id":<id>,"parent_id":<pid>,"slot":<slot>,"value":<val>}
        53 + ascii_u64_len(id)
            + Self::parent_id_wire_len(parent_id)
            + slot_wire_len
            + canonical_value_len
    }

    #[inline]
    pub const fn value_end_wire_len(id: u64) -> usize {
        // {"kind":"end","id":<id>}
        20 + ascii_u64_len(id)
    }

    pub fn wire_len(&self) -> usize {
        match self {
            Self::ValueStart {
                id,
                parent_id,
                slot,
                kind,
            } => Self::value_start_wire_len(*id, *parent_id, slot.wire_len(), *kind),
            Self::StringAppend { id, delta } => {
                Self::string_append_wire_len(*id, json_escaped_content_len(delta))
            }
            Self::ScalarComplete {
                id,
                parent_id,
                slot,
                value,
            } => Self::scalar_complete_wire_len(
                *id,
                *parent_id,
                slot.wire_len(),
                value.canonical_utf8_len(),
            ),
            Self::ValueEnd { id } => Self::value_end_wire_len(*id),
        }
    }

    pub fn write_canonical_json(&self, out: &mut Vec<u8>) {
        let before = out.len();
        match self {
            Self::ValueStart {
                id,
                parent_id,
                slot,
                kind,
            } => {
                out.extend_from_slice(b"{\"kind\":\"start\",\"id\":");
                write_u64_ascii(*id, out);
                out.extend_from_slice(b",\"parent_id\":");
                match parent_id {
                    Some(pid) => write_u64_ascii(*pid, out),
                    None => out.extend_from_slice(b"null"),
                }
                out.extend_from_slice(b",\"slot\":");
                slot.write_canonical_json(out);
                out.extend_from_slice(b",\"value_kind\":\"");
                out.extend_from_slice(kind.as_str().as_bytes());
                out.extend_from_slice(b"\"}");
            }
            Self::StringAppend { id, delta } => {
                out.extend_from_slice(b"{\"kind\":\"append\",\"id\":");
                write_u64_ascii(*id, out);
                out.extend_from_slice(b",\"delta\":");
                write_json_escaped_str(delta, out);
                out.push(b'}');
            }
            Self::ScalarComplete {
                id,
                parent_id,
                slot,
                value,
            } => {
                out.extend_from_slice(b"{\"kind\":\"scalar\",\"id\":");
                write_u64_ascii(*id, out);
                out.extend_from_slice(b",\"parent_id\":");
                match parent_id {
                    Some(pid) => write_u64_ascii(*pid, out),
                    None => out.extend_from_slice(b"null"),
                }
                out.extend_from_slice(b",\"slot\":");
                slot.write_canonical_json(out);
                out.extend_from_slice(b",\"value\":");
                value.write_canonical_json(out);
                out.push(b'}');
            }
            Self::ValueEnd { id } => {
                out.extend_from_slice(b"{\"kind\":\"end\",\"id\":");
                write_u64_ascii(*id, out);
                out.push(b'}');
            }
        }
        debug_assert_eq!(out.len() - before, self.wire_len());
    }

    pub fn to_canonical_json(&self) -> String {
        let mut out = Vec::with_capacity(self.wire_len());
        self.write_canonical_json(&mut out);
        String::from_utf8(out).expect("StreamEvent JSON is valid UTF-8")
    }
}

/// Computes the UTF-8 byte length of `/<rfc6901_escaped(key)>`.
#[inline]
pub fn rfc6901_key_segment_len(key: &str) -> usize {
    let mut len = 1usize; // leading '/'
    for b in key.bytes() {
        len += if b == b'~' || b == b'/' { 2 } else { 1 };
    }
    len
}

/// Computes the JSON-escaped UTF-8 content length of `/<rfc6901_escaped(key)>`.
#[inline]
pub fn json_escaped_rfc6901_key_segment_len(key: &str) -> usize {
    let mut len = 1usize; // leading '/'
    for b in key.bytes() {
        len += match b {
            b'~' | b'/' => 2, // "~0" or "~1" (all printable ASCII)
            b'"' | b'\\' | 0x08 | 0x0C | b'\n' | b'\r' | b'\t' => 2,
            0x00..=0x1F => 6,
            _ => 1,
        };
    }
    len
}

pub fn append_rfc6901_key_segment(key: &str, out: &mut String) {
    out.push('/');
    for ch in key.chars() {
        match ch {
            '~' => out.push_str("~0"),
            '/' => out.push_str("~1"),
            _ => out.push(ch),
        }
    }
}

pub fn decode_rfc6901_pointer(pointer: &str) -> Result<Vec<String>, ReplayError> {
    if pointer.is_empty() {
        return Ok(Vec::new());
    }
    if !pointer.starts_with('/') {
        return Err(ReplayError::InvalidPointer);
    }
    let mut segments = Vec::new();
    for raw_seg in pointer[1..].split('/') {
        if !raw_seg.contains('~') {
            segments.push(raw_seg.to_owned());
            continue;
        }
        let mut decoded = String::with_capacity(raw_seg.len());
        let mut chars = raw_seg.chars();
        while let Some(ch) = chars.next() {
            if ch == '~' {
                match chars.next() {
                    Some('0') => decoded.push('~'),
                    Some('1') => decoded.push('/'),
                    _ => return Err(ReplayError::InvalidPointer),
                }
            } else {
                decoded.push(ch);
            }
        }
        segments.push(decoded);
    }
    Ok(segments)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CheckedArrayIndex {
    At(usize),
    Append,
}

/// Parses an RFC 6901 / RFC 6902 array index token:
/// `"0"` or `[1-9][0-9]*` without leading zeroes/signs/overflow, or `"-"` only when
/// `allow_dash_append` is true (terminal `add`).
pub(crate) fn parse_checked_array_index(
    seg: &str,
    allow_dash_append: bool,
) -> Result<CheckedArrayIndex, ReplayError> {
    if seg == "-" {
        return if allow_dash_append {
            Ok(CheckedArrayIndex::Append)
        } else {
            Err(ReplayError::InvalidArrayIndex)
        };
    }
    let bytes = seg.as_bytes();
    if bytes.is_empty() {
        return Err(ReplayError::InvalidArrayIndex);
    }
    if bytes == b"0" {
        return Ok(CheckedArrayIndex::At(0));
    }
    if !(b'1'..=b'9').contains(&bytes[0]) {
        return Err(ReplayError::InvalidArrayIndex);
    }
    let mut acc: usize = (bytes[0] - b'0') as usize;
    for &b in &bytes[1..] {
        if !b.is_ascii_digit() {
            return Err(ReplayError::InvalidArrayIndex);
        }
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add((b - b'0') as usize))
            .ok_or(ReplayError::InvalidArrayIndex)?;
    }
    Ok(CheckedArrayIndex::At(acc))
}

/// Configuration error returned when validating replay parameters outside the supported domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayConfigError {
    /// Requested logical forward array-shift limit exceeds `ArrayShiftLimit::MAX`.
    ArrayShiftLimitOutOfRange,
}

impl fmt::Display for ReplayConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ArrayShiftLimitOutOfRange => {
                write!(f, "max_array_shifts must be in 0..=9007199254740991")
            }
        }
    }
}

impl std::error::Error for ReplayConfigError {}

/// Opaque validated per-session logical array-shift budget (`0..=9_007_199_254_740_991`).
///
/// Counts suffix-slot displacements performed across a session: `ReplayEngine` charges forward
/// shifts (`pre_len - resolved_index`) on array `add` operations, while `FullPatchEngine` charges
/// both array insertions (`pre_len - resolved_index`) and array removals (`pre_len - 1 - index`)
/// including displacing `move` operations. Appends (at `len` or `-`), replacements, object writes,
/// self-moves, and root updates cost zero shifts. Transactional rollback unwinds in reverse without
/// refunding spent shifts. This is a finite policy knob for one cost component, not a CPU or
/// wall-time guarantee.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArrayShiftLimit(u64);

impl ArrayShiftLimit {
    /// Maximum supported per-session logical forward array-shift budget (`2^53 - 1`).
    pub const MAX: Self = Self(9_007_199_254_740_991);

    /// Default finite per-session logical forward array-shift budget (`2^23`).
    pub const DEFAULT: Self = Self(8_388_608);

    /// Constructs a validated `ArrayShiftLimit` in the inclusive domain `0..=9_007_199_254_740_991`.
    pub const fn new(value: u64) -> Result<Self, ReplayConfigError> {
        if value > Self::MAX.0 {
            return Err(ReplayConfigError::ArrayShiftLimitOutOfRange);
        }
        Ok(Self(value))
    }

    /// Returns the validated shift budget as `u64`.
    #[inline]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl Default for ArrayShiftLimit {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Monotone per-session logical forward array-shift meter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ShiftMeter {
    limit: u64,
    spent: u64,
}

impl ShiftMeter {
    pub(crate) const fn new(limit: ArrayShiftLimit) -> Self {
        Self {
            limit: limit.as_u64(),
            spent: 0,
        }
    }

    #[inline]
    pub(crate) const fn check_can_charge(&self, delta: u64) -> Result<(), ReplayError> {
        if self.limit > ArrayShiftLimit::MAX.as_u64() {
            return Err(ReplayError::MaxArrayShiftsExceeded);
        }
        let remaining = match self.limit.checked_sub(self.spent) {
            Some(r) => r,
            None => return Err(ReplayError::MaxArrayShiftsExceeded),
        };
        if delta > remaining {
            return Err(ReplayError::MaxArrayShiftsExceeded);
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn charge(&mut self, delta: u64) -> Result<(), ReplayError> {
        self.check_can_charge(delta)?;
        let next = match self.spent.checked_add(delta) {
            Some(n) => n,
            None => return Err(ReplayError::MaxArrayShiftsExceeded),
        };
        if next > self.limit {
            return Err(ReplayError::MaxArrayShiftsExceeded);
        }
        self.spent = next;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayLimits {
    pub max_replay_line_bytes: usize,
    pub max_replay_ops: usize,
    pub max_depth: usize,
    pub max_replay_doc_bytes: usize,
}

impl Default for ReplayLimits {
    fn default() -> Self {
        Self {
            max_replay_line_bytes: 33_554_432, // 32 MiB
            max_replay_ops: 1_000_000,         // 1M ops
            max_depth: 256,                    // 256 container depth
            max_replay_doc_bytes: 134_217_728, // 128 MiB canonical JSON bytes
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayError {
    InvalidPointer,
    InvalidArrayIndex,
    ArrayIndexOutOfBounds,
    MissingParentPointer,
    NonContainerParent,
    MissingTargetKey,
    DisallowedOp,
    MaxOpsExceeded,
    MaxDepthExceeded,
    MaxDocBytesExceeded,
    MaxLineBytesExceeded,
    MaxArrayShiftsExceeded,
    InvalidBatchJson(String),
    InvalidBatchSequence(String),
    IncompleteStream,
}

impl ReplayError {
    pub const fn is_limit_error(&self) -> bool {
        matches!(
            self,
            Self::MaxOpsExceeded
                | Self::MaxDepthExceeded
                | Self::MaxDocBytesExceeded
                | Self::MaxLineBytesExceeded
                | Self::MaxArrayShiftsExceeded
        )
    }

    pub const fn is_incomplete_stream(&self) -> bool {
        matches!(self, Self::IncompleteStream)
    }
}

impl fmt::Display for ReplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPointer => write!(f, "invalid RFC 6901 JSON Pointer"),
            Self::InvalidArrayIndex => write!(f, "invalid RFC 6902 array index"),
            Self::ArrayIndexOutOfBounds => write!(f, "array index out of bounds"),
            Self::MissingParentPointer => write!(f, "missing intermediate parent pointer"),
            Self::NonContainerParent => write!(f, "cannot traverse scalar or null parent"),
            Self::MissingTargetKey => write!(f, "replace target member does not exist"),
            Self::DisallowedOp => write!(f, "disallowed patch operation"),
            Self::MaxOpsExceeded => write!(f, "max_replay_ops exceeded"),
            Self::MaxDepthExceeded => write!(f, "max_depth exceeded during replay"),
            Self::MaxDocBytesExceeded => write!(f, "max_replay_doc_bytes exceeded"),
            Self::MaxLineBytesExceeded => write!(f, "max_replay_line_bytes exceeded"),
            Self::MaxArrayShiftsExceeded => write!(f, "max_array_shifts exceeded"),
            Self::InvalidBatchJson(msg) => write!(f, "invalid batch record: {}", msg),
            Self::InvalidBatchSequence(msg) => write!(f, "invalid batch sequence: {}", msg),
            Self::IncompleteStream => write!(f, "patch stream missing terminal complete batch"),
        }
    }
}

impl std::error::Error for ReplayError {}

#[derive(Debug)]
enum UndoPathStep {
    ObjectKey(String),
    ArrayIndex(usize),
}

#[derive(Debug)]
enum UndoEntry {
    RestoreRoot {
        prev_doc: JsonValue,
        prev_doc_bytes: usize,
        prev_has_root: bool,
    },
    RemoveObjectKey {
        parent_steps: Vec<UndoPathStep>,
        key: String,
        prev_doc_bytes: usize,
    },
    RestoreObjectKey {
        parent_steps: Vec<UndoPathStep>,
        key: String,
        prev_val: JsonValue,
        prev_doc_bytes: usize,
    },
    RemoveArrayIndex {
        parent_steps: Vec<UndoPathStep>,
        pos: usize,
        prev_doc_bytes: usize,
    },
    RestoreArrayIndex {
        parent_steps: Vec<UndoPathStep>,
        pos: usize,
        prev_val: JsonValue,
        prev_doc_bytes: usize,
    },
}

#[derive(Debug, Clone)]
struct ReplayState {
    doc: JsonValue,
    doc_bytes: usize,
    ops_applied: usize,
    has_root: bool,
    limits: ReplayLimits,
}

/// Bounded, non-recursive, transactional RFC 6902 (`add`/`replace`) replay state
/// for a single JSON document starting from `null`.
///
/// Reusing one `ReplayEngine` across streaming batches avoids a full copy of the
/// accumulated document per batch. Operations still decode paths, look up keys,
/// validate and copy values, may traverse a replaced or overwritten subtree to
/// compute canonical byte length (linear in that subtree's serialized size), and
/// shift displaced array suffix slots on non-append inserts (bounded per session
/// by [`ArrayShiftLimit`]; rollback moves them back without refunding spend).
/// Memory includes live documents, input, new values, and the undo journal; finite
/// limits do not provide unconditional `O(ops)`, CPU, wall-time, or allocation-growth
/// guarantees.
///
/// Cloning a `ReplayEngine` copies its current shift spend by value (no reset and
/// no shared mutable meter).
#[derive(Debug, Clone)]
pub struct ReplayEngine {
    state: ReplayState,
    shift_meter: ShiftMeter,
}

impl ReplayEngine {
    pub fn new(limits: ReplayLimits) -> Self {
        Self::with_shift_limit(limits, ArrayShiftLimit::default())
    }

    /// Constructs a `ReplayEngine` with explicit `limits` and an explicit validated
    /// per-session [`ArrayShiftLimit`].
    pub fn with_shift_limit(limits: ReplayLimits, limit: ArrayShiftLimit) -> Self {
        Self {
            state: ReplayState {
                doc: JsonValue::Null,
                doc_bytes: 0,
                ops_applied: 0,
                has_root: false,
                limits,
            },
            shift_meter: ShiftMeter::new(limit),
        }
    }

    /// Returns a live borrowed view of the current document (not a detached snapshot).
    pub fn document(&self) -> &JsonValue {
        &self.state.doc
    }

    pub fn into_document(self) -> JsonValue {
        self.state.doc
    }

    pub fn document_bytes(&self) -> usize {
        self.state.doc_bytes
    }

    pub fn ops_applied(&self) -> usize {
        self.state.ops_applied
    }

    pub const fn has_root(&self) -> bool {
        self.state.has_root
    }

    pub(crate) fn set_max_doc_bytes(&mut self, max_replay_doc_bytes: usize) {
        self.state.limits.max_replay_doc_bytes = max_replay_doc_bytes;
    }

    /// Validates pointer, array indices, container parents, depth, op count,
    /// resulting document byte size, and array-shift budget *before* cloning the
    /// inserted value or mutating `self.doc`. On error, `self.doc` is completely
    /// unchanged and refused operations spend zero shifts.
    pub fn apply_op(&mut self, op: &PatchOp) -> Result<(), ReplayError> {
        self.state
            .apply_op_inner(op, false, &mut self.shift_meter)
            .map(|_| ())
    }

    pub(crate) fn apply_op_with_meter(
        &mut self,
        op: &PatchOp,
        meter: &mut ShiftMeter,
    ) -> Result<(), ReplayError> {
        self.state.apply_op_inner(op, false, meter).map(|_| ())
    }

    /// Applies `ops` transactionally in place using a preallocated LIFO undo journal
    /// (avoiding per-batch whole-document clones of untouched subtrees).
    ///
    /// Each operation still decodes its pointer, looks up keys, validates and copies
    /// its value, may traverse a replaced or overwritten subtree for byte accounting,
    /// and shifts displaced array suffix slots on non-append inserts. On failure,
    /// executed mutations are unwound in reverse (including shifting array suffixes
    /// back) while retaining all already-spent shift charges (no rollback refunds).
    pub fn apply_ops(&mut self, ops: &[PatchOp]) -> Result<(), ReplayError> {
        self.state.apply_ops_inner(ops, &mut self.shift_meter)
    }
}

impl ReplayState {
    fn apply_op_inner(
        &mut self,
        op: &PatchOp,
        record_undo: bool,
        meter: &mut ShiftMeter,
    ) -> Result<Option<UndoEntry>, ReplayError> {
        if self.ops_applied + 1 > self.limits.max_replay_ops {
            return Err(ReplayError::MaxOpsExceeded);
        }

        let (is_replace, path, new_val) = match op {
            PatchOp::Add { path, value } => (false, path.as_str(), value),
            PatchOp::Replace { path, value } => (true, path.as_str(), value),
        };

        let segments = decode_rfc6901_pointer(path)?;
        let val_depth = new_val.container_depth();
        if segments.len() + val_depth > self.limits.max_depth {
            return Err(ReplayError::MaxDepthExceeded);
        }
        let new_val_bytes = new_val.canonical_utf8_len();

        if segments.is_empty() {
            if is_replace && !self.has_root {
                return Err(ReplayError::MissingTargetKey);
            }
            if new_val_bytes > self.limits.max_replay_doc_bytes {
                return Err(ReplayError::MaxDocBytesExceeded);
            }
            let cloned_root = new_val.clone();
            let prev_doc = std::mem::replace(&mut self.doc, cloned_root);
            let prev_doc_bytes = self.doc_bytes;
            let prev_has_root = self.has_root;
            self.doc_bytes = new_val_bytes;
            self.has_root = true;
            self.ops_applied += 1;
            return Ok(if record_undo {
                Some(UndoEntry::RestoreRoot {
                    prev_doc,
                    prev_doc_bytes,
                    prev_has_root,
                })
            } else {
                None
            });
        }

        if !self.has_root {
            return Err(ReplayError::NonContainerParent);
        }

        // Phase 1: Read-only validation & exact resulting document byte accounting.
        let parent_segs = &segments[..segments.len() - 1];
        let last_seg = &segments[segments.len() - 1];
        let mut resolved_indices: Vec<usize> = Vec::with_capacity(parent_segs.len());

        let mut curr = &self.doc;
        for seg in parent_segs {
            match curr {
                JsonValue::Object(map) => {
                    curr = map.get(seg).ok_or(ReplayError::MissingParentPointer)?;
                }
                JsonValue::Array(arr) => {
                    let CheckedArrayIndex::At(idx) = parse_checked_array_index(seg, false)? else {
                        unreachable!();
                    };
                    if idx >= arr.len() {
                        return Err(ReplayError::ArrayIndexOutOfBounds);
                    }
                    resolved_indices.push(idx);
                    curr = &arr[idx];
                }
                _ => return Err(ReplayError::NonContainerParent),
            }
        }

        enum TerminalPlan {
            ObjectInsert,
            ObjectOverwrite,
            ArrayInsert { pos: usize, shift_delta: u64 },
            ArrayReplace(usize),
        }

        let (plan, new_doc_bytes) = match curr {
            JsonValue::Object(map) => {
                if let Some(existing) = map.get(last_seg) {
                    let old_bytes = existing.canonical_utf8_len();
                    let updated = self
                        .doc_bytes
                        .checked_sub(old_bytes)
                        .and_then(|b| b.checked_add(new_val_bytes))
                        .ok_or(ReplayError::MaxDocBytesExceeded)?;
                    (TerminalPlan::ObjectOverwrite, updated)
                } else if is_replace {
                    return Err(ReplayError::MissingTargetKey);
                } else {
                    let comma = if map.is_empty() { 0 } else { 1 };
                    let member_bytes =
                        comma + 2 + json_escaped_content_len(last_seg) + 1 + new_val_bytes;
                    let updated = self
                        .doc_bytes
                        .checked_add(member_bytes)
                        .ok_or(ReplayError::MaxDocBytesExceeded)?;
                    (TerminalPlan::ObjectInsert, updated)
                }
            }
            JsonValue::Array(arr) => {
                if is_replace {
                    let CheckedArrayIndex::At(idx) = parse_checked_array_index(last_seg, false)?
                    else {
                        unreachable!();
                    };
                    if idx >= arr.len() {
                        return Err(ReplayError::ArrayIndexOutOfBounds);
                    }
                    let old_bytes = arr[idx].canonical_utf8_len();
                    let updated = self
                        .doc_bytes
                        .checked_sub(old_bytes)
                        .and_then(|b| b.checked_add(new_val_bytes))
                        .ok_or(ReplayError::MaxDocBytesExceeded)?;
                    (TerminalPlan::ArrayReplace(idx), updated)
                } else {
                    let pre_len = arr.len();
                    let pos = match parse_checked_array_index(last_seg, true)? {
                        CheckedArrayIndex::Append => pre_len,
                        CheckedArrayIndex::At(idx) => {
                            if idx > pre_len {
                                return Err(ReplayError::ArrayIndexOutOfBounds);
                            }
                            idx
                        }
                    };
                    let comma = if pre_len == 0 { 0 } else { 1 };
                    let updated = self
                        .doc_bytes
                        .checked_add(comma + new_val_bytes)
                        .ok_or(ReplayError::MaxDocBytesExceeded)?;
                    let delta_usize = pre_len
                        .checked_sub(pos)
                        .ok_or(ReplayError::MaxArrayShiftsExceeded)?;
                    let shift_delta = u64::try_from(delta_usize)
                        .map_err(|_| ReplayError::MaxArrayShiftsExceeded)?;
                    (TerminalPlan::ArrayInsert { pos, shift_delta }, updated)
                }
            }
            _ => return Err(ReplayError::NonContainerParent),
        };

        if new_doc_bytes > self.limits.max_replay_doc_bytes {
            return Err(ReplayError::MaxDocBytesExceeded);
        }

        if let TerminalPlan::ArrayInsert { shift_delta, .. } = plan {
            meter.check_can_charge(shift_delta)?;
        }

        // Phase 2: Prepare inverse capacity and mutate along validated path
        // (moving out replaced or overwritten values without cloning).
        let prev_doc_bytes = self.doc_bytes;
        let cloned_val = new_val.clone();
        let mut parent_steps = if record_undo {
            Vec::with_capacity(parent_segs.len())
        } else {
            Vec::new()
        };
        let mut curr_mut = &mut self.doc;
        let mut arr_step = 0usize;
        for seg in parent_segs {
            match curr_mut {
                JsonValue::Object(map) => {
                    if record_undo {
                        parent_steps.push(UndoPathStep::ObjectKey(seg.clone()));
                    }
                    curr_mut = map.get_mut(seg).expect("validated parent key");
                }
                JsonValue::Array(arr) => {
                    let idx = resolved_indices[arr_step];
                    arr_step += 1;
                    if record_undo {
                        parent_steps.push(UndoPathStep::ArrayIndex(idx));
                    }
                    curr_mut = &mut arr[idx];
                }
                _ => unreachable!(),
            }
        }

        let undo = match (curr_mut, plan) {
            (JsonValue::Object(map), TerminalPlan::ObjectInsert) => {
                let prev = map.insert(last_seg.clone(), cloned_val);
                debug_assert!(prev.is_none());
                if record_undo {
                    Some(UndoEntry::RemoveObjectKey {
                        parent_steps,
                        key: last_seg.clone(),
                        prev_doc_bytes,
                    })
                } else {
                    None
                }
            }
            (JsonValue::Object(map), TerminalPlan::ObjectOverwrite) => {
                let prev_val = map
                    .insert(last_seg.clone(), cloned_val)
                    .expect("validated existing member");
                if record_undo {
                    Some(UndoEntry::RestoreObjectKey {
                        parent_steps,
                        key: last_seg.clone(),
                        prev_val,
                        prev_doc_bytes,
                    })
                } else {
                    None
                }
            }
            (JsonValue::Array(arr), TerminalPlan::ArrayInsert { pos, shift_delta }) => {
                let undo_entry = if record_undo {
                    Some(UndoEntry::RemoveArrayIndex {
                        parent_steps,
                        pos,
                        prev_doc_bytes,
                    })
                } else {
                    None
                };
                meter.charge(shift_delta)?;
                arr.insert(pos, cloned_val);
                undo_entry
            }
            (JsonValue::Array(arr), TerminalPlan::ArrayReplace(pos)) => {
                let prev_val = std::mem::replace(&mut arr[pos], cloned_val);
                if record_undo {
                    Some(UndoEntry::RestoreArrayIndex {
                        parent_steps,
                        pos,
                        prev_val,
                        prev_doc_bytes,
                    })
                } else {
                    None
                }
            }
            _ => unreachable!(),
        };

        self.doc_bytes = new_doc_bytes;
        self.ops_applied += 1;
        Ok(undo)
    }

    fn navigate_mut<'a>(root: &'a mut JsonValue, steps: &[UndoPathStep]) -> &'a mut JsonValue {
        let mut curr = root;
        for step in steps {
            curr = match (curr, step) {
                (JsonValue::Object(map), UndoPathStep::ObjectKey(k)) => {
                    map.get_mut(k).expect("valid undo object key")
                }
                (JsonValue::Array(arr), UndoPathStep::ArrayIndex(idx)) => &mut arr[*idx],
                _ => unreachable!("valid undo container step"),
            };
        }
        curr
    }

    fn undo_entry(&mut self, entry: UndoEntry) {
        self.ops_applied -= 1;
        match entry {
            UndoEntry::RestoreRoot {
                prev_doc,
                prev_doc_bytes,
                prev_has_root,
            } => {
                self.doc = prev_doc;
                self.doc_bytes = prev_doc_bytes;
                self.has_root = prev_has_root;
            }
            UndoEntry::RemoveObjectKey {
                parent_steps,
                key,
                prev_doc_bytes,
            } => {
                if let JsonValue::Object(map) = Self::navigate_mut(&mut self.doc, &parent_steps) {
                    map.remove(&key);
                } else {
                    unreachable!();
                }
                self.doc_bytes = prev_doc_bytes;
            }
            UndoEntry::RestoreObjectKey {
                parent_steps,
                key,
                prev_val,
                prev_doc_bytes,
            } => {
                if let JsonValue::Object(map) = Self::navigate_mut(&mut self.doc, &parent_steps) {
                    map.insert(key, prev_val);
                } else {
                    unreachable!();
                }
                self.doc_bytes = prev_doc_bytes;
            }
            UndoEntry::RemoveArrayIndex {
                parent_steps,
                pos,
                prev_doc_bytes,
            } => {
                if let JsonValue::Array(arr) = Self::navigate_mut(&mut self.doc, &parent_steps) {
                    arr.remove(pos);
                } else {
                    unreachable!();
                }
                self.doc_bytes = prev_doc_bytes;
            }
            UndoEntry::RestoreArrayIndex {
                parent_steps,
                pos,
                prev_val,
                prev_doc_bytes,
            } => {
                if let JsonValue::Array(arr) = Self::navigate_mut(&mut self.doc, &parent_steps) {
                    arr[pos] = prev_val;
                } else {
                    unreachable!();
                }
                self.doc_bytes = prev_doc_bytes;
            }
        }
    }

    fn apply_ops_inner(
        &mut self,
        ops: &[PatchOp],
        meter: &mut ShiftMeter,
    ) -> Result<(), ReplayError> {
        if ops.is_empty() {
            return Ok(());
        }
        if self.ops_applied.saturating_add(ops.len()) > self.limits.max_replay_ops {
            return Err(ReplayError::MaxOpsExceeded);
        }
        if ops.len() == 1 {
            return self.apply_op_inner(&ops[0], false, meter).map(|_| ());
        }

        let mut journal: Vec<UndoEntry> = Vec::with_capacity(ops.len() - 1);
        let last_idx = ops.len() - 1;
        for (idx, op) in ops.iter().enumerate() {
            let need_undo = idx < last_idx;
            match self.apply_op_inner(op, need_undo, meter) {
                Ok(Some(entry)) => journal.push(entry),
                Ok(None) => {}
                Err(err) => {
                    while let Some(entry) = journal.pop() {
                        self.undo_entry(entry);
                    }
                    return Err(err);
                }
            }
        }
        Ok(())
    }
}

/// Convenience single-shot helper returning a new owned `JsonValue` with `ops` applied
/// under default limits and default [`ArrayShiftLimit`].
///
/// Note: Because `doc` is borrowed immutably, this helper copies `doc` once (`O(|doc|)`).
/// Streaming callers applying many incremental batches should reuse a single [`ReplayEngine`]
/// to avoid per-batch whole-document copies (operations still decode paths, look up keys,
/// copy values, traverse replaced or overwritten subtrees for byte accounting, and shift
/// displaced array suffix slots within the session's finite shift limit).
pub fn apply_patch_ops(doc: &JsonValue, ops: &[PatchOp]) -> Result<JsonValue, ReplayError> {
    apply_patch_ops_with_limits(doc, ops, ReplayLimits::default())
}

/// Single-shot helper applying `ops` to a cloned copy of `doc` under explicit `limits`
/// and the default [`ArrayShiftLimit`].
/// Reuse [`ReplayEngine`] directly across streaming chunks to avoid per-batch whole-document clones.
pub fn apply_patch_ops_with_limits(
    doc: &JsonValue,
    ops: &[PatchOp],
    limits: ReplayLimits,
) -> Result<JsonValue, ReplayError> {
    apply_patch_ops_with_shift_limit(doc, ops, limits, ArrayShiftLimit::default())
}

/// Single-shot helper applying `ops` to a cloned copy of `doc` under explicit `limits`
/// and an explicit validated [`ArrayShiftLimit`].
/// Reuse [`ReplayEngine`] directly across streaming chunks to avoid per-batch whole-document clones.
pub fn apply_patch_ops_with_shift_limit(
    doc: &JsonValue,
    ops: &[PatchOp],
    limits: ReplayLimits,
    limit: ArrayShiftLimit,
) -> Result<JsonValue, ReplayError> {
    let initial_bytes = doc.canonical_utf8_len();
    if initial_bytes > limits.max_replay_doc_bytes {
        return Err(ReplayError::MaxDocBytesExceeded);
    }
    if doc.container_depth() > limits.max_depth {
        return Err(ReplayError::MaxDepthExceeded);
    }
    let mut engine = ReplayEngine {
        state: ReplayState {
            doc: doc.clone(),
            doc_bytes: initial_bytes,
            ops_applied: 0,
            has_root: true,
            limits,
        },
        shift_meter: ShiftMeter::new(limit),
    };
    engine.apply_ops(ops)?;
    Ok(engine.into_document())
}

#[cfg(test)]
mod shift_meter_tests {
    use super::*;

    #[test]
    fn s12_unit_meter_overflow_boundary_and_fail_closed_invalid_state() {
        let max = ArrayShiftLimit::MAX.as_u64();
        let mut meter = ShiftMeter {
            limit: max,
            spent: max - 1,
        };
        // spent = MAX - 1: delta 2 denied without overflowing addition
        assert_eq!(meter.charge(2), Err(ReplayError::MaxArrayShiftsExceeded));
        assert_eq!(meter.spent, max - 1);
        // delta 1 accepted -> spent reaches MAX
        assert_eq!(meter.charge(1), Ok(()));
        assert_eq!(meter.spent, max);
        // delta 0 accepted at MAX
        assert_eq!(meter.charge(0), Ok(()));
        assert_eq!(meter.spent, max);
        // delta 1 denied at MAX
        assert_eq!(meter.charge(1), Err(ReplayError::MaxArrayShiftsExceeded));
        assert_eq!(meter.spent, max);

        // Invalid state spent > limit fails closed even for delta 0
        let mut corrupted = ShiftMeter { limit: 5, spent: 6 };
        assert_eq!(
            corrupted.check_can_charge(0),
            Err(ReplayError::MaxArrayShiftsExceeded)
        );
        assert_eq!(
            corrupted.charge(0),
            Err(ReplayError::MaxArrayShiftsExceeded)
        );
    }
}
