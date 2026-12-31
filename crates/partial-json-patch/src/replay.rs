//! Hardened untrusted NDJSON `PatchBatch` log parser and per-document replay session
//! (op whitelist, checked indices, multi-document replay, and bounded line lengths).

use std::io::Read;

use crate::lexer::NumberMode;
use crate::patch::{
    ArrayShiftLimit, BatchPhase, PatchBatch, PatchOp, ReplayEngine, ReplayError, ReplayLimits,
    ShiftMeter,
};
use crate::value::{JsonNumber, JsonValue};
use crate::{
    DuplicateKeyPolicy, OutputMode, ParserConfig, ParserLimits, PartialJsonPatcher, StringEmitMode,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReplayOptions {
    pub allow_provisional: bool,
    pub limits: ReplayLimits,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FramingMode {
    Unknown,
    SingleDoc {
        expected_seq: u64,
        saw_any_batch: bool,
        completed: bool,
    },
    MultiDoc {
        current_doc_index: u64,
        expected_seq: u64,
        current_doc_completed: bool,
    },
}

/// Stateful validator and replayer for untrusted NDJSON `PatchBatch` logs.
///
/// Enforces:
/// - `add` / `replace` op whitelist
/// - checked RFC 6901/6902 array indices, document byte/depth/op caps, and a single
///   monotone per-session [`ArrayShiftLimit`] shared across all child document paths
///   (no reset across documents, root replacements, sequences, or empty/provisional boundaries)
/// - monotone `doc_index` (`0, 1, ...`) and per-document `seq` (`0, 1, ...`) with
///   independent per-document state and one output document per `doc_index`
/// - bounded raw line length `max_replay_line_bytes`.
///
/// Persistent log replay avoids cloning the accumulated document per batch, while still
/// parsing NDJSON, decoding paths, looking up keys, validating and copying values,
/// traversing replaced or overwritten subtrees for byte accounting, and moving displaced
/// array suffix slots within the session shift budget. Memory includes live and retained
/// documents, input, and new values; configured limits do not guarantee wall-time or CPU caps.
pub struct BatchLogReplayer {
    opts: ReplayOptions,
    shift_limit: ArrayShiftLimit,
    shift_meter: ShiftMeter,
    framing: FramingMode,
    total_ops_applied: usize,
    blank_lines_seen: usize,
    completed_docs_bytes: usize,
    active_engine: ReplayEngine,
    completed_docs: Vec<JsonValue>,
    failed: Option<ReplayError>,
}

/// Streams bounded newline-delimited byte records from any `Read` in fixed 8 KiB
/// chunks without unbounded line buffering (`O(max_line_bytes)` memory), invoking
/// `on_line` for each line slice (without trailing `\n`, preserving optional `\r`).
///
/// Fails closed with [`ReplayError::MaxLineBytesExceeded`] as soon as any line
/// (including its terminating `\n`) exceeds `max_line_bytes`.
pub fn for_each_bounded_line<R: Read, F>(
    mut reader: R,
    max_line_bytes: usize,
    mut on_line: F,
) -> Result<(), ReplayError>
where
    F: FnMut(&[u8]) -> Result<(), ReplayError>,
{
    if max_line_bytes == 0 {
        return Err(ReplayError::MaxLineBytesExceeded);
    }
    let mut read_buf = [0u8; 8192];
    let mut line_buf: Vec<u8> = Vec::new();

    loop {
        let n = match reader.read(&mut read_buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ReplayError::InvalidBatchJson(e.to_string())),
        };
        let mut slice = &read_buf[..n];
        while let Some(nl_pos) = slice.iter().position(|&b| b == b'\n') {
            let prefix = &slice[..nl_pos];
            // Total bytes on this line including `\n`:
            if line_buf.len() + prefix.len() + 1 > max_line_bytes {
                return Err(ReplayError::MaxLineBytesExceeded);
            }
            if line_buf.is_empty() {
                on_line(prefix)?;
            } else {
                line_buf.extend_from_slice(prefix);
                on_line(&line_buf)?;
                line_buf.clear();
            }
            slice = &slice[nl_pos + 1..];
        }
        if !slice.is_empty() {
            if line_buf.len() + slice.len() > max_line_bytes {
                return Err(ReplayError::MaxLineBytesExceeded);
            }
            line_buf.extend_from_slice(slice);
        }
    }

    if !line_buf.is_empty() {
        on_line(&line_buf)?;
    }
    Ok(())
}

impl BatchLogReplayer {
    pub fn new(opts: ReplayOptions) -> Self {
        Self::with_shift_limit(opts, ArrayShiftLimit::default())
    }

    /// Constructs a `BatchLogReplayer` with explicit `opts` and an explicit validated
    /// per-session [`ArrayShiftLimit`] shared across all documents in the log.
    pub fn with_shift_limit(opts: ReplayOptions, limit: ArrayShiftLimit) -> Self {
        Self {
            active_engine: ReplayEngine::with_shift_limit(opts.limits, limit),
            opts,
            shift_limit: limit,
            shift_meter: ShiftMeter::new(limit),
            framing: FramingMode::Unknown,
            total_ops_applied: 0,
            blank_lines_seen: 0,
            completed_docs_bytes: 0,
            completed_docs: Vec::new(),
            failed: None,
        }
    }

    fn fuse(&mut self, err: ReplayError) -> ReplayError {
        self.failed = Some(err.clone());
        err
    }

    fn new_doc_engine(&self) -> ReplayEngine {
        let mut eng = ReplayEngine::with_shift_limit(self.opts.limits, self.shift_limit);
        let remaining = self
            .opts
            .limits
            .max_replay_doc_bytes
            .saturating_sub(self.completed_docs_bytes);
        eng.set_max_doc_bytes(remaining);
        eng
    }

    /// Applies ops directly without per-batch snapshots or undo journals, charging the log's
    /// single shared `ShiftMeter`: `BatchLogReplayer` fuses permanently on its first error,
    /// so `active_engine` is never observable afterward.
    fn apply_ops_fused(
        engine: &mut ReplayEngine,
        ops: &[PatchOp],
        meter: &mut ShiftMeter,
    ) -> Result<(), ReplayError> {
        for op in ops {
            engine.apply_op_with_meter(op, meter)?;
        }
        Ok(())
    }

    pub fn push_ndjson_line(&mut self, raw_line_without_nl: &[u8]) -> Result<(), ReplayError> {
        if let Some(prev) = &self.failed {
            return Err(prev.clone());
        }

        // Trim optional trailing '\r' from CRLF lines:
        let line = raw_line_without_nl
            .strip_suffix(b"\r")
            .unwrap_or(raw_line_without_nl);

        if line.iter().all(|b| matches!(b, b' ' | b'\t')) {
            self.blank_lines_seen = self.blank_lines_seen.saturating_add(1);
            if self.blank_lines_seen > self.opts.limits.max_replay_ops.saturating_add(1024) {
                return Err(self.fuse(ReplayError::MaxOpsExceeded));
            }
            return Ok(());
        }

        if line.len() > self.opts.limits.max_replay_line_bytes {
            return Err(self.fuse(ReplayError::MaxLineBytesExceeded));
        }

        let batch = match parse_untrusted_batch_line(line, &self.opts.limits) {
            Ok(b) => b,
            Err(e) => return Err(self.fuse(e)),
        };
        self.apply_parsed_batch(batch)
    }

    pub fn apply_parsed_batch(&mut self, batch: PatchBatch) -> Result<(), ReplayError> {
        if let Some(prev) = &self.failed {
            return Err(prev.clone());
        }
        let res = self.apply_parsed_batch_inner(batch);
        if let Err(err) = res {
            return Err(self.fuse(err));
        }
        Ok(())
    }

    fn apply_parsed_batch_inner(&mut self, batch: PatchBatch) -> Result<(), ReplayError> {
        let Some(seq) = batch.seq else {
            return Err(ReplayError::InvalidBatchSequence(
                "missing numeric seq field".to_owned(),
            ));
        };

        // `seq` increments iff `!ops.is_empty() || phase == Complete`.
        // Rejecting empty provisional batches also prevents zero-op batch-churn DoS.
        if batch.phase == BatchPhase::Provisional && batch.ops.is_empty() {
            return Err(ReplayError::InvalidBatchSequence(
                "provisional batch must not have empty ops".to_owned(),
            ));
        }

        if self.total_ops_applied.saturating_add(batch.ops.len()) > self.opts.limits.max_replay_ops
        {
            return Err(ReplayError::MaxOpsExceeded);
        }

        let is_comp = batch.is_complete();

        match (&self.framing, batch.doc_index) {
            (FramingMode::Unknown, None) => {
                if seq != 0 {
                    return Err(ReplayError::InvalidBatchSequence(format!(
                        "expected initial seq 0, got {seq}"
                    )));
                }
                let mut working = self.new_doc_engine();
                Self::apply_ops_fused(&mut working, &batch.ops, &mut self.shift_meter)?;
                if is_comp && !working.has_root() {
                    return Err(ReplayError::InvalidBatchSequence(
                        "complete batch on document with no root operation".to_owned(),
                    ));
                }
                self.active_engine = working;
                self.total_ops_applied += batch.ops.len();
                self.framing = FramingMode::SingleDoc {
                    expected_seq: 1,
                    saw_any_batch: true,
                    completed: is_comp,
                };
            }
            (
                FramingMode::SingleDoc {
                    expected_seq,
                    saw_any_batch,
                    completed,
                },
                None,
            ) => {
                let cur_expected = *expected_seq;
                let cur_saw = *saw_any_batch;
                if *completed {
                    return Err(ReplayError::InvalidBatchSequence(
                        "trailing batch after single-document completion".to_owned(),
                    ));
                }
                if seq != cur_expected {
                    return Err(ReplayError::InvalidBatchSequence(format!(
                        "expected seq {cur_expected}, got {seq}"
                    )));
                }
                Self::apply_ops_fused(&mut self.active_engine, &batch.ops, &mut self.shift_meter)?;
                if is_comp && !self.active_engine.has_root() {
                    return Err(ReplayError::InvalidBatchSequence(
                        "complete batch on document with no root operation".to_owned(),
                    ));
                }
                self.total_ops_applied += batch.ops.len();
                self.framing = FramingMode::SingleDoc {
                    expected_seq: cur_expected + 1,
                    saw_any_batch: cur_saw,
                    completed: is_comp,
                };
            }
            (FramingMode::SingleDoc { .. }, Some(_)) => {
                return Err(ReplayError::InvalidBatchSequence(
                    "cannot mix doc_index batches into single-document log".to_owned(),
                ));
            }
            (FramingMode::Unknown, Some(doc_idx)) => {
                if doc_idx != 0 {
                    return Err(ReplayError::InvalidBatchSequence(format!(
                        "expected initial doc_index 0, got {doc_idx}"
                    )));
                }
                if seq != 0 {
                    return Err(ReplayError::InvalidBatchSequence(format!(
                        "expected initial seq 0 for doc_index 0, got {seq}"
                    )));
                }
                let mut working = self.new_doc_engine();
                Self::apply_ops_fused(&mut working, &batch.ops, &mut self.shift_meter)?;
                if is_comp && !working.has_root() {
                    return Err(ReplayError::InvalidBatchSequence(
                        "complete batch on doc_index 0 with no root operation".to_owned(),
                    ));
                }
                self.total_ops_applied += batch.ops.len();
                if is_comp {
                    let doc_bytes = working.document_bytes();
                    let next_cum = self
                        .completed_docs_bytes
                        .checked_add(doc_bytes)
                        .ok_or(ReplayError::MaxDocBytesExceeded)?;
                    if next_cum > self.opts.limits.max_replay_doc_bytes {
                        return Err(ReplayError::MaxDocBytesExceeded);
                    }
                    self.completed_docs_bytes = next_cum;
                    self.completed_docs.push(working.into_document());
                    self.active_engine = self.new_doc_engine();
                } else {
                    self.active_engine = working;
                }
                self.framing = FramingMode::MultiDoc {
                    current_doc_index: 0,
                    expected_seq: 1,
                    current_doc_completed: is_comp,
                };
            }
            (FramingMode::MultiDoc { .. }, None) => {
                return Err(ReplayError::InvalidBatchSequence(
                    "missing doc_index in multi-document log".to_owned(),
                ));
            }
            (
                FramingMode::MultiDoc {
                    current_doc_index,
                    expected_seq,
                    current_doc_completed,
                },
                Some(doc_idx),
            ) => {
                let cur_doc = *current_doc_index;
                let cur_seq = *expected_seq;
                let cur_done = *current_doc_completed;

                if doc_idx == cur_doc {
                    if cur_done {
                        return Err(ReplayError::InvalidBatchSequence(format!(
                            "duplicate batch for already completed doc_index {doc_idx}"
                        )));
                    }
                    if seq != cur_seq {
                        return Err(ReplayError::InvalidBatchSequence(format!(
                            "expected seq {cur_seq} for doc_index {doc_idx}, got {seq}"
                        )));
                    }
                    Self::apply_ops_fused(
                        &mut self.active_engine,
                        &batch.ops,
                        &mut self.shift_meter,
                    )?;
                    if is_comp && !self.active_engine.has_root() {
                        return Err(ReplayError::InvalidBatchSequence(format!(
                            "complete batch on doc_index {doc_idx} with no root operation"
                        )));
                    }
                    self.total_ops_applied += batch.ops.len();
                    if is_comp {
                        let doc_bytes = self.active_engine.document_bytes();
                        let next_cum = self
                            .completed_docs_bytes
                            .checked_add(doc_bytes)
                            .ok_or(ReplayError::MaxDocBytesExceeded)?;
                        if next_cum > self.opts.limits.max_replay_doc_bytes {
                            return Err(ReplayError::MaxDocBytesExceeded);
                        }
                        self.completed_docs_bytes = next_cum;
                        let next_eng = self.new_doc_engine();
                        let finished = std::mem::replace(&mut self.active_engine, next_eng);
                        self.completed_docs.push(finished.into_document());
                    }
                    self.framing = FramingMode::MultiDoc {
                        current_doc_index: cur_doc,
                        expected_seq: cur_seq + 1,
                        current_doc_completed: is_comp,
                    };
                } else if doc_idx == cur_doc + 1 {
                    if !cur_done {
                        return Err(ReplayError::InvalidBatchSequence(format!(
                            "doc_index {doc_idx} started before doc_index {cur_doc} completed"
                        )));
                    }
                    if seq != 0 {
                        return Err(ReplayError::InvalidBatchSequence(format!(
                            "expected seq 0 at start of doc_index {doc_idx}, got {seq}"
                        )));
                    }
                    let mut working = self.new_doc_engine();
                    Self::apply_ops_fused(&mut working, &batch.ops, &mut self.shift_meter)?;
                    if is_comp && !working.has_root() {
                        return Err(ReplayError::InvalidBatchSequence(format!(
                            "complete batch on doc_index {doc_idx} with no root operation"
                        )));
                    }
                    self.total_ops_applied += batch.ops.len();
                    if is_comp {
                        let doc_bytes = working.document_bytes();
                        let next_cum = self
                            .completed_docs_bytes
                            .checked_add(doc_bytes)
                            .ok_or(ReplayError::MaxDocBytesExceeded)?;
                        if next_cum > self.opts.limits.max_replay_doc_bytes {
                            return Err(ReplayError::MaxDocBytesExceeded);
                        }
                        self.completed_docs_bytes = next_cum;
                        self.completed_docs.push(working.into_document());
                        self.active_engine = self.new_doc_engine();
                    } else {
                        self.active_engine = working;
                    }
                    self.framing = FramingMode::MultiDoc {
                        current_doc_index: doc_idx,
                        expected_seq: 1,
                        current_doc_completed: is_comp,
                    };
                } else {
                    return Err(ReplayError::InvalidBatchSequence(format!(
                        "non-monotone doc_index transition {cur_doc} -> {doc_idx}"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Finalizes the replay session, returning one `JsonValue` per document.
    /// Rejects logs lacking terminal `"phase":"complete"` unless `allow_provisional` is true.
    pub fn finish(mut self) -> Result<Vec<JsonValue>, ReplayError> {
        if let Some(prev) = self.failed {
            return Err(prev);
        }
        match self.framing {
            FramingMode::Unknown => Err(ReplayError::IncompleteStream),
            FramingMode::SingleDoc {
                saw_any_batch,
                completed,
                ..
            } => {
                if !saw_any_batch
                    || !self.active_engine.has_root()
                    || (!completed && !self.opts.allow_provisional)
                {
                    return Err(ReplayError::IncompleteStream);
                }
                Ok(vec![self.active_engine.into_document()])
            }
            FramingMode::MultiDoc {
                current_doc_completed,
                ..
            } => {
                if !current_doc_completed {
                    if self.opts.allow_provisional && self.active_engine.has_root() {
                        self.completed_docs.push(self.active_engine.into_document());
                    } else {
                        return Err(ReplayError::IncompleteStream);
                    }
                }
                Ok(self.completed_docs)
            }
        }
    }

    /// Streams bounded NDJSON lines from any `Read` without unbounded line buffering,
    /// using the default [`ArrayShiftLimit`].
    pub fn replay_reader<R: Read>(
        reader: R,
        opts: ReplayOptions,
    ) -> Result<Vec<JsonValue>, ReplayError> {
        Self::replay_reader_with_shift_limit(reader, opts, ArrayShiftLimit::default())
    }

    /// Streams bounded NDJSON lines from any `Read` without unbounded line buffering,
    /// enforcing an explicit validated per-session [`ArrayShiftLimit`] across all documents.
    pub fn replay_reader_with_shift_limit<R: Read>(
        reader: R,
        opts: ReplayOptions,
        limit: ArrayShiftLimit,
    ) -> Result<Vec<JsonValue>, ReplayError> {
        let mut replayer = Self::with_shift_limit(opts, limit);
        for_each_bounded_line(reader, opts.limits.max_replay_line_bytes, |line| {
            replayer.push_ndjson_line(line)
        })?;
        replayer.finish()
    }
}

fn parse_u64_strict(num: &JsonNumber) -> Option<u64> {
    match num {
        JsonNumber::U64(u) => Some(*u),
        JsonNumber::I64(i) if *i >= 0 => Some(*i as u64),
        JsonNumber::Raw(s) => {
            if s.as_ref() == "0" {
                Some(0)
            } else if s.bytes().next().is_some_and(|b| (b'1'..=b'9').contains(&b))
                && s.bytes().all(|b| b.is_ascii_digit())
            {
                s.parse::<u64>().ok()
            } else {
                None
            }
        }
        _ => None,
    }
}

fn parse_untrusted_batch_line(
    line: &[u8],
    limits: &ReplayLimits,
) -> Result<PatchBatch, ReplayError> {
    let cfg = ParserConfig {
        output_mode: OutputMode::EventsOnly,
        string_emit_mode: StringEmitMode::Atomic,
        duplicate_keys: DuplicateKeyPolicy::RejectDuplicate,
        // RawLexeme preserves exact integers, `-0`, and RawLexeme values like `1e400` verbatim!
        number_mode: NumberMode::RawLexeme,
        retain_document_tree: true,
        allow_utf8_bom: false,
        limits: ParserLimits {
            // Batch wrapper adds 2 container levels (`{ "ops": [ { "value": ... } ] }`)
            max_depth: limits.max_depth.saturating_add(4),
            max_string_bytes: limits.max_replay_line_bytes,
            max_number_bytes: 4096,
            max_object_keys: 65_536,
            max_pointer_bytes: 65_536,
            max_total_input_bytes: limits.max_replay_line_bytes as u64,
            max_sse_line_bytes: 262_144,
            max_sse_event_bytes: 16_777_216,
            max_emitted_bytes: u64::MAX,
        },
        ..ParserConfig::default()
    };

    let mut parser = PartialJsonPatcher::new(cfg);
    if let Err(e) = parser.push(line) {
        return Err(map_parse_err_to_replay(e));
    }
    let (_, doc_opt) = parser.finish().map_err(map_parse_err_to_replay)?;
    let root_val = doc_opt.expect("retain_document_tree is true").into_value();
    let Some(obj) = root_val.as_object() else {
        return Err(ReplayError::InvalidBatchJson(
            "batch line must be a JSON object".to_owned(),
        ));
    };

    for key in obj.keys() {
        if !matches!(key.as_str(), "doc_index" | "seq" | "phase" | "ops") {
            return Err(ReplayError::InvalidBatchJson(format!(
                "unexpected batch key {key:?}"
            )));
        }
    }

    let doc_index = match obj.get("doc_index") {
        None => None,
        Some(JsonValue::Number(n)) => Some(parse_u64_strict(n).ok_or_else(|| {
            ReplayError::InvalidBatchJson("doc_index must be non-negative integer".to_owned())
        })?),
        Some(_) => {
            return Err(ReplayError::InvalidBatchJson(
                "doc_index must be integer".to_owned(),
            ));
        }
    };

    let seq = match obj.get("seq") {
        Some(JsonValue::Number(n)) => parse_u64_strict(n).ok_or_else(|| {
            ReplayError::InvalidBatchJson("seq must be non-negative integer".to_owned())
        })?,
        _ => {
            return Err(ReplayError::InvalidBatchJson(
                "missing or invalid seq".to_owned(),
            ));
        }
    };

    let phase = match obj.get("phase").and_then(JsonValue::as_str) {
        Some("provisional") => BatchPhase::Provisional,
        Some("complete") => BatchPhase::Complete,
        _ => {
            return Err(ReplayError::InvalidBatchJson(
                "phase must be \"provisional\" or \"complete\"".to_owned(),
            ));
        }
    };

    let Some(ops_arr) = obj.get("ops").and_then(JsonValue::as_array) else {
        return Err(ReplayError::InvalidBatchJson(
            "missing or invalid ops array".to_owned(),
        ));
    };

    if ops_arr.len() > limits.max_replay_ops {
        return Err(ReplayError::MaxOpsExceeded);
    }

    let mut ops = Vec::with_capacity(ops_arr.len());
    for item in ops_arr {
        let Some(op_obj) = item.as_object() else {
            return Err(ReplayError::InvalidBatchJson(
                "patch item must be an object".to_owned(),
            ));
        };
        for k in op_obj.keys() {
            if !matches!(k.as_str(), "op" | "path" | "value") {
                return Err(ReplayError::DisallowedOp);
            }
        }
        let Some(op_kind) = op_obj.get("op").and_then(JsonValue::as_str) else {
            return Err(ReplayError::InvalidBatchJson(
                "missing string op field".to_owned(),
            ));
        };
        if !matches!(op_kind, "add" | "replace") {
            return Err(ReplayError::DisallowedOp);
        }
        let Some(path) = op_obj.get("path").and_then(JsonValue::as_str) else {
            return Err(ReplayError::InvalidBatchJson(
                "missing string path field".to_owned(),
            ));
        };
        let Some(val) = op_obj.get("value") else {
            return Err(ReplayError::InvalidBatchJson(
                "missing value field".to_owned(),
            ));
        };
        let cloned_val = val.clone();
        if op_kind == "add" {
            ops.push(PatchOp::Add {
                path: path.to_owned(),
                value: cloned_val,
            });
        } else {
            ops.push(PatchOp::Replace {
                path: path.to_owned(),
                value: cloned_val,
            });
        }
    }

    Ok(PatchBatch {
        doc_index,
        seq: Some(seq),
        phase,
        ops,
    })
}

fn map_parse_err_to_replay(err: crate::ParseError) -> ReplayError {
    match err.code {
        crate::ErrorCode::MaxDepthExceeded => ReplayError::MaxDepthExceeded,
        crate::ErrorCode::MaxInputBytesExceeded | crate::ErrorCode::MaxStringBytesExceeded => {
            ReplayError::MaxLineBytesExceeded
        }
        _ => ReplayError::InvalidBatchJson(err.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value::{
        disable_and_read_test_clone_stats, reset_and_enable_test_clone_stats, JsonNumber,
    };
    use std::collections::BTreeMap;

    #[test]
    fn bounded_replay_work_and_transactional_rollback_without_whole_doc_clones() {
        // Build initial document with a 64 KiB string and a 1,000-element array:
        let mut init_map = BTreeMap::new();
        init_map.insert("a".to_owned(), JsonValue::Number(JsonNumber::U64(0)));
        init_map.insert("s".to_owned(), JsonValue::String("x".repeat(65_536)));
        init_map.insert(
            "arr".to_owned(),
            JsonValue::Array(
                (0..1_000)
                    .map(|i| JsonValue::Number(JsonNumber::U64(i)))
                    .collect(),
            ),
        );
        let init_doc = JsonValue::Object(init_map);

        // 1. BatchLogReplayer: N = 1,000 single-op batches must NOT snapshot the 64 KiB + 1,000-item document!
        let mut replayer = BatchLogReplayer::new(ReplayOptions::default());
        replayer
            .apply_parsed_batch(PatchBatch {
                doc_index: None,
                seq: Some(0),
                phase: BatchPhase::Provisional,
                ops: vec![PatchOp::Add {
                    path: String::new(),
                    value: init_doc.clone(),
                }],
            })
            .unwrap();

        let batches_n = 1_000u64;
        reset_and_enable_test_clone_stats();
        for k in 1..=batches_n {
            replayer
                .apply_parsed_batch(PatchBatch {
                    doc_index: None,
                    seq: Some(k),
                    phase: BatchPhase::Provisional,
                    ops: vec![PatchOp::Replace {
                        path: "/a".to_owned(),
                        value: JsonValue::Number(JsonNumber::U64(k)),
                    }],
                })
                .unwrap();
        }
        replayer
            .apply_parsed_batch(PatchBatch {
                doc_index: None,
                seq: Some(batches_n + 1),
                phase: BatchPhase::Complete,
                ops: Vec::new(),
            })
            .unwrap();
        let stats_log = disable_and_read_test_clone_stats();
        let docs = replayer.finish().unwrap();
        assert_eq!(docs.len(), 1);
        assert_eq!(
            docs[0].as_object().unwrap().get("a"),
            Some(&JsonValue::Number(JsonNumber::U64(batches_n)))
        );
        // Each `replace /a k` clones only 1 scalar node and 0 string bytes!
        assert_eq!(
            stats_log.cloned_string_bytes, 0,
            "BatchLogReplayer cloned {} string bytes across {batches_n} scalar batches",
            stats_log.cloned_string_bytes
        );
        assert!(
            stats_log.cloned_nodes <= (batches_n as usize) + 4,
            "BatchLogReplayer cloned {} nodes across {batches_n} scalar batches",
            stats_log.cloned_nodes
        );

        // 2. ReplayEngine::apply_ops: 200 multi-op batches + failing multi-op rollback must avoid per-batch whole-document clones!
        let mut engine = ReplayEngine::new(ReplayLimits::default());
        engine
            .apply_op(&PatchOp::Add {
                path: String::new(),
                value: init_doc,
            })
            .unwrap();

        reset_and_enable_test_clone_stats();
        for k in 1..=200u64 {
            engine
                .apply_ops(&[
                    PatchOp::Replace {
                        path: "/a".to_owned(),
                        value: JsonValue::Number(JsonNumber::U64(k)),
                    },
                    PatchOp::Replace {
                        path: "/arr/0".to_owned(),
                        value: JsonValue::Number(JsonNumber::U64(k * 2)),
                    },
                ])
                .unwrap();
        }
        let stats_eng = disable_and_read_test_clone_stats();
        assert_eq!(
            stats_eng.cloned_string_bytes, 0,
            "ReplayEngine::apply_ops cloned {} string bytes across 200 2-op batches",
            stats_eng.cloned_string_bytes
        );
        assert!(
            stats_eng.cloned_nodes <= 410,
            "ReplayEngine::apply_ops cloned {} nodes across 200 2-op batches",
            stats_eng.cloned_nodes
        );

        // Verify LIFO rollback across object insert, object overwrite, array middle insert, array replace, then error:
        let snap_before = engine.document().clone();
        let bytes_before = engine.document_bytes();
        let ops_before = engine.ops_applied();

        reset_and_enable_test_clone_stats();
        let rb_err = engine
            .apply_ops(&[
                PatchOp::Add {
                    path: "/temp_key".to_owned(),
                    value: JsonValue::Object(BTreeMap::new()),
                },
                PatchOp::Add {
                    path: "/temp_key/nested".to_owned(),
                    value: JsonValue::Bool(true),
                },
                PatchOp::Replace {
                    path: "/a".to_owned(),
                    value: JsonValue::Number(JsonNumber::U64(999_999)),
                },
                PatchOp::Add {
                    path: "/arr/5".to_owned(),
                    value: JsonValue::Number(JsonNumber::U64(777)),
                },
                PatchOp::Replace {
                    path: "/arr/10".to_owned(),
                    value: JsonValue::Null,
                },
                PatchOp::Add {
                    path: "/missing_parent/child".to_owned(),
                    value: JsonValue::Null,
                },
            ])
            .unwrap_err();
        let stats_rb = disable_and_read_test_clone_stats();
        assert_eq!(rb_err, ReplayError::MissingParentPointer);
        assert_eq!(stats_rb.cloned_string_bytes, 0);
        assert!(stats_rb.cloned_nodes <= 10);
        assert_eq!(engine.document(), &snap_before);
        assert_eq!(engine.document_bytes(), bytes_before);
        assert_eq!(engine.ops_applied(), ops_before);
    }
}
