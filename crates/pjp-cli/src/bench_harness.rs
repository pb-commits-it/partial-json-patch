//! Reproducible two-sweep CPU & memory benchmark harness.
//!
//! Features:
//! - Deterministic zero-download workloads (`W1_structured_records`, `W2_single_string`,
//!   `W3_utf8_escapes_surrogates`, `W4_sse_toolcall`, seed `0x504A503632`).
//! - Modes: `mode_p` (`EventsOnly` counting sink), `mode_g` (`GeometricCoalesced(64)` +
//!   canonical UTF-8 NDJSON serialization), `mode_e` (`EveryChunk` + NDJSON serialization),
//!   `full_prefix_baseline` (fair zero-regex full-prefix partial-JSON parser from byte 0),
//!   and `batch_ceiling` (single-shot end-of-stream complete parse).
//! - Deterministic `256 MiB` (`268,435,456` B) preflight analytical byte-work cap emitting
//!   `"status": "skipped_analytical_budget"` with exact `analytical_emitted_bytes`.
//! - Fresh subprocess per active cell (`--single-cell`) measuring Linux `/proc/self/status`
//!   `VmRSS` before allocation and `VmHWM` after completion.
//! - Thermal-pause contamination rejection via `PJP_GUARD_STATE_FILE` (`thermal_pause_count`).

use std::env;
use std::fs;
use std::io::Write;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use partial_json_patch::value::write_json_escaped_str;
use partial_json_patch::{
    apply_full_patch, apply_merge_patch, diff_rfc6902, generate_merge_patch,
    write_full_patch_ops_json, DiffOptions, DuplicateKeyPolicy, FullPatchLimits, JsonNumber,
    JsonValue, MergePatchLimits, MergePatchNullPolicy, NumberMode, OutputMode, ParserConfig,
    ParserLimits, PartialJsonPatcher, ReplayLimits, SchemaLimits, SchemaSpec,
    SchemaToolCallPatcher, SchemaTrackerConfig, SseEnvelopeConfig, SseJsonPatcher, StreamEvent,
    StringEmitMode,
};

pub const ANALYTICAL_BUDGET_BYTES: u128 = 268_435_456; // 256 MiB
const WORKLOAD_SEED: u64 = 0x50_4A50_3632;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkloadId {
    W1StructuredRecords,
    W2SingleString,
    W3Utf8EscapesSurrogates,
    W4SseToolcall,
    W5SchemaToolcallStream,
    W6Rfc6902DiffApplyMerge,
}

impl WorkloadId {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::W1StructuredRecords => "W1_structured_records",
            Self::W2SingleString => "W2_single_string",
            Self::W3Utf8EscapesSurrogates => "W3_utf8_escapes_surrogates",
            Self::W4SseToolcall => "W4_sse_toolcall",
            Self::W5SchemaToolcallStream => "W5_schema_toolcall_stream",
            Self::W6Rfc6902DiffApplyMerge => "W6_rfc6902_diff_apply_merge",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "W1_structured_records" => Some(Self::W1StructuredRecords),
            "W2_single_string" => Some(Self::W2SingleString),
            "W3_utf8_escapes_surrogates" => Some(Self::W3Utf8EscapesSurrogates),
            "W4_sse_toolcall" => Some(Self::W4SseToolcall),
            "W5_schema_toolcall_stream" => Some(Self::W5SchemaToolcallStream),
            "W6_rfc6902_diff_apply_merge" => Some(Self::W6Rfc6902DiffApplyMerge),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BenchMode {
    ModeP,
    ModeG,
    ModeE,
    FullPrefixBaseline,
    BatchCeiling,
    SchemaStream,
    DiffApplyMerge,
}

impl BenchMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ModeP => "mode_p",
            Self::ModeG => "mode_g",
            Self::ModeE => "mode_e",
            Self::FullPrefixBaseline => "full_prefix_baseline",
            Self::BatchCeiling => "batch_ceiling",
            Self::SchemaStream => "schema_stream",
            Self::DiffApplyMerge => "diff_apply_merge",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "mode_p" => Some(Self::ModeP),
            "mode_g" => Some(Self::ModeG),
            "mode_e" => Some(Self::ModeE),
            "full_prefix_baseline" => Some(Self::FullPrefixBaseline),
            "batch_ceiling" => Some(Self::BatchCeiling),
            "schema_stream" => Some(Self::SchemaStream),
            "diff_apply_merge" => Some(Self::DiffApplyMerge),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CellSpec {
    pub sweep: String,
    pub workload: WorkloadId,
    pub mode: BenchMode,
    pub input_bytes: usize,
    pub chunk_bytes: usize,
}

impl CellSpec {
    pub fn encode_arg(&self) -> String {
        format!(
            "{}:{}:{}:{}:{}",
            self.sweep,
            self.workload.as_str(),
            self.mode.as_str(),
            self.input_bytes,
            self.chunk_bytes
        )
    }

    pub fn decode_arg(s: &str) -> Option<Self> {
        let parts: Vec<&str> = s.split(':').collect();
        if parts.len() != 5 {
            return None;
        }
        Some(Self {
            sweep: parts[0].to_owned(),
            workload: WorkloadId::from_name(parts[1])?,
            mode: BenchMode::from_name(parts[2])?,
            input_bytes: parts[3].parse().ok()?,
            chunk_bytes: parts[4].parse().ok()?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct CellResult {
    pub status: &'static str,
    pub sweep: String,
    pub language: &'static str,
    pub mode: &'static str,
    pub workload: &'static str,
    pub input_stream_bytes: usize,
    pub inner_json_bytes: usize,
    pub chunk_size_bytes: usize,
    pub chunk_count: usize,
    pub analytical_work_bytes: u128,
    pub analytical_emitted_bytes: u128,
    pub emitted_ops_or_events: u64,
    pub serialized_output_bytes: u64,
    pub output_to_input_ratio: f64,
    pub median_wall_ns: u64,
    pub p25_wall_ns: u64,
    pub p75_wall_ns: u64,
    pub min_wall_ns: u64,
    pub max_wall_ns: u64,
    pub median_in_memory_wall_ns: u64,
    pub median_thread_cpu_ns: u64,
    pub ns_per_input_byte: f64,
    pub ns_per_emitted_byte: f64,
    pub input_throughput_mib_s: f64,
    pub process_vmhwm_bytes: u64,
    pub delta_vmhwm_bytes: u64,
    pub discarded_pause_iterations: u64,
}

impl CellResult {
    pub fn write_json(&self, out: &mut Vec<u8>) {
        out.push(b'{');
        let mut field_str = |k: &str, v: &str, comma: bool| {
            if comma {
                out.push(b',');
            }
            write_json_escaped_str(k, out);
            out.push(b':');
            write_json_escaped_str(v, out);
        };
        field_str("status", self.status, false);
        field_str("sweep", &self.sweep, true);
        field_str("language", self.language, true);
        field_str("mode", self.mode, true);
        field_str("workload", self.workload, true);

        let rest = format!(
            ",\"input_stream_bytes\":{},\"inner_json_bytes\":{},\"chunk_size_bytes\":{},\
             \"chunk_count\":{},\"analytical_work_bytes\":{},\"analytical_emitted_bytes\":{},\
             \"emitted_ops_or_events\":{},\"serialized_output_bytes\":{},\
             \"output_to_input_ratio\":{:.6},\"median_wall_ns\":{},\"p25_wall_ns\":{},\
             \"p75_wall_ns\":{},\"min_wall_ns\":{},\"max_wall_ns\":{},\
             \"median_in_memory_wall_ns\":{},\"median_thread_cpu_ns\":{},\
             \"ns_per_input_byte\":{:.6},\"ns_per_emitted_byte\":{:.6},\
             \"input_throughput_mib_s\":{:.4},\"process_vmhwm_bytes\":{},\
             \"delta_vmhwm_bytes\":{},\"discarded_pause_iterations\":{}",
            self.input_stream_bytes,
            self.inner_json_bytes,
            self.chunk_size_bytes,
            self.chunk_count,
            self.analytical_work_bytes,
            self.analytical_emitted_bytes,
            self.emitted_ops_or_events,
            self.serialized_output_bytes,
            self.output_to_input_ratio,
            self.median_wall_ns,
            self.p25_wall_ns,
            self.p75_wall_ns,
            self.min_wall_ns,
            self.max_wall_ns,
            self.median_in_memory_wall_ns,
            self.median_thread_cpu_ns,
            self.ns_per_input_byte,
            self.ns_per_emitted_byte,
            self.input_throughput_mib_s,
            self.process_vmhwm_bytes,
            self.delta_vmhwm_bytes,
            self.discarded_pause_iterations
        );
        out.extend_from_slice(rest.as_bytes());
        out.push(b'}');
    }
}

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// Generates deterministic workload bytes of exact length `target_bytes` along with `inner_json_bytes`.
pub fn generate_workload(workload: WorkloadId, target_bytes: usize) -> (Vec<u8>, usize) {
    assert!(target_bytes >= 256, "target_bytes must be >= 256");
    let mut rng = SplitMix64::new(WORKLOAD_SEED ^ (target_bytes as u64));

    match workload {
        WorkloadId::W1StructuredRecords => {
            let mut out = Vec::with_capacity(target_bytes);
            out.push(b'[');
            let mut idx = 0u64;
            loop {
                let score = (rng.next_u64() % 10_000) as f64 / 10.0;
                let active = (idx & 1) == 0;
                let rec = format!(
                    "{{\"id\":{idx},\"name\":\"rec_{idx:06}\",\"active\":{active},\"score\":{score:.1},\"tags\":[\"alpha\",\"beta\"]}}"
                );
                let sep_len = usize::from(idx > 0);
                // Reserve at least 1 byte for closing `]`
                if out.len() + sep_len + rec.len() + 1 > target_bytes {
                    break;
                }
                if idx > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(rec.as_bytes());
                idx += 1;
            }
            while out.len() + 1 < target_bytes {
                out.push(b' ');
            }
            out.push(b']');
            assert_eq!(out.len(), target_bytes);
            (out, target_bytes)
        }
        WorkloadId::W2SingleString => {
            let mut out = Vec::with_capacity(target_bytes);
            out.push(b'"');
            let body_len = target_bytes - 2;
            for i in 0..body_len {
                out.push(b'a' + ((i % 26) as u8));
            }
            out.push(b'"');
            assert_eq!(out.len(), target_bytes);
            (out, target_bytes)
        }
        WorkloadId::W3Utf8EscapesSurrogates => {
            let tokens: &[&[u8]] = &[
                "\"café_€_😀_\\n_\\\"_\\uD83D\\uDE00\"".as_bytes(),
                "\"αβγ_\\t_\\\\_\\u0041_🚀\"".as_bytes(),
                "\"line1\\r\\nline2_\\uD83D\\uDE80_end\"".as_bytes(),
            ];
            let mut out = Vec::with_capacity(target_bytes);
            out.push(b'[');
            let mut idx = 0usize;
            loop {
                let tok = tokens[(rng.next_u64() as usize) % tokens.len()];
                let sep_len = usize::from(idx > 0);
                if out.len() + sep_len + tok.len() + 1 > target_bytes {
                    break;
                }
                if idx > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(tok);
                idx += 1;
            }
            while out.len() + 1 < target_bytes {
                out.push(b' ');
            }
            out.push(b']');
            assert_eq!(out.len(), target_bytes);
            (out, target_bytes)
        }
        WorkloadId::W4SseToolcall => {
            // Build inner JSON object `{"items":["v00000", ...]}` wrapped in OpenAI SSE frames
            let done_frame = b"data: [DONE]\r\n\r\n";
            let open_env_prefix = b"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"";
            let open_env_suffix = b"\"}}]}}]}\r\n\r\n";

            let mut frames = Vec::with_capacity(target_bytes);
            let mut inner_bytes = 0usize;

            let push_frag = |frag_raw_json: &str,
                             escaped_in_env: &str,
                             dst: &mut Vec<u8>,
                             inner_acc: &mut usize| {
                dst.extend_from_slice(open_env_prefix);
                dst.extend_from_slice(escaped_in_env.as_bytes());
                dst.extend_from_slice(open_env_suffix);
                *inner_acc += frag_raw_json.len();
            };

            push_frag(
                "{\"items\":[",
                "{\\\"items\\\":[",
                &mut frames,
                &mut inner_bytes,
            );
            let close_frame_len = open_env_prefix.len() + 2 + open_env_suffix.len(); // `]}`
            let mut idx = 0usize;
            loop {
                let raw_tok = if idx == 0 {
                    format!("\"item_{idx:05}\"")
                } else {
                    format!(",\"item_{idx:05}\"")
                };
                let esc_tok = raw_tok.replace('"', "\\\"");
                let candidate_len = open_env_prefix.len() + esc_tok.len() + open_env_suffix.len();
                // Leave room for closing frame + done_frame + at least 4 bytes for optional comment pad
                if frames.len() + candidate_len + close_frame_len + done_frame.len() + 4
                    > target_bytes
                {
                    break;
                }
                push_frag(&raw_tok, &esc_tok, &mut frames, &mut inner_bytes);
                idx += 1;
            }
            push_frag("]}", "]}", &mut frames, &mut inner_bytes);
            frames.extend_from_slice(done_frame);

            let mut out = Vec::with_capacity(target_bytes);
            let rem = target_bytes - frames.len();
            if rem >= 2 {
                out.push(b':');
                out.resize(out.len() + (rem - 2), b'p');
                out.push(b'\n');
            } else if rem == 1 {
                out.push(b'\n');
            }
            out.extend_from_slice(&frames);
            assert_eq!(out.len(), target_bytes);
            (out, inner_bytes)
        }
        WorkloadId::W5SchemaToolcallStream => {
            let kinds = ["patch", "create", "delete"];
            let mut out = Vec::with_capacity(target_bytes);
            out.extend_from_slice(b"{\"tool\":\"batch_edit\",\"version\":2,\"items\":[");
            let mut idx = 0usize;
            loop {
                let lines = (rng.next_u64() % 5000) + 1;
                let kind = kinds[idx % kinds.len()];
                let rec = format!(
                    "{{\"id\":{idx},\"path\":\"src/mod_{idx:05}.rs\",\"lines\":{lines},\"kind\":\"{kind}\"}}"
                );
                let sep_len = usize::from(idx > 0);
                // Reserve 2 bytes for closing `]}`
                if out.len() + sep_len + rec.len() + 2 > target_bytes {
                    break;
                }
                if idx > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(rec.as_bytes());
                idx += 1;
            }
            while out.len() + 2 < target_bytes {
                out.push(b' ');
            }
            out.extend_from_slice(b"]}");
            assert_eq!(out.len(), target_bytes);
            (out, target_bytes)
        }
        WorkloadId::W6Rfc6902DiffApplyMerge => {
            let mut out = Vec::with_capacity(target_bytes);
            out.extend_from_slice(b"{\"meta\":{\"rev\":1,\"env\":\"prod\"},\"records\":{");
            let mut idx = 0usize;
            loop {
                let v = rng.next_u64() % 100_000;
                let flag = (idx & 1) == 0;
                let rec = format!(
                    "\"r{idx:05}\":{{\"v\":{v},\"tag\":\"t_{:02}\",\"flag\":{flag}}}",
                    idx % 32
                );
                let sep_len = usize::from(idx > 0);
                // Reserve 2 bytes for closing `}}`
                if out.len() + sep_len + rec.len() + 2 > target_bytes {
                    break;
                }
                if idx > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(rec.as_bytes());
                idx += 1;
            }
            while out.len() + 2 < target_bytes {
                out.push(b' ');
            }
            out.extend_from_slice(b"}}");
            assert_eq!(out.len(), target_bytes);
            (out, target_bytes)
        }
    }
}

const W5_SCHEMA_JSON: &[u8] = br#"{"type":"object","properties":{"tool":{"type":"string","minLength":1,"maxLength":64},"version":{"type":"integer","minimum":1,"maximum":10},"items":{"type":"array","items":{"type":"object","properties":{"id":{"type":"integer","minimum":0},"path":{"type":"string","minLength":1,"maxLength":128},"lines":{"type":"integer","minimum":0,"maximum":100000},"kind":{"type":"string","enum":["patch","create","delete"]}},"required":["id","path","lines","kind"],"additionalProperties":false}}},"required":["tool","version","items"],"additionalProperties":false}"#;

fn build_w6_doc_pair(from_bytes: &[u8]) -> (JsonValue, JsonValue) {
    let cfg = ParserConfig {
        output_mode: OutputMode::EventsOnly,
        string_emit_mode: StringEmitMode::Atomic,
        duplicate_keys: DuplicateKeyPolicy::RejectDuplicate,
        number_mode: NumberMode::RawLexeme,
        retain_document_tree: true,
        limits: ParserLimits {
            max_emitted_bytes: u64::MAX,
            ..ParserLimits::default()
        },
        ..ParserConfig::default()
    };
    let mut p = PartialJsonPatcher::new(cfg);
    p.push(from_bytes).expect("valid W6 from JSON");
    let (_, doc_opt) = p.finish().expect("valid W6 from finish");
    let from_doc = doc_opt.expect("retained").into_value();
    let mut to_doc = from_doc.clone();
    if let JsonValue::Object(root_map) = &mut to_doc {
        if let Some(JsonValue::Object(meta)) = root_map.get_mut("meta") {
            meta.insert(
                "rev".to_owned(),
                JsonValue::Number(JsonNumber::Raw("2".into())),
            );
        }
        if let Some(JsonValue::Object(records)) = root_map.get_mut("records") {
            let keys: Vec<String> = records.keys().cloned().collect();
            let mut to_remove = Vec::new();
            for (idx, k) in keys.iter().enumerate() {
                if idx % 50 == 1 {
                    to_remove.push(k.clone());
                } else if idx % 10 == 0 {
                    if let Some(JsonValue::Object(rec)) = records.get_mut(k) {
                        rec.insert(
                            "v".to_owned(),
                            JsonValue::Number(JsonNumber::Raw(
                                (idx as u64 + 999_000).to_string().into(),
                            )),
                        );
                    }
                }
            }
            for k in to_remove {
                records.remove(&k);
            }
            let add_count = (keys.len() / 50).max(1);
            for a in 0..add_count {
                let mut rec = std::collections::BTreeMap::new();
                rec.insert("flag".to_owned(), JsonValue::Bool(true));
                rec.insert("tag".to_owned(), JsonValue::String("added".to_owned()));
                rec.insert(
                    "v".to_owned(),
                    JsonValue::Number(JsonNumber::Raw((a as u64).to_string().into())),
                );
                records.insert(format!("z_add_{a:05}"), JsonValue::Object(rec));
            }
        }
    }
    (from_doc, to_doc)
}

/// Computes deterministic preflight `(analytical_work_bytes, analytical_emitted_bytes)`
/// without running the timed loop (preflight analytical-budget guard).
pub fn estimate_analytical_work(spec: &CellSpec) -> (u128, u128) {
    let n = spec.input_bytes as u128;
    let c = (spec.chunk_bytes.max(1)) as u128;

    match spec.mode {
        BenchMode::BatchCeiling => (n, n),
        BenchMode::SchemaStream => (n * 3, n * 2),
        BenchMode::DiffApplyMerge => (n * 4, n),
        BenchMode::ModeP => {
            // Parser work + path-free event sink is strictly O(n)
            let est_events_wire = n * 2;
            (n + est_events_wire, est_events_wire)
        }
        BenchMode::FullPrefixBaseline => {
            // Prefix parser scans `min(k * c, n)` bytes at chunk k = 1..=chunks:
            // exact arithmetic series sum:
            let full_chunks = n / c;
            let series = c * full_chunks * (full_chunks + 1) / 2;
            let tail = if n % c != 0 { n } else { 0 };
            (series + tail, 0)
        }
        BenchMode::ModeG => {
            if spec.workload == WorkloadId::W2SingleString {
                // GeometricCoalesced(64) emits <= 4S value bytes regardless of chunk size!
                let s = n.saturating_sub(2);
                let mut total_emitted = 0u128;
                if s == 0 {
                    total_emitted = 33;
                } else {
                    // Initial preview at min(c, s):
                    let mut k = c.min(s);
                    total_emitted += 31 + 2 + k;
                    while k < s {
                        let step = 64u128.max(k.div_ceil(2));
                        let target = (k + step).min(s);
                        // Advance to chunk boundary covering target:
                        let next_k = (((target + 1).div_ceil(c)) * c)
                            .saturating_sub(1)
                            .min(s)
                            .max(target);
                        total_emitted += 35 + 2 + next_k;
                        k = next_k;
                    }
                }
                (n + total_emitted, total_emitted)
            } else {
                // Structured short-leaf workloads have bounded leaf sizes <= 48 B -> O(n) output
                let est_out = n * 3;
                (n + est_out, est_out)
            }
        }
        BenchMode::ModeE => {
            if spec.workload == WorkloadId::W2SingleString {
                // EveryChunk on a single string of length S = n - 2 emits an add/replace
                // of growing prefix length on EVERY chunk touching the string!
                let s = n.saturating_sub(2);
                let str_updates = s.div_ceil(c).max(1);
                // Sum_{j=1..str_updates} (37 + min(j * c, s))
                let full = s / c;
                let prefix_sum = c * full * (full + 1) / 2 + if s % c != 0 { s } else { 0 };
                let overhead = 37 * str_updates;
                let total_emitted = overhead + prefix_sum;
                (n + total_emitted, total_emitted)
            } else {
                // Short string leaves (<= 48 B): each leaf spans at most min(48, 48/c + 1) updates
                let factor = if c == 1 {
                    8
                } else if c <= 8 {
                    5
                } else {
                    3
                };
                let est_out = n * factor;
                (n + est_out, est_out)
            }
        }
    }
}

/// Fair zero-regex recursive-descent/iterative full-prefix partial-JSON parser
/// that re-scans `prefix` from byte `0` on each arriving chunk and counts parsed nodes/scalars.
fn parse_full_prefix_baseline(prefix: &[u8]) -> u64 {
    let mut i = 0usize;
    let n = prefix.len();
    let mut nodes = 0u64;
    let mut stack: Vec<u8> = Vec::with_capacity(32);

    while i < n {
        let b = prefix[i];
        match b {
            b' ' | b'\t' | b'\n' | b'\r' | b':' | b',' => {
                i += 1;
            }
            b'{' | b'[' => {
                stack.push(b);
                nodes += 1;
                i += 1;
            }
            b'}' | b']' => {
                let _ = stack.pop();
                i += 1;
            }
            b'"' => {
                nodes += 1;
                i += 1;
                while i < n {
                    let c = prefix[i];
                    if c == b'\\' {
                        i = (i + 2).min(n);
                    } else if c == b'"' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
            }
            b'-' | b'0'..=b'9' => {
                nodes += 1;
                i += 1;
                while i < n && matches!(prefix[i], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-') {
                    i += 1;
                }
            }
            b't' => {
                nodes += 1;
                i = (i + 4).min(n);
            }
            b'f' => {
                nodes += 1;
                i = (i + 5).min(n);
            }
            b'n' => {
                nodes += 1;
                i = (i + 4).min(n);
            }
            _ => {
                i += 1;
            }
        }
    }
    nodes + (stack.len() as u64)
}

fn read_proc_status_kb_field(field_prefix: &str) -> u64 {
    let Ok(txt) = fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in txt.lines() {
        if let Some(rest) = line.strip_prefix(field_prefix) {
            let digits: String = rest.chars().filter(char::is_ascii_digit).collect();
            if let Ok(kb) = digits.parse::<u64>() {
                return kb * 1024;
            }
        }
    }
    0
}

/// Reads Linux CFS `se.sum_exec_runtime` (exact milliseconds with 6 decimal places = nanoseconds)
/// from `/proc/thread-self/sched` in 100% safe Rust.
fn read_thread_cpu_ns() -> u64 {
    if let Ok(txt) = fs::read_to_string("/proc/thread-self/sched") {
        for line in txt.lines() {
            if line.trim_start().starts_with("se.sum_exec_runtime") {
                if let Some(colon) = line.find(':') {
                    let val_str = line[colon + 1..].trim();
                    if let Some(dot) = val_str.find('.') {
                        let ms: u64 = val_str[..dot].parse().unwrap_or(0);
                        let frac_str = &val_str[dot + 1..];
                        let mut ns_frac = 0u64;
                        for (idx, ch) in frac_str.bytes().take(6).enumerate() {
                            if ch.is_ascii_digit() {
                                let place = 10u64.pow(5 - idx as u32);
                                ns_frac += ((ch - b'0') as u64) * place;
                            }
                        }
                        return ms.saturating_mul(1_000_000).saturating_add(ns_frac);
                    }
                }
            }
        }
    }
    0
}

fn read_guard_pause_state() -> (u64, bool) {
    let Ok(path) = env::var("PJP_GUARD_STATE_FILE") else {
        return (0, false);
    };
    let Ok(raw) = fs::read_to_string(path) else {
        return (0, false);
    };
    let paused =
        raw.contains("\"own_thermal_paused\": true") || raw.contains("\"own_thermal_paused\":true");
    let mut count = 0u64;
    if let Some(pos) = raw.find("\"thermal_pause_count\"") {
        let after = &raw[pos + 21..];
        if let Some(colon) = after.find(':') {
            let digits: String = after[colon + 1..]
                .chars()
                .skip_while(|c| c.is_whitespace())
                .take_while(char::is_ascii_digit)
                .collect();
            count = digits.parse().unwrap_or(0);
        }
    }
    (count, paused)
}

fn wait_until_not_paused() {
    loop {
        let (_, paused) = read_guard_pause_state();
        if !paused {
            break;
        }
        thread::sleep(Duration::from_millis(200));
    }
}

struct IterOutput {
    wall_ns: u64,
    in_mem_ns: u64,
    cpu_ns: u64,
    ops_or_events: u64,
    serialized_bytes: u64,
}

struct PrebuiltEngineData {
    w5_schema: Option<SchemaSpec>,
    w6_pair: Option<(JsonValue, JsonValue)>,
}

fn run_one_iteration(
    spec: &CellSpec,
    data: &[u8],
    prebuilt: &PrebuiltEngineData,
    sink_buf: &mut Vec<u8>,
) -> IterOutput {
    let max_line = ReplayLimits::default().max_replay_line_bytes;
    let c = spec.chunk_bytes.max(1);
    let t_cpu_0 = read_thread_cpu_ns();
    let t0 = Instant::now();

    let mut ops_or_events = 0u64;
    let mut serialized_bytes = 0u64;

    let in_mem_ns: u64 = match spec.mode {
        BenchMode::ModeP => {
            let cfg = ParserConfig {
                output_mode: OutputMode::EventsOnly,
                retain_document_tree: false,
                limits: ParserLimits {
                    max_emitted_bytes: u64::MAX,
                    ..ParserLimits::default()
                },
                ..ParserConfig::default()
            };
            if spec.workload == WorkloadId::W4SseToolcall {
                let mut sse =
                    SseJsonPatcher::envelope_pointer(cfg, SseEnvelopeConfig::openai_tool_calls());
                for chunk in data.chunks(c) {
                    let out = sse.push(chunk).expect("valid W4 SSE chunk");
                    ops_or_events += out.events.len() as u64;
                    for ev in &out.events {
                        if let StreamEvent::StringAppend { delta, .. } = ev {
                            serialized_bytes += delta.len() as u64;
                        }
                    }
                }
                let (_, fin_ev, _) = sse.finish_with_events().expect("valid W4 SSE finish");
                ops_or_events += fin_ev.len() as u64;
            } else {
                let mut patcher = PartialJsonPatcher::new(cfg);
                for chunk in data.chunks(c) {
                    let out = patcher.push(chunk).expect("valid workload chunk");
                    ops_or_events += out.events.len() as u64;
                    for ev in &out.events {
                        if let StreamEvent::StringAppend { delta, .. } = ev {
                            serialized_bytes += delta.len() as u64;
                        }
                    }
                }
                let (_, fin_ev, _) = patcher.finish_with_events().expect("valid finish");
                ops_or_events += fin_ev.len() as u64;
            }
            t0.elapsed().as_nanos() as u64
        }
        BenchMode::ModeG | BenchMode::ModeE => {
            let str_mode = if spec.mode == BenchMode::ModeG {
                StringEmitMode::GeometricCoalesced {
                    min_delta_bytes: 64,
                }
            } else {
                StringEmitMode::EveryChunk
            };
            let cfg = ParserConfig {
                output_mode: OutputMode::PatchesOnly,
                string_emit_mode: str_mode,
                retain_document_tree: false,
                limits: ParserLimits {
                    max_emitted_bytes: ANALYTICAL_BUDGET_BYTES as u64,
                    ..ParserLimits::default()
                },
                ..ParserConfig::default()
            };
            let mut next_seq = 0u64;
            let mut lines_scratch = Vec::new();
            let mut ser_ns_acc = 0u64;

            if spec.workload == WorkloadId::W4SseToolcall {
                let mut sse =
                    SseJsonPatcher::envelope_pointer(cfg, SseEnvelopeConfig::openai_tool_calls());
                for chunk in data.chunks(c) {
                    let out = sse.push(chunk).expect("valid W4 SSE chunk");
                    let ts0 = Instant::now();
                    for b in &out.batches {
                        ops_or_events += b.ops.len() as u64;
                        lines_scratch.clear();
                        b.write_bounded_ndjson_lines(max_line, &mut next_seq, &mut lines_scratch)
                            .expect("fits line cap");
                        for line in &lines_scratch {
                            sink_buf.clear();
                            sink_buf.extend_from_slice(line);
                            serialized_bytes += sink_buf.len() as u64;
                        }
                    }
                    ser_ns_acc += ts0.elapsed().as_nanos() as u64;
                }
                let (fin_b, _) = sse.finish().expect("valid W4 SSE finish");
                let ts0 = Instant::now();
                ops_or_events += fin_b.ops.len() as u64;
                lines_scratch.clear();
                fin_b
                    .write_bounded_ndjson_lines(max_line, &mut next_seq, &mut lines_scratch)
                    .expect("fits line cap");
                for line in &lines_scratch {
                    sink_buf.clear();
                    sink_buf.extend_from_slice(line);
                    serialized_bytes += sink_buf.len() as u64;
                }
                ser_ns_acc += ts0.elapsed().as_nanos() as u64;
            } else {
                let mut patcher = PartialJsonPatcher::new(cfg);
                for chunk in data.chunks(c) {
                    let out = patcher.push(chunk).expect("valid workload chunk");
                    ops_or_events += out.patches.ops.len() as u64;
                    if !out.patches.ops.is_empty() {
                        let ts0 = Instant::now();
                        lines_scratch.clear();
                        out.patches
                            .write_bounded_ndjson_lines(max_line, &mut next_seq, &mut lines_scratch)
                            .expect("fits line cap");
                        for line in &lines_scratch {
                            sink_buf.clear();
                            sink_buf.extend_from_slice(line);
                            serialized_bytes += sink_buf.len() as u64;
                        }
                        ser_ns_acc += ts0.elapsed().as_nanos() as u64;
                    }
                }
                let (fin_b, _) = patcher.finish().expect("valid finish");
                ops_or_events += fin_b.ops.len() as u64;
                let ts0 = Instant::now();
                lines_scratch.clear();
                fin_b
                    .write_bounded_ndjson_lines(max_line, &mut next_seq, &mut lines_scratch)
                    .expect("fits line cap");
                for line in &lines_scratch {
                    sink_buf.clear();
                    sink_buf.extend_from_slice(line);
                    serialized_bytes += sink_buf.len() as u64;
                }
                ser_ns_acc += ts0.elapsed().as_nanos() as u64;
            }
            let total_ns = t0.elapsed().as_nanos() as u64;
            total_ns.saturating_sub(ser_ns_acc)
        }
        BenchMode::FullPrefixBaseline => {
            let mut acc = Vec::with_capacity(data.len());
            for chunk in data.chunks(c) {
                acc.extend_from_slice(chunk);
                ops_or_events = ops_or_events.wrapping_add(parse_full_prefix_baseline(&acc));
            }
            t0.elapsed().as_nanos() as u64
        }
        BenchMode::SchemaStream => {
            let schema = prebuilt
                .w5_schema
                .as_ref()
                .expect("W5 schema precompiled")
                .clone();
            let parser_cfg = ParserConfig {
                output_mode: OutputMode::EventsOnly,
                string_emit_mode: StringEmitMode::EveryChunk,
                duplicate_keys: DuplicateKeyPolicy::RejectDuplicate,
                number_mode: NumberMode::RawLexeme,
                retain_document_tree: false,
                limits: ParserLimits {
                    max_emitted_bytes: u64::MAX,
                    ..ParserLimits::default()
                },
                ..ParserConfig::default()
            };
            let tracker_cfg = SchemaTrackerConfig {
                retain_completed_values: false,
                ..SchemaTrackerConfig::default()
            };
            let mut patcher =
                SchemaToolCallPatcher::new(schema, parser_cfg, tracker_cfg).expect("valid cfg");
            let mut ser_ns_acc = 0u64;
            for chunk in data.chunks(c) {
                let out = patcher.push(chunk).expect("valid W5 chunk");
                ops_or_events += out.schema_events.len() as u64;
                let ts0 = Instant::now();
                for ev in &out.schema_events {
                    sink_buf.clear();
                    ev.write_canonical_json(sink_buf);
                    sink_buf.push(b'\n');
                    serialized_bytes += sink_buf.len() as u64;
                }
                ser_ns_acc += ts0.elapsed().as_nanos() as u64;
            }
            let fin = patcher.finish().expect("valid W5 finish");
            ops_or_events += fin.schema_events.len() as u64;
            let ts0 = Instant::now();
            for ev in &fin.schema_events {
                sink_buf.clear();
                ev.write_canonical_json(sink_buf);
                sink_buf.push(b'\n');
                serialized_bytes += sink_buf.len() as u64;
            }
            ser_ns_acc += ts0.elapsed().as_nanos() as u64;
            let total_ns = t0.elapsed().as_nanos() as u64;
            total_ns.saturating_sub(ser_ns_acc)
        }
        BenchMode::DiffApplyMerge => {
            let (from_doc, to_doc) = prebuilt.w6_pair.as_ref().expect("W6 pair prebuilt");
            let ops = diff_rfc6902(from_doc, to_doc, DiffOptions::default()).expect("W6 diff");
            let patched =
                apply_full_patch(from_doc, &ops, FullPatchLimits::default()).expect("W6 apply");
            let mp = generate_merge_patch(
                from_doc,
                to_doc,
                MergePatchLimits::default(),
                MergePatchNullPolicy::RejectExplicitNull,
            )
            .expect("W6 merge gen");
            let merged = apply_merge_patch(from_doc, &mp, MergePatchLimits::default())
                .expect("W6 merge apply");
            ops_or_events = (ops.len() as u64) + 2;
            let ts0 = Instant::now();
            sink_buf.clear();
            write_full_patch_ops_json(&ops, sink_buf);
            mp.write_canonical_json(sink_buf);
            serialized_bytes = sink_buf.len() as u64;
            let ser_ns = ts0.elapsed().as_nanos() as u64;
            std::hint::black_box((patched.canonical_utf8_len(), merged.canonical_utf8_len()));
            let total_ns = t0.elapsed().as_nanos() as u64;
            total_ns.saturating_sub(ser_ns)
        }
        BenchMode::BatchCeiling => {
            let cfg = ParserConfig {
                output_mode: OutputMode::EventsOnly,
                string_emit_mode: StringEmitMode::Atomic,
                retain_document_tree: true,
                limits: ParserLimits {
                    max_emitted_bytes: u64::MAX,
                    ..ParserLimits::default()
                },
                ..ParserConfig::default()
            };
            if spec.workload == WorkloadId::W4SseToolcall {
                let mut sse =
                    SseJsonPatcher::envelope_pointer(cfg, SseEnvelopeConfig::openai_tool_calls());
                let out = sse.push(data).expect("valid batch SSE");
                let (_, doc) = sse.finish().expect("valid batch SSE finish");
                ops_or_events = (out.events.len() as u64) + u64::from(doc.is_some());
            } else {
                let mut patcher = PartialJsonPatcher::new(cfg);
                let out = patcher.push(data).expect("valid batch JSON");
                let (_, doc) = patcher.finish().expect("valid batch JSON finish");
                ops_or_events = (out.events.len() as u64) + u64::from(doc.is_some());
            }
            t0.elapsed().as_nanos() as u64
        }
    };

    let wall_ns = t0.elapsed().as_nanos() as u64;
    let cpu_ns = read_thread_cpu_ns().saturating_sub(t_cpu_0);
    std::hint::black_box((ops_or_events, serialized_bytes, sink_buf.len()));

    IterOutput {
        wall_ns: wall_ns.max(1),
        in_mem_ns,
        cpu_ns,
        ops_or_events,
        serialized_bytes,
    }
}

pub fn execute_single_cell_in_process(spec: &CellSpec) -> CellResult {
    let (analytical_work, analytical_emitted) = estimate_analytical_work(spec);
    let c = spec.chunk_bytes.max(1);
    let chunk_count = spec.input_bytes.div_ceil(c);

    if analytical_work > ANALYTICAL_BUDGET_BYTES {
        return CellResult {
            status: "skipped_analytical_budget",
            sweep: spec.sweep.clone(),
            language: "rust",
            mode: spec.mode.as_str(),
            workload: spec.workload.as_str(),
            input_stream_bytes: spec.input_bytes,
            inner_json_bytes: spec.input_bytes,
            chunk_size_bytes: c,
            chunk_count,
            analytical_work_bytes: analytical_work,
            analytical_emitted_bytes: analytical_emitted,
            emitted_ops_or_events: 0,
            serialized_output_bytes: 0,
            output_to_input_ratio: (analytical_emitted as f64) / (spec.input_bytes as f64),
            median_wall_ns: 0,
            p25_wall_ns: 0,
            p75_wall_ns: 0,
            min_wall_ns: 0,
            max_wall_ns: 0,
            median_in_memory_wall_ns: 0,
            median_thread_cpu_ns: 0,
            ns_per_input_byte: 0.0,
            ns_per_emitted_byte: 0.0,
            input_throughput_mib_s: 0.0,
            process_vmhwm_bytes: 0,
            delta_vmhwm_bytes: 0,
            discarded_pause_iterations: 0,
        };
    }

    let vmrss_before = read_proc_status_kb_field("VmRSS:");
    let (data, inner_json_bytes) = generate_workload(spec.workload, spec.input_bytes);
    let prebuilt = PrebuiltEngineData {
        w5_schema: if spec.mode == BenchMode::SchemaStream {
            Some(
                SchemaSpec::from_json_bytes(W5_SCHEMA_JSON, SchemaLimits::default())
                    .expect("W5 schema"),
            )
        } else {
            None
        },
        w6_pair: if spec.mode == BenchMode::DiffApplyMerge {
            Some(build_w6_doc_pair(&data))
        } else {
            None
        },
    };
    let mut sink_buf = Vec::with_capacity(65_536);

    let (warmups, timed_runs) = if spec.sweep == "smoke" {
        (1usize, 3usize)
    } else if c == 1 && spec.input_bytes >= 1_048_576 {
        (1usize, 5usize)
    } else {
        (2usize, 9usize)
    };

    let mut discarded_pauses = 0u64;
    let mut wall_samples = Vec::with_capacity(timed_runs);
    let mut mem_wall_samples = Vec::with_capacity(timed_runs);
    let mut cpu_samples = Vec::with_capacity(timed_runs);
    let mut last_ops = 0u64;
    let mut last_ser = 0u64;

    wait_until_not_paused();
    for _ in 0..warmups {
        let _ = run_one_iteration(spec, &data, &prebuilt, &mut sink_buf);
    }

    while wall_samples.len() < timed_runs {
        wait_until_not_paused();
        let (p_before, paused_b) = read_guard_pause_state();
        if paused_b {
            continue;
        }
        let res = run_one_iteration(spec, &data, &prebuilt, &mut sink_buf);
        let (p_after, paused_a) = read_guard_pause_state();
        if paused_a || p_after != p_before {
            discarded_pauses += 1;
            wait_until_not_paused();
            // Repeat warmup after pause clears
            for _ in 0..warmups {
                let _ = run_one_iteration(spec, &data, &prebuilt, &mut sink_buf);
            }
            continue;
        }

        wall_samples.push(res.wall_ns);
        mem_wall_samples.push(res.in_mem_ns);
        cpu_samples.push(res.cpu_ns);
        last_ops = res.ops_or_events;
        last_ser = res.serialized_bytes;
    }

    let vmhwm_after = read_proc_status_kb_field("VmHWM:");
    let delta_vmhwm = vmhwm_after.saturating_sub(vmrss_before);

    wall_samples.sort_unstable();
    mem_wall_samples.sort_unstable();
    cpu_samples.sort_unstable();

    let n_s = wall_samples.len();
    let median_wall = wall_samples[n_s / 2];
    let p25_wall = wall_samples[n_s / 4];
    let p75_wall = wall_samples[(n_s * 3) / 4];
    let min_wall = wall_samples[0];
    let max_wall = wall_samples[n_s - 1];
    let median_in_mem = mem_wall_samples[n_s / 2];
    let median_cpu = cpu_samples[n_s / 2];

    let ns_per_in = (median_wall as f64) / (spec.input_bytes as f64);
    let ns_per_out = if last_ser > 0 {
        (median_wall as f64) / (last_ser as f64)
    } else {
        0.0
    };
    let mib = (spec.input_bytes as f64) / (1024.0 * 1024.0);
    let secs = (median_wall as f64) / 1_000_000_000.0;
    let mib_s = if secs > 0.0 { mib / secs } else { 0.0 };

    CellResult {
        status: "ok",
        sweep: spec.sweep.clone(),
        language: "rust",
        mode: spec.mode.as_str(),
        workload: spec.workload.as_str(),
        input_stream_bytes: spec.input_bytes,
        inner_json_bytes,
        chunk_size_bytes: c,
        chunk_count,
        analytical_work_bytes: analytical_work,
        analytical_emitted_bytes: analytical_emitted,
        emitted_ops_or_events: last_ops,
        serialized_output_bytes: last_ser,
        output_to_input_ratio: (last_ser as f64) / (spec.input_bytes as f64),
        median_wall_ns: median_wall,
        p25_wall_ns: p25_wall,
        p75_wall_ns: p75_wall,
        min_wall_ns: min_wall,
        max_wall_ns: max_wall,
        median_in_memory_wall_ns: median_in_mem,
        median_thread_cpu_ns: median_cpu,
        ns_per_input_byte: ns_per_in,
        ns_per_emitted_byte: ns_per_out,
        input_throughput_mib_s: mib_s,
        process_vmhwm_bytes: vmhwm_after,
        delta_vmhwm_bytes: delta_vmhwm,
        discarded_pause_iterations: discarded_pauses,
    }
}

pub fn build_suite_cells(suite: &str) -> Option<Vec<CellSpec>> {
    let mut cells = Vec::new();
    match suite {
        "smoke" => {
            for wl in [
                WorkloadId::W1StructuredRecords,
                WorkloadId::W2SingleString,
                WorkloadId::W3Utf8EscapesSurrogates,
                WorkloadId::W4SseToolcall,
            ] {
                cells.push(CellSpec {
                    sweep: "smoke".to_owned(),
                    workload: wl,
                    mode: BenchMode::ModeP,
                    input_bytes: 65_536,
                    chunk_bytes: 512,
                });
                cells.push(CellSpec {
                    sweep: "smoke".to_owned(),
                    workload: wl,
                    mode: BenchMode::ModeG,
                    input_bytes: 65_536,
                    chunk_bytes: 512,
                });
            }
            // Include 1 bounded baseline cell and 1 skipped analytical budget cell in smoke:
            cells.push(CellSpec {
                sweep: "smoke".to_owned(),
                workload: WorkloadId::W1StructuredRecords,
                mode: BenchMode::FullPrefixBaseline,
                input_bytes: 65_536,
                chunk_bytes: 512,
            });
            cells.push(CellSpec {
                sweep: "smoke".to_owned(),
                workload: WorkloadId::W2SingleString,
                mode: BenchMode::ModeE,
                input_bytes: 1_048_576,
                chunk_bytes: 1,
            });
            cells.push(CellSpec {
                sweep: "smoke".to_owned(),
                workload: WorkloadId::W5SchemaToolcallStream,
                mode: BenchMode::SchemaStream,
                input_bytes: 65_536,
                chunk_bytes: 512,
            });
            cells.push(CellSpec {
                sweep: "smoke".to_owned(),
                workload: WorkloadId::W6Rfc6902DiffApplyMerge,
                mode: BenchMode::DiffApplyMerge,
                input_bytes: 65_536,
                chunk_bytes: 65_536,
            });
            Some(cells)
        }
        "full" => {
            // 1. Sweep A: Input-size linearity at fixed c = 512 B across 64 KiB..4 MiB on W1 & W2
            for wl in [WorkloadId::W1StructuredRecords, WorkloadId::W2SingleString] {
                for &n in &[65_536usize, 262_144, 1_048_576, 4_194_304] {
                    for mode in [
                        BenchMode::ModeP,
                        BenchMode::ModeG,
                        BenchMode::FullPrefixBaseline,
                    ] {
                        cells.push(CellSpec {
                            sweep: "sweep_a_linearity".to_owned(),
                            workload: wl,
                            mode,
                            input_bytes: n,
                            chunk_bytes: 512,
                        });
                    }
                }
            }

            // 2. Sweep B: Chunk-size sweep at n = 1 MiB across c in {1, 8, 64, 512, 4096, 65536}
            let n_b = 1_048_576usize;
            for wl in [
                WorkloadId::W1StructuredRecords,
                WorkloadId::W2SingleString,
                WorkloadId::W3Utf8EscapesSurrogates,
                WorkloadId::W4SseToolcall,
            ] {
                for &c in &[1usize, 8, 64, 512, 4_096, 65_536] {
                    for mode in [
                        BenchMode::ModeP,
                        BenchMode::ModeG,
                        BenchMode::ModeE,
                        BenchMode::FullPrefixBaseline,
                    ] {
                        cells.push(CellSpec {
                            sweep: "sweep_b_chunks".to_owned(),
                            workload: wl,
                            mode,
                            input_bytes: n_b,
                            chunk_bytes: c,
                        });
                    }
                }
                cells.push(CellSpec {
                    sweep: "sweep_b_chunks".to_owned(),
                    workload: wl,
                    mode: BenchMode::BatchCeiling,
                    input_bytes: n_b,
                    chunk_bytes: n_b,
                });
            }

            // Prime strides {7, 61, 509} on W3_utf8_escapes_surrogates
            for &c in &[7usize, 61, 509] {
                for mode in [BenchMode::ModeP, BenchMode::ModeG] {
                    cells.push(CellSpec {
                        sweep: "sweep_b_prime_w3".to_owned(),
                        workload: WorkloadId::W3Utf8EscapesSurrogates,
                        mode,
                        input_bytes: n_b,
                        chunk_bytes: c,
                    });
                }
            }

            // Bounded small-chunk Full-Prefix Baseline at n in {16 KiB, 64 KiB}
            for &n_small in &[16_384usize, 65_536] {
                for &c in &[1usize, 8, 64] {
                    cells.push(CellSpec {
                        sweep: "sweep_baseline_bounded".to_owned(),
                        workload: WorkloadId::W1StructuredRecords,
                        mode: BenchMode::FullPrefixBaseline,
                        input_bytes: n_small,
                        chunk_bytes: c,
                    });
                }
            }

            // v0.2 engine scaling sweep across 16 KiB..1 MiB: W5 schema streaming & W6 diff/apply/merge
            for &n_v02 in &[16_384usize, 65_536, 262_144, 1_048_576] {
                cells.push(CellSpec {
                    sweep: "sweep_v02_engines".to_owned(),
                    workload: WorkloadId::W5SchemaToolcallStream,
                    mode: BenchMode::SchemaStream,
                    input_bytes: n_v02,
                    chunk_bytes: 512,
                });
                cells.push(CellSpec {
                    sweep: "sweep_v02_engines".to_owned(),
                    workload: WorkloadId::W6Rfc6902DiffApplyMerge,
                    mode: BenchMode::DiffApplyMerge,
                    input_bytes: n_v02,
                    chunk_bytes: n_v02,
                });
            }

            Some(cells)
        }
        _ => None,
    }
}

pub fn ols_log_log_slope(points: &[(f64, f64)]) -> f64 {
    assert!(points.len() >= 2);
    let xs: Vec<f64> = points.iter().map(|(x, _)| x.ln()).collect();
    let ys: Vec<f64> = points.iter().map(|(_, y)| y.ln()).collect();
    let mean_x = xs.iter().sum::<f64>() / (xs.len() as f64);
    let mean_y = ys.iter().sum::<f64>() / (ys.len() as f64);
    let mut num = 0.0;
    let mut den = 0.0;
    for (x, y) in xs.iter().zip(ys.iter()) {
        num += (x - mean_x) * (y - mean_y);
        den += (x - mean_x) * (x - mean_x);
    }
    num / den
}

pub fn run_bench_cli(args: &[String]) -> u8 {
    let mut suite = String::from("smoke");
    let mut json_out: Option<String> = None;
    let mut single_cell: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                let _ = writeln!(
                    std::io::stderr(),
                    "Usage: pjp bench [--suite smoke|full] [--json-out FILE]"
                );
                return 0;
            }
            "--suite" => {
                if i + 1 >= args.len() {
                    let _ = writeln!(std::io::stderr(), "error: missing value for --suite");
                    return 2;
                }
                i += 1;
                suite = args[i].clone();
            }
            "--json-out" => {
                if i + 1 >= args.len() {
                    let _ = writeln!(std::io::stderr(), "error: missing value for --json-out");
                    return 2;
                }
                i += 1;
                json_out = Some(args[i].clone());
            }
            "--single-cell" => {
                if i + 1 >= args.len() {
                    let _ = writeln!(std::io::stderr(), "error: missing value for --single-cell");
                    return 2;
                }
                i += 1;
                single_cell = Some(args[i].clone());
            }
            other => {
                let _ = writeln!(std::io::stderr(), "error: unknown bench flag {other:?}");
                return 2;
            }
        }
        i += 1;
    }

    if let Some(cell_arg) = single_cell {
        let Some(spec) = CellSpec::decode_arg(&cell_arg) else {
            let _ = writeln!(
                std::io::stderr(),
                "error: invalid --single-cell {cell_arg:?}"
            );
            return 2;
        };
        let res = execute_single_cell_in_process(&spec);
        let mut out = Vec::with_capacity(512);
        res.write_json(&mut out);
        out.push(b'\n');
        let stdout = std::io::stdout();
        let mut lock = stdout.lock();
        if lock.write_all(&out).and_then(|()| lock.flush()).is_err() {
            return 3;
        }
        return 0;
    }

    let Some(cells) = build_suite_cells(&suite) else {
        let _ = writeln!(
            std::io::stderr(),
            "error: unknown --suite {suite:?} (expected smoke or full)"
        );
        return 2;
    };

    let exe = match env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "error: current_exe failed: {e}");
            return 3;
        }
    };

    let mut raw_cell_jsons: Vec<Vec<u8>> = Vec::with_capacity(cells.len());
    let mut sweep_a_medians: Vec<(&'static str, &'static str, f64, f64)> = Vec::new();

    for spec in &cells {
        let (analytical_work, _) = estimate_analytical_work(spec);
        if analytical_work > ANALYTICAL_BUDGET_BYTES {
            let skipped = execute_single_cell_in_process(spec);
            let mut b = Vec::new();
            skipped.write_json(&mut b);
            raw_cell_jsons.push(b);
            continue;
        }

        // Spawn fresh subprocess per active cell for isolated `/proc/self/status` VmHWM
        let out = match Command::new(&exe)
            .args(["bench", "--single-cell", &spec.encode_arg()])
            .output()
        {
            Ok(o) => o,
            Err(e) => {
                let _ = writeln!(std::io::stderr(), "error: failed to spawn cell worker: {e}");
                return 3;
            }
        };
        if !out.status.success() {
            let _ = writeln!(
                std::io::stderr(),
                "error: cell worker failed on {}: {}",
                spec.encode_arg(),
                String::from_utf8_lossy(&out.stderr)
            );
            return 3;
        }
        let trimmed = out
            .stdout
            .strip_suffix(b"\n")
            .unwrap_or(&out.stdout)
            .to_vec();

        if (spec.sweep == "sweep_a_linearity"
            && matches!(spec.mode, BenchMode::ModeP | BenchMode::ModeG))
            || (spec.sweep == "sweep_v02_engines"
                && matches!(
                    spec.mode,
                    BenchMode::SchemaStream | BenchMode::DiffApplyMerge
                ))
        {
            if let Ok(s) = std::str::from_utf8(&trimmed) {
                if let Some(pos) = s.find("\"median_wall_ns\":") {
                    let after = &s[pos + 17..];
                    let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
                    if let Ok(med) = digits.parse::<u64>() {
                        sweep_a_medians.push((
                            spec.workload.as_str(),
                            spec.mode.as_str(),
                            spec.input_bytes as f64,
                            med as f64,
                        ));
                    }
                }
            }
        }
        raw_cell_jsons.push(trimmed);
    }

    let mut slopes_json = Vec::new();
    if suite == "full" {
        for (wl, mode) in [
            ("W1_structured_records", "mode_p"),
            ("W1_structured_records", "mode_g"),
            ("W2_single_string", "mode_p"),
            ("W2_single_string", "mode_g"),
            ("W5_schema_toolcall_stream", "schema_stream"),
            ("W6_rfc6902_diff_apply_merge", "diff_apply_merge"),
        ] {
            let pts: Vec<(f64, f64)> = sweep_a_medians
                .iter()
                .filter(|(w, m, _, _)| *w == wl && *m == mode)
                .map(|(_, _, n, t)| (*n, *t))
                .collect();
            if pts.len() >= 2 {
                let slope = ols_log_log_slope(&pts);
                slopes_json.push(format!(
                    "{{\"workload\":\"{wl}\",\"mode\":\"{mode}\",\"ols_log_log_slope\":{slope:.6}}}"
                ));
            }
        }
    }

    let mut doc = Vec::with_capacity(raw_cell_jsons.len() * 400 + 512);
    doc.extend_from_slice(b"{\n  \"language\": \"rust\",\n  \"suite\": ");
    write_json_escaped_str(&suite, &mut doc);
    doc.extend_from_slice(
        format!(
            ",\n  \"analytical_budget_bytes\": {ANALYTICAL_BUDGET_BYTES},\n  \"linearity_slopes\": ["
        )
        .as_bytes(),
    );
    doc.extend_from_slice(slopes_json.join(", ").as_bytes());
    doc.extend_from_slice(b"],\n  \"cells\": [\n    ");
    for (idx, cell) in raw_cell_jsons.iter().enumerate() {
        if idx > 0 {
            doc.extend_from_slice(b",\n    ");
        }
        doc.extend_from_slice(cell);
    }
    doc.extend_from_slice(b"\n  ]\n}\n");

    if let Some(path) = json_out {
        if let Err(e) = fs::write(&path, &doc) {
            let _ = writeln!(std::io::stderr(), "error: cannot write {path:?}: {e}");
            return 3;
        }
    } else {
        let stdout = std::io::stdout();
        let mut lock = stdout.lock();
        if lock.write_all(&doc).and_then(|()| lock.flush()).is_err() {
            return 3;
        }
    }

    0
}
