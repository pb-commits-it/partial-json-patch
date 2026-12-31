//! 1-byte and 1-code-unit split equivalence proofs (Theorems 1-6), strict
//! streaming UTF-16 surrogate-pair ingestion, BOM-pending mixed-encoding guards,
//! and bounded `close_syntactic` / `close_syntactic_reader` verification.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;

use partial_json_patch::{
    close_syntactic, close_syntactic_reader, DiscriminatorRule, DuplicateKeyPolicy, ErrorCode,
    JsonNumber, JsonValue, NumberMode, OutputMode, ParseError, ParserConfig, ParserLimits,
    PartialJsonPatcher, PatchOp, ProvisionalRoot, ReplayEngine, ReplayLimits, SchemaEvent,
    SchemaLimits, SchemaSpec, SchemaToolCallPatcher, SchemaTrackerConfig, SseEnvelopeConfig,
    SseEofPolicy, SseJsonPatcher, StreamEvent, StringEmitMode, SurrogatePolicy,
};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn run_raw_bytes_stride(
    bytes: &[u8],
    cfg: ParserConfig,
    stride: usize,
) -> Result<(String, String, Vec<PatchOp>, Vec<StreamEvent>), ParseError> {
    let mut patcher = PartialJsonPatcher::new(cfg);
    let mut replay = ReplayEngine::new(ReplayLimits::default());
    let mut all_ops = Vec::new();
    let mut all_events = Vec::new();

    if stride == 0 || stride >= bytes.len() {
        let out = patcher.push(bytes)?;
        replay.apply_ops(&out.patches.ops).unwrap();
        all_ops.extend(out.patches.ops);
        all_events.extend(out.events);
    } else {
        for chunk in bytes.chunks(stride) {
            let out = patcher.push(chunk)?;
            replay.apply_ops(&out.patches.ops).unwrap();
            all_ops.extend(out.patches.ops);
            all_events.extend(out.events);
        }
    }

    let (done_batch, done_events, doc) = patcher.finish_with_events()?;
    replay.apply_ops(&done_batch.ops).unwrap();
    all_ops.extend(done_batch.ops);
    all_events.extend(done_events);

    let verified_json = doc
        .expect("retain_document_tree is true")
        .to_canonical_json();
    let replayed_json = replay.document().to_canonical_json();
    Ok((verified_json, replayed_json, all_ops, all_events))
}

fn run_raw_utf16_stride(
    units: &[u16],
    cfg: ParserConfig,
    stride: usize,
) -> Result<(String, String), ParseError> {
    let mut patcher = PartialJsonPatcher::new(cfg);
    let mut replay = ReplayEngine::new(ReplayLimits::default());

    if stride == 0 || stride >= units.len() {
        let out = patcher.push_utf16(units)?;
        replay.apply_ops(&out.patches.ops).unwrap();
    } else {
        for chunk in units.chunks(stride) {
            let out = patcher.push_utf16(chunk)?;
            replay.apply_ops(&out.patches.ops).unwrap();
        }
    }

    let (done_batch, _done_events, doc) = patcher.finish_with_events()?;
    replay.apply_ops(&done_batch.ops).unwrap();
    Ok((
        doc.expect("retain_document_tree is true")
            .to_canonical_json(),
        replay.document().to_canonical_json(),
    ))
}

fn err_tuple(err: &ParseError) -> (&'static str, &'static str, u64, u64, u64) {
    (
        err.code.as_str(),
        err.layer.as_str(),
        err.byte_offset,
        err.line,
        err.column,
    )
}

#[test]
fn golden_utf16_surrogates_caps_mixed_collisions_and_theorem6_divergence() {
    let fixture_path = workspace_root().join("fixtures/v02_utf16_boundary_golden.json");
    let raw = std::fs::read_to_string(&fixture_path).expect("read v02_utf16_boundary_golden.json");
    let golden: serde_json::Value = serde_json::from_str(&raw).expect("parse golden JSON");

    // 1. Valid UTF-16 vectors across whole-buffer, 1-unit, and prime strides (Theorem 5).
    for vec in golden["valid_utf16_vectors"].as_array().unwrap() {
        let name = vec["name"].as_str().unwrap();
        let units: Vec<u16> = vec["units"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap() as u16)
            .collect();
        let expected = vec["expected_canonical_json"].as_str().unwrap();
        let surrogate_policy = match vec["surrogate_policy"].as_str().unwrap() {
            "reject-lone-surrogates" => SurrogatePolicy::RejectLoneSurrogates,
            "replace-with-fffd" => SurrogatePolicy::ReplaceWithFffd,
            other => panic!("unknown surrogate_policy {other}"),
        };
        let cfg = ParserConfig {
            output_mode: OutputMode::PatchesAndEvents,
            string_emit_mode: StringEmitMode::EveryChunk,
            surrogate_policy,
            allow_utf8_bom: vec["allow_utf8_bom"].as_bool().unwrap(),
            ..ParserConfig::default()
        };
        for stride in [0usize, 1, 2, 3, 5, 7, 13] {
            let (verified, replayed) = run_raw_utf16_stride(&units, cfg.clone(), stride)
                .unwrap_or_else(|e| panic!("{name} stride {stride} failed: {e}"));
            assert_eq!(verified, expected, "{name} stride {stride} verified");
            assert_eq!(replayed, expected, "{name} stride {stride} replayed");
        }
        // Cross-check against 1-byte UTF-8 push of the decoded string.
        let as_string = String::from_utf16(&units).expect("valid UTF-16");
        let (utf8_ver, utf8_rep, _, _) =
            run_raw_bytes_stride(as_string.as_bytes(), cfg, 1).unwrap();
        assert_eq!(utf8_ver, expected, "{name} utf8 1-byte verified");
        assert_eq!(utf8_rep, expected, "{name} utf8 1-byte replayed");
    }

    // 2. Invalid UTF-16 vectors (within-encoding invariance across whole-buffer, 1-unit, stride 2).
    for vec in golden["invalid_utf16_vectors"].as_array().unwrap() {
        let name = vec["name"].as_str().unwrap();
        let surface = vec["surface"].as_str().unwrap();
        let cap = vec["max_total_input_bytes"].as_u64().unwrap();
        let units: Vec<u16> = vec["units"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap() as u16)
            .collect();
        let expected = (
            vec["expected_code"].as_str().unwrap(),
            vec["expected_layer"].as_str().unwrap(),
            vec["expected_byte_offset"].as_u64().unwrap(),
            vec["expected_line"].as_u64().unwrap(),
            vec["expected_column"].as_u64().unwrap(),
        );

        let cfg = ParserConfig {
            limits: ParserLimits {
                max_total_input_bytes: cap,
                ..ParserLimits::default()
            },
            ..ParserConfig::default()
        };

        for stride in [0usize, 1, 2] {
            let err = if surface == "raw" {
                run_raw_utf16_stride(&units, cfg.clone(), stride).unwrap_err()
            } else {
                let mut sse = SseJsonPatcher::json_per_event(cfg.clone());
                let res: Result<(), ParseError> = (|| {
                    if stride == 0 || stride >= units.len() {
                        sse.push_utf16(&units)?;
                    } else {
                        for c in units.chunks(stride) {
                            sse.push_utf16(c)?;
                        }
                    }
                    sse.finish()?;
                    Ok(())
                })();
                res.unwrap_err()
            };
            assert_eq!(err_tuple(&err), expected, "{name} stride {stride}");
        }
    }

    // 3. Mixed push / push_utf16 collisions including SSE BOM SawEf / SawEfBb guards.
    for vec in golden["mixed_encoding_collision_vectors"]
        .as_array()
        .unwrap()
    {
        let name = vec["name"].as_str().unwrap();
        let surface = vec["surface"].as_str().unwrap();
        let first_kind = vec["first_kind"].as_str().unwrap();
        let second_kind = vec["second_kind"].as_str().unwrap();
        let expected = (
            vec["expected_code"].as_str().unwrap(),
            vec["expected_layer"].as_str().unwrap(),
            vec["expected_byte_offset"].as_u64().unwrap(),
            vec["expected_line"].as_u64().unwrap(),
            vec["expected_column"].as_u64().unwrap(),
        );

        let err = if surface == "raw" {
            let mut p = PartialJsonPatcher::new(ParserConfig::default());
            if first_kind == "bytes" {
                let fb: Vec<u8> = vec["first_bytes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_u64().unwrap() as u8)
                    .collect();
                p.push(&fb).unwrap();
            } else {
                let fu: Vec<u16> = vec["first_units"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_u64().unwrap() as u16)
                    .collect();
                p.push_utf16(&fu).unwrap();
            }
            if second_kind == "bytes" {
                let sb: Vec<u8> = vec["second_bytes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_u64().unwrap() as u8)
                    .collect();
                p.push(&sb).unwrap_err()
            } else {
                let su: Vec<u16> = vec["second_units"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_u64().unwrap() as u16)
                    .collect();
                p.push_utf16(&su).unwrap_err()
            }
        } else {
            let mut sse = SseJsonPatcher::json_per_event(ParserConfig::default());
            if first_kind == "bytes" {
                let fb: Vec<u8> = vec["first_bytes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_u64().unwrap() as u8)
                    .collect();
                sse.push(&fb).unwrap();
            } else {
                let fu: Vec<u16> = vec["first_units"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_u64().unwrap() as u16)
                    .collect();
                sse.push_utf16(&fu).unwrap();
            }
            if second_kind == "bytes" {
                let sb: Vec<u8> = vec["second_bytes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_u64().unwrap() as u8)
                    .collect();
                sse.push(&sb).unwrap_err()
            } else {
                let su: Vec<u16> = vec["second_units"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_u64().unwrap() as u16)
                    .collect();
                sse.push_utf16(&su).unwrap_err()
            }
        };
        assert_eq!(err_tuple(&err), expected, "{name}");
    }

    // 4. Theorem 6 cap - 1 divergence table (CESU-8 bytes vs lone UTF-16 surrogates vs valid pairs).
    for vec in golden["theorem6_cap_minus_1_divergence"]
        .as_array()
        .unwrap()
    {
        let name = vec["name"].as_str().unwrap();
        let encoding = vec["encoding"].as_str().unwrap();
        let cap = vec["max_total_input_bytes"].as_u64().unwrap();
        let cfg = ParserConfig {
            limits: ParserLimits {
                max_total_input_bytes: cap,
                ..ParserLimits::default()
            },
            ..ParserConfig::default()
        };
        let expected = (
            vec["expected_code"].as_str().unwrap(),
            "raw_json",
            vec["expected_byte_offset"].as_u64().unwrap(),
            vec["expected_line"].as_u64().unwrap(),
            vec["expected_column"].as_u64().unwrap(),
        );
        if encoding == "bytes" {
            let bytes: Vec<u8> = vec["bytes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_u64().unwrap() as u8)
                .collect();
            for stride in [0usize, 1, 2] {
                let err = run_raw_bytes_stride(&bytes, cfg.clone(), stride).unwrap_err();
                assert_eq!(err_tuple(&err), expected, "{name} bytes stride {stride}");
            }
        } else {
            let units: Vec<u16> = vec["units"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_u64().unwrap() as u16)
                .collect();
            for stride in [0usize, 1, 2] {
                let err = run_raw_utf16_stride(&units, cfg.clone(), stride).unwrap_err();
                assert_eq!(err_tuple(&err), expected, "{name} utf16 stride {stride}");
            }
        }
    }

    // 5. Syntactic closure vectors including complete bare root scalars.
    for vec in golden["close_syntactic_vectors"].as_array().unwrap() {
        let name = vec["name"].as_str().unwrap();
        let input = vec["input"].as_str().unwrap();
        let expected_complete = vec["expected_complete"].as_bool().unwrap();
        let expected_state = vec["expected_state"].as_str().unwrap();
        let outcome = close_syntactic_reader(input.as_bytes(), ParserConfig::default())
            .unwrap_or_else(|e| panic!("{name}: close_syntactic_reader failed: {e}"));
        assert_eq!(outcome.complete, expected_complete, "{name} complete");
        let snap = close_syntactic(input.as_bytes(), ParserConfig::default())
            .unwrap_or_else(|e| panic!("{name}: close_syntactic failed: {e}"));
        assert_eq!(snap, outcome.snapshot, "{name} snapshot parity");
        match expected_state {
            "pending" => assert!(
                matches!(snap.root, ProvisionalRoot::Pending),
                "{name} pending"
            ),
            "value" => {
                let ProvisionalRoot::Value(v) = snap.root else {
                    panic!("{name}: expected Value root");
                };
                assert_eq!(
                    v.to_canonical_json(),
                    vec["expected_canonical_json"].as_str().unwrap(),
                    "{name} canonical JSON"
                );
            }
            other => panic!("unknown expected_state {other}"),
        }
    }
}

#[test]
fn theorems_1_to_6_one_byte_prime_strides_and_sse_mode_b_boundaries() {
    // Rich Unicode payload exercising 2/3/4-byte UTF-8 in keys & values, escaped surrogate pairs,
    // raw + escaped U+FFFD, chained surrogate recovery, and UTF-8 BOM.
    let bom_payload = "\u{FEFF}{\"ké中😀\":\"héllo 世界 😀 \\uD83D\\uDE00 \\uFFFD \u{FFFD}\",\"n\":-0,\"arr\":[true,false,null,42,\"\\uD83D\\uD83D\\uDE00\"]}";
    let payload_bytes = bom_payload.as_bytes();
    let payload_units: Vec<u16> = bom_payload.encode_utf16().collect();

    let modes = [
        StringEmitMode::GeometricCoalesced { min_delta_bytes: 8 },
        StringEmitMode::EveryChunk,
        StringEmitMode::Atomic,
    ];

    for str_mode in modes {
        let cfg = ParserConfig {
            output_mode: OutputMode::PatchesAndEvents,
            string_emit_mode: str_mode,
            surrogate_policy: SurrogatePolicy::ReplaceWithFffd,
            allow_utf8_bom: true,
            ..ParserConfig::default()
        };

        let (base_ver, base_rep, _, _) =
            run_raw_bytes_stride(payload_bytes, cfg.clone(), 0).expect("whole-buffer baseline");
        assert_eq!(base_ver, base_rep);

        for stride in [1usize, 2, 3, 5, 7, 13] {
            let (ver, rep, ops, events) = run_raw_bytes_stride(payload_bytes, cfg.clone(), stride)
                .unwrap_or_else(|e| panic!("stride {stride} failed: {e}"));
            // Theorem 1 & Theorem 2
            assert_eq!(ver, base_ver, "Theorem 1 stride {stride}");
            assert_eq!(rep, base_ver, "Theorem 2 stride {stride}");

            // Theorem 3: StringAppend delta concatenation & scalar-prefix monotonicity
            let mut string_acc: BTreeMap<u64, String> = BTreeMap::new();
            let mut string_paths: BTreeMap<String, String> = BTreeMap::new();
            for ev in &events {
                if let StreamEvent::StringAppend { id, delta } = ev {
                    string_acc.entry(*id).or_default().push_str(delta);
                }
            }
            for op in &ops {
                if let JsonValue::String(s) = op.value() {
                    if let Some(prev) = string_paths.get(op.path()) {
                        assert!(
                            s.starts_with(prev.as_str()),
                            "non-monotonic provisional string prefix at {}: {:?} -> {:?}",
                            op.path(),
                            prev,
                            s
                        );
                    }
                    string_paths.insert(op.path().to_owned(), s.clone());
                }
            }
            // Verify concatenated deltas for the first string value contain the exact expected value
            // with zero unauthored U+FFFD invented for valid multi-byte UTF-8 sequences.
            let first_val = string_acc.values().next().expect("string events present");
            assert_eq!(first_val, "héllo 世界 😀 😀 \u{FFFD} \u{FFFD}");
        }

        // Theorem 5: UTF-16 1-code-unit split matches byte streaming byte-for-byte.
        for u_stride in [0usize, 1, 2, 3, 5] {
            let (u_ver, u_rep) =
                run_raw_utf16_stride(&payload_units, cfg.clone(), u_stride).unwrap();
            assert_eq!(u_ver, base_ver, "Theorem 5 u_stride {u_stride}");
            assert_eq!(u_rep, base_ver, "Theorem 5 replay u_stride {u_stride}");
        }
    }

    // Theorem 4: SchemaToolCallPatcher emits identical FieldCompleted & RequiredFieldsReady
    // across 1-byte and whole-buffer streaming.
    let schema = SchemaSpec::from_json_bytes(
        br#"{"type":"object","properties":{"msg":{"type":"string","minLength":1,"maxLength":32},"count":{"type":"integer","minimum":1}},"required":["msg","count"],"additionalProperties":false}"#,
        SchemaLimits::default(),
    )
    .unwrap();
    let tool_json = r#"{"msg":"hi 😀 \uD83D\uDE00","count":7}"#.as_bytes();
    let collect_schema_key_events = |stride: usize| -> Vec<String> {
        let parser_cfg = ParserConfig {
            output_mode: OutputMode::EventsOnly,
            string_emit_mode: StringEmitMode::EveryChunk,
            duplicate_keys: DuplicateKeyPolicy::RejectDuplicate,
            number_mode: NumberMode::RawLexeme,
            retain_document_tree: true,
            limits: ParserLimits {
                max_emitted_bytes: u64::MAX,
                ..ParserLimits::default()
            },
            ..ParserConfig::default()
        };
        let mut p =
            SchemaToolCallPatcher::new(schema.clone(), parser_cfg, SchemaTrackerConfig::default())
                .unwrap();
        let mut lines = Vec::new();
        let chunks: Vec<&[u8]> = if stride == 0 {
            vec![tool_json]
        } else {
            tool_json.chunks(stride).collect()
        };
        for c in chunks {
            let out = p.push(c).unwrap();
            for ev in out.schema_events {
                if matches!(
                    ev,
                    SchemaEvent::FieldCompleted { .. } | SchemaEvent::RequiredFieldsReady { .. }
                ) {
                    lines.push(ev.to_canonical_json());
                }
            }
        }
        let done = p.finish().unwrap();
        for ev in done.schema_events {
            if matches!(
                ev,
                SchemaEvent::FieldCompleted { .. } | SchemaEvent::RequiredFieldsReady { .. }
            ) {
                lines.push(ev.to_canonical_json());
            }
        }
        lines
    };
    assert_eq!(collect_schema_key_events(0), collect_schema_key_events(1));

    // SSE Mode B where a single `\uD83D\uDE00` escape spans 6 separate SSE `data:` envelopes
    // with leading UTF-8 BOM and `\r\n` boundaries across 1-byte and 1-UTF-16-unit splits.
    let sse_mode_b = concat!(
        "\u{FEFF}",
        "data: {\"id\":\"c1\",\"frag\":\"{\\\"e\\\":\\\"\\\\u\"}\r\n\r\n",
        "data: {\"id\":\"c1\",\"frag\":\"D8\"}\r\n\r\n",
        "data: {\"id\":\"c1\",\"frag\":\"3D\"}\r\n\r\n",
        "data: {\"id\":\"c1\",\"frag\":\"\\\\uD\"}\r\n\r\n",
        "data: {\"id\":\"c1\",\"frag\":\"E00\"}\r\n\r\n",
        "data: {\"id\":\"c1\",\"frag\":\"😀\\\"}\"}\r\n\r\n",
        "data: [DONE]\r\n\r\n"
    );
    let make_sse = || {
        let env_cfg = SseEnvelopeConfig::new("/frag")
            .unwrap()
            .with_discriminator("/id", DiscriminatorRule::BindFirstScalar)
            .unwrap()
            .with_done_sentinel(Some("[DONE]".to_owned()))
            .with_eof_policy(SseEofPolicy::StrictError);
        SseJsonPatcher::envelope_pointer(ParserConfig::default(), env_cfg)
    };
    for stride in [0usize, 1, 2, 3, 5] {
        let mut sse = make_sse();
        if stride == 0 {
            sse.push(sse_mode_b.as_bytes()).unwrap();
        } else {
            for c in sse_mode_b.as_bytes().chunks(stride) {
                sse.push(c).unwrap();
            }
        }
        let (_, doc) = sse.finish().unwrap();
        assert_eq!(
            doc.unwrap().to_canonical_json(),
            "{\"e\":\"😀😀\"}",
            "SSE Mode B byte stride {stride}"
        );
    }
    let sse_units: Vec<u16> = sse_mode_b.encode_utf16().collect();
    for stride in [0usize, 1, 3] {
        let mut sse = make_sse();
        if stride == 0 {
            sse.push_utf16(&sse_units).unwrap();
        } else {
            for c in sse_units.chunks(stride) {
                sse.push_utf16(c).unwrap();
            }
        }
        let (_, doc) = sse.finish().unwrap();
        assert_eq!(
            doc.unwrap().to_canonical_json(),
            "{\"e\":\"😀😀\"}",
            "SSE Mode B UTF-16 stride {stride}"
        );
    }

    // Theorem 6 cross-encoding equivalence for valid scalar-valued JSON syntax/escape/limit errors.
    let cross_invalid_cases = [
        ("trailing_comma", "[1,]", 1024u64),
        ("lone_json_escape_surrogate", "\"\\uD83D\"", 1024u64),
        ("invalid_number", "01", 1024u64),
        ("cap_exceeded", "{\"a\":\"abcdefgh\"}", 8u64),
    ];
    for (label, text, cap) in cross_invalid_cases {
        let cfg = ParserConfig {
            limits: ParserLimits {
                max_total_input_bytes: cap,
                ..ParserLimits::default()
            },
            ..ParserConfig::default()
        };
        let utf8_whole = run_raw_bytes_stride(text.as_bytes(), cfg.clone(), 0).unwrap_err();
        let utf8_one = run_raw_bytes_stride(text.as_bytes(), cfg.clone(), 1).unwrap_err();
        let units: Vec<u16> = text.encode_utf16().collect();
        let utf16_whole = run_raw_utf16_stride(&units, cfg.clone(), 0).unwrap_err();
        let utf16_one = run_raw_utf16_stride(&units, cfg, 1).unwrap_err();
        assert_eq!(err_tuple(&utf8_whole), err_tuple(&utf8_one), "{label} utf8");
        assert_eq!(
            err_tuple(&utf8_whole),
            err_tuple(&utf16_whole),
            "{label} cross whole"
        );
        assert_eq!(
            err_tuple(&utf8_whole),
            err_tuple(&utf16_one),
            "{label} cross 1-unit"
        );
    }
}

struct CountingRepeatReader {
    byte: u8,
    bytes_read: usize,
}

impl Read for CountingRepeatReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        for b in buf.iter_mut() {
            *b = self.byte;
        }
        self.bytes_read += buf.len();
        Ok(buf.len())
    }
}

#[test]
fn close_syntactic_and_reader_handle_bare_scalars_truncated_utf8_and_bounded_memory() {
    // Bare root scalar `42` with no trailing newline MUST carry complete value `42`.
    let out_42 = close_syntactic_reader(&b"42"[..], ParserConfig::default()).unwrap();
    assert!(out_42.complete);
    assert_eq!(
        out_42.snapshot.root,
        ProvisionalRoot::Value(JsonValue::Number(JsonNumber::U64(42)))
    );
    let snap_42 = close_syntactic(b"42", ParserConfig::default()).unwrap();
    assert_eq!(
        snap_42.root,
        ProvisionalRoot::Value(JsonValue::Number(JsonNumber::U64(42)))
    );

    // Truncated array `[42` stays incomplete provisional `[]`.
    let out_arr = close_syntactic_reader(&b"[42"[..], ParserConfig::default()).unwrap();
    assert!(!out_arr.complete);
    assert_eq!(
        out_arr.snapshot.root,
        ProvisionalRoot::Value(JsonValue::Array(vec![]))
    );

    // Truncated 4-byte UTF-8 at EOF closes cleanly to valid prefix.
    let out_trunc =
        close_syntactic_reader(&b"{\"user\":\"ali\xF0\x9F"[..], ParserConfig::default()).unwrap();
    assert!(!out_trunc.complete);
    match out_trunc.snapshot.root {
        ProvisionalRoot::Value(v) => assert_eq!(v.to_canonical_json(), "{\"user\":\"ali\"}"),
        ProvisionalRoot::Pending => panic!("expected provisional object"),
    }

    // Bounded streaming memory: infinite space stream with max_total_input_bytes = 16
    // fails closed at byte 16 after reading at most one 4 KiB chunk.
    let mut cfg = ParserConfig::default();
    cfg.limits.max_total_input_bytes = 16;
    let mut reader = CountingRepeatReader {
        byte: b' ',
        bytes_read: 0,
    };
    let err = close_syntactic_reader(&mut reader, cfg.clone()).unwrap_err();
    assert_eq!(err.code, ErrorCode::MaxInputBytesExceeded);
    assert_eq!(err.byte_offset, 16);
    assert_eq!(reader.bytes_read, 4096);

    // Infinite NUL stream with max_total_input_bytes = 16 fails closed at byte 0 with UnexpectedByte.
    let mut nul_reader = CountingRepeatReader {
        byte: 0,
        bytes_read: 0,
    };
    let nul_err = close_syntactic_reader(&mut nul_reader, cfg).unwrap_err();
    assert_eq!(nul_err.code, ErrorCode::UnexpectedByte);
    assert_eq!(nul_err.byte_offset, 0);
    assert_eq!(nul_reader.bytes_read, 4096);
}
