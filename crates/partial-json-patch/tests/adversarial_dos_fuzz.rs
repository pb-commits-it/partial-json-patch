//! Adversarial anti-DoS hardening suite and deterministic seed-pinned mutation
//! fuzzer (`0x504A50_0205`) covering deep nesting (2,000 levels), copy churn,
//! move ping-pong, array shift bombs, linear-time deep-chain diffing, schema
//! anyOf & retained-value caps, escape/pointer amplification, hostile SSE, and
//! 4,000 seeded mutations across parser, patches, pointers, and schemas.

use std::collections::BTreeMap;
use std::path::PathBuf;

use partial_json_patch::{
    apply_full_patch, apply_merge_patch, decode_rfc6901_pointer, diff_rfc6902,
    diff_rfc6902_with_inverse, diff_rfc6902_with_stats, generate_merge_patch,
    parse_full_patch_json, ArrayShiftLimit, DiffOptions, DuplicateKeyPolicy, ErrorCode,
    FullPatchEngine, FullPatchError, FullPatchLimits, FullPatchOp, JsonNumber, JsonValue,
    MergePatchLimits, MergePatchNullPolicy, NumberMode, OutputMode, ParserConfig, ParserLimits,
    PartialJsonPatcher, PatchOp, ReplayEngine, ReplayError, ReplayLimits,
    RetainedValueOverflowPolicy, SchemaError, SchemaEvent, SchemaLimits, SchemaSpec,
    SchemaToolCallError, SchemaToolCallPatcher, SchemaTrackerConfig, SchemaValidationMode,
    SchemaViolationCode, SseEnvelopeConfig, SseEofPolicy, SseJsonPatcher, StringEmitMode,
};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn decode_hex(hex: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16).expect("hex hi");
        let lo = (bytes[i + 1] as char).to_digit(16).expect("hex lo");
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    out
}

fn parse_raw_json(input: &str, max_depth: usize) -> JsonValue {
    let cfg = ParserConfig {
        output_mode: OutputMode::EventsOnly,
        string_emit_mode: StringEmitMode::Atomic,
        duplicate_keys: DuplicateKeyPolicy::RejectDuplicate,
        number_mode: NumberMode::RawLexeme,
        retain_document_tree: true,
        allow_utf8_bom: false,
        limits: ParserLimits {
            max_depth,
            max_emitted_bytes: u64::MAX,
            ..ParserLimits::default()
        },
        ..ParserConfig::default()
    };
    let mut p = PartialJsonPatcher::new(cfg);
    p.push(input.as_bytes()).expect("valid JSON push");
    let (_, doc) = p.finish().expect("valid JSON finish");
    doc.expect("retained doc").into_value()
}

fn make_nested_arrays(depth: usize, leaf: JsonValue) -> JsonValue {
    let mut curr = leaf;
    for _ in 0..depth {
        curr = JsonValue::Array(vec![curr]);
    }
    curr
}

fn make_nested_objects(depth: usize, leaf: JsonValue) -> JsonValue {
    let mut curr = leaf;
    for _ in 0..depth {
        let mut m = BTreeMap::new();
        m.insert("k".to_owned(), curr);
        curr = JsonValue::Object(m);
    }
    curr
}

fn make_wide_array(len: usize) -> JsonValue {
    let mut items = Vec::with_capacity(len);
    for i in 0..len {
        items.push(JsonValue::Number(JsonNumber::U64(i as u64)));
    }
    JsonValue::Array(items)
}

#[test]
fn adversarial_corpus_pointers_prototype_and_hostile_sse() {
    let raw = std::fs::read_to_string(workspace_root().join("fixtures/adversarial_corpus.json"))
        .expect("read adversarial_corpus.json");
    let corpus: serde_json::Value = serde_json::from_str(&raw).expect("parse corpus");

    // 1. Malformed pointers
    for vec in corpus["malformed_pointers"].as_array().unwrap() {
        let name = vec["name"].as_str().unwrap();
        let ptr = vec["pointer"].as_str().unwrap();
        let err = decode_rfc6901_pointer(ptr).unwrap_err();
        assert_eq!(err, ReplayError::InvalidPointer, "vector {name}");
    }

    // 2. Unescape ordering (`~01` -> `~1`, `~10` -> `/0`)
    for vec in corpus["pointer_unescape_ordering"].as_array().unwrap() {
        let name = vec["name"].as_str().unwrap();
        let ptr = vec["pointer"].as_str().unwrap();
        let expected: Vec<String> = vec["expected_segments"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(decode_rfc6901_pointer(ptr).unwrap(), expected, "{name}");
    }

    // 3. Invalid array index ops
    for vec in corpus["invalid_array_index_ops"].as_array().unwrap() {
        let name = vec["name"].as_str().unwrap();
        let doc = parse_raw_json(vec["doc"].as_str().unwrap(), 64);
        let ops = parse_full_patch_json(
            vec["patch"].as_str().unwrap().as_bytes(),
            &FullPatchLimits::default(),
        )
        .unwrap();
        let err = apply_full_patch(&doc, &ops, FullPatchLimits::default()).unwrap_err();
        assert_eq!(
            err.code(),
            vec["expected_error"].as_str().unwrap(),
            "{name}"
        );
    }

    // 4. Prototype-like keys preserved verbatim
    for vec in corpus["prototype_pollution_vectors"].as_array().unwrap() {
        let name = vec["name"].as_str().unwrap();
        let doc = parse_raw_json(vec["doc"].as_str().unwrap(), 64);
        let expected = vec["expected"].as_str().unwrap();
        if let Some(patch_str) = vec.get("patch").and_then(|v| v.as_str()) {
            let ops =
                parse_full_patch_json(patch_str.as_bytes(), &FullPatchLimits::default()).unwrap();
            let out = apply_full_patch(&doc, &ops, FullPatchLimits::default()).unwrap();
            assert_eq!(out.to_canonical_json(), expected, "{name}");
        } else if let Some(mp_str) = vec.get("merge_patch").and_then(|v| v.as_str()) {
            let mp = parse_raw_json(mp_str, 64);
            let out = apply_merge_patch(&doc, &mp, MergePatchLimits::default()).unwrap();
            assert_eq!(out.to_canonical_json(), expected, "{name}");
        }
    }

    // 5. Hostile SSE frames
    for vec in corpus["hostile_sse_vectors"].as_array().unwrap() {
        let name = vec["name"].as_str().unwrap();
        let mode = vec["mode"].as_str().unwrap();
        let eof_policy = match vec["eof_policy"].as_str().unwrap() {
            "strict-error" => SseEofPolicy::StrictError,
            "discard-incomplete-tail" => SseEofPolicy::DiscardIncompleteTail,
            other => panic!("unknown eof_policy {other}"),
        };
        let cfg = ParserConfig {
            limits: ParserLimits {
                max_sse_line_bytes: vec["max_sse_line_bytes"].as_u64().unwrap() as usize,
                max_sse_event_bytes: vec["max_sse_event_bytes"].as_u64().unwrap() as usize,
                ..ParserLimits::default()
            },
            ..ParserConfig::default()
        };
        let mut sse = if mode == "mode_a" {
            SseJsonPatcher::json_per_event_with_options(cfg, None, eof_policy)
        } else {
            let env = SseEnvelopeConfig::openai_tool_calls().with_eof_policy(eof_policy);
            SseJsonPatcher::envelope_pointer(cfg, env)
        };
        let bytes = decode_hex(vec["payload_hex"].as_str().unwrap());
        let err = match sse.push(&bytes) {
            Err(e) => e,
            Ok(_) => sse
                .finish()
                .expect_err(&format!("{name}: expected SSE error")),
        };
        assert_eq!(
            err.code.as_str(),
            vec["expected_code"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(
            err.layer.as_str(),
            vec["expected_layer"].as_str().unwrap(),
            "{name}"
        );
        // Permanently fused after error
        let fused = sse.push(b"data: {}\n\n").unwrap_err();
        assert_eq!(fused.code, ErrorCode::AlreadyFailed, "{name} fused");
    }
}

#[test]
fn deep_nesting_2000_levels_fails_closed_at_cap_and_succeeds_without_stack_overflow() {
    let cap = 64usize;
    let over_json = format!("{}1{}", "[".repeat(cap + 1), "]".repeat(cap + 1));

    // 1. PartialJsonPatcher fails at exact max_depth + 1
    let mut parser = PartialJsonPatcher::new(ParserConfig {
        limits: ParserLimits {
            max_depth: cap,
            ..ParserLimits::default()
        },
        ..ParserConfig::default()
    });
    let perr = parser.push(over_json.as_bytes()).unwrap_err();
    assert_eq!(perr.code, ErrorCode::MaxDepthExceeded);

    // 2. ReplayEngine fails at exact max_depth + 1
    let over_val = make_nested_arrays(cap + 1, JsonValue::Number(JsonNumber::U64(1)));
    let mut replay = ReplayEngine::new(ReplayLimits {
        max_depth: cap,
        ..ReplayLimits::default()
    });
    assert_eq!(
        replay
            .apply_op(&PatchOp::Add {
                path: String::new(),
                value: over_val.clone(),
            })
            .unwrap_err(),
        ReplayError::MaxDepthExceeded
    );

    // 3. FullPatchEngine fails at exact max_depth + 1
    assert_eq!(
        FullPatchEngine::new(
            over_val.clone(),
            FullPatchLimits {
                replay: ReplayLimits {
                    max_depth: cap,
                    ..ReplayLimits::default()
                },
                ..FullPatchLimits::default()
            }
        )
        .unwrap_err(),
        FullPatchError::MaxDepthExceeded
    );

    // 4. apply_merge_patch & diff_rfc6902 fail at exact max_depth + 1
    let over_obj = make_nested_objects(cap + 1, JsonValue::Number(JsonNumber::U64(1)));
    assert_eq!(
        apply_merge_patch(
            &JsonValue::empty_object(),
            &over_obj,
            MergePatchLimits {
                max_depth: cap,
                max_doc_bytes: 1_048_576,
            }
        )
        .unwrap_err(),
        FullPatchError::MaxDepthExceeded
    );
    assert_eq!(
        diff_rfc6902(
            &over_val,
            &over_val,
            DiffOptions {
                max_depth: cap,
                ..DiffOptions::default()
            }
        )
        .unwrap_err(),
        FullPatchError::MaxDepthExceeded
    );

    // 5. SchemaSpec::from_json_value fails at exact max_schema_depth + 1
    let mut over_schema = JsonValue::Object({
        let mut m = BTreeMap::new();
        m.insert("type".to_owned(), JsonValue::String("integer".to_owned()));
        m
    });
    for _ in 0..=cap {
        let mut m = BTreeMap::new();
        m.insert("type".to_owned(), JsonValue::String("array".to_owned()));
        m.insert("items".to_owned(), over_schema);
        over_schema = JsonValue::Object(m);
    }
    assert_eq!(
        SchemaSpec::from_json_value(
            &over_schema,
            SchemaLimits {
                max_schema_depth: cap,
                max_schema_nodes: 4096,
                max_any_of_branches: 16,
            }
        )
        .unwrap_err(),
        SchemaError::SchemaDepthExceeded
    );

    // 6. Full 2,000-level round-trip at max_depth = 2,048 (parse -> clone -> eq -> canonical JSON -> diff -> merge -> drop)
    //    Uses canonical JSON string assertions (never recursive Debug on deep JsonValue).
    let depth = 2_000usize;
    let deep_from_str = format!("{}1{}", "{\"k\":".repeat(depth), "}".repeat(depth));
    let deep_to_str = format!("{}2{}", "{\"k\":".repeat(depth), "}".repeat(depth));
    let deep_from = parse_raw_json(&deep_from_str, 2_048);
    let deep_to = parse_raw_json(&deep_to_str, 2_048);
    let cloned = deep_from.clone();
    assert!(deep_from == cloned);
    assert_eq!(deep_from.to_canonical_json(), deep_from_str);

    let ops = diff_rfc6902(
        &deep_from,
        &deep_to,
        DiffOptions {
            max_depth: 2_048,
            ..DiffOptions::default()
        },
    )
    .unwrap();
    assert_eq!(ops.len(), 1);
    let patched = apply_full_patch(
        &deep_from,
        &ops,
        FullPatchLimits {
            replay: ReplayLimits {
                max_depth: 2_048,
                ..ReplayLimits::default()
            },
            ..FullPatchLimits::default()
        },
    )
    .unwrap();
    assert_eq!(patched.to_canonical_json(), deep_to_str);

    let merge_limits = MergePatchLimits {
        max_depth: 2_048,
        max_doc_bytes: 16_777_216,
    };
    let mp = generate_merge_patch(
        &deep_from,
        &deep_to,
        merge_limits,
        MergePatchNullPolicy::RejectExplicitNull,
    )
    .unwrap();
    let merged = apply_merge_patch(&deep_from, &mp, merge_limits).unwrap();
    assert_eq!(merged.to_canonical_json(), deep_to_str);
}

#[test]
fn copy_billion_laughs_churn_move_ping_pong_and_shift_bombs_deterministic_counters() {
    // 1. Doubling copy bomb (25 doubling copies) fails closed at preflight before exponential cloning.
    let mut bomb_root = BTreeMap::new();
    bomb_root.insert(
        "x".to_owned(),
        JsonValue::String("0123456789abcdef".to_owned()),
    );
    let mut bomb_engine = FullPatchEngine::new(
        JsonValue::Object(bomb_root),
        FullPatchLimits {
            replay: ReplayLimits {
                max_replay_doc_bytes: 65_536,
                max_depth: 64,
                ..ReplayLimits::default()
            },
            ..FullPatchLimits::default()
        },
    )
    .unwrap();
    let mut bomb_ops = Vec::with_capacity(25);
    for step in 0..25 {
        bomb_ops.push(FullPatchOp::Copy {
            from: String::new(),
            path: format!("/k{step}"),
        });
    }
    let bomb_err = bomb_engine.apply_ops(&bomb_ops).unwrap_err();
    assert!(matches!(
        bomb_err,
        FullPatchError::MaxDocBytesExceeded
            | FullPatchError::MaxDepthExceeded
            | FullPatchError::MaxTxClonedBytesExceeded
    ));
    assert!(bomb_engine.last_tx_stats().cloned_bytes <= 65_536);

    // 2. Copy-overwrite churn: {"a": <64 KiB>, "b": 0} + 200 x copy /a -> /b, cap = 262_144.
    let churn_limits = FullPatchLimits {
        max_tx_cloned_bytes: Some(262_144),
        ..FullPatchLimits::default()
    };
    let mut m1 = BTreeMap::new();
    m1.insert("a".to_owned(), JsonValue::String("a".repeat(65_536)));
    m1.insert("b".to_owned(), JsonValue::Number(JsonNumber::U64(0)));
    let doc1 = JsonValue::Object(m1);
    let canon1 = doc1.to_canonical_json();
    let mut eng1 = FullPatchEngine::new(doc1, churn_limits).unwrap();
    let ops1: Vec<FullPatchOp> = (0..200)
        .map(|_| FullPatchOp::Copy {
            from: "/a".to_owned(),
            path: "/b".to_owned(),
        })
        .collect();
    assert_eq!(
        eng1.apply_ops(&ops1).unwrap_err(),
        FullPatchError::MaxTxClonedBytesExceeded
    );
    assert_eq!(eng1.document().to_canonical_json(), canon1);
    assert!(eng1.last_tx_stats().cloned_bytes <= 262_144);

    // 3. Copy + remove churn: {"a": <64 KiB>} + 200 x (copy /a -> /tmp, remove /tmp), cap = 262_144.
    let mut m2 = BTreeMap::new();
    m2.insert("a".to_owned(), JsonValue::String("b".repeat(65_536)));
    let doc2 = JsonValue::Object(m2);
    let canon2 = doc2.to_canonical_json();
    let mut eng2 = FullPatchEngine::new(doc2, churn_limits).unwrap();
    let mut ops2 = Vec::with_capacity(400);
    for _ in 0..200 {
        ops2.push(FullPatchOp::Copy {
            from: "/a".to_owned(),
            path: "/tmp".to_owned(),
        });
        ops2.push(FullPatchOp::Remove {
            path: "/tmp".to_owned(),
        });
    }
    assert_eq!(
        eng2.apply_ops(&ops2).unwrap_err(),
        FullPatchError::MaxTxClonedBytesExceeded
    );
    assert_eq!(eng2.document().to_canonical_json(), canon2);
    assert!(eng2.last_tx_stats().cloned_bytes <= 262_144);

    // 4a. Same-depth move ping-pong: 10,000-node tree, 500 cycles -> 0 clones, 0 traversals.
    let mut m3 = BTreeMap::new();
    m3.insert("a".to_owned(), make_wide_array(10_000));
    let mut eng3 = FullPatchEngine::new(JsonValue::Object(m3), FullPatchLimits::default()).unwrap();
    let mut ops3 = Vec::with_capacity(1_000);
    for _ in 0..500 {
        ops3.push(FullPatchOp::Move {
            from: "/a".to_owned(),
            path: "/b".to_owned(),
        });
        ops3.push(FullPatchOp::Move {
            from: "/b".to_owned(),
            path: "/a".to_owned(),
        });
    }
    eng3.apply_ops(&ops3).unwrap();
    assert_eq!(eng3.last_tx_stats().cloned_nodes, 0);
    assert_eq!(eng3.last_tx_stats().traversal_nodes, 0);

    // 4b. Cross-depth move ping-pong: 10,000-node tree, 500 cycles under max_tx_traversal_nodes = 50_000.
    let mut m4 = BTreeMap::new();
    m4.insert("a".to_owned(), make_wide_array(10_000));
    m4.insert("w".to_owned(), JsonValue::empty_object());
    let doc4 = JsonValue::Object(m4);
    let canon4 = doc4.to_canonical_json();
    let mut eng4 = FullPatchEngine::new(
        doc4,
        FullPatchLimits {
            max_tx_traversal_nodes: 50_000,
            ..FullPatchLimits::default()
        },
    )
    .unwrap();
    let mut ops4 = Vec::with_capacity(1_000);
    for _ in 0..500 {
        ops4.push(FullPatchOp::Move {
            from: "/a".to_owned(),
            path: "/w/a".to_owned(),
        });
        ops4.push(FullPatchOp::Move {
            from: "/w/a".to_owned(),
            path: "/a".to_owned(),
        });
    }
    assert_eq!(
        eng4.apply_ops(&ops4).unwrap_err(),
        FullPatchError::MaxTxTraversalNodesExceeded
    );
    assert_eq!(eng4.document().to_canonical_json(), canon4);
    assert!(eng4.last_tx_stats().traversal_nodes <= 50_000);

    // 5. Array shift bombs on a 2,000-element array: add /0, remove /0, move /0 -> /1999 & /1999 -> /0.
    let arr2000 = make_wide_array(2_000);
    let arr2000_canon = arr2000.to_canonical_json();

    // 5a. Self-move /0 -> /0 is 0-shift no-op even at ArrayShiftLimit::new(0).
    let mut eng_self = FullPatchEngine::with_shift_limit(
        arr2000.clone(),
        FullPatchLimits::default(),
        ArrayShiftLimit::new(0).unwrap(),
    )
    .unwrap();
    eng_self
        .apply_op(&FullPatchOp::Move {
            from: "/0".to_owned(),
            path: "/0".to_owned(),
        })
        .unwrap();
    assert_eq!(eng_self.last_tx_stats().array_shifts, 0);

    // 5b. Displacing move /0 -> /1999 + /1999 -> /0 (1,999 shifts each -> 3,998 shifts total).
    //     At budget 3,997 -> fails closed with MaxArrayShiftsExceeded and zero rollback refunds!
    let mut eng_mv = FullPatchEngine::with_shift_limit(
        arr2000.clone(),
        FullPatchLimits::default(),
        ArrayShiftLimit::new(3_997).unwrap(),
    )
    .unwrap();
    let mv_ops = vec![
        FullPatchOp::Move {
            from: "/0".to_owned(),
            path: "/1999".to_owned(),
        }, // 1,999 shifts
        FullPatchOp::Move {
            from: "/1999".to_owned(),
            path: "/0".to_owned(),
        }, // needs 1,999 shifts -> total 3,998 > 3,997
    ];
    assert_eq!(
        eng_mv.apply_ops(&mv_ops).unwrap_err(),
        FullPatchError::MaxArrayShiftsExceeded
    );
    assert_eq!(eng_mv.document().to_canonical_json(), arr2000_canon);
    assert_eq!(eng_mv.last_tx_stats().array_shifts, 1_999);
    // Remaining budget is 3,997 - 1,999 = 1,998; another 1,999-shift remove /0 must also fail (no refund!).
    assert_eq!(
        eng_mv
            .apply_op(&FullPatchOp::Remove {
                path: "/0".to_owned(),
            })
            .unwrap_err(),
        FullPatchError::MaxArrayShiftsExceeded
    );

    // 5c. Front add /0 (2,000 shifts) and remove /0 (1,999 shifts) exact boundary.
    let mut eng_add_rm = FullPatchEngine::with_shift_limit(
        arr2000,
        FullPatchLimits::default(),
        ArrayShiftLimit::new(3_998).unwrap(),
    )
    .unwrap();
    let add_rm_ops = vec![
        FullPatchOp::Add {
            path: "/0".to_owned(),
            value: JsonValue::Number(JsonNumber::U64(99)),
        }, // 2,000 shifts
        FullPatchOp::Remove {
            path: "/0".to_owned(),
        }, // 2,000 shifts -> 4,000 > 3,998
    ];
    assert_eq!(
        eng_add_rm.apply_ops(&add_rm_ops).unwrap_err(),
        FullPatchError::MaxArrayShiftsExceeded
    );
    assert_eq!(eng_add_rm.document().to_canonical_json(), arr2000_canon);
}

#[test]
fn linear_diff_depth_2048_schema_anyof_16x32_and_escape_pointer_amplification() {
    // 1. Linear-time diff on k = 8 sibling arrays of depth d = 2,048 differing only at leaves.
    let mut from_siblings = Vec::with_capacity(8);
    let mut to_siblings = Vec::with_capacity(8);
    for k in 0..8u64 {
        from_siblings.push(make_nested_arrays(
            2_048,
            JsonValue::Number(JsonNumber::U64(k)),
        ));
        to_siblings.push(make_nested_arrays(
            2_048,
            JsonValue::Number(JsonNumber::U64(k + 100)),
        ));
    }
    let from_doc = JsonValue::Array(from_siblings);
    let to_doc = JsonValue::Array(to_siblings);
    let (ops, stats) = diff_rfc6902_with_stats(
        &from_doc,
        &to_doc,
        DiffOptions {
            max_depth: 2_100,
            max_ops: 1_000,
            emit_test_guards: false,
            ..DiffOptions::default()
        },
    )
    .unwrap();
    assert_eq!(ops.len(), 8);
    assert!(
        stats.node_visits <= 4 * (stats.from_nodes + stats.to_nodes),
        "non-linear diff at depth 2,048: {:?}",
        stats
    );

    // 2. Deep nested anyOf: 16 branches x depth 32 -> active set & provenance stay <= max_schema_nodes.
    let mut schema_str =
        r#"{"anyOf":[{"type":"string","maxLength":3},{"type":"integer","minimum":0}]}"#.to_owned();
    for lvl in 0..32 {
        let mut branches = Vec::with_capacity(16);
        branches.push(format!(
            "{{\"type\":\"object\",\"properties\":{{\"k{lvl}\":{schema_str}}},\"additionalProperties\":false}}"
        ));
        for b in 1..16 {
            branches.push(format!(
                "{{\"type\":\"object\",\"properties\":{{\"alt_{lvl}_{b}\":{{\"type\":\"integer\"}}}},\"additionalProperties\":false}}"
            ));
        }
        schema_str = format!("{{\"anyOf\":[{}]}}", branches.join(","));
    }
    let spec = SchemaSpec::from_json_bytes(
        schema_str.as_bytes(),
        SchemaLimits {
            max_schema_depth: 128,
            max_schema_nodes: 4_096,
            max_any_of_branches: 16,
        },
    )
    .unwrap();
    let max_nodes = spec.max_schema_nodes();

    let mut good_payload = "\"ok\"".to_owned();
    let mut bad_payload = "\"toolong\"".to_owned();
    for lvl in 0..32 {
        good_payload = format!("{{\"k{lvl}\":{good_payload}}}");
        bad_payload = format!("{{\"k{lvl}\":{bad_payload}}}");
    }
    let mut ok_p = SchemaToolCallPatcher::with_defaults(spec.clone());
    ok_p.push(good_payload.as_bytes()).unwrap();
    assert!(ok_p.tracker().max_active_candidates() <= max_nodes);
    ok_p.finish().unwrap();

    let mut bad_p = SchemaToolCallPatcher::with_defaults(spec);
    let bad_err = bad_p.push(bad_payload.as_bytes()).unwrap_err();
    assert!(matches!(
        bad_err,
        SchemaToolCallError::Schema(SchemaError::StrictViolation {
            violation: partial_json_patch::SchemaViolation {
                code: SchemaViolationCode::AnyOfNoMatch,
                ..
            },
            ..
        })
    ));

    // 3. Nested string-heavy payload with aggregate retained-value & in-flight caps.
    let nested_schema = SchemaSpec::from_json_bytes(b"{}", SchemaLimits::default()).unwrap();
    let deep_str_payload = format!("{{\"a\":{{\"b\":{{\"c\":\"{}\"}}}}}}", "s".repeat(256));
    let p_cfg = ParserConfig {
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
    let mut omit_p = SchemaToolCallPatcher::new(
        nested_schema.clone(),
        p_cfg.clone(),
        SchemaTrackerConfig {
            validation_mode: SchemaValidationMode::StrictFailClosed,
            retain_completed_values: true,
            max_tracked_value_bytes: 512,
            max_total_retained_value_bytes: 128,
            max_in_flight_value_bytes: 128,
            retained_value_overflow: RetainedValueOverflowPolicy::OmitValue,
            ..SchemaTrackerConfig::default()
        },
    )
    .unwrap();
    let o1 = omit_p.push(deep_str_payload.as_bytes()).unwrap();
    let o2 = omit_p.finish().unwrap();
    assert!(omit_p.tracker().total_retained_bytes() <= 128);
    assert!(o1
        .schema_events
        .iter()
        .chain(o2.schema_events.iter())
        .any(|e| matches!(e, SchemaEvent::FieldCompleted { value: None, .. })));

    let mut fail_p = SchemaToolCallPatcher::new(
        nested_schema,
        p_cfg,
        SchemaTrackerConfig {
            validation_mode: SchemaValidationMode::StrictFailClosed,
            retain_completed_values: true,
            max_tracked_value_bytes: 512,
            max_total_retained_value_bytes: 128,
            max_in_flight_value_bytes: 128,
            retained_value_overflow: RetainedValueOverflowPolicy::FailClosed,
            ..SchemaTrackerConfig::default()
        },
    )
    .unwrap();
    let f_err = fail_p.push(deep_str_payload.as_bytes()).unwrap_err();
    assert!(matches!(
        f_err,
        SchemaToolCallError::Schema(SchemaError::StrictViolation {
            violation: partial_json_patch::SchemaViolation {
                code: SchemaViolationCode::RetainedValueBudgetExceeded,
                ..
            },
            ..
        })
    ));

    // 4. 6x JSON escape expansion (\u0000..\u001F) & massive \uD83D\uDE00 chains
    //    verify preflight max_string_bytes, max_pointer_bytes, and max_emitted_bytes.
    let ctrl_escaped = format!("\"{}\"", "\\u0001".repeat(40)); // 40 decoded bytes -> 240 escaped JSON bytes
    let mut p_emit = PartialJsonPatcher::new(ParserConfig {
        output_mode: OutputMode::PatchesOnly,
        string_emit_mode: StringEmitMode::Atomic,
        limits: ParserLimits {
            max_emitted_bytes: 100,
            ..ParserLimits::default()
        },
        ..ParserConfig::default()
    });
    assert_eq!(
        p_emit.push(ctrl_escaped.as_bytes()).unwrap_err().code,
        ErrorCode::MaxEmittedBytesExceeded
    );

    let key_amp = format!("{{\"{}\":1}}", "~/".repeat(60)); // 120 raw bytes -> 241 pointer bytes
    let mut p_ptr = PartialJsonPatcher::new(ParserConfig {
        output_mode: OutputMode::EventsOnly,
        limits: ParserLimits {
            max_pointer_bytes: 200,
            ..ParserLimits::default()
        },
        ..ParserConfig::default()
    });
    assert_eq!(
        p_ptr.push(key_amp.as_bytes()).unwrap_err().code,
        ErrorCode::MaxPointerBytesExceeded
    );

    let sur_chain = format!("\"{}\"", "\\uD83D\\uDE00".repeat(30)); // 120 decoded UTF-8 bytes
    let mut p_str = PartialJsonPatcher::new(ParserConfig {
        limits: ParserLimits {
            max_string_bytes: 100,
            ..ParserLimits::default()
        },
        ..ParserConfig::default()
    });
    assert_eq!(
        p_str.push(sur_chain.as_bytes()).unwrap_err().code,
        ErrorCode::MaxStringBytesExceeded
    );
}

struct FuzzRng(u64);

impl FuzzRng {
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

    fn range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            0
        } else {
            (self.next_u64() % (upper as u64)) as usize
        }
    }
}

#[test]
fn deterministic_seeded_mutation_fuzzer_4000_iterations_zero_panics_and_fused_invariance() {
    let mut rng = FuzzRng::new(0x0000_0050_4A50_0205);

    // 1. 2,000 mutated byte streams through PartialJsonPatcher (bounded limits + fused invariance).
    let base_seeds: [&[u8]; 6] = [
        br#"{"a":[1,2,3],"s":"hi \uD83D\uDE00","n":-0}"#,
        br#"[{"k":"v","nested":{"x":true,"y":null}}]"#,
        br#""hello\n\t\u0000world""#,
        b"\xEF\xBB\xBF{\"bom\":1e400}",
        b"1234567890.123e-45",
        b"{\"__proto__\":1,\"~0/1\":false}",
    ];
    for iter in 0..2_000 {
        let mut data = base_seeds[iter % base_seeds.len()].to_vec();
        let mutations = 1 + rng.range(5);
        for _ in 0..mutations {
            let op = rng.range(4);
            if op == 0 && !data.is_empty() {
                let idx = rng.range(data.len());
                data[idx] = (rng.next_u64() & 0xFF) as u8;
            } else if op == 1 && data.len() < 128 {
                let idx = rng.range(data.len() + 1);
                data.insert(idx, (rng.next_u64() & 0xFF) as u8);
            } else if op == 2 && !data.is_empty() {
                let idx = rng.range(data.len());
                data.remove(idx);
            } else if !data.is_empty() {
                let cut = rng.range(data.len() + 1);
                data.truncate(cut);
            }
        }

        let cfg = ParserConfig {
            output_mode: OutputMode::PatchesAndEvents,
            allow_utf8_bom: iter % 2 == 0,
            limits: ParserLimits {
                max_depth: 16,
                max_string_bytes: 256,
                max_number_bytes: 64,
                max_pointer_bytes: 256,
                max_total_input_bytes: 256,
                max_emitted_bytes: 4096,
                ..ParserLimits::default()
            },
            ..ParserConfig::default()
        };
        let mut patcher = PartialJsonPatcher::new(cfg);
        let stride = 1 + rng.range(7);
        let mut failed = false;
        for chunk in data.chunks(stride) {
            if patcher.push(chunk).is_err() {
                failed = true;
                break;
            }
        }
        if !failed && patcher.finish().is_err() {
            failed = true;
        }
        if failed {
            assert_eq!(
                patcher.push(b" ").unwrap_err().code,
                ErrorCode::AlreadyFailed
            );
        }
    }

    // 2. 1,000 mutated RFC 6902 & RFC 7396 payloads.
    let patch_seeds = [
        r#"[{"op":"add","path":"/a","value":1},{"op":"copy","from":"/a","path":"/b"}]"#,
        r#"[{"op":"move","from":"/x","path":"/y"},{"op":"remove","path":"/y"}]"#,
        r#"[{"op":"replace","path":"/0","value":null},{"op":"test","path":"/0","value":null}]"#,
        r#"{"a":{"b":1,"c":null},"d":[1,2]}"#,
    ];
    let target_doc = parse_raw_json(r#"{"a":1,"x":{"k":2},"arr":[1,2,3]}"#, 32);
    let tight_limits = FullPatchLimits {
        replay: ReplayLimits {
            max_replay_line_bytes: 512,
            max_replay_ops: 32,
            max_depth: 16,
            max_replay_doc_bytes: 1024,
        },
        max_tx_cloned_bytes: Some(1024),
        max_tx_cloned_nodes: 256,
        max_tx_traversal_nodes: 1024,
    };
    for iter in 0..1_000 {
        let mut bytes = patch_seeds[iter % patch_seeds.len()].as_bytes().to_vec();
        for _ in 0..(1 + rng.range(4)) {
            if !bytes.is_empty() {
                let idx = rng.range(bytes.len());
                bytes[idx] = (rng.next_u64() & 0x7F) as u8;
            }
        }
        if let Ok(ops) = parse_full_patch_json(&bytes, &tight_limits) {
            let mut engine = FullPatchEngine::with_shift_limit(
                target_doc.clone(),
                tight_limits,
                ArrayShiftLimit::new(32).unwrap(),
            )
            .unwrap();
            let before = engine.document().to_canonical_json();
            if engine.apply_ops(&ops).is_err() {
                // Atomic rollback invariant on every failed transaction
                assert_eq!(engine.document().to_canonical_json(), before);
            }
        }
        if let Ok(mp) = {
            let mut p = PartialJsonPatcher::new(ParserConfig {
                limits: ParserLimits {
                    max_depth: 16,
                    max_total_input_bytes: 512,
                    ..ParserLimits::default()
                },
                ..ParserConfig::default()
            });
            p.push(&bytes).and_then(|_| p.finish())
        } {
            if let Some(doc) = mp.1 {
                let _ = apply_merge_patch(
                    &target_doc,
                    doc.value(),
                    MergePatchLimits {
                        max_depth: 16,
                        max_doc_bytes: 1024,
                    },
                );
            }
        }
    }

    // 3. 500 mutated pointers.
    let alphabet = b"/~01239a-bc_";
    for _ in 0..500 {
        let len = rng.range(24);
        let mut ptr = String::with_capacity(len);
        for _ in 0..len {
            ptr.push(alphabet[rng.range(alphabet.len())] as char);
        }
        let _ = decode_rfc6901_pointer(&ptr);
    }

    // 4. 500 mutated schemas.
    let schema_seeds = [
        r#"{"type":"object","properties":{"a":{"type":"integer","minimum":0}},"required":["a"]}"#,
        r#"{"anyOf":[{"type":"string","maxLength":5},{"type":"array","items":{"type":"boolean"}}]}"#,
        r#"{"const":123,"type":"integer"}"#,
        r#"{"type":"string","enum":["a","b"],"minLength":1}"#,
    ];
    let schema_limits = SchemaLimits {
        max_schema_depth: 16,
        max_schema_nodes: 256,
        max_any_of_branches: 8,
    };
    for iter in 0..500 {
        let mut bytes = schema_seeds[iter % schema_seeds.len()].as_bytes().to_vec();
        for _ in 0..(1 + rng.range(4)) {
            if !bytes.is_empty() {
                let idx = rng.range(bytes.len());
                bytes[idx] = (rng.next_u64() & 0x7F) as u8;
            }
        }
        if let Ok(spec) = SchemaSpec::from_json_bytes(&bytes, schema_limits) {
            let mut p = SchemaToolCallPatcher::with_defaults(spec);
            let res = p.push(br#"{"a":1}"#).and_then(|_| p.finish());
            if res.is_err() {
                assert!(matches!(
                    p.push(b" ").unwrap_err(),
                    SchemaToolCallError::Schema(SchemaError::AlreadyFailed)
                ));
            }
        }
    }
}

#[test]
fn long_key_pointer_amplification_fails_closed_in_diff_and_schema_and_bounds_completed_pointers() {
    // Long-key shape: 60,000-char key with 10,000 array elements (~110 KiB JSON -> ~600 MiB if unbounded).
    let long_key = "k".repeat(60_000);
    let n = 10_000usize;
    let from_arr: Vec<JsonValue> = (0..n)
        .map(|i| JsonValue::Number(JsonNumber::U64(i as u64)))
        .collect();
    let to_arr: Vec<JsonValue> = (0..n)
        .map(|i| JsonValue::Number(JsonNumber::U64((i + 1) as u64)))
        .collect();
    let mut from_map = BTreeMap::new();
    from_map.insert(long_key.clone(), JsonValue::Array(from_arr));
    let mut to_map = BTreeMap::new();
    to_map.insert(long_key.clone(), JsonValue::Array(to_arr));
    let from_doc = JsonValue::Object(from_map);
    let to_doc = JsonValue::Object(to_map);

    // 1. Default DiffOptions (256 MiB output budget) fails closed with MaxOutputBytesExceeded.
    let err_default = diff_rfc6902(&from_doc, &to_doc, DiffOptions::default()).unwrap_err();
    assert_eq!(err_default, FullPatchError::MaxOutputBytesExceeded);
    assert!(err_default.is_limit_error());

    // 2. Inverse + test guards fails closed even faster under tight custom budget.
    let tight_opts = DiffOptions {
        max_output_bytes: 1_048_576,
        emit_test_guards: true,
        ..DiffOptions::default()
    };
    let err_inv = diff_rfc6902_with_inverse(&from_doc, &to_doc, tight_opts).unwrap_err();
    assert_eq!(err_inv, FullPatchError::MaxOutputBytesExceeded);

    // 3. SchemaToolCallPatcher::with_defaults fails closed on cumulative schema-event bytes.
    let any_schema = SchemaSpec::from_json_bytes(b"{}", SchemaLimits::default()).unwrap();
    let mut json_buf = String::with_capacity(60_000 + n * 6 + 16);
    json_buf.push_str("{\"");
    json_buf.push_str(&long_key);
    json_buf.push_str("\":[");
    for i in 0..n {
        if i > 0 {
            json_buf.push(',');
        }
        json_buf.push_str(&i.to_string());
    }
    json_buf.push_str("]}");

    let mut tool = SchemaToolCallPatcher::with_defaults(any_schema.clone());
    let mut hit_event_cap = false;
    for chunk in json_buf.as_bytes().chunks(4096) {
        match tool.push(chunk) {
            Ok(_) => {}
            Err(SchemaToolCallError::Schema(SchemaError::MaxEmittedEventBytesExceeded)) => {
                hit_event_cap = true;
                break;
            }
            Err(other) => panic!("unexpected error on long-key schema stream: {other}"),
        }
    }
    assert!(
        hit_event_cap,
        "default SchemaToolCallPatcher must fail closed with MaxEmittedEventBytesExceeded"
    );

    // 4. Bounded completed_pointers sample stays capped <= 64 KiB on medium valid long-key arrays.
    let med_key = "m".repeat(20_000);
    let mut med_json = format!("{{\"{med_key}\":[");
    for i in 0..200 {
        if i > 0 {
            med_json.push(',');
        }
        med_json.push_str(&i.to_string());
    }
    med_json.push_str("]}");
    let mut med_tool = SchemaToolCallPatcher::with_defaults(any_schema);
    med_tool.push(med_json.as_bytes()).unwrap();
    med_tool.finish().unwrap();
    let state = med_tool.in_flight_state();
    assert!(state.completed_pointers_truncated);
    assert_eq!(state.completed_count, 202);
    let total_ptr_bytes: usize = state.completed_pointers.iter().map(String::len).sum();
    assert!(total_ptr_bytes <= 65_536);

    // 5. FullPatchLimits automatically derives clone byte cap from caller's max_replay_doc_bytes.
    let derived_limits = FullPatchLimits {
        replay: ReplayLimits {
            max_replay_doc_bytes: 12_345,
            ..ReplayLimits::default()
        },
        ..FullPatchLimits::default()
    };
    assert_eq!(derived_limits.effective_max_tx_cloned_bytes(), 12_345);
}
