//! Integration tests for schema-guided streaming tool-call validation,
//! de-duplicated `anyOf` branch provenance pruning, in-flight-aware default
//! completion, and aggregate retained-value memory caps.

use std::path::PathBuf;

use partial_json_patch::{
    DuplicateKeyPolicy, JsonNumber, JsonValue, NumberMode, OutputMode, ParentSlot, ParserConfig,
    ParserLimits, RetainedValueOverflowPolicy, SchemaError, SchemaEvent, SchemaEventMode,
    SchemaLimits, SchemaSpec, SchemaStreamTracker, SchemaToolCallError, SchemaToolCallPatcher,
    SchemaTrackerConfig, SchemaValidationMode, SchemaViolationCode, StreamEvent, StringEmitMode,
    ValueKind,
};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

#[test]
fn golden_schema_stream_vectors_and_invalid_keyword_rejections() {
    let fixture_path = workspace_root().join("fixtures/v02_schema_golden.json");
    let raw = std::fs::read_to_string(&fixture_path).expect("read v02_schema_golden.json");
    let golden: serde_json::Value = serde_json::from_str(&raw).expect("parse golden JSON");

    // 1. Stream vectors (events + snapshots byte-identical against committed golden lines).
    for vec in golden["stream_vectors"].as_array().unwrap() {
        let name = vec["name"].as_str().unwrap();
        let schema_str = vec["schema"].as_str().unwrap();
        let schema = SchemaSpec::from_json_bytes(schema_str.as_bytes(), SchemaLimits::default())
            .unwrap_or_else(|e| panic!("{name}: schema compile failed: {e}"));

        let validation_mode = match vec["mode"].as_str().unwrap() {
            "strict-fail-closed" => SchemaValidationMode::StrictFailClosed,
            "diagnostic-collect" => SchemaValidationMode::DiagnosticCollect,
            other => panic!("unknown mode {other}"),
        };
        let parser_cfg = ParserConfig {
            output_mode: OutputMode::EventsOnly,
            string_emit_mode: StringEmitMode::EveryChunk,
            duplicate_keys: DuplicateKeyPolicy::RejectDuplicate,
            number_mode: NumberMode::RawLexeme,
            retain_document_tree: true,
            allow_utf8_bom: false,
            limits: ParserLimits {
                max_emitted_bytes: u64::MAX,
                ..ParserLimits::default()
            },
            ..ParserConfig::default()
        };
        let tracker_cfg = SchemaTrackerConfig {
            validation_mode,
            ..SchemaTrackerConfig::default()
        };
        let mut patcher = SchemaToolCallPatcher::new(schema, parser_cfg, tracker_cfg).unwrap();

        let chunks: Vec<&str> = vec["chunks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap())
            .collect();
        let snap_checks = vec.get("snapshots_after_chunk").and_then(|v| v.as_array());

        let mut all_events: Vec<String> = Vec::new();
        let mut strict_err: Option<SchemaError> = None;

        for (idx, chunk) in chunks.iter().enumerate() {
            match patcher.push(chunk.as_bytes()) {
                Ok(out) => {
                    for ev in &out.schema_events {
                        all_events.push(ev.to_canonical_json());
                    }
                    if let Some(checks) = snap_checks {
                        for chk in checks {
                            if chk["chunk_index"].as_u64().unwrap() as usize == idx {
                                let rep = patcher
                                    .snapshot_completed()
                                    .expect("snapshot available")
                                    .expect("completion succeeded");
                                assert_eq!(
                                    rep.to_canonical_json(),
                                    chk["expected_report"].as_str().unwrap(),
                                    "{name} snapshot after chunk {idx}"
                                );
                            }
                        }
                    }
                }
                Err(SchemaToolCallError::Schema(SchemaError::StrictViolation {
                    violation,
                    partial_events,
                })) => {
                    for ev in &partial_events {
                        all_events.push(ev.to_canonical_json());
                    }
                    strict_err = Some(SchemaError::StrictViolation {
                        violation,
                        partial_events,
                    });
                    break;
                }
                Err(other) => panic!("{name}: unexpected error on chunk {idx}: {other}"),
            }
        }

        if strict_err.is_none() {
            match patcher.finish() {
                Ok(done) => {
                    for ev in &done.schema_events {
                        all_events.push(ev.to_canonical_json());
                    }
                }
                Err(SchemaToolCallError::Schema(SchemaError::StrictViolation {
                    violation,
                    partial_events,
                })) => {
                    for ev in &partial_events {
                        all_events.push(ev.to_canonical_json());
                    }
                    strict_err = Some(SchemaError::StrictViolation {
                        violation,
                        partial_events,
                    });
                }
                Err(other) => panic!("{name}: unexpected error on finish: {other}"),
            }
        }

        let expected_events: Vec<String> = vec["expected_events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(all_events, expected_events, "vector {name} events mismatch");

        if let Some(exp_strict) = vec.get("expected_strict_error").and_then(|v| v.as_str()) {
            let err = strict_err.unwrap_or_else(|| panic!("{name}: expected strict violation"));
            assert_eq!(err.code(), exp_strict, "vector {name} strict error code");
            // Fused after strict failure: subsequent push must fail with AlreadyFailed.
            let fused_err = patcher.push(b" ").unwrap_err();
            assert_eq!(
                fused_err,
                SchemaToolCallError::Schema(SchemaError::AlreadyFailed)
            );
        } else {
            assert!(
                strict_err.is_none(),
                "{name}: unexpected strict error {:?}",
                strict_err
            );
        }
    }

    // 2. Retention-independent enum & const vectors (including 1.1 MiB strings, small caps,
    //    object const with retain_completed_values = false, and positive controls).
    for vec in golden["retention_independent_vectors"].as_array().unwrap() {
        let name = vec["name"].as_str().unwrap();
        let schema_str = vec["schema"].as_str().unwrap();
        let schema = SchemaSpec::from_json_bytes(schema_str.as_bytes(), SchemaLimits::default())
            .unwrap_or_else(|e| panic!("{name}: schema compile failed: {e}"));
        let prefix = vec["payload_prefix"].as_str().unwrap();
        let repeat_char = vec["repeat_char"].as_str().unwrap();
        let repeat_count = vec["repeat_count"].as_u64().unwrap() as usize;
        let suffix = vec["payload_suffix"].as_str().unwrap();
        let mut payload =
            String::with_capacity(prefix.len() + repeat_char.len() * repeat_count + suffix.len());
        payload.push_str(prefix);
        for _ in 0..repeat_count {
            payload.push_str(repeat_char);
        }
        payload.push_str(suffix);
        let payload_bytes = payload.as_bytes();

        let retain = vec["retain_completed_values"].as_bool().unwrap();
        let max_tracked = vec["max_tracked_value_bytes"].as_u64().unwrap() as usize;
        let test_one_byte = vec["test_one_byte_chunks"].as_bool().unwrap();

        let strides: &[usize] = if test_one_byte { &[0, 1] } else { &[0] };
        for &stride in strides {
            let parser_cfg = ParserConfig {
                output_mode: OutputMode::EventsOnly,
                string_emit_mode: StringEmitMode::EveryChunk,
                duplicate_keys: DuplicateKeyPolicy::RejectDuplicate,
                number_mode: NumberMode::RawLexeme,
                retain_document_tree: false,
                allow_utf8_bom: false,
                limits: ParserLimits::default(),
                ..ParserConfig::default()
            };
            let tracker_cfg = SchemaTrackerConfig {
                validation_mode: SchemaValidationMode::StrictFailClosed,
                retain_completed_values: retain,
                max_tracked_value_bytes: max_tracked,
                ..SchemaTrackerConfig::default()
            };
            let mut patcher =
                SchemaToolCallPatcher::new(schema.clone(), parser_cfg, tracker_cfg).unwrap();

            let mut events: Vec<SchemaEvent> = Vec::new();
            let mut err_opt: Option<SchemaToolCallError> = None;

            if stride == 0 {
                match patcher.push(payload_bytes) {
                    Ok(out) => events.extend(out.schema_events),
                    Err(e) => err_opt = Some(e),
                }
            } else {
                for chunk in payload_bytes.chunks(stride) {
                    match patcher.push(chunk) {
                        Ok(out) => events.extend(out.schema_events),
                        Err(e) => {
                            err_opt = Some(e);
                            break;
                        }
                    }
                }
            }
            if err_opt.is_none() {
                match patcher.finish() {
                    Ok(done) => events.extend(done.schema_events),
                    Err(e) => err_opt = Some(e),
                }
            }

            if let Some(exp_code) = vec.get("expected_strict_error").and_then(|v| v.as_str()) {
                let err = err_opt
                    .unwrap_or_else(|| panic!("{name} stride {stride}: expected strict error"));
                match err {
                    SchemaToolCallError::Schema(SchemaError::StrictViolation {
                        violation,
                        partial_events,
                    }) => {
                        assert_eq!(violation.code.as_str(), exp_code, "{name} stride {stride}");
                        if let Some(exp_ptr) = vec.get("expected_pointer").and_then(|v| v.as_str())
                        {
                            assert_eq!(violation.pointer, exp_ptr, "{name} stride {stride}");
                        }
                        let has_ready = events
                            .iter()
                            .chain(partial_events.iter())
                            .any(|e| matches!(e, SchemaEvent::RequiredFieldsReady { .. }));
                        assert!(
                            !has_ready,
                            "{name} stride {stride}: RequiredFieldsReady must not fire on mismatch"
                        );
                    }
                    other => panic!("{name} stride {stride}: unexpected error {other}"),
                }
            } else {
                assert!(
                    err_opt.is_none(),
                    "{name} stride {stride}: unexpected error {:?}",
                    err_opt
                );
                if vec
                    .get("expect_required_ready")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    assert!(
                        events
                            .iter()
                            .any(|e| matches!(e, SchemaEvent::RequiredFieldsReady { .. })),
                        "{name} stride {stride}: expected RequiredFieldsReady"
                    );
                }
            }
        }
    }

    // 3. Unsupported keywords fail closed with InvalidSchema.
    for inv in golden["invalid_schemas"].as_array().unwrap() {
        let name = inv["name"].as_str().unwrap();
        let s = inv["schema"].as_str().unwrap();
        let err = SchemaSpec::from_json_bytes(s.as_bytes(), SchemaLimits::default())
            .expect_err(&format!("{name}: expected InvalidSchema"));
        assert_eq!(err.code(), "InvalidSchema", "vector {name}");
    }
}

#[test]
fn duplicate_key_policy_enforcement_and_raw_tracker_duplicate_detection() {
    let schema = SchemaSpec::from_json_bytes(
        br#"{"type":"object","properties":{"a":{"type":"integer"}},"required":["a"]}"#,
        SchemaLimits::default(),
    )
    .unwrap();

    // SchemaToolCallPatcher rejects LastWins config up front.
    let bad_cfg = ParserConfig {
        duplicate_keys: DuplicateKeyPolicy::LastWins,
        ..ParserConfig::default()
    };
    let err = SchemaToolCallPatcher::new(schema.clone(), bad_cfg, SchemaTrackerConfig::default())
        .err()
        .expect("LastWins must be rejected");
    assert_eq!(err, SchemaError::DuplicateKeysMustBeRejected);

    // SchemaStreamTracker independently detects duplicate keys in raw StreamEvent feeds.
    let mut tracker = SchemaStreamTracker::new(
        schema,
        SchemaTrackerConfig {
            validation_mode: SchemaValidationMode::DiagnosticCollect,
            ..SchemaTrackerConfig::default()
        },
    );
    let raw_events = vec![
        StreamEvent::ValueStart {
            id: 1,
            parent_id: None,
            slot: ParentSlot::Root,
            kind: ValueKind::Object,
        },
        StreamEvent::ScalarComplete {
            id: 2,
            parent_id: Some(1),
            slot: ParentSlot::ObjectKey("a".into()),
            value: JsonValue::Number(JsonNumber::U64(1)),
        },
        StreamEvent::ScalarComplete {
            id: 3,
            parent_id: Some(1),
            slot: ParentSlot::ObjectKey("a".into()),
            value: JsonValue::Number(JsonNumber::U64(2)),
        },
        StreamEvent::ValueEnd { id: 1 },
    ];
    let emitted = tracker.ingest_events(&raw_events).unwrap();
    assert!(emitted.iter().any(|ev| matches!(
        ev,
        SchemaEvent::Violation {
            pointer,
            code: SchemaViolationCode::DuplicateKey,
            detail
        } if pointer == "/a" && detail == "duplicate object key"
    )));
}

#[test]
fn deep_nested_any_of_stays_bounded_by_max_schema_nodes_and_rejects_mixed_values() {
    // Build a depth-16 nested anyOf schema (each level has 4 branches -> 4^16 = 4.3B paths if enumerated!).
    let mut schema_json =
        r#"{"anyOf":[{"type":"string","maxLength":4},{"type":"integer","minimum":0}]}"#.to_owned();
    for lvl in 0..16 {
        let key = format!("k{lvl}");
        schema_json = format!(
            "{{\"anyOf\":[\
                {{\"type\":\"object\",\"properties\":{{\"{key}\":{schema_json}}},\"additionalProperties\":false}},\
                {{\"type\":\"object\",\"properties\":{{\"{key}\":{{\"type\":\"boolean\"}}}},\"additionalProperties\":false}},\
                {{\"type\":\"object\",\"properties\":{{\"{key}\":{{\"type\":\"null\"}}}},\"additionalProperties\":false}},\
                {{\"type\":\"object\",\"properties\":{{\"{key}\":{{\"type\":\"array\",\"items\":{{\"type\":\"integer\"}}}}}},\"additionalProperties\":false}}\
            ]}}"
        );
    }

    let limits = SchemaLimits {
        max_schema_depth: 64,
        max_schema_nodes: 4_096,
        max_any_of_branches: 16,
    };
    let spec = SchemaSpec::from_json_bytes(schema_json.as_bytes(), limits).unwrap();
    let max_nodes = spec.max_schema_nodes();

    // Valid deep payload matching branch 0 all the way down to leaf "ok".
    let mut valid_payload = "\"ok\"".to_owned();
    for lvl in 0..16 {
        valid_payload = format!("{{\"k{lvl}\":{valid_payload}}}");
    }
    let mut patcher = SchemaToolCallPatcher::with_defaults(spec.clone());
    patcher.push(valid_payload.as_bytes()).unwrap();
    assert!(patcher.tracker().max_active_candidates() <= max_nodes);
    patcher.finish().unwrap();

    // Invalid deep payload (leaf string "toolong" exceeds maxLength 4 -> 0 branches match).
    let mut bad_payload = "\"toolong\"".to_owned();
    for lvl in 0..16 {
        bad_payload = format!("{{\"k{lvl}\":{bad_payload}}}");
    }
    let mut bad_patcher = SchemaToolCallPatcher::with_defaults(spec);
    let res = bad_patcher.push(bad_payload.as_bytes());
    let err = res.expect_err("deep invalid anyOf must fail closed");
    assert!(matches!(
        err,
        SchemaToolCallError::Schema(SchemaError::StrictViolation {
            violation: partial_json_patch::SchemaViolation {
                code: SchemaViolationCode::AnyOfNoMatch,
                ..
            },
            ..
        })
    ));
}

#[test]
fn aggregate_retained_value_and_in_flight_memory_budgets() {
    let schema = SchemaSpec::from_json_bytes(
        br#"{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"string"},"c":{"type":"string"}}}"#,
        SchemaLimits::default(),
    )
    .unwrap();

    let payload = format!(
        "{{\"a\":\"{}\",\"b\":\"{}\",\"c\":\"{}\"}}",
        "x".repeat(40),
        "y".repeat(40),
        "z".repeat(40)
    );

    // 1. Default OmitValue omits once aggregate cap (100 bytes) would be exceeded.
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
    let omit_cfg = SchemaTrackerConfig {
        validation_mode: SchemaValidationMode::StrictFailClosed,
        retain_completed_values: true,
        max_tracked_value_bytes: 1_024,
        max_total_retained_value_bytes: 100,
        max_in_flight_value_bytes: 1_024,
        retained_value_overflow: RetainedValueOverflowPolicy::OmitValue,
        ..SchemaTrackerConfig::default()
    };
    let mut omit_patcher =
        SchemaToolCallPatcher::new(schema.clone(), parser_cfg.clone(), omit_cfg).unwrap();
    let out1 = omit_patcher.push(payload.as_bytes()).unwrap();
    let out2 = omit_patcher.finish().unwrap();
    let all: Vec<SchemaEvent> = out1
        .schema_events
        .into_iter()
        .chain(out2.schema_events)
        .collect();
    assert!(omit_patcher.tracker().total_retained_bytes() <= 100);
    assert_eq!(omit_patcher.tracker().in_flight_bytes(), 0);
    assert!(all
        .iter()
        .any(|e| matches!(e, SchemaEvent::FieldCompleted { value: None, .. })));

    // 2. FailClosed emits RetainedValueBudgetExceeded when cap is exceeded.
    let fail_cfg = SchemaTrackerConfig {
        retained_value_overflow: RetainedValueOverflowPolicy::FailClosed,
        ..omit_cfg
    };
    let mut fail_patcher = SchemaToolCallPatcher::new(schema, parser_cfg, fail_cfg).unwrap();
    let err = fail_patcher.push(payload.as_bytes()).unwrap_err();
    assert!(matches!(
        err,
        SchemaToolCallError::Schema(SchemaError::StrictViolation {
            violation: partial_json_patch::SchemaViolation {
                code: SchemaViolationCode::RetainedValueBudgetExceeded,
                ..
            },
            ..
        })
    ));
}

#[test]
fn violations_only_mode_preserves_verdicts_and_bounded_pointers_without_charging_field_events() {
    let schema = SchemaSpec::from_json_bytes(
        br#"{"type":"array","items":{"type":"integer","minimum":0}}"#,
        SchemaLimits::default(),
    )
    .unwrap();

    // 5,000 items under a tight 1024-byte max_emitted_event_bytes cap:
    // ViolationsOnly builds zero per-field events and charges 0 bytes on valid input.
    let mut payload = String::with_capacity(10_002);
    payload.push('[');
    for i in 0..5_000 {
        if i > 0 {
            payload.push(',');
        }
        payload.push('0');
    }
    payload.push(']');

    let parser_cfg = ParserConfig {
        output_mode: OutputMode::EventsOnly,
        string_emit_mode: StringEmitMode::EveryChunk,
        duplicate_keys: DuplicateKeyPolicy::RejectDuplicate,
        number_mode: NumberMode::RawLexeme,
        retain_document_tree: false,
        allow_utf8_bom: false,
        limits: ParserLimits {
            max_emitted_bytes: u64::MAX,
            ..ParserLimits::default()
        },
        ..ParserConfig::default()
    };
    let tracker_cfg = SchemaTrackerConfig {
        validation_mode: SchemaValidationMode::StrictFailClosed,
        event_mode: SchemaEventMode::ViolationsOnly,
        retain_completed_values: false,
        max_emitted_event_bytes: 1_024,
        ..SchemaTrackerConfig::default()
    };
    let mut patcher =
        SchemaToolCallPatcher::new(schema.clone(), parser_cfg.clone(), tracker_cfg).unwrap();
    for chunk in payload.as_bytes().chunks(512) {
        let out = patcher.push(chunk).unwrap();
        assert!(out.schema_events.is_empty());
    }
    let done = patcher.finish().unwrap();
    assert!(done.schema_events.is_empty());
    assert_eq!(patcher.tracker().emitted_event_bytes(), 0);
    let state = patcher.in_flight_state();
    assert_eq!(state.completed_count, 5_001);
    assert!(state.completed_pointers_truncated);
    assert_eq!(state.completed_pointers.len(), 1_024);
    assert!(state.root_completed && !state.root_failed);

    // Invalid item still fails closed with exact pointer and violation code.
    let mut bad_strict =
        SchemaToolCallPatcher::new(schema.clone(), parser_cfg.clone(), tracker_cfg).unwrap();
    let err = bad_strict.push(b"[0,1,-5]").unwrap_err();
    assert!(matches!(
        err,
        SchemaToolCallError::Schema(SchemaError::StrictViolation {
            violation: partial_json_patch::SchemaViolation {
                ref pointer,
                code: SchemaViolationCode::NumberBelowMinimum,
                ..
            },
            ..
        }) if pointer == "/2"
    ));

    // DiagnosticCollect still emits Violation events and enforces max_emitted_event_bytes on them.
    let diag_cfg = SchemaTrackerConfig {
        validation_mode: SchemaValidationMode::DiagnosticCollect,
        event_mode: SchemaEventMode::ViolationsOnly,
        retain_completed_values: false,
        max_emitted_event_bytes: 512,
        ..SchemaTrackerConfig::default()
    };
    let mut diag = SchemaToolCallPatcher::new(schema, parser_cfg, diag_cfg).unwrap();
    let diag_err = diag
        .push(b"[-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1]")
        .unwrap_err();
    assert_eq!(
        diag_err,
        SchemaToolCallError::Schema(SchemaError::MaxEmittedEventBytesExceeded)
    );
}
