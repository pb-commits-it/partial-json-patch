//! Exact +1 limit breaches, 31/35 wire-length constants,
//! mode-independent pointer limits, 5-step precedence collisions, pre-error
//! partial_output, fused state, reset(), and iterative deep stack safety.

use partial_json_patch::{
    ErrorCode, JsonNumber, JsonValue, OutputMode, ParserConfig, ParserLimits, PartialJsonPatcher,
    PatchOp, ADD_WIRE_OVERHEAD_BYTES, REPLACE_WIRE_OVERHEAD_BYTES,
};

#[test]
fn wire_constants_and_preflight_max_emitted_bytes_exact_vs_minus_one() {
    assert_eq!(ADD_WIRE_OVERHEAD_BYTES, 31);
    assert_eq!(REPLACE_WIRE_OVERHEAD_BYTES, 35);

    // Verify literal `{"op":"add","path":"","value":0}` is exactly 32 bytes:
    let op_add = PatchOp::Add {
        path: String::new(),
        value: JsonValue::Number(JsonNumber::U64(0)),
    };
    assert_eq!(
        op_add.to_canonical_json(),
        "{\"op\":\"add\",\"path\":\"\",\"value\":0}"
    );
    assert_eq!(op_add.wire_len(), 32);
    assert_eq!(op_add.to_canonical_json().len(), 32);

    let op_rep = PatchOp::Replace {
        path: "/a".to_owned(),
        value: JsonValue::String("x\n".to_owned()),
    };
    assert_eq!(op_rep.wire_len(), op_rep.to_canonical_json().len());

    // Exact budget vs 1-byte-below across PatchesOnly, EventsOnly, and PatchesAndEvents:
    let sample = b"{\"k\":\"hi\"}";
    for mode in [
        OutputMode::PatchesOnly,
        OutputMode::EventsOnly,
        OutputMode::PatchesAndEvents,
    ] {
        // Measure exact emitted wire bytes with generous cap:
        let mut probe = PartialJsonPatcher::new(ParserConfig {
            output_mode: mode,
            ..ParserConfig::default()
        });
        let p_out = probe.push(sample).unwrap();
        let (fin_batch, fin_events, _) = probe.finish_with_events().unwrap();

        match mode {
            OutputMode::PatchesOnly => assert!(p_out.events.is_empty() && fin_events.is_empty()),
            OutputMode::EventsOnly => {
                assert!(p_out.patches.ops.is_empty() && fin_batch.ops.is_empty())
            }
            OutputMode::PatchesAndEvents => {
                assert!(!p_out.patches.ops.is_empty() && !p_out.events.is_empty());
            }
        }

        let measured_from_items: u64 = p_out
            .events
            .iter()
            .chain(fin_events.iter())
            .map(|e| e.to_canonical_json().len() as u64)
            .sum::<u64>()
            + p_out
                .patches
                .ops
                .iter()
                .chain(fin_batch.ops.iter())
                .map(|o| o.to_canonical_json().len() as u64)
                .sum::<u64>();
        assert_eq!(probe.cumulative_emitted_bytes(), measured_from_items);

        // Exact cap == measured_from_items MUST succeed:
        let mut exact_p = PartialJsonPatcher::new(ParserConfig {
            output_mode: mode,
            limits: ParserLimits {
                max_emitted_bytes: measured_from_items,
                ..ParserLimits::default()
            },
            ..ParserConfig::default()
        });
        exact_p.push(sample).unwrap();
        exact_p.finish().unwrap();

        // Cap == measured_from_items - 1 MUST fail closed with MaxEmittedBytesExceeded:
        let mut under_p = PartialJsonPatcher::new(ParserConfig {
            output_mode: mode,
            limits: ParserLimits {
                max_emitted_bytes: measured_from_items - 1,
                ..ParserLimits::default()
            },
            ..ParserConfig::default()
        });
        let err = match under_p.push(sample) {
            Err(e) => e,
            Ok(_) => under_p.finish().unwrap_err(),
        };
        assert_eq!(err.code, ErrorCode::MaxEmittedBytesExceeded);
    }
}

#[test]
fn mode_independent_pointer_limits_in_every_output_mode() {
    // Object key `"~"` encodes to `"/~0"` (3 RFC 6901 UTF-8 bytes):
    // At max_pointer_bytes = 3 -> succeeds in all modes;
    // At max_pointer_bytes = 2 -> fails at key closing `"` (byte_offset = 3) in ALL modes!
    let obj_input = b"{\"~\":1}";
    for mode in [
        OutputMode::PatchesOnly,
        OutputMode::EventsOnly,
        OutputMode::PatchesAndEvents,
    ] {
        let mut ok_p = PartialJsonPatcher::new(ParserConfig {
            output_mode: mode,
            limits: ParserLimits {
                max_pointer_bytes: 3,
                ..ParserLimits::default()
            },
            ..ParserConfig::default()
        });
        ok_p.push(obj_input).unwrap();
        ok_p.finish().unwrap();

        let mut fail_p = PartialJsonPatcher::new(ParserConfig {
            output_mode: mode,
            limits: ParserLimits {
                max_pointer_bytes: 2,
                ..ParserLimits::default()
            },
            ..ParserConfig::default()
        });
        let err = fail_p.push(obj_input).unwrap_err();
        assert_eq!(
            (err.code, err.byte_offset, err.line, err.column),
            (ErrorCode::MaxPointerBytesExceeded, 3, 1, 4),
            "object pointer limit mismatch in mode {mode:?}"
        );
    }

    // Array element index 0 encodes to `"/0"` (2 RFC 6901 bytes):
    // At max_pointer_bytes = 1 on `[9]` -> fails at element's first byte `'9'` (byte_offset = 1) in ALL modes!
    let arr_input = b"[9]";
    for mode in [
        OutputMode::PatchesOnly,
        OutputMode::EventsOnly,
        OutputMode::PatchesAndEvents,
    ] {
        let mut fail_p = PartialJsonPatcher::new(ParserConfig {
            output_mode: mode,
            limits: ParserLimits {
                max_pointer_bytes: 1,
                ..ParserLimits::default()
            },
            ..ParserConfig::default()
        });
        let err = fail_p.push(arr_input).unwrap_err();
        assert_eq!(
            (err.code, err.byte_offset, err.line, err.column),
            (ErrorCode::MaxPointerBytesExceeded, 1, 1, 2),
            "array pointer limit mismatch in mode {mode:?}"
        );
    }
}

#[test]
fn exact_input_caps_precedence_collisions_partial_output_and_reset() {
    // 1. max_depth = 2: `[[]]` ok, `[[[]]]` fails at 3rd `[` (offset 2)
    {
        let cfg = ParserConfig {
            limits: ParserLimits {
                max_depth: 2,
                ..ParserLimits::default()
            },
            ..ParserConfig::default()
        };
        let mut p = PartialJsonPatcher::new(cfg.clone());
        p.push(b"[[]]").unwrap();
        p.finish().unwrap();

        let mut p2 = PartialJsonPatcher::new(cfg);
        let err = p2.push(b"[[[]]]").unwrap_err();
        assert_eq!(
            (err.code, err.byte_offset),
            (ErrorCode::MaxDepthExceeded, 2)
        );
    }

    // 2. max_string_bytes = 4: 4-byte emoji `"😀"` and 12-byte `"\uD83D\uDE00"` both decode to 4 UTF-8 bytes (OK),
    //    adding 1 more ASCII byte `'!'` fails at `'!'` offset!
    {
        let cfg = ParserConfig {
            limits: ParserLimits {
                max_string_bytes: 4,
                ..ParserLimits::default()
            },
            ..ParserConfig::default()
        };
        for ok in [&b"\"\xF0\x9F\x98\x80\""[..], &b"\"\\uD83D\\uDE00\""[..]] {
            let mut p = PartialJsonPatcher::new(cfg.clone());
            p.push(ok).unwrap();
            p.finish().unwrap();
        }
        let mut p_fail = PartialJsonPatcher::new(cfg);
        let err = p_fail.push(b"\"\\uD83D\\uDE00!\"").unwrap_err();
        assert_eq!(
            (err.code, err.byte_offset),
            (ErrorCode::MaxStringBytesExceeded, 13)
        );
    }

    // 3. max_object_keys = 1 counts duplicate member occurrences at opening `"` of 2nd member:
    {
        let mut p = PartialJsonPatcher::new(ParserConfig {
            limits: ParserLimits {
                max_object_keys: 1,
                ..ParserLimits::default()
            },
            ..ParserConfig::default()
        });
        let err = p.push(b"{\"a\":1,\"a\":2}").unwrap_err();
        assert_eq!(
            (err.code, err.byte_offset, err.column),
            (ErrorCode::MaxObjectKeysExceeded, 7, 8)
        );
    }

    // 4. Precedence collisions:
    // `[1,]` at max_total_input_bytes = 3 -> Step 2 MaxInputBytesExceeded@(3,1,4) beats Step 3 TrailingComma
    {
        let mut p = PartialJsonPatcher::new(ParserConfig {
            limits: ParserLimits {
                max_total_input_bytes: 3,
                ..ParserLimits::default()
            },
            ..ParserConfig::default()
        });
        let err = p.push(b"[1,]").unwrap_err();
        assert_eq!(
            (err.code, err.byte_offset, err.line, err.column),
            (ErrorCode::MaxInputBytesExceeded, 3, 1, 4)
        );
    }
    // `01` at max_number_bytes = 1 -> Step 3 InvalidNumber@(1,1,2) beats Step 4 MaxNumberBytesExceeded
    {
        let mut p = PartialJsonPatcher::new(ParserConfig {
            limits: ParserLimits {
                max_number_bytes: 1,
                ..ParserLimits::default()
            },
            ..ParserConfig::default()
        });
        let err = p.push(b"01").unwrap_err();
        assert_eq!(
            (err.code, err.byte_offset, err.line, err.column),
            (ErrorCode::InvalidNumber, 1, 1, 2)
        );
    }

    // 5. Pre-error partial_output on `[1,2,X`, fused AlreadyFailed state, and reset() recovery:
    {
        let mut p = PartialJsonPatcher::new(ParserConfig::default());
        let err = p.push(b"[1,2,X").unwrap_err();
        assert_eq!(
            (err.code, err.byte_offset, err.line, err.column),
            (ErrorCode::UnexpectedByte, 5, 1, 6)
        );
        assert_eq!(
            err.partial_output.partial_ops,
            vec![
                PatchOp::Add {
                    path: String::new(),
                    value: JsonValue::empty_array()
                },
                PatchOp::Add {
                    path: "/0".to_owned(),
                    value: JsonValue::Number(JsonNumber::U64(1))
                },
                PatchOp::Add {
                    path: "/1".to_owned(),
                    value: JsonValue::Number(JsonNumber::U64(2))
                },
            ]
        );

        // Subsequent push/finish return AlreadyFailed with original error coords and empty partial_output:
        let fused1 = p.push(b"]").unwrap_err();
        assert_eq!(
            (fused1.code, fused1.byte_offset, fused1.line, fused1.column),
            (ErrorCode::AlreadyFailed, 5, 1, 6)
        );
        assert!(fused1.partial_output.is_empty());

        let fused2 = p.finish().unwrap_err();
        assert_eq!(fused2.code, ErrorCode::AlreadyFailed);
        assert!(fused2.partial_output.is_empty());

        // reset() recovers cleanly:
        p.reset();
        p.push(b"{\"ok\":true}").unwrap();
        let (_, doc) = p.finish().unwrap();
        assert_eq!(doc.unwrap().to_canonical_json(), "{\"ok\":true}");
    }
}

#[test]
fn non_recursive_deep_tree_parse_clone_eq_serialize_and_drop() {
    let depth = 1_500usize;
    let mut deep_json = Vec::with_capacity(depth * 2 + 4);
    deep_json.extend(std::iter::repeat(b'[').take(depth));
    deep_json.extend_from_slice(b"42");
    deep_json.extend(std::iter::repeat(b']').take(depth));

    let mut p = PartialJsonPatcher::new(ParserConfig {
        limits: ParserLimits {
            max_depth: depth,
            ..ParserLimits::default()
        },
        ..ParserConfig::default()
    });
    p.push(&deep_json[..depth + 1]).unwrap();
    let snap = p.snapshot_provisional().unwrap();
    assert!(!snap.is_pending());

    p.push(&deep_json[depth + 1..]).unwrap();
    let (_, verified) = p.finish().unwrap();
    let doc = verified.unwrap();
    let cloned = doc.clone();
    assert_eq!(doc, cloned);
    assert_eq!(doc.to_canonical_json().as_bytes(), deep_json.as_slice());
    drop(cloned);
    drop(doc);
}
