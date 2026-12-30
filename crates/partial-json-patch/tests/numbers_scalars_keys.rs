//! Numbers, ECMA-262 formatting, root/null vs Pending,
//! RFC 6901 pointer escaping, LastWins duplicate keys, and checked array indices.

use partial_json_patch::{
    apply_patch_ops, DuplicateKeyPolicy, ErrorCode, JsonNumber, JsonValue, NumberMode,
    ParserConfig, PartialJsonPatcher, PatchOp, ProvisionalRoot, ReplayEngine, ReplayError,
    ReplayLimits, StringEmitMode,
};

#[test]
fn numbers_atomic_precision_modes_neg_zero_and_ecma_formatting() {
    // Mid-number pushes emit 0 provisional ops:
    let mut patcher = PartialJsonPatcher::new(ParserConfig::default());
    let p1 = patcher.push(b"[-0,1e").unwrap();
    assert_eq!(
        p1.patches.ops,
        vec![
            PatchOp::Add {
                path: String::new(),
                value: JsonValue::empty_array()
            },
            PatchOp::Add {
                path: "/0".to_owned(),
                value: JsonValue::Number(JsonNumber::F64(-0.0))
            }
        ]
    );
    let p2 = patcher.push(b"-7,1e21,1e16,true]").unwrap();
    let (fin, doc) = patcher.finish().unwrap();
    assert!(fin.ops.is_empty());
    let doc_val = doc.unwrap().into_value();
    assert_eq!(
        doc_val.to_canonical_json(),
        "[-0,1e-7,1e+21,10000000000000000,true]"
    );
    assert_eq!(p2.patches.ops.len(), 4);

    // 1e400 rejected in Ieee754AndInt64 and IJsonSafeInt at start offset (0,1,1), accepted in RawLexeme:
    for mode in [NumberMode::Ieee754AndInt64, NumberMode::IJsonSafeInt] {
        let mut p = PartialJsonPatcher::new(ParserConfig {
            number_mode: mode,
            ..ParserConfig::default()
        });
        p.push(b"1e400").unwrap();
        let err = p.finish().unwrap_err();
        assert_eq!(
            (err.code, err.byte_offset, err.line, err.column),
            (ErrorCode::NumberOutOfRange, 0, 1, 1)
        );
    }
    {
        let mut p = PartialJsonPatcher::new(ParserConfig {
            number_mode: NumberMode::RawLexeme,
            ..ParserConfig::default()
        });
        p.push(b"1e400").unwrap();
        let (fin, doc) = p.finish().unwrap();
        assert_eq!(fin.ops.len(), 1);
        assert_eq!(doc.unwrap().to_canonical_json(), "1e400");
    }

    // IJsonSafeInt boundaries: ±(2^53 - 1) accepted, ±2^53 rejected, 1e16 float accepted:
    for ok_num in [
        "9007199254740991",
        "-9007199254740991",
        "1e16",
        "-0",
        "1e-400",
    ] {
        let mut p = PartialJsonPatcher::new(ParserConfig {
            number_mode: NumberMode::IJsonSafeInt,
            ..ParserConfig::default()
        });
        p.push(ok_num.as_bytes()).unwrap();
        assert!(
            p.finish().is_ok(),
            "expected {ok_num} to succeed in IJsonSafeInt"
        );
    }
    for bad_int in ["9007199254740992", "9007199254740993", "-9007199254740992"] {
        let mut p = PartialJsonPatcher::new(ParserConfig {
            number_mode: NumberMode::IJsonSafeInt,
            ..ParserConfig::default()
        });
        p.push(bad_int.as_bytes()).unwrap();
        let err = p.finish().unwrap_err();
        assert_eq!(err.code, ErrorCode::NumberOutOfRange);
    }

    // Ieee754AndInt64 retains exact i64::MIN and u64::MAX:
    let exact_64 = format!("[{},{}]", i64::MIN, u64::MAX);
    let mut p = PartialJsonPatcher::new(ParserConfig::default());
    p.push(exact_64.as_bytes()).unwrap();
    let (_, doc) = p.finish().unwrap();
    assert_eq!(doc.unwrap().to_canonical_json(), exact_64);
}

#[test]
fn root_null_pending_distinction_and_root_string_replacement() {
    let mut p = PartialJsonPatcher::new(ParserConfig::default());
    assert_eq!(
        p.snapshot_provisional().unwrap().root,
        ProvisionalRoot::Pending
    );
    let out1 = p.push(b"nu").unwrap();
    assert!(out1.patches.ops.is_empty());
    assert_eq!(
        p.snapshot_provisional().unwrap().root,
        ProvisionalRoot::Pending
    );

    let out2 = p.push(b"ll").unwrap();
    assert_eq!(
        out2.patches.ops,
        vec![PatchOp::Add {
            path: String::new(),
            value: JsonValue::Null
        }]
    );
    assert_eq!(
        p.snapshot_provisional().unwrap().root,
        ProvisionalRoot::Value(JsonValue::Null)
    );
    let (_fin, doc) = p.finish().unwrap();
    assert_eq!(doc.unwrap().into_value(), JsonValue::Null);

    // Root string progressive growth emits `add ""` then `replace ""`:
    let mut ps = PartialJsonPatcher::new(ParserConfig {
        string_emit_mode: StringEmitMode::EveryChunk,
        ..ParserConfig::default()
    });
    let r1 = ps.push(b"\"he").unwrap();
    let r2 = ps.push(b"llo\"").unwrap();
    let (r3, _) = ps.finish().unwrap();
    assert_eq!(
        r1.patches.ops,
        vec![PatchOp::Add {
            path: String::new(),
            value: JsonValue::String("he".to_owned())
        }]
    );
    assert_eq!(
        r2.patches.ops,
        vec![PatchOp::Replace {
            path: String::new(),
            value: JsonValue::String("hello".to_owned())
        }]
    );
    assert!(r3.ops.is_empty());

    // allow_utf8_bom: true strips single leading BOM at byte 0:
    let mut pb = PartialJsonPatcher::new(ParserConfig {
        allow_utf8_bom: true,
        ..ParserConfig::default()
    });
    pb.push(b"\xEF").unwrap();
    pb.push(b"\xBB\xBF{}").unwrap();
    let (_, bdoc) = pb.finish().unwrap();
    assert_eq!(bdoc.unwrap().to_canonical_json(), "{}");
}

#[test]
fn rfc6901_escaped_pointers_and_last_wins_duplicate_keys() {
    // {"~0/a":1,"":0,"~01":2}
    let mut p = PartialJsonPatcher::new(ParserConfig::default());
    let out = p.push(b"{\"~0/a\":1,\"\":0,\"~01\":2}").unwrap();
    let (fin, doc) = p.finish().unwrap();
    let mut ops = out.patches.ops;
    ops.extend(fin.ops);
    assert_eq!(ops[1].path(), "/~00~1a");
    assert_eq!(ops[2].path(), "/");
    assert_eq!(ops[3].path(), "/~001");
    let replayed = apply_patch_ops(&JsonValue::Null, &ops).unwrap();
    assert_eq!(&replayed, doc.unwrap().value());

    // Decoded key equality ("a" and "\u0061"):
    let dup_escaped = b"{\"a\":1,\"\\u0061\":2}";
    {
        let mut p_rej = PartialJsonPatcher::new(ParserConfig {
            duplicate_keys: DuplicateKeyPolicy::RejectDuplicate,
            ..ParserConfig::default()
        });
        let err = p_rej.push(dup_escaped).unwrap_err();
        assert_eq!(
            (err.code, err.byte_offset, err.line, err.column),
            (ErrorCode::DuplicateObjectKey, 7, 1, 8)
        );
    }

    // Duplicate-key LastWins: {"a":{},"a":"x"} across EVERY single-cut, two-cut, and 1-byte split,
    // specifically checking open string at 0 decoded bytes (`{"a":{},"a":"`).
    let dup_key_input = b"{\"a\":{},\"a\":\"x\"}";
    let n = dup_key_input.len();

    // Direct check at exact cut `{"a":{},"a":"` (13 bytes) under GeometricCoalesced(64):
    {
        let mut pg = PartialJsonPatcher::new(ParserConfig::default());
        let g1 = pg.push(&dup_key_input[..13]).unwrap();
        let state_after_open_quote = apply_patch_ops(&JsonValue::Null, &g1.patches.ops).unwrap();
        // While new string has 0 decoded bytes, previous `{}` occurrence stays in replay!
        assert_eq!(state_after_open_quote.to_canonical_json(), "{\"a\":{}}");
        let g2 = pg.push(&dup_key_input[13..]).unwrap();
        let state_after_close = apply_patch_ops(&state_after_open_quote, &g2.patches.ops).unwrap();
        assert_eq!(state_after_close.to_canonical_json(), "{\"a\":\"x\"}");
        pg.finish().unwrap();
    }

    // All 1-cut, 2-cut, and 1-byte splits of {"a":{},"a":"x"}:
    let mut partitions: Vec<Vec<&[u8]>> = Vec::new();
    partitions.push(dup_key_input.iter().map(std::slice::from_ref).collect());
    for c1 in 1..n {
        partitions.push(vec![&dup_key_input[..c1], &dup_key_input[c1..]]);
        for c2 in (c1 + 1)..n {
            partitions.push(vec![
                &dup_key_input[..c1],
                &dup_key_input[c1..c2],
                &dup_key_input[c2..],
            ]);
        }
    }
    for parts in partitions {
        for mode in [
            StringEmitMode::default(),
            StringEmitMode::EveryChunk,
            StringEmitMode::Atomic,
        ] {
            let mut patcher = PartialJsonPatcher::new(ParserConfig {
                string_emit_mode: mode,
                ..ParserConfig::default()
            });
            let mut state = JsonValue::Null;
            let mut prefix_len = 0usize;
            for part in &parts {
                let out = patcher.push(part).unwrap();
                prefix_len += part.len();
                state = apply_patch_ops(&state, &out.patches.ops).unwrap();
                // At prefix == `{"a":{},"a":"` (len 13), GeometricCoalesced and Atomic keep `{"a":{}}`:
                if prefix_len == 13 && !matches!(mode, StringEmitMode::EveryChunk) {
                    assert_eq!(state.to_canonical_json(), "{\"a\":{}}");
                }
            }
            let (fin, doc) = patcher.finish().unwrap();
            state = apply_patch_ops(&state, &fin.ops).unwrap();
            assert_eq!(state.to_canonical_json(), "{\"a\":\"x\"}");
            assert_eq!(doc.unwrap().to_canonical_json(), "{\"a\":\"x\"}");
        }
    }
}

#[test]
fn checked_array_indices_insertion_bounds_and_unchanged_on_error() {
    let mut engine = ReplayEngine::new(ReplayLimits {
        max_replay_line_bytes: 4096,
        max_replay_ops: 32,
        max_depth: 8,
        max_replay_doc_bytes: 64,
    });

    // Build `[10, 30]` via root add + index 0 + `-` append:
    engine
        .apply_op(&PatchOp::Add {
            path: String::new(),
            value: JsonValue::empty_array(),
        })
        .unwrap();
    engine
        .apply_op(&PatchOp::Add {
            path: "/0".to_owned(),
            value: JsonValue::Number(JsonNumber::U64(10)),
        })
        .unwrap();
    engine
        .apply_op(&PatchOp::Add {
            path: "/-".to_owned(),
            value: JsonValue::Number(JsonNumber::U64(30)),
        })
        .unwrap();
    assert_eq!(engine.document().to_canonical_json(), "[10,30]");

    // Middle insertion at `/1` shifts `30` to index 2 rather than overwriting:
    engine
        .apply_op(&PatchOp::Add {
            path: "/1".to_owned(),
            value: JsonValue::Number(JsonNumber::U64(20)),
        })
        .unwrap();
    assert_eq!(engine.document().to_canonical_json(), "[10,20,30]");

    // Replace at `/1` overwrites `20` -> `25`:
    engine
        .apply_op(&PatchOp::Replace {
            path: "/1".to_owned(),
            value: JsonValue::Number(JsonNumber::U64(25)),
        })
        .unwrap();
    let snapshot_before_bad_ops = engine.document().clone();
    let bytes_before_bad_ops = engine.document_bytes();

    // Reject invalid indices, gaps, `-` on replace or intermediate traversal, absent/scalar parents, and doc-size breach:
    let bad_ops = vec![
        (
            PatchOp::Add {
                path: "/00".to_owned(),
                value: JsonValue::Null,
            },
            ReplayError::InvalidArrayIndex,
        ),
        (
            PatchOp::Add {
                path: "/01".to_owned(),
                value: JsonValue::Null,
            },
            ReplayError::InvalidArrayIndex,
        ),
        (
            PatchOp::Add {
                path: "/-0".to_owned(),
                value: JsonValue::Null,
            },
            ReplayError::InvalidArrayIndex,
        ),
        (
            PatchOp::Add {
                path: "/+1".to_owned(),
                value: JsonValue::Null,
            },
            ReplayError::InvalidArrayIndex,
        ),
        (
            PatchOp::Add {
                path: "/999999999999999999999999999999".to_owned(),
                value: JsonValue::Null,
            },
            ReplayError::InvalidArrayIndex,
        ),
        (
            PatchOp::Add {
                path: "/4".to_owned(), // gap: len is 3, max valid add index is 3
                value: JsonValue::Null,
            },
            ReplayError::ArrayIndexOutOfBounds,
        ),
        (
            PatchOp::Replace {
                path: "/3".to_owned(), // len is 3, replace requires < len
                value: JsonValue::Null,
            },
            ReplayError::ArrayIndexOutOfBounds,
        ),
        (
            PatchOp::Replace {
                path: "/-".to_owned(), // `-` forbidden on replace
                value: JsonValue::Null,
            },
            ReplayError::InvalidArrayIndex,
        ),
        (
            PatchOp::Add {
                path: "/-/x".to_owned(), // `-` forbidden on intermediate segment
                value: JsonValue::Null,
            },
            ReplayError::InvalidArrayIndex,
        ),
        (
            PatchOp::Add {
                path: "/0/child".to_owned(), // `/0` is scalar `10`
                value: JsonValue::Null,
            },
            ReplayError::NonContainerParent,
        ),
        (
            PatchOp::Add {
                path: "/-".to_owned(),
                value: JsonValue::String("x".repeat(80)), // exceeds max_replay_doc_bytes = 64
            },
            ReplayError::MaxDocBytesExceeded,
        ),
    ];

    for (bad_op, expected_err) in bad_ops {
        let err = engine.apply_op(&bad_op).unwrap_err();
        assert_eq!(err, expected_err, "unexpected error for op {bad_op:?}");
        // Target document state and byte count MUST remain 100% unchanged!
        assert_eq!(engine.document(), &snapshot_before_bad_ops);
        assert_eq!(engine.document_bytes(), bytes_before_bad_ops);
    }

    // Numeric and special keys on JSON Objects ("0", "01", "-") are valid object member keys:
    let obj_ops = vec![
        PatchOp::Add {
            path: String::new(),
            value: JsonValue::empty_object(),
        },
        PatchOp::Add {
            path: "/0".to_owned(),
            value: JsonValue::Bool(true),
        },
        PatchOp::Add {
            path: "/01".to_owned(),
            value: JsonValue::Bool(false),
        },
        PatchOp::Add {
            path: "/-".to_owned(),
            value: JsonValue::Number(JsonNumber::U64(7)),
        },
        PatchOp::Replace {
            path: "/01".to_owned(),
            value: JsonValue::Bool(true),
        },
    ];
    let obj_doc = apply_patch_ops(&JsonValue::Null, &obj_ops).unwrap();
    assert_eq!(
        obj_doc.to_canonical_json(),
        "{\"-\":7,\"0\":true,\"01\":true}"
    );

    // Absent object parent (`MissingParentPointer`) leaves object document & byte count unchanged:
    let mut obj_eng = ReplayEngine::new(ReplayLimits::default());
    obj_eng.apply_ops(&obj_ops).unwrap();
    let obj_before = obj_eng.document().clone();
    let obj_bytes_before = obj_eng.document_bytes();
    let miss_err = obj_eng
        .apply_op(&PatchOp::Add {
            path: "/absent_parent/leaf".to_owned(),
            value: JsonValue::Null,
        })
        .unwrap_err();
    assert_eq!(miss_err, ReplayError::MissingParentPointer);
    assert_eq!(obj_eng.document(), &obj_before);
    assert_eq!(obj_eng.document_bytes(), obj_bytes_before);
}

#[test]
fn cumulative_multi_doc_replay_limits_empty_batches_seq_errors_and_failed_ops() {
    use partial_json_patch::{BatchLogReplayer, BatchPhase, PatchBatch, ReplayOptions};

    // 1. Empty provisional op batch (`ops: []`) MUST be rejected (prevents zero-op churn):
    {
        let mut r = BatchLogReplayer::new(ReplayOptions::default());
        let err = r
            .push_ndjson_line(b"{\"seq\":0,\"phase\":\"provisional\",\"ops\":[]}")
            .unwrap_err();
        assert!(matches!(err, ReplayError::InvalidBatchSequence(_)));
    }

    // 2. Empty complete op batch on an unstarted (`Pending`) document MUST NOT bless `null`:
    {
        let mut r = BatchLogReplayer::new(ReplayOptions::default());
        let err = r
            .push_ndjson_line(b"{\"seq\":0,\"phase\":\"complete\",\"ops\":[]}")
            .unwrap_err();
        assert!(matches!(err, ReplayError::InvalidBatchSequence(_)));
    }

    // 3. Initial `replace ""` before any `add ""` on a brand-new log document MUST be rejected:
    {
        let mut r = BatchLogReplayer::new(ReplayOptions::default());
        let err = r
            .push_ndjson_line(
                b"{\"seq\":0,\"phase\":\"complete\",\"ops\":[{\"op\":\"replace\",\"path\":\"\",\"value\":1}]}",
            )
            .unwrap_err();
        assert_eq!(err, ReplayError::MissingTargetKey);
    }

    // 4. Cumulative `max_replay_doc_bytes` across multi-doc (`doc_index`) replay:
    // Each doc `"hello"` is 7 bytes; at `max_replay_doc_bytes = 10`, doc 0 (7 B) fits,
    // doc 1 (7 + 7 = 14 B > 10 B) MUST fail preflight with `MaxDocBytesExceeded`!
    {
        let mut r = BatchLogReplayer::new(ReplayOptions {
            allow_provisional: false,
            limits: ReplayLimits {
                max_replay_line_bytes: 4096,
                max_replay_ops: 100,
                max_depth: 16,
                max_replay_doc_bytes: 10,
            },
        });
        r.push_ndjson_line(
            b"{\"doc_index\":0,\"seq\":0,\"phase\":\"complete\",\"ops\":[{\"op\":\"add\",\"path\":\"\",\"value\":\"hello\"}]}",
        )
        .unwrap();
        let err = r
            .push_ndjson_line(
                b"{\"doc_index\":1,\"seq\":0,\"phase\":\"complete\",\"ops\":[{\"op\":\"add\",\"path\":\"\",\"value\":\"world\"}]}",
            )
            .unwrap_err();
        assert_eq!(err, ReplayError::MaxDocBytesExceeded);
        // Fused on error: calling finish() after a failed second doc MUST NOT return Ok(vec![doc0])!
        assert_eq!(r.finish().unwrap_err(), ReplayError::MaxDocBytesExceeded);
    }

    // 5. Cumulative `max_replay_ops` across multi-doc replay & fused error on failed op:
    {
        let mut r = BatchLogReplayer::new(ReplayOptions {
            allow_provisional: false,
            limits: ReplayLimits {
                max_replay_line_bytes: 4096,
                max_replay_ops: 2,
                max_depth: 16,
                max_replay_doc_bytes: 4096,
            },
        });
        r.apply_parsed_batch(PatchBatch {
            doc_index: Some(0),
            seq: Some(0),
            phase: BatchPhase::Complete,
            ops: vec![PatchOp::Add {
                path: String::new(),
                value: JsonValue::Number(JsonNumber::U64(1)),
            }],
        })
        .unwrap();
        r.apply_parsed_batch(PatchBatch {
            doc_index: Some(1),
            seq: Some(0),
            phase: BatchPhase::Provisional,
            ops: vec![PatchOp::Add {
                path: String::new(),
                value: JsonValue::empty_array(),
            }],
        })
        .unwrap();
        // Valid empty Complete batch after non-empty Provisional batch succeeds within max_replay_ops = 2:
        r.apply_parsed_batch(PatchBatch {
            doc_index: Some(1),
            seq: Some(1),
            phase: BatchPhase::Complete,
            ops: Vec::new(),
        })
        .unwrap();
        // 3rd op in doc 2 exceeds cumulative max_replay_ops = 2:
        let err = r
            .apply_parsed_batch(PatchBatch {
                doc_index: Some(2),
                seq: Some(0),
                phase: BatchPhase::Complete,
                ops: vec![PatchOp::Add {
                    path: String::new(),
                    value: JsonValue::Null,
                }],
            })
            .unwrap_err();
        assert_eq!(err, ReplayError::MaxOpsExceeded);
        assert_eq!(r.finish().unwrap_err(), ReplayError::MaxOpsExceeded);
    }

    // 6. Multi-op `ReplayEngine::apply_ops` is transactional when a later op in the slice fails:
    {
        let mut eng = ReplayEngine::new(ReplayLimits::default());
        eng.apply_op(&PatchOp::Add {
            path: String::new(),
            value: JsonValue::empty_array(),
        })
        .unwrap();
        let err = eng
            .apply_ops(&[
                PatchOp::Add {
                    path: "/0".to_owned(),
                    value: JsonValue::Number(JsonNumber::U64(99)),
                },
                PatchOp::Add {
                    path: "/5".to_owned(), // invalid gap!
                    value: JsonValue::Null,
                },
            ])
            .unwrap_err();
        assert_eq!(err, ReplayError::ArrayIndexOutOfBounds);
        assert_eq!(eng.document().to_canonical_json(), "[]");
        assert_eq!(eng.ops_applied(), 1);

        // Also verify root replacement rollback in a multi-op slice:
        let err_root_rb = eng
            .apply_ops(&[
                PatchOp::Replace {
                    path: String::new(),
                    value: JsonValue::String("temporary_root".to_owned()),
                },
                PatchOp::Add {
                    path: "/bad_scalar_parent".to_owned(),
                    value: JsonValue::Null,
                },
            ])
            .unwrap_err();
        assert_eq!(err_root_rb, ReplayError::NonContainerParent);
        assert_eq!(eng.document().to_canonical_json(), "[]");
        assert_eq!(eng.document_bytes(), 2);
        assert_eq!(eng.ops_applied(), 1);
    }

    // 7. Bounded incremental multi-doc replay: 10,000 batches over a 1 MiB document in BatchLogReplayer
    //    (both single-doc and multi-doc Mode A) executes in bounded O(N + |doc|) work:
    {
        let mut big_obj = std::collections::BTreeMap::new();
        big_obj.insert("a".to_owned(), JsonValue::Number(JsonNumber::U64(0)));
        big_obj.insert(
            "payload".to_owned(),
            JsonValue::String("x".repeat(1_048_576)),
        );
        let mut replayer = BatchLogReplayer::new(ReplayOptions::default());
        replayer
            .apply_parsed_batch(PatchBatch {
                doc_index: Some(0),
                seq: Some(0),
                phase: BatchPhase::Provisional,
                ops: vec![PatchOp::Add {
                    path: String::new(),
                    value: JsonValue::Object(big_obj),
                }],
            })
            .unwrap();
        for k in 1..=10_000u64 {
            replayer
                .apply_parsed_batch(PatchBatch {
                    doc_index: Some(0),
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
                doc_index: Some(0),
                seq: Some(10_001),
                phase: BatchPhase::Complete,
                ops: Vec::new(),
            })
            .unwrap();
        replayer
            .apply_parsed_batch(PatchBatch {
                doc_index: Some(1),
                seq: Some(0),
                phase: BatchPhase::Complete,
                ops: vec![PatchOp::Add {
                    path: String::new(),
                    value: JsonValue::Number(JsonNumber::U64(42)),
                }],
            })
            .unwrap();
        let out_docs = replayer.finish().unwrap();
        assert_eq!(out_docs.len(), 2);
        assert_eq!(
            out_docs[0].as_object().unwrap().get("a"),
            Some(&JsonValue::Number(JsonNumber::U64(10_000)))
        );
        assert_eq!(out_docs[1], JsonValue::Number(JsonNumber::U64(42)));
    }
}
