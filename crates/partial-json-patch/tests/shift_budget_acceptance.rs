//! Shift-budget verification matrix (S01..S17) across Rust direct
//! `ReplayEngine`, one-shot `apply_patch_ops_with_shift_limit`, `BatchLogReplayer`,
//! and `BatchLogReplayer::replay_reader_with_shift_limit` (including small-buffer partial reads).

use std::collections::BTreeMap;
use std::io::{self, Read};

use partial_json_patch::{
    apply_patch_ops, apply_patch_ops_with_limits, apply_patch_ops_with_shift_limit,
    ArrayShiftLimit, BatchLogReplayer, BatchPhase, JsonValue, PatchBatch, PatchOp,
    ReplayConfigError, ReplayEngine, ReplayError, ReplayLimits, ReplayOptions,
};

fn s(val: &str) -> JsonValue {
    JsonValue::String(val.to_owned())
}

fn abc_array() -> JsonValue {
    JsonValue::Array(vec![s("a"), s("b"), s("c")])
}

fn add(path: &str, value: JsonValue) -> PatchOp {
    PatchOp::Add {
        path: path.to_owned(),
        value,
    }
}

fn replace(path: &str, value: JsonValue) -> PatchOp {
    PatchOp::Replace {
        path: path.to_owned(),
        value,
    }
}

fn lim(n: u64) -> ArrayShiftLimit {
    ArrayShiftLimit::new(n).expect("valid ArrayShiftLimit")
}

/// Small-buffer `Read` wrapper returning at most `max_chunk` bytes per `read()` call.
struct SmallChunkReader<'a> {
    data: &'a [u8],
    pos: usize,
    max_chunk: usize,
}

impl<'a> SmallChunkReader<'a> {
    fn new(data: &'a [u8], max_chunk: usize) -> Self {
        Self {
            data,
            pos: 0,
            max_chunk: max_chunk.max(1),
        }
    }
}

impl Read for SmallChunkReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.data.len() {
            return Ok(0);
        }
        let n = (self.data.len() - self.pos)
            .min(self.max_chunk)
            .min(buf.len());
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[test]
fn s01_s02_s03_s04_direct_and_helper_shift_accounting_and_no_refund_rollback() {
    // S01: [a,b,c], add /1 (2 shifts) + add /0 (4 shifts) = 6 shifts at limit 6.
    {
        // Single batch on ReplayEngine
        let mut eng = ReplayEngine::with_shift_limit(ReplayLimits::default(), lim(6));
        eng.apply_op(&add("", abc_array())).unwrap();
        eng.apply_ops(&[add("/1", s("x")), add("/0", s("y"))])
            .unwrap();
        assert_eq!(
            eng.document().to_canonical_json(),
            "[\"y\",\"a\",\"x\",\"b\",\"c\"]"
        );
        // Budget exhausted (spent == 6): any 1-shift insert fails, append (0 shifts) still succeeds.
        assert_eq!(
            eng.apply_op(&add("/4", s("z"))),
            Err(ReplayError::MaxArrayShiftsExceeded)
        );
        eng.apply_op(&add("/-", s("end"))).unwrap();

        // Two separate batches on ReplayEngine -> same result
        let mut eng2 = ReplayEngine::with_shift_limit(ReplayLimits::default(), lim(6));
        eng2.apply_op(&add("", abc_array())).unwrap();
        eng2.apply_ops(&[add("/1", s("x"))]).unwrap();
        eng2.apply_ops(&[add("/0", s("y"))]).unwrap();
        assert_eq!(
            eng2.document().to_canonical_json(),
            "[\"y\",\"a\",\"x\",\"b\",\"c\"]"
        );

        // One-shot helper apply_patch_ops_with_shift_limit
        let out = apply_patch_ops_with_shift_limit(
            &abc_array(),
            &[add("/1", s("x")), add("/0", s("y"))],
            ReplayLimits::default(),
            lim(6),
        )
        .unwrap();
        assert_eq!(out.to_canonical_json(), "[\"y\",\"a\",\"x\",\"b\",\"c\"]");
        assert_eq!(
            apply_patch_ops_with_shift_limit(
                &abc_array(),
                &[add("/1", s("x")), add("/0", s("y"))],
                ReplayLimits::default(),
                lim(5),
            ),
            Err(ReplayError::MaxArrayShiftsExceeded)
        );
    }

    // S02: [a,b,c], same two adds in one direct batch, limit 5 -> rollback first, spent=2, rem=3.
    {
        let mut eng = ReplayEngine::with_shift_limit(ReplayLimits::default(), lim(5));
        eng.apply_op(&add("", abc_array())).unwrap();
        let bytes_before = eng.document_bytes();
        let ops_before = eng.ops_applied();
        let doc_before = eng.document().clone();

        let err = eng
            .apply_ops(&[add("/1", s("x")), add("/0", s("y"))])
            .unwrap_err();
        assert_eq!(err, ReplayError::MaxArrayShiftsExceeded);
        assert!(err.is_limit_error());
        assert_eq!(eng.document(), &doc_before);
        assert_eq!(eng.document_bytes(), bytes_before);
        assert_eq!(eng.ops_applied(), ops_before);
        assert!(eng.has_root());

        // Remaining budget is exactly 3: a 3-shift insert succeeds, then any 1-shift insert fails.
        eng.apply_op(&add("/0", s("k"))).unwrap();
        assert_eq!(
            eng.document().to_canonical_json(),
            "[\"k\",\"a\",\"b\",\"c\"]"
        );
        assert_eq!(
            eng.apply_op(&add("/3", s("q"))),
            Err(ReplayError::MaxArrayShiftsExceeded)
        );
    }

    // S03: [a,b,c], separate direct batches at limit 5 -> first commits (spent 2),
    // second rejected (needs 4 > 3), then add at /1 on len 4 costs 3 and succeeds exactly.
    {
        let mut eng = ReplayEngine::with_shift_limit(ReplayLimits::default(), lim(5));
        eng.apply_op(&add("", abc_array())).unwrap();
        eng.apply_ops(&[add("/1", s("x"))]).unwrap();
        assert_eq!(
            eng.document().to_canonical_json(),
            "[\"a\",\"x\",\"b\",\"c\"]"
        );
        assert_eq!(
            eng.apply_ops(&[add("/0", s("y"))]),
            Err(ReplayError::MaxArrayShiftsExceeded)
        );
        assert_eq!(
            eng.document().to_canonical_json(),
            "[\"a\",\"x\",\"b\",\"c\"]"
        );
        // Add at /1 shifts 3 slots (x, b, c) -> exact fit (spent = 2 + 3 = 5).
        eng.apply_ops(&[add("/1", s("m"))]).unwrap();
        assert_eq!(
            eng.document().to_canonical_json(),
            "[\"a\",\"m\",\"x\",\"b\",\"c\"]"
        );
        assert_eq!(
            eng.apply_op(&add("/4", s("n"))),
            Err(ReplayError::MaxArrayShiftsExceeded)
        );
    }

    // S04: [a,b,c], add /1 (2) + replace /99 (invalid) at limit 2 -> out-of-bounds wins,
    // unwind succeeds despite 0 remaining, same retry now fails shift limit (no refund).
    {
        let mut eng = ReplayEngine::with_shift_limit(ReplayLimits::default(), lim(2));
        eng.apply_op(&add("", abc_array())).unwrap();
        let bytes_before = eng.document_bytes();
        let ops_before = eng.ops_applied();
        let batch = [add("/1", s("x")), replace("/99", s("z"))];

        assert_eq!(
            eng.apply_ops(&batch),
            Err(ReplayError::ArrayIndexOutOfBounds)
        );
        assert_eq!(eng.document(), &abc_array());
        assert_eq!(eng.document_bytes(), bytes_before);
        assert_eq!(eng.ops_applied(), ops_before);

        assert_eq!(
            eng.apply_ops(&batch),
            Err(ReplayError::MaxArrayShiftsExceeded)
        );
        assert_eq!(eng.document(), &abc_array());
    }
}

#[test]
fn s05_s06_zero_cost_appends_replaces_objects_and_root_ops() {
    // S05: [a,b,c], limit 0 -> append /3, append /-, replace /0 all allowed; front add rejected.
    let mut eng = ReplayEngine::with_shift_limit(ReplayLimits::default(), lim(0));
    eng.apply_op(&add("", abc_array())).unwrap();
    eng.apply_op(&add("/3", s("d"))).unwrap();
    eng.apply_op(&add("/-", s("e"))).unwrap();
    eng.apply_op(&replace("/0", s("A"))).unwrap();
    assert_eq!(
        eng.document().to_canonical_json(),
        "[\"A\",\"b\",\"c\",\"d\",\"e\"]"
    );
    assert_eq!(
        eng.apply_op(&add("/0", s("front"))),
        Err(ReplayError::MaxArrayShiftsExceeded)
    );
    assert_eq!(
        eng.document().to_canonical_json(),
        "[\"A\",\"b\",\"c\",\"d\",\"e\"]"
    );

    // S06: {}, limit 0 -> object keys "0" and "-", then replace root by [].
    let mut obj_eng = ReplayEngine::with_shift_limit(ReplayLimits::default(), lim(0));
    obj_eng
        .apply_op(&add("", JsonValue::empty_object()))
        .unwrap();
    obj_eng.apply_op(&add("/0", s("zero"))).unwrap();
    obj_eng.apply_op(&add("/-", s("dash"))).unwrap();
    assert_eq!(
        obj_eng.document().to_canonical_json(),
        "{\"-\":\"dash\",\"0\":\"zero\"}"
    );
    obj_eng
        .apply_op(&replace("", JsonValue::empty_array()))
        .unwrap();
    assert_eq!(obj_eng.document().to_canonical_json(), "[]");
}

#[test]
fn s07_multi_doc_shared_meter_rootless_complete_provisional_and_small_buffer_reader() {
    // Rootless complete batch is InvalidBatchSequence, not an empty document.
    {
        let mut rep = BatchLogReplayer::with_shift_limit(ReplayOptions::default(), lim(5));
        let err = rep
            .apply_parsed_batch(PatchBatch {
                doc_index: None,
                seq: Some(0),
                phase: BatchPhase::Complete,
                ops: Vec::new(),
            })
            .unwrap_err();
        assert!(matches!(err, ReplayError::InvalidBatchSequence(_)));
        assert_eq!(rep.finish().unwrap_err(), err);
    }

    // Build S07 multi-doc stream:
    // doc 0: [a,b,c] + add /0 (3 shifts), completed via empty-op complete batch (seq 1)
    // doc 1: [] root (0 shifts), complete
    // doc 2: {} root (0 shifts), complete
    // doc 3: [a,b,c] + add /0 (3 shifts), complete (seq reset to 0)
    let make_batches = || {
        vec![
            PatchBatch {
                doc_index: Some(0),
                seq: Some(0),
                phase: BatchPhase::Provisional,
                ops: vec![add("", abc_array()), add("/0", s("x"))],
            },
            PatchBatch {
                doc_index: Some(0),
                seq: Some(1),
                phase: BatchPhase::Complete,
                ops: Vec::new(),
            },
            PatchBatch {
                doc_index: Some(1),
                seq: Some(0),
                phase: BatchPhase::Complete,
                ops: vec![add("", JsonValue::empty_array())],
            },
            PatchBatch {
                doc_index: Some(2),
                seq: Some(0),
                phase: BatchPhase::Complete,
                ops: vec![add("", JsonValue::empty_object())],
            },
            PatchBatch {
                doc_index: Some(3),
                seq: Some(0),
                phase: BatchPhase::Complete,
                ops: vec![add("", abc_array()), add("/0", s("y"))],
            },
        ]
    };

    // Both allow_provisional = false and true: limit 5 MUST fail doc 3 and fuse permanently.
    for allow_provisional in [false, true] {
        let opts = ReplayOptions {
            allow_provisional,
            limits: ReplayLimits::default(),
        };
        let mut rep = BatchLogReplayer::with_shift_limit(opts, lim(5));
        let batches = make_batches();
        for b in &batches[..4] {
            rep.apply_parsed_batch(b.clone()).unwrap();
        }
        let err = rep.apply_parsed_batch(batches[4].clone()).unwrap_err();
        assert_eq!(err, ReplayError::MaxArrayShiftsExceeded);
        assert!(err.is_limit_error());

        // Subsequent push and finish MUST preserve the first error, never IncompleteStream or partial docs.
        let err2 = rep
            .apply_parsed_batch(PatchBatch {
                doc_index: Some(4),
                seq: Some(0),
                phase: BatchPhase::Complete,
                ops: vec![add("", JsonValue::Null)],
            })
            .unwrap_err();
        assert_eq!(err2, ReplayError::MaxArrayShiftsExceeded);
        assert_eq!(
            rep.finish().unwrap_err(),
            ReplayError::MaxArrayShiftsExceeded
        );
    }

    // With limit 6: all 4 docs succeed!
    {
        let mut rep = BatchLogReplayer::with_shift_limit(ReplayOptions::default(), lim(6));
        for b in make_batches() {
            rep.apply_parsed_batch(b).unwrap();
        }
        let docs = rep.finish().unwrap();
        assert_eq!(docs.len(), 4);
        assert_eq!(docs[0].to_canonical_json(), "[\"x\",\"a\",\"b\",\"c\"]");
        assert_eq!(docs[1].to_canonical_json(), "[]");
        assert_eq!(docs[2].to_canonical_json(), "{}");
        assert_eq!(docs[3].to_canonical_json(), "[\"y\",\"a\",\"b\",\"c\"]");
    }

    // Small-buffer partial reads on BatchLogReplayer::replay_reader_with_shift_limit (1 B & 5 B chunks)
    let mut ndjson = Vec::new();
    for b in make_batches() {
        b.write_canonical_ndjson(&mut ndjson);
        ndjson.push(b'\n');
    }
    for chunk_sz in [1usize, 5, 19] {
        let err = BatchLogReplayer::replay_reader_with_shift_limit(
            SmallChunkReader::new(&ndjson, chunk_sz),
            ReplayOptions::default(),
            lim(5),
        )
        .unwrap_err();
        assert_eq!(err, ReplayError::MaxArrayShiftsExceeded);

        let docs = BatchLogReplayer::replay_reader_with_shift_limit(
            SmallChunkReader::new(&ndjson, chunk_sz),
            ReplayOptions::default(),
            lim(6),
        )
        .unwrap();
        assert_eq!(docs.len(), 4);
        assert_eq!(docs[3].to_canonical_json(), "[\"y\",\"a\",\"b\",\"c\"]");
    }
}

#[test]
fn s08_s09_s10_root_replacement_nested_unwind_and_front_adds_vs_appends() {
    // S08: [a,b,c], add /1 (2), replace root [a,b,c] (0, no reset), add /0 (3) at limit 4.
    {
        let mut eng = ReplayEngine::with_shift_limit(ReplayLimits::default(), lim(4));
        eng.apply_op(&add("", abc_array())).unwrap();
        let bytes_before = eng.document_bytes();
        let ops_before = eng.ops_applied();
        let err = eng
            .apply_ops(&[
                add("/1", s("x")),
                replace("", abc_array()),
                add("/0", s("y")),
            ])
            .unwrap_err();
        assert_eq!(err, ReplayError::MaxArrayShiftsExceeded);
        assert_eq!(eng.document(), &abc_array());
        assert_eq!(eng.document_bytes(), bytes_before);
        assert_eq!(eng.ops_applied(), ops_before);

        // Log replayer version: no partial output
        let mut rep = BatchLogReplayer::with_shift_limit(ReplayOptions::default(), lim(4));
        let log_err = rep
            .apply_parsed_batch(PatchBatch {
                doc_index: None,
                seq: Some(0),
                phase: BatchPhase::Complete,
                ops: vec![
                    add("", abc_array()),
                    add("/1", s("x")),
                    replace("", abc_array()),
                    add("/0", s("y")),
                ],
            })
            .unwrap_err();
        assert_eq!(log_err, ReplayError::MaxArrayShiftsExceeded);
        assert_eq!(
            rep.finish().unwrap_err(),
            ReplayError::MaxArrayShiftsExceeded
        );
    }

    // S09: {a:[a,b,c]}, add /a/1 (2); replace /a {}; add /a/k "v"; replace /a/absent "w" at limit 2.
    {
        let mut init_map = BTreeMap::new();
        init_map.insert("a".to_owned(), abc_array());
        let init_doc = JsonValue::Object(init_map);

        let mut eng = ReplayEngine::with_shift_limit(ReplayLimits::default(), lim(2));
        eng.apply_op(&add("", init_doc.clone())).unwrap();
        let bytes_before = eng.document_bytes();
        let ops_before = eng.ops_applied();

        let tx = [
            add("/a/1", s("x")),
            replace("/a", JsonValue::empty_object()),
            add("/a/k", s("v")),
            replace("/a/absent", s("w")),
        ];
        assert_eq!(eng.apply_ops(&tx), Err(ReplayError::MissingTargetKey));
        assert_eq!(eng.document(), &init_doc);
        assert_eq!(eng.document_bytes(), bytes_before);
        assert_eq!(eng.ops_applied(), ops_before);
        assert!(eng.has_root());
        assert_eq!(eng.document().as_object().unwrap().len(), 1);

        // Repeat costs 2 again and is denied (0 remaining).
        assert_eq!(eng.apply_ops(&tx), Err(ReplayError::MaxArrayShiftsExceeded));
        assert_eq!(eng.document(), &init_doc);
    }

    // S10: [] + 4 front adds (0,1,2,3 = 6 shifts) vs 4 appends (0 shifts).
    {
        let front_ops = [
            add("", JsonValue::empty_array()),
            add("/0", s("d")),
            add("/0", s("c")),
            add("/0", s("b")),
            add("/0", s("a")),
        ];
        let mut eng5 = ReplayEngine::with_shift_limit(ReplayLimits::default(), lim(5));
        assert_eq!(
            eng5.apply_ops(&front_ops),
            Err(ReplayError::MaxArrayShiftsExceeded)
        );
        assert!(!eng5.has_root());
        assert_eq!(eng5.document_bytes(), 0);
        assert_eq!(eng5.ops_applied(), 0);

        let mut eng6 = ReplayEngine::with_shift_limit(ReplayLimits::default(), lim(6));
        eng6.apply_ops(&front_ops).unwrap();
        assert_eq!(
            eng6.document().to_canonical_json(),
            "[\"a\",\"b\",\"c\",\"d\"]"
        );

        let append_ops = [
            add("", JsonValue::empty_array()),
            add("/-", s("a")),
            add("/-", s("b")),
            add("/-", s("c")),
            add("/-", s("d")),
        ];
        let mut eng0 = ReplayEngine::with_shift_limit(ReplayLimits::default(), lim(0));
        eng0.apply_ops(&append_ops).unwrap();
        assert_eq!(
            eng0.document().to_canonical_json(),
            "[\"a\",\"b\",\"c\",\"d\"]"
        );
    }
}

#[test]
fn s11_precedence_preserved_with_zero_spend_on_refused_ops() {
    let mut eng = ReplayEngine::with_shift_limit(
        ReplayLimits {
            max_replay_line_bytes: 1024,
            max_replay_ops: 5,
            max_depth: 2,
            max_replay_doc_bytes: 24,
        },
        lim(1),
    );
    eng.apply_op(&add("", JsonValue::Array(vec![s("a")])))
        .unwrap();

    // Invalid indices (including >= 2^64) & missing parent & dash replace at limit 1 -> specific errors win
    assert_eq!(
        eng.apply_op(&add("/-1", s("x"))),
        Err(ReplayError::InvalidArrayIndex)
    );
    assert_eq!(
        eng.apply_op(&add("/01", s("x"))),
        Err(ReplayError::InvalidArrayIndex)
    );
    assert_eq!(
        eng.apply_op(&add("/18446744073709551616", s("x"))),
        Err(ReplayError::InvalidArrayIndex)
    );
    assert_eq!(
        eng.apply_op(&replace("/-", s("x"))),
        Err(ReplayError::InvalidArrayIndex)
    );
    assert_eq!(
        eng.apply_op(&add("/missing/0", s("x"))),
        Err(ReplayError::InvalidArrayIndex)
    );

    // Missing parent on an object root
    let mut obj_eng = ReplayEngine::with_shift_limit(ReplayLimits::default(), lim(0));
    obj_eng
        .apply_op(&add("", JsonValue::empty_object()))
        .unwrap();
    assert_eq!(
        obj_eng.apply_op(&add("/missing/0", s("x"))),
        Err(ReplayError::MissingParentPointer)
    );

    // Depth, doc bytes, and whole-batch op count beat shift limit (at limit 0!)
    let mut prec = ReplayEngine::with_shift_limit(
        ReplayLimits {
            max_replay_line_bytes: 1024,
            max_replay_ops: 2,
            max_depth: 1,
            max_replay_doc_bytes: 12,
        },
        lim(0),
    );
    prec.apply_op(&add("", JsonValue::Array(vec![s("a")])))
        .unwrap();
    // Depth 2 (> 1) beats shift limit 0
    assert_eq!(
        prec.apply_op(&add("/0", JsonValue::empty_array())),
        Err(ReplayError::MaxDepthExceeded)
    );
    // Projected doc bytes (> 12) beats shift limit 0
    assert_eq!(
        prec.apply_op(&add("/0", s("0123456789abcdef"))),
        Err(ReplayError::MaxDocBytesExceeded)
    );
    // Whole-batch op count (1 + 2 > 2) beats shift limit 0
    assert_eq!(
        prec.apply_ops(&[add("/0", s("x")), add("/0", s("y"))]),
        Err(ReplayError::MaxOpsExceeded)
    );

    // Verify none of the earlier invalid ops on `eng` spent its 1-shift budget:
    eng.apply_op(&add("/0", s("b"))).unwrap();
    assert_eq!(eng.document().to_canonical_json(), "[\"b\",\"a\"]");
}

#[test]
fn s12_s13_s15_config_domain_traits_send_sync_clone_isolation_and_ownership() {
    // S12 numeric bounds, traits, constants, and accessors
    assert_eq!(ArrayShiftLimit::DEFAULT.as_u64(), 8_388_608);
    assert_eq!(ArrayShiftLimit::MAX.as_u64(), 9_007_199_254_740_991);
    assert_eq!(ArrayShiftLimit::default(), ArrayShiftLimit::DEFAULT);
    assert_eq!(ArrayShiftLimit::new(0).unwrap().as_u64(), 0);
    assert_eq!(ArrayShiftLimit::new(1).unwrap().as_u64(), 1);
    assert_eq!(
        ArrayShiftLimit::new(8_388_608).unwrap(),
        ArrayShiftLimit::DEFAULT
    );
    assert_eq!(
        ArrayShiftLimit::new(9_007_199_254_740_991).unwrap(),
        ArrayShiftLimit::MAX
    );

    let err_max_plus_1 = ArrayShiftLimit::new(9_007_199_254_740_992).unwrap_err();
    assert_eq!(err_max_plus_1, ReplayConfigError::ArrayShiftLimitOutOfRange);
    let err_u64_max = ArrayShiftLimit::new(u64::MAX).unwrap_err();
    assert_eq!(err_u64_max, ReplayConfigError::ArrayShiftLimitOutOfRange);
    let _: &dyn std::error::Error = &err_max_plus_1;
    assert_eq!(
        err_max_plus_1.to_string(),
        "max_array_shifts must be in 0..=9007199254740991"
    );

    // S13: Existing struct literal compatibility preserved
    let literal_limits = ReplayLimits {
        max_replay_line_bytes: 1024,
        max_replay_ops: 100,
        max_depth: 16,
        max_replay_doc_bytes: 4096,
    };
    let literal_opts = ReplayOptions {
        allow_provisional: false,
        limits: literal_limits,
    };

    // S13: Send + Sync assertions on ReplayEngine, BatchLogReplayer, ArrayShiftLimit, ReplayConfigError
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<ReplayEngine>();
    assert_send_sync::<BatchLogReplayer>();
    assert_send_sync::<ArrayShiftLimit>();
    assert_send_sync::<ReplayConfigError>();

    // S13: Default vs explicit default behavior identical across all entrypoints
    let base_ops = [add("/0", s("z"))];
    assert_eq!(
        apply_patch_ops(&abc_array(), &base_ops),
        apply_patch_ops_with_shift_limit(
            &abc_array(),
            &base_ops,
            ReplayLimits::default(),
            ArrayShiftLimit::DEFAULT,
        )
    );
    assert_eq!(
        apply_patch_ops_with_limits(&abc_array(), &base_ops, literal_limits),
        apply_patch_ops_with_shift_limit(
            &abc_array(),
            &base_ops,
            literal_limits,
            ArrayShiftLimit::DEFAULT,
        )
    );
    let mut r_def = BatchLogReplayer::new(literal_opts);
    let mut r_exp = BatchLogReplayer::with_shift_limit(literal_opts, ArrayShiftLimit::DEFAULT);
    let sample_batch = PatchBatch {
        doc_index: None,
        seq: Some(0),
        phase: BatchPhase::Complete,
        ops: vec![add("", abc_array()), add("/0", s("z"))],
    };
    r_def.apply_parsed_batch(sample_batch.clone()).unwrap();
    r_exp.apply_parsed_batch(sample_batch).unwrap();
    assert_eq!(r_def.finish().unwrap(), r_exp.finish().unwrap());

    // S13: Cloning ReplayEngine copies current spend by value (no reset, no shared mutable meter)
    let mut orig = ReplayEngine::with_shift_limit(ReplayLimits::default(), lim(5));
    orig.apply_op(&add("", abc_array())).unwrap();
    orig.apply_op(&add("/1", s("x"))).unwrap(); // spends 2, remaining = 3
    let mut cloned = orig.clone();

    // Spend remaining 3 on clone (len 4, add at /1 -> delta 3)
    cloned.apply_op(&add("/1", s("c"))).unwrap();
    assert_eq!(
        cloned.apply_op(&add("/0", s("fail"))),
        Err(ReplayError::MaxArrayShiftsExceeded)
    );
    // Original still has its own independent 3 remaining shifts!
    orig.apply_op(&add("/1", s("o"))).unwrap();
    assert_eq!(
        orig.document().to_canonical_json(),
        "[\"a\",\"o\",\"x\",\"b\",\"c\"]"
    );
    assert_eq!(
        cloned.document().to_canonical_json(),
        "[\"a\",\"c\",\"x\",\"b\",\"c\"]"
    );
    assert_eq!(
        orig.apply_op(&add("/0", s("fail"))),
        Err(ReplayError::MaxArrayShiftsExceeded)
    );

    // S15: Caller mutations to input doc or op value after call cannot affect committed state
    let mut caller_doc = abc_array();
    let mut op_payload = JsonValue::Array(vec![s("orig")]);
    let detached = apply_patch_ops_with_shift_limit(
        &caller_doc,
        &[add("/-", op_payload.clone())],
        ReplayLimits::default(),
        lim(0),
    )
    .unwrap();
    caller_doc = JsonValue::Null;
    op_payload = JsonValue::Bool(false);
    let _ = (caller_doc, op_payload);
    assert_eq!(
        detached.to_canonical_json(),
        "[\"a\",\"b\",\"c\",[\"orig\"]]"
    );
}
