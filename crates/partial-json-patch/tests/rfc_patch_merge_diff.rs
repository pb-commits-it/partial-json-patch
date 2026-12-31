//! Integration tests for full RFC 6902 transactional patching, exact decimal
//! comparison, linear-time bidirectional RFC 6902 diffing, and RFC 7396 merge patch.

use std::collections::BTreeMap;
use std::path::PathBuf;

use partial_json_patch::{
    apply_full_patch, apply_merge_patch, cmp_canonical_decimal, diff_rfc6902,
    diff_rfc6902_with_inverse, diff_rfc6902_with_stats, generate_merge_patch,
    is_mathematical_integer, json_rfc6902_equals, parse_full_patch_json, ArrayShiftLimit,
    CanonicalDecimal, DiffOptions, DuplicateKeyPolicy, FullPatchEngine, FullPatchError,
    FullPatchLimits, FullPatchOp, JsonNumber, JsonValue, MergePatchLimits, MergePatchNullPolicy,
    NumberMode, OutputMode, ParserConfig, ParserLimits, PartialJsonPatcher, ReplayLimits,
    StringEmitMode,
};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn parse_raw_json(input: &str) -> JsonValue {
    let cfg = ParserConfig {
        output_mode: OutputMode::EventsOnly,
        string_emit_mode: StringEmitMode::Atomic,
        duplicate_keys: DuplicateKeyPolicy::RejectDuplicate,
        number_mode: NumberMode::RawLexeme,
        retain_document_tree: true,
        allow_utf8_bom: false,
        limits: ParserLimits {
            max_depth: 2048,
            max_emitted_bytes: u64::MAX,
            ..ParserLimits::default()
        },
        ..ParserConfig::default()
    };
    let mut p = PartialJsonPatcher::new(cfg);
    p.push(input.as_bytes()).expect("valid fixture JSON push");
    let (_, doc) = p.finish().expect("valid fixture JSON finish");
    doc.expect("retained doc").into_value()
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

    fn range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            0
        } else {
            (self.next_u64() % (upper as u64)) as usize
        }
    }
}

fn generate_seeded_json(rng: &mut SplitMix64, depth: usize) -> String {
    if depth >= 3 {
        let pick = rng.range(9);
        return match pick {
            0 => "null".to_owned(),
            1 => "true".to_owned(),
            2 => "false".to_owned(),
            3 => "-0".to_owned(),
            4 => "0".to_owned(),
            5 => "1e400".to_owned(),
            6 => ((rng.range(2000) as i64) - 1000).to_string(),
            7 => "9007199254740993".to_owned(),
            _ => {
                let strings = [
                    "\"\"",
                    "\"alpha\"",
                    "\"hello\\nworld\"",
                    "\"😀\\uFFFD~0/k\"",
                    "\"~1/a\"",
                ];
                strings[rng.range(strings.len())].to_owned()
            }
        };
    }

    let kind = rng.range(4);
    if kind == 0 {
        let pool = ["a", "b", "c", "d", "~0/k", "", "😀", "\\uFFFD", "__proto__"];
        let count = rng.range(5);
        let mut used = [false; 9];
        let mut parts = Vec::new();
        for _ in 0..count {
            let idx = rng.range(pool.len());
            if used[idx] {
                continue;
            }
            used[idx] = true;
            let val = generate_seeded_json(rng, depth + 1);
            parts.push(format!("\"{}\":{}", pool[idx], val));
        }
        format!("{{{}}}", parts.join(","))
    } else if kind == 1 {
        let count = rng.range(5);
        let mut items = Vec::with_capacity(count);
        for _ in 0..count {
            items.push(generate_seeded_json(rng, depth + 1));
        }
        format!("[{}]", items.join(","))
    } else {
        generate_seeded_json(rng, 3)
    }
}

/// Minimal dependency-free SHA-256 for golden digest cross-verification.
struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl Sha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, slot) in w.iter_mut().enumerate().take(16) {
            let j = i * 4;
            *slot = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for (i, &wi) in w.iter().enumerate() {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(Self::K[i])
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }

    fn update(&mut self, data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) * 8);
        let mut offset = 0usize;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            offset += take;
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while offset + 64 <= data.len() {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[offset..offset + 64]);
            self.compress(&block);
            offset += 64;
        }
        if offset < data.len() {
            let rem = data.len() - offset;
            self.buf[..rem].copy_from_slice(&data[offset..]);
            self.buf_len = rem;
        }
    }

    fn finalize_hex(mut self) -> String {
        let total_bits = self.total_bits;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&total_bits.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut hex = String::with_capacity(64);
        for word in self.state {
            hex.push_str(&format!("{word:08x}"));
        }
        hex
    }
}

#[test]
fn golden_rfc7396_rfc6902_moves_members_and_numeric_vectors() {
    let fixture_path = workspace_root().join("fixtures/v02_rfc_patch_golden.json");
    let raw = std::fs::read_to_string(&fixture_path).expect("read v02_rfc_patch_golden.json");
    let golden: serde_json::Value = serde_json::from_str(&raw).expect("parse golden JSON");

    // 1. All 15 RFC 7396 Appendix A vectors.
    let merge_vecs = golden["rfc7396_appendix_a"].as_array().unwrap();
    assert_eq!(merge_vecs.len(), 15);
    for vec in merge_vecs {
        let name = vec["name"].as_str().unwrap();
        let target = parse_raw_json(vec["target"].as_str().unwrap());
        let patch = parse_raw_json(vec["patch"].as_str().unwrap());
        let expected = vec["expected"].as_str().unwrap();
        let actual = apply_merge_patch(&target, &patch, MergePatchLimits::default())
            .unwrap_or_else(|e| panic!("{name}: unexpected error {e}"));
        assert_eq!(actual.to_canonical_json(), expected, "vector {name}");
    }

    // 2. Nested merge-patch null policy vectors.
    for vec in golden["merge_patch_null_policy"].as_array().unwrap() {
        let name = vec["name"].as_str().unwrap();
        let from = parse_raw_json(vec["from"].as_str().unwrap());
        let to = parse_raw_json(vec["to"].as_str().unwrap());
        let policy = match vec["policy"].as_str().unwrap() {
            "reject-explicit-null" => MergePatchNullPolicy::RejectExplicitNull,
            "drop-explicit-null" => MergePatchNullPolicy::DropExplicitNull,
            other => panic!("unknown policy {other}"),
        };
        let res = generate_merge_patch(&from, &to, MergePatchLimits::default(), policy);
        if let Some(exp_err) = vec.get("expected_error").and_then(|v| v.as_str()) {
            let err = res.unwrap_err();
            assert_eq!(err.code(), exp_err, "vector {name}");
            if let Some(exp_path) = vec.get("expected_error_path").and_then(|v| v.as_str()) {
                assert_eq!(
                    err,
                    FullPatchError::MergePatchNullValueAmbiguity {
                        path: exp_path.to_owned()
                    },
                    "vector {name}"
                );
            }
        } else {
            let patch = res.unwrap_or_else(|e| panic!("{name}: unexpected error {e}"));
            assert_eq!(
                patch.to_canonical_json(),
                vec["expected_patch"].as_str().unwrap(),
                "vector {name} patch"
            );
            let applied = apply_merge_patch(&from, &patch, MergePatchLimits::default()).unwrap();
            assert_eq!(
                applied.to_canonical_json(),
                vec["expected_applied"].as_str().unwrap(),
                "vector {name} applied"
            );
        }
    }

    // 3. All 16 RFC 6902 Appendix A vectors + segment moves + patch member/array vectors.
    let app_a = golden["rfc6902_appendix_a"].as_array().unwrap();
    assert_eq!(app_a.len(), 16);
    for section in [
        "rfc6902_appendix_a",
        "segment_move_vectors",
        "patch_member_and_array_vectors",
    ] {
        for vec in golden[section].as_array().unwrap() {
            let name = vec["name"].as_str().unwrap();
            let doc = parse_raw_json(vec["doc"].as_str().unwrap());
            let patch_str = vec["patch"].as_str().unwrap();
            let limits = FullPatchLimits::default();
            let parsed = parse_full_patch_json(patch_str.as_bytes(), &limits);

            if let Some(exp_err) = vec.get("expected_error").and_then(|v| v.as_str()) {
                let mut engine = FullPatchEngine::new(doc, limits).unwrap();
                let err = match parsed {
                    Err(e) => e,
                    Ok(ops) => engine
                        .apply_ops(&ops)
                        .expect_err(&format!("{name}: expected error {exp_err}")),
                };
                assert_eq!(err.code(), exp_err, "vector {name}");
                if let Some(exp_rb) = vec.get("expected_after_rollback").and_then(|v| v.as_str()) {
                    assert_eq!(
                        engine.document().to_canonical_json(),
                        exp_rb,
                        "vector {name} rollback"
                    );
                    assert_eq!(
                        engine.document_bytes(),
                        exp_rb.len(),
                        "vector {name} rollback bytes"
                    );
                    assert_eq!(engine.ops_applied(), 0, "vector {name} rollback ops");
                }
            } else {
                let ops = parsed.unwrap_or_else(|e| panic!("{name}: parse error {e}"));
                let mut engine = FullPatchEngine::new(doc, limits).unwrap();
                engine
                    .apply_ops(&ops)
                    .unwrap_or_else(|e| panic!("{name}: apply error {e}"));
                let expected = vec["expected"].as_str().unwrap();
                assert_eq!(
                    engine.document().to_canonical_json(),
                    expected,
                    "vector {name}"
                );
                assert_eq!(
                    engine.document_bytes(),
                    expected.len(),
                    "vector {name} bytes"
                );
                if name == "move_to_root_replaces_document" {
                    assert!(engine.last_tx_stats().traversal_nodes > 0);
                    assert_eq!(engine.last_tx_stats().cloned_nodes, 0);
                }
            }
        }
    }

    // 4. Exact numeric equality vectors (+ double 0.1 vs raw "0.1", U64 vs raw, 4000-digit exp).
    for vec in golden["numeric_equality_vectors"].as_array().unwrap() {
        let name = vec["name"].as_str().unwrap();
        let lhs = parse_raw_json(vec["lhs"].as_str().unwrap());
        let rhs = parse_raw_json(vec["rhs"].as_str().unwrap());
        let exp_eq = vec["equal"].as_bool().unwrap();
        assert_eq!(json_rfc6902_equals(&lhs, &rhs), exp_eq, "vector {name}");

        let dl = CanonicalDecimal::parse_rfc8259_lexeme(vec["lhs"].as_str().unwrap()).unwrap();
        let dr = CanonicalDecimal::parse_rfc8259_lexeme(vec["rhs"].as_str().unwrap()).unwrap();
        assert_eq!(
            is_mathematical_integer(&dl),
            vec["lhs_integer"].as_bool().unwrap(),
            "{name} lhs_integer"
        );
        assert_eq!(
            is_mathematical_integer(&dr),
            vec["rhs_integer"].as_bool().unwrap(),
            "{name} rhs_integer"
        );
    }

    // Additional mixed-variant numeric checks: F64(0.1) vs Raw("0.1"), U64 vs Raw, 4000-digit exponent.
    let f64_01 = JsonValue::Number(JsonNumber::F64(0.1));
    let raw_01 = parse_raw_json("0.1");
    assert!(json_rfc6902_equals(&f64_01, &raw_01));

    let u64_big = JsonValue::Number(JsonNumber::U64(9_007_199_254_740_993));
    let raw_big = parse_raw_json("9007199254740993");
    assert!(json_rfc6902_equals(&u64_big, &raw_big));

    let huge_a = format!("1e{}", "9".repeat(4000));
    let huge_b = format!("10e{}8", "9".repeat(3999));
    let huge_c = format!("1e{}8", "9".repeat(3999));
    assert!(json_rfc6902_equals(
        &parse_raw_json(&huge_a),
        &parse_raw_json(&huge_b)
    ));
    assert!(!json_rfc6902_equals(
        &parse_raw_json(&huge_a),
        &parse_raw_json(&huge_c)
    ));

    // diff_rfc6902 preserves canonical `-0` vs `0` distinctness even though `test` treats them equal.
    let neg_zero = parse_raw_json("-0");
    let pos_zero = parse_raw_json("0");
    assert!(json_rfc6902_equals(&neg_zero, &pos_zero));
    let zero_diff = diff_rfc6902(&neg_zero, &pos_zero, DiffOptions::default()).unwrap();
    assert_eq!(zero_diff.len(), 1);
    let round_tripped =
        apply_full_patch(&neg_zero, &zero_diff, FullPatchLimits::default()).unwrap();
    assert_eq!(round_tripped.to_canonical_json(), "0");
}

#[test]
fn multi_op_atomic_rollback_and_zero_shift_self_move() {
    // Self-move on array index 0 succeeds with ArrayShiftLimit::new(0) spending 0 shifts.
    let arr_doc = parse_raw_json("[10,20,30]");
    let mut zero_shift_engine = FullPatchEngine::with_shift_limit(
        arr_doc,
        FullPatchLimits::default(),
        ArrayShiftLimit::new(0).unwrap(),
    )
    .unwrap();
    zero_shift_engine
        .apply_op(&FullPatchOp::Move {
            from: "/0".to_owned(),
            path: "/0".to_owned(),
        })
        .unwrap();
    assert_eq!(
        zero_shift_engine.document().to_canonical_json(),
        "[10,20,30]"
    );
    assert_eq!(zero_shift_engine.last_tx_stats().array_shifts, 0);
    assert_eq!(zero_shift_engine.last_tx_stats().cloned_nodes, 0);
    assert_eq!(zero_shift_engine.last_tx_stats().traversal_nodes, 0);

    // Multi-op transaction combining add, remove, move, copy, then failing test.
    let doc = parse_raw_json("{\"a\":[1,2,3],\"b\":{\"x\":10},\"c\":\"keep\"}");
    let initial_canon = doc.to_canonical_json();
    let initial_bytes = doc.canonical_utf8_len();
    let mut engine = FullPatchEngine::with_shift_limit(
        doc,
        FullPatchLimits::default(),
        ArrayShiftLimit::new(10).unwrap(),
    )
    .unwrap();

    let ops = vec![
        FullPatchOp::Add {
            path: "/a/0".to_owned(),
            value: JsonValue::Number(JsonNumber::U64(99)),
        }, // 3 shifts
        FullPatchOp::Copy {
            from: "/b".to_owned(),
            path: "/b_copy".to_owned(),
        }, // clones 2 nodes
        FullPatchOp::Move {
            from: "/c".to_owned(),
            path: "/c_moved".to_owned(),
        },
        FullPatchOp::Remove {
            path: "/a/1".to_owned(),
        }, // 2 shifts
        FullPatchOp::Test {
            path: "/b_copy/x".to_owned(),
            value: JsonValue::Number(JsonNumber::U64(999)),
        }, // fails!
    ];
    let err = engine.apply_ops(&ops).unwrap_err();
    assert_eq!(
        err,
        FullPatchError::TestFailed {
            op_index: 4,
            path: "/b_copy/x".to_owned()
        }
    );
    assert_eq!(engine.document().to_canonical_json(), initial_canon);
    assert_eq!(engine.document_bytes(), initial_bytes);
    assert_eq!(engine.ops_applied(), 0);

    let stats = engine.last_tx_stats();
    assert_eq!(stats.array_shifts, 5);
    assert_eq!(stats.cloned_nodes, 2);
    assert!(stats.cloned_bytes > 0);
    assert!(stats.traversal_nodes > 0);

    // Shifts were NOT refunded: remaining budget is 5, so 6 shifts must fail.
    let overflow_shift = FullPatchOp::Add {
        path: "/a/0".to_owned(),
        value: JsonValue::Number(JsonNumber::U64(1)),
    };
    engine.apply_op(&overflow_shift).unwrap(); // 3 shifts (total 8/10)
    let err2 = engine.apply_op(&overflow_shift).unwrap_err(); // needs 4 shifts -> exceeds 10
    assert_eq!(err2, FullPatchError::MaxArrayShiftsExceeded);
}

#[test]
fn seeded_500_bidirectional_diffs_match_committed_sha256_digest() {
    let fixture_path = workspace_root().join("fixtures/v02_rfc_patch_golden.json");
    let raw = std::fs::read_to_string(&fixture_path).expect("read v02_rfc_patch_golden.json");
    let golden: serde_json::Value = serde_json::from_str(&raw).expect("parse golden JSON");

    let pair_count = golden["seeded_diff"]["pair_count"].as_u64().unwrap() as usize;
    assert_eq!(pair_count, 500);
    let expected_sha = golden["seeded_diff"]["sha256"].as_str().unwrap();

    let mut rng = SplitMix64::new(0x0000_0050_4A50_0201);
    let mut hasher = Sha256::new();

    for i in 0..pair_count {
        let from_str = generate_seeded_json(&mut rng, 0);
        let to_str = generate_seeded_json(&mut rng, 0);
        let from_doc = parse_raw_json(&from_str);
        let to_doc = parse_raw_json(&to_str);

        let opts = DiffOptions {
            max_depth: 64,
            max_ops: 100_000,
            emit_test_guards: i % 2 == 1,
            ..DiffOptions::default()
        };
        let bidir = diff_rfc6902_with_inverse(&from_doc, &to_doc, opts)
            .unwrap_or_else(|e| panic!("pair {i} diff error: {e}"));

        let fwd_res = apply_full_patch(&from_doc, &bidir.forward, FullPatchLimits::default())
            .unwrap_or_else(|e| panic!("pair {i} forward apply error: {e}"));
        assert_eq!(
            fwd_res.to_canonical_json(),
            to_doc.to_canonical_json(),
            "pair {i} forward round-trip mismatch"
        );

        let inv_res = apply_full_patch(&to_doc, &bidir.inverse, FullPatchLimits::default())
            .unwrap_or_else(|e| panic!("pair {i} inverse apply error: {e}"));
        assert_eq!(
            inv_res.to_canonical_json(),
            from_doc.to_canonical_json(),
            "pair {i} inverse round-trip mismatch"
        );

        let line = format!("{}\n", bidir.to_canonical_json());
        hasher.update(line.as_bytes());
    }

    let actual_sha = hasher.finalize_hex();
    assert_eq!(
        actual_sha, expected_sha,
        "500-pair bidirectional diff SHA-256 mismatch (actual={actual_sha})"
    );
}

#[test]
fn linear_diff_work_counter_on_64_sibling_depth_256_chains() {
    let make_chain = |leaf: u64| {
        let mut curr = JsonValue::Number(JsonNumber::U64(leaf));
        for _ in 0..256 {
            curr = JsonValue::Array(vec![curr]);
        }
        curr
    };
    let mut from_items = Vec::with_capacity(64);
    let mut to_items = Vec::with_capacity(64);
    for k in 0..64u64 {
        from_items.push(make_chain(k));
        to_items.push(make_chain(k + 1000));
    }
    let from_doc = JsonValue::Array(from_items);
    let to_doc = JsonValue::Array(to_items);

    let (ops, stats) = diff_rfc6902_with_stats(
        &from_doc,
        &to_doc,
        DiffOptions {
            max_depth: 512,
            max_ops: 10_000,
            emit_test_guards: false,
            ..DiffOptions::default()
        },
    )
    .unwrap();
    assert_eq!(ops.len(), 64);
    assert!(
        stats.node_visits <= 4 * (stats.from_nodes + stats.to_nodes),
        "non-linear diff visits: {:?}",
        stats
    );
    let applied = apply_full_patch(
        &from_doc,
        &ops,
        FullPatchLimits {
            replay: ReplayLimits {
                max_depth: 512,
                ..ReplayLimits::default()
            },
            ..FullPatchLimits::default()
        },
    )
    .unwrap();
    assert_eq!(applied.to_canonical_json(), to_doc.to_canonical_json());
}

#[test]
fn deep_1000_level_iterative_diff_and_merge_patch() {
    let build_nested_obj = |depth: usize, leaf: u64| {
        let mut curr = JsonValue::Number(JsonNumber::U64(leaf));
        for _ in 0..depth {
            let mut m = BTreeMap::new();
            m.insert("k".to_owned(), curr);
            curr = JsonValue::Object(m);
        }
        curr
    };

    let from_doc = build_nested_obj(1000, 1);
    let to_doc = build_nested_obj(1000, 2);

    // Fails closed at max_depth = 64.
    assert_eq!(
        diff_rfc6902(
            &from_doc,
            &to_doc,
            DiffOptions {
                max_depth: 64,
                ..DiffOptions::default()
            }
        )
        .unwrap_err(),
        FullPatchError::MaxDepthExceeded
    );
    assert_eq!(
        generate_merge_patch(
            &from_doc,
            &to_doc,
            MergePatchLimits {
                max_depth: 64,
                max_doc_bytes: 1_048_576,
            },
            MergePatchNullPolicy::RejectExplicitNull
        )
        .unwrap_err(),
        FullPatchError::MaxDepthExceeded
    );

    // Succeeds cleanly at max_depth = 1024 without stack overflow; compare via canonical JSON.
    let diff_ops = diff_rfc6902(
        &from_doc,
        &to_doc,
        DiffOptions {
            max_depth: 1024,
            ..DiffOptions::default()
        },
    )
    .unwrap();
    assert_eq!(diff_ops.len(), 1);
    let patched = apply_full_patch(
        &from_doc,
        &diff_ops,
        FullPatchLimits {
            replay: ReplayLimits {
                max_depth: 1024,
                ..ReplayLimits::default()
            },
            ..FullPatchLimits::default()
        },
    )
    .unwrap();
    assert_eq!(patched.to_canonical_json(), to_doc.to_canonical_json());

    let merge_limits = MergePatchLimits {
        max_depth: 1024,
        max_doc_bytes: 4_194_304,
    };
    let mp = generate_merge_patch(
        &from_doc,
        &to_doc,
        merge_limits,
        MergePatchNullPolicy::RejectExplicitNull,
    )
    .unwrap();
    let merged = apply_merge_patch(&from_doc, &mp, merge_limits).unwrap();
    assert_eq!(merged.to_canonical_json(), to_doc.to_canonical_json());

    // Sanity check cmp_canonical_decimal export directly.
    let d1 = CanonicalDecimal::parse_rfc8259_lexeme("1.5").unwrap();
    let d2 = CanonicalDecimal::parse_rfc8259_lexeme("15e-1").unwrap();
    assert_eq!(cmp_canonical_decimal(&d1, &d2), core::cmp::Ordering::Equal);
}
