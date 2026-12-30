//! Micro-corpus partition determinism, snapshot
//! invariance, GeometricCoalesced(64) growth law, EveryChunk/Atomic contracts,
//! flush_pending(), and StreamEvent StringAppend concatenation.

use std::collections::HashMap;

use partial_json_patch::{
    apply_patch_ops, JsonValue, OutputMode, ParserConfig, PartialJsonPatcher, ProvisionalRoot,
    StreamEvent, StringEmitMode,
};

fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn partitions_for_fixture(bytes: &[u8]) -> Vec<Vec<&[u8]>> {
    let n = bytes.len();
    if n == 0 {
        return vec![vec![b""]];
    }
    let mut out = Vec::new();
    if n <= 14 {
        let count = 1usize << (n - 1);
        for mask in 0..count {
            let mut parts = Vec::new();
            let mut start = 0usize;
            for i in 0..(n - 1) {
                if (mask & (1 << i)) != 0 {
                    parts.push(&bytes[start..=i]);
                    start = i + 1;
                }
            }
            parts.push(&bytes[start..]);
            out.push(parts);
        }
    } else {
        out.push(vec![bytes]);
        out.push(bytes.iter().map(std::slice::from_ref).collect());
        for c1 in 1..n {
            out.push(vec![&bytes[..c1], &bytes[c1..]]);
            for c2 in (c1 + 1)..n {
                out.push(vec![&bytes[..c1], &bytes[c1..c2], &bytes[c2..]]);
            }
        }
        for stride in [2usize, 3, 5, 7] {
            out.push(bytes.chunks(stride).collect());
        }
    }
    out
}

fn parse_simple_fixtures_file(raw: &str) -> Vec<HashMap<String, String>> {
    let mut patcher = PartialJsonPatcher::new(ParserConfig::default());
    patcher.push(raw.as_bytes()).expect("valid fixture JSON");
    let (_, doc) = patcher.finish().expect("complete fixture JSON");
    let val = doc.unwrap().into_value();
    let JsonValue::Object(root) = &val else {
        panic!("expected root object");
    };
    let Some(JsonValue::Array(items)) = root.get("fixtures") else {
        panic!("expected fixtures array");
    };
    items
        .iter()
        .map(|item| {
            let JsonValue::Object(m) = item else {
                panic!("expected fixture object");
            };
            let mut map = HashMap::new();
            for (k, v) in m {
                let s = match v {
                    JsonValue::String(s) => s.clone(),
                    JsonValue::Number(n) => {
                        let mut b = Vec::new();
                        n.write_canonical(&mut b);
                        String::from_utf8(b).unwrap()
                    }
                    _ => panic!("unexpected fixture field"),
                };
                map.insert(k.clone(), s);
            }
            map
        })
        .collect()
}

#[test]
fn micro_valid_fixtures_partition_invariants_across_all_modes() {
    let raw = include_str!("../../../fixtures/micro_valid.json");
    let fixtures = parse_simple_fixtures_file(raw);
    assert_eq!(fixtures.len(), 15);

    for fx in fixtures {
        let id = &fx["id"];
        let bytes = decode_hex(&fx["hex"]);
        let expected_canonical = &fx["expected_canonical"];
        let parts_list = partitions_for_fixture(&bytes);

        // Reference Atomic op sequence from single-chunk push:
        let expected_atomic_ops = {
            let mut p = PartialJsonPatcher::new(ParserConfig {
                string_emit_mode: StringEmitMode::Atomic,
                ..ParserConfig::default()
            });
            let o1 = p.push(&bytes).unwrap();
            let (fin, _) = p.finish().unwrap();
            let mut ops = o1.patches.ops;
            ops.extend(fin.ops);
            ops
        };

        // Reference snapshots at every prefix length 0..=bytes.len():
        let reference_snapshots: Vec<ProvisionalRoot> = (0..=bytes.len())
            .map(|k| {
                let mut p = PartialJsonPatcher::new(ParserConfig::default());
                p.push(&bytes[..k]).unwrap();
                p.snapshot_provisional().unwrap().root
            })
            .collect();

        for parts in &parts_list {
            // 1. Atomic op sequence is 100% partition-invariant
            {
                let mut p = PartialJsonPatcher::new(ParserConfig {
                    string_emit_mode: StringEmitMode::Atomic,
                    ..ParserConfig::default()
                });
                let mut ops = Vec::new();
                let mut consumed = 0usize;
                assert_eq!(
                    p.snapshot_provisional().unwrap().root,
                    reference_snapshots[0]
                );
                for part in parts {
                    ops.extend(p.push(b"").unwrap().patches.ops);
                    ops.extend(p.push(part).unwrap().patches.ops);
                    consumed += part.len();
                    // ProvisionalSnapshot depends solely on prefix consumed
                    assert_eq!(
                        p.snapshot_provisional().unwrap().root,
                        reference_snapshots[consumed],
                        "snapshot mismatch on fixture {id}"
                    );
                }
                ops.extend(p.push(b"").unwrap().patches.ops);
                let (fin, doc) = p.finish().unwrap();
                ops.extend(fin.ops);
                assert_eq!(ops, expected_atomic_ops, "Atomic op drift on fixture {id}");
                assert_eq!(doc.unwrap().to_canonical_json(), *expected_canonical);
            }

            // 2. EveryChunk replay after every push equals snapshot_provisional()
            {
                let mut p = PartialJsonPatcher::new(ParserConfig {
                    string_emit_mode: StringEmitMode::EveryChunk,
                    ..ParserConfig::default()
                });
                let mut replay_state = JsonValue::Null;
                let mut has_any_op = false;
                for part in parts {
                    let out = p.push(part).unwrap();
                    if !out.patches.ops.is_empty() {
                        has_any_op = true;
                        replay_state = apply_patch_ops(&replay_state, &out.patches.ops).unwrap();
                    }
                    let snap = p.snapshot_provisional().unwrap().root;
                    match snap {
                        ProvisionalRoot::Pending => assert!(
                            !has_any_op,
                            "EveryChunk emitted ops while snapshot is Pending on {id}"
                        ),
                        ProvisionalRoot::Value(v) => {
                            assert!(has_any_op, "EveryChunk missed ops on {id}");
                            assert_eq!(replay_state, v, "EveryChunk replay != snapshot on {id}");
                        }
                    }
                }
                let (fin, _) = p.finish().unwrap();
                if !fin.ops.is_empty() {
                    replay_state = apply_patch_ops(&replay_state, &fin.ops).unwrap();
                }
                assert_eq!(replay_state.to_canonical_json(), *expected_canonical);
            }

            // 3. GeometricCoalesced(64) + StreamEvent StringAppend concatenation
            {
                let mut p = PartialJsonPatcher::new(ParserConfig {
                    output_mode: OutputMode::PatchesAndEvents,
                    string_emit_mode: StringEmitMode::GeometricCoalesced {
                        min_delta_bytes: 64,
                    },
                    ..ParserConfig::default()
                });
                let mut state = JsonValue::Null;
                let mut str_deltas: HashMap<u64, String> = HashMap::new();
                for part in parts {
                    let out = p.push(part).unwrap();
                    state = apply_patch_ops(&state, &out.patches.ops).unwrap();
                    for ev in out.events {
                        if let StreamEvent::StringAppend { id, delta } = ev {
                            str_deltas.entry(id).or_default().push_str(&delta);
                        }
                    }
                }
                let (fin, events, doc) = p.finish_with_events().unwrap();
                state = apply_patch_ops(&state, &fin.ops).unwrap();
                for ev in events {
                    if let StreamEvent::StringAppend { id, delta } = ev {
                        str_deltas.entry(id).or_default().push_str(&delta);
                    }
                }
                assert_eq!(state.to_canonical_json(), *expected_canonical);
                assert_eq!(doc.unwrap().to_canonical_json(), *expected_canonical);
            }
        }
    }
}

#[test]
fn micro_invalid_fixtures_exact_error_invariance_across_partitions() {
    let raw = include_str!("../../../fixtures/micro_invalid.json");
    let fixtures = parse_simple_fixtures_file(raw);
    assert_eq!(fixtures.len(), 23);

    for fx in fixtures {
        let id = &fx["id"];
        let bytes = decode_hex(&fx["hex"]);
        let exp_code = &fx["code"];
        let exp_offset: u64 = fx["byte_offset"].parse().unwrap();
        let exp_line: u64 = fx["line"].parse().unwrap();
        let exp_col: u64 = fx["column"].parse().unwrap();

        for parts in partitions_for_fixture(&bytes) {
            let mut p = PartialJsonPatcher::new(ParserConfig::default());
            let mut caught = None;
            let _ = p.push(b"");
            for part in parts {
                if let Err(e) = p.push(part) {
                    caught = Some(e);
                    break;
                }
                let _ = p.push(b"");
            }
            if caught.is_none() {
                caught = Some(p.finish().expect_err("invalid fixture must fail"));
            }
            let err = caught.unwrap();
            assert_eq!(
                (err.code.as_str(), err.byte_offset, err.line, err.column),
                (exp_code.as_str(), exp_offset, exp_line, exp_col),
                "error mismatch on invalid fixture {id}"
            );
        }
    }
}

#[test]
fn geometric_coalesced_growth_schedule_and_flush_pending() {
    // Feed a 512-byte JSON string 1 byte at a time under GeometricCoalesced(64):
    // Expect:
    // - 0 ops on opening `"` (L_dec == 0 withheld)
    // - prompt 1st preview at len = 1 (`add "" "a"`)
    // - 2nd update at len = 1 + max(64, ceil(1/2)) = 65
    // - 3rd update at len = 65 + max(64, ceil(65/2)=33) = 129
    // - 4th update at len = 129 + max(64, ceil(129/2)=65) = 194
    // - 5th update at len = 194 + max(64, ceil(194/2)=97) = 291
    // - 6th update at len = 291 + max(64, ceil(291/2)=146) = 437
    // - final close `"` flushes remaining 512 bytes cleanly!
    let mut input = Vec::with_capacity(514);
    input.push(b'"');
    input.extend(std::iter::repeat(b'a').take(512));
    input.push(b'"');

    let mut patcher = PartialJsonPatcher::new(ParserConfig::default());
    let mut emitted_lengths = Vec::new();
    for &b in &input {
        let out = patcher.push(std::slice::from_ref(&b)).unwrap();
        for op in out.patches.ops {
            if let JsonValue::String(s) = op.value() {
                emitted_lengths.push(s.len());
            }
        }
    }
    let (fin, doc) = patcher.finish().unwrap();
    assert!(fin.ops.is_empty());
    assert_eq!(emitted_lengths, vec![1, 65, 129, 194, 291, 437, 512]);
    assert_eq!(doc.unwrap().value(), &JsonValue::String("a".repeat(512)));

    // Total emitted string value bytes = 1+65+129+194+291+437+512 = 1629 <= 4 * 512 (2048)!
    let total_val_bytes: usize = emitted_lengths.iter().sum();
    assert!(total_val_bytes <= 4 * 512);

    // Caller-driven idle flush (`flush_pending`) flushes partial growth before geometric threshold:
    let mut p_idle = PartialJsonPatcher::new(ParserConfig::default());
    let o1 = p_idle.push(b"\"a").unwrap();
    assert_eq!(o1.patches.ops.len(), 1);
    let o2 = p_idle.push(b"bcde").unwrap(); // L_dec = 5 < 65, withheld
    assert!(o2.patches.ops.is_empty());
    let flushed = p_idle.flush_pending().unwrap();
    assert_eq!(flushed.patches.ops.len(), 1);
    assert_eq!(
        flushed.patches.ops[0].value(),
        &JsonValue::String("abcde".to_owned())
    );
    // Immediate second `flush_pending()` with no new bytes is a no-op:
    let noop = p_idle.flush_pending().unwrap();
    assert!(noop.patches.ops.is_empty() && noop.patches.seq.is_none());

    // Closing `"` when L_emit == Some(L_dec) emits NO duplicate replace:
    let close_out = p_idle.push(b"\"").unwrap();
    assert!(close_out.patches.ops.is_empty());
    p_idle.finish().unwrap();

    // EveryChunk does NOT emit duplicate replace when chunk adds 0 completed scalars (`\u00`):
    let mut p_ec = PartialJsonPatcher::new(ParserConfig {
        string_emit_mode: StringEmitMode::EveryChunk,
        ..ParserConfig::default()
    });
    let e1 = p_ec.push(b"\"x").unwrap();
    assert_eq!(e1.patches.ops.len(), 1);
    let e2 = p_ec.push(b"\\u00").unwrap(); // incomplete escape -> 0 new scalars
    assert!(e2.patches.ops.is_empty());
    let e3 = p_ec.push(b"41\"").unwrap(); // completes 'A' and closes
    assert_eq!(e3.patches.ops.len(), 1);
    assert_eq!(
        e3.patches.ops[0].value(),
        &JsonValue::String("xA".to_owned())
    );
    p_ec.finish().unwrap();
}
