//! Multi-byte UTF-8 splits, authored U+FFFD preservation vs
//! non-invention, lexical-first escapes, and 12-byte JSON surrogate pairs.

use std::collections::BTreeMap;

use partial_json_patch::{
    apply_patch_ops, ErrorCode, JsonValue, OutputMode, ParseError, ParserConfig,
    PartialJsonPatcher, StringEmitMode, SurrogatePolicy,
};

fn collect_partitions(data: &[u8]) -> Vec<Vec<&[u8]>> {
    let n = data.len();
    let mut out = Vec::new();
    if n <= 14 {
        let masks = 1usize << n.saturating_sub(1);
        for mask in 0..masks {
            let mut parts = Vec::new();
            let mut start = 0usize;
            for i in 0..n.saturating_sub(1) {
                if (mask & (1 << i)) != 0 {
                    parts.push(&data[start..=i]);
                    start = i + 1;
                }
            }
            parts.push(&data[start..]);
            out.push(parts);
        }
    } else {
        // 1-byte chunks, single-cut, two-cut, and prime strides:
        out.push(data.iter().map(std::slice::from_ref).collect());
        for cut1 in 1..n {
            out.push(vec![&data[..cut1], &data[cut1..]]);
            for cut2 in (cut1 + 1)..n {
                out.push(vec![&data[..cut1], &data[cut1..cut2], &data[cut2..]]);
            }
        }
        for stride in [2usize, 3, 5, 7] {
            out.push(data.chunks(stride).collect());
        }
    }
    out
}

fn run_stream(
    data_parts: &[&[u8]],
    cfg: ParserConfig,
    inject_empty: bool,
) -> Result<(Vec<partial_json_patch::PatchOp>, JsonValue), ParseError> {
    let mut patcher = PartialJsonPatcher::new(cfg);
    let mut all_ops = Vec::new();
    if inject_empty {
        let empty = patcher.push(b"")?;
        assert!(empty.patches.ops.is_empty() && empty.patches.seq.is_none());
    }
    for part in data_parts {
        let out = patcher.push(part)?;
        all_ops.extend(out.patches.ops);
        if inject_empty {
            let empty = patcher.push(b"")?;
            assert!(empty.patches.ops.is_empty() && empty.patches.seq.is_none());
        }
    }
    let (fin, doc) = patcher.finish()?;
    all_ops.extend(fin.ops);
    Ok((
        all_ops,
        doc.expect("retain_document_tree is true").into_value(),
    ))
}

#[test]
fn utf8_multibyte_splits_and_authored_fffd_preserved_never_invented() {
    let cases: &[(&[u8], JsonValue)] = &[
        // 2-byte UTF-8 ("é")
        (b"\"\xC3\xA9\"", JsonValue::String("é".to_owned())),
        // 3-byte UTF-8 ("€")
        (b"\"\xE2\x82\xAC\"", JsonValue::String("€".to_owned())),
        // 4-byte UTF-8 ("😀") across all 2^5 = 32 partitions
        (b"\"\xF0\x9F\x98\x80\"", JsonValue::String("😀".to_owned())),
        // Raw authored U+FFFD (0xEF 0xBF 0xBD) preserved verbatim
        (
            b"\"\xEF\xBF\xBD\"",
            JsonValue::String("\u{FFFD}".to_owned()),
        ),
        // Escaped authored \uFFFD preserved verbatim
        (b"\"\\uFFFD\"", JsonValue::String("\u{FFFD}".to_owned())),
        // Authored \uFFFD in object key preserved verbatim
        (
            b"{\"\\uFFFD\":1}",
            JsonValue::Object({
                let mut m = BTreeMap::new();
                m.insert(
                    "\u{FFFD}".to_owned(),
                    JsonValue::Number(partial_json_patch::JsonNumber::U64(1)),
                );
                m
            }),
        ),
        // Unescaped DEL (0x7F) is legal per RFC 8259
        (b"\"\x7F\"", JsonValue::String("\x7F".to_owned())),
    ];

    for (bytes, expected) in cases {
        for parts in collect_partitions(bytes) {
            for mode in [
                StringEmitMode::default(),
                StringEmitMode::EveryChunk,
                StringEmitMode::Atomic,
            ] {
                let cfg = ParserConfig {
                    string_emit_mode: mode,
                    output_mode: OutputMode::PatchesAndEvents,
                    ..ParserConfig::default()
                };
                let (ops, doc) = run_stream(&parts, cfg, true).expect("valid UTF-8 stream");
                assert_eq!(&doc, expected);
                let replayed = apply_patch_ops(&JsonValue::Null, &ops).expect("replay succeeds");
                assert_eq!(&replayed, expected);

                // Every intermediate emitted string must be a valid scalar prefix of expected:
                if let JsonValue::String(exp_s) = expected {
                    for op in &ops {
                        if let JsonValue::String(s) = op.value() {
                            assert!(
                                exp_s.starts_with(s.as_str()),
                                "emitted string {s:?} is not a scalar prefix of {exp_s:?}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn invalid_utf8_fails_closed_at_sequence_start_across_all_splits() {
    let invalid_cases: &[(&[u8], u64)] = &[
        (b"\"\xC0\xAF\"", 1),          // Overlong 2-byte
        (b"\"\xE0\x80\xAF\"", 1),      // Overlong 3-byte
        (b"\"\xED\xA0\x80\"", 1),      // CESU-8 high surrogate
        (b"\"\xF0\x80\x80\x80\"", 1),  // Overlong 4-byte
        (b"\"\xF4\x90\x80\x80\"", 1),  // > U+10FFFF
        (b"\"\xF5\x80\x80\x80\"", 1),  // Invalid lead 0xF5
        (b"\"\x80\"", 1),              // Stray continuation
        (b"\"\xF0\x9F\x98\"", 1),      // Truncated 4-byte before quote
        (b"\"abc\xF0\x9F", 4),         // Truncated 4-byte at EOF
        (b"{\"k\xED\xA0\x80\":1}", 3), // CESU-8 inside object key
    ];

    for &(bytes, expected_offset) in invalid_cases {
        for parts in collect_partitions(bytes) {
            for sur_pol in [
                SurrogatePolicy::RejectLoneSurrogates,
                SurrogatePolicy::ReplaceWithFffd,
            ] {
                let cfg = ParserConfig {
                    surrogate_policy: sur_pol,
                    ..ParserConfig::default()
                };
                let err = run_stream(&parts, cfg, true).expect_err("must reject ill-formed UTF-8");
                assert_eq!(err.code, ErrorCode::InvalidUtf8);
                assert_eq!(err.byte_offset, expected_offset);
                assert_eq!(err.line, 1);
                assert_eq!(err.column, expected_offset + 1);
                // Ensure no U+FFFD was ever invented in partial_output:
                for op in &err.partial_output.partial_ops {
                    if let JsonValue::String(s) = op.value() {
                        assert!(!s.contains('\u{FFFD}'), "invented U+FFFD before error");
                    }
                }
            }
        }
    }
}

#[test]
fn surrogate_pairs_and_lexical_first_escape_precedence() {
    // Valid 12-byte surrogate pair "\uD83D\uDE00" -> "😀"
    let valid_pair = b"\"\\uD83D\\uDE00\"";
    for parts in collect_partitions(valid_pair) {
        let (ops, doc) =
            run_stream(&parts, ParserConfig::default(), true).expect("valid surrogate pair");
        assert_eq!(doc, JsonValue::String("😀".to_owned()));
        let replayed = apply_patch_ops(&JsonValue::Null, &ops).unwrap();
        assert_eq!(replayed, JsonValue::String("😀".to_owned()));
    }

    // Escaped backslash before \uD83D is NOT an escape ("\\uD83D" -> literal `\uD83D`)
    let literal_backslash = b"\"\\\\uD83D\"";
    let (_, doc) = run_stream(&[literal_backslash], ParserConfig::default(), false).unwrap();
    assert_eq!(doc, JsonValue::String("\\uD83D".to_owned()));

    // Double backslash followed by actual lone surrogate "\\\\\uD83D" -> LoneSurrogate at byte 3
    let escaped_bs_then_lone = b"\"\\\\\\uD83D\"";
    let err = run_stream(&[escaped_bs_then_lone], ParserConfig::default(), false).unwrap_err();
    assert_eq!(
        (err.code, err.byte_offset, err.line, err.column),
        (ErrorCode::LoneSurrogate, 3, 1, 4)
    );

    // Lexical-before-surrogate rules:
    let error_vectors: &[(&[u8], ErrorCode, u64, u64, u64)] = &[
        (
            b"\"\\uD83D\\u12G\"",
            ErrorCode::InvalidUnicodeEscape,
            11,
            1,
            12,
        ),
        (b"\"\\uD83D\\x\"", ErrorCode::InvalidEscape, 7, 1, 8),
        (b"\"\\uD83D\\n\"", ErrorCode::LoneSurrogate, 1, 1, 2),
        (b"\"\\uD83D\"", ErrorCode::LoneSurrogate, 1, 1, 2),
        (b"\"\\uDC00\"", ErrorCode::LoneSurrogate, 1, 1, 2),
        (b"\"\\uD83D\\u0041\"", ErrorCode::LoneSurrogate, 1, 1, 2),
        (b"\"\\uD83D\x01\"", ErrorCode::UnescapedControlChar, 7, 1, 8),
    ];

    for &(bytes, code, offset, line, col) in error_vectors {
        for parts in collect_partitions(bytes) {
            let err = run_stream(&parts, ParserConfig::default(), false).unwrap_err();
            assert_eq!(
                (err.code, err.byte_offset, err.line, err.column),
                (code, offset, line, col),
                "mismatch on input {:?}",
                String::from_utf8_lossy(bytes)
            );
        }
    }

    // Opt-in ReplaceWithFffd decodes "\uD83D\uD83D\uDE00" -> "\u{FFFD}😀"
    let chained = b"\"\\uD83D\\uD83D\\uDE00\"";
    for parts in collect_partitions(chained) {
        let cfg = ParserConfig {
            surrogate_policy: SurrogatePolicy::ReplaceWithFffd,
            ..ParserConfig::default()
        };
        let (ops, doc) = run_stream(&parts, cfg, false).unwrap();
        assert_eq!(doc, JsonValue::String("\u{FFFD}😀".to_owned()));
        let replayed = apply_patch_ops(&JsonValue::Null, &ops).unwrap();
        assert_eq!(replayed, JsonValue::String("\u{FFFD}😀".to_owned()));
    }
}
