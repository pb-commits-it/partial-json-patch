//! Subprocess CLI round-trips (`pjp stream | pjp replay`),
//! `pjp close`, Mode A multi-document framing, line-boundary batch splitting,
//! exit codes `0, 2, 3, 4, 5`, and untrusted replay rejection.

use std::io::Write;
use std::process::{Command, Stdio};

fn pjp_bin() -> &'static str {
    env!("CARGO_BIN_EXE_pjp")
}

fn run_pjp(args: &[&str], stdin_bytes: &[u8]) -> (i32, Vec<u8>, Vec<u8>) {
    let mut child = Command::new(pjp_bin())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn pjp");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin_bytes)
        .expect("write stdin");
    let out = child.wait_with_output().expect("wait pjp");
    (out.status.code().unwrap_or(-1), out.stdout, out.stderr)
}

#[test]
fn cli_stream_to_replay_roundtrip_neg_zero_fffd_replaced_roots_and_raw_lexeme() {
    // 1. Object with -0, authored U+FFFD, escaped ~0/a key, and 1-byte chunking:
    let input = b"{\"neg\":-0,\"fffd\":\"\xEF\xBF\xBD\\uFFFD\",\"~0/a\":[10,20]}";
    let (sc, ndjson, s_err) = run_pjp(
        &[
            "stream",
            "--chunk-size",
            "3",
            "--string-mode",
            "every-chunk",
        ],
        input,
    );
    assert_eq!(sc, 0, "stderr: {}", String::from_utf8_lossy(&s_err));

    let (rc, replayed, r_err) = run_pjp(&["replay"], &ndjson);
    assert_eq!(rc, 0, "stderr: {}", String::from_utf8_lossy(&r_err));
    assert_eq!(
        String::from_utf8(replayed).unwrap(),
        "{\"fffd\":\"\u{FFFD}\u{FFFD}\",\"neg\":-0,\"~0/a\":[10,20]}\n"
    );

    // 2. Replaced string root (`add ""` then `replace ""`) round-trip:
    let str_root = b"\"progressive root string value\"";
    let (sc2, ndjson2, _) = run_pjp(
        &[
            "stream",
            "--chunk-size",
            "4",
            "--string-mode",
            "every-chunk",
        ],
        str_root,
    );
    assert_eq!(sc2, 0);
    let text2 = String::from_utf8(ndjson2.clone()).unwrap();
    assert!(text2.contains("\"op\":\"add\",\"path\":\"\""));
    assert!(text2.contains("\"op\":\"replace\",\"path\":\"\""));
    let (rc2, replayed2, _) = run_pjp(&["replay"], &ndjson2);
    assert_eq!(rc2, 0);
    assert_eq!(
        String::from_utf8(replayed2).unwrap(),
        "\"progressive root string value\"\n"
    );

    // 3. RawLexeme `1e400` round-trips through `pjp stream --number-mode raw-lexeme | pjp replay`:
    let (sc3, ndjson3, _) = run_pjp(
        &["stream", "--number-mode", "raw-lexeme"],
        b"{\"big\":1e400}",
    );
    assert_eq!(sc3, 0);
    let (rc3, replayed3, _) = run_pjp(&["replay"], &ndjson3);
    assert_eq!(rc3, 0);
    assert_eq!(String::from_utf8(replayed3).unwrap(), "{\"big\":1e400}\n");
}

#[test]
fn cli_sse_mode_a_multi_doc_and_mode_b_openai_roundtrips() {
    // Mode A (`sse-events`): outputs independent completed documents per `doc_index`
    let mode_a_sse = b"data: 1\r\rdata: null\n\ndata: {\"k\":\"v\"}\r\n\r\n";
    let (sc, ndjson, err) = run_pjp(
        &[
            "stream",
            "--input-format",
            "sse-events",
            "--chunk-size",
            "2",
        ],
        mode_a_sse,
    );
    assert_eq!(sc, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let ndjson_str = String::from_utf8(ndjson.clone()).unwrap();
    assert!(ndjson_str.contains("\"doc_index\":0"));
    assert!(ndjson_str.contains("\"doc_index\":1"));
    assert!(ndjson_str.contains("\"doc_index\":2"));

    let (rc, replayed, r_err) = run_pjp(&["replay"], &ndjson);
    assert_eq!(rc, 0, "stderr: {}", String::from_utf8_lossy(&r_err));
    assert_eq!(
        String::from_utf8(replayed).unwrap(),
        "1\nnull\n{\"k\":\"v\"}\n"
    );

    // Mode A malformed ordering / truncated final doc_index rejected without blessing partial output:
    let truncated_multi = b"{\"doc_index\":0,\"seq\":0,\"phase\":\"complete\",\"ops\":[{\"op\":\"add\",\"path\":\"\",\"value\":1}]}\n\
                            {\"doc_index\":1,\"seq\":0,\"phase\":\"provisional\",\"ops\":[{\"op\":\"add\",\"path\":\"\",\"value\":2}]}\n";
    let (rc_trunc, out_trunc, _) = run_pjp(&["replay"], truncated_multi);
    assert_eq!(rc_trunc, 5);
    assert!(
        out_trunc.is_empty(),
        "must not emit partial output on exit 5"
    );

    let skipped_idx = b"{\"doc_index\":0,\"seq\":0,\"phase\":\"complete\",\"ops\":[{\"op\":\"add\",\"path\":\"\",\"value\":1}]}\n\
                        {\"doc_index\":2,\"seq\":0,\"phase\":\"complete\",\"ops\":[{\"op\":\"add\",\"path\":\"\",\"value\":2}]}\n";
    let (rc_skip, out_skip, _) = run_pjp(&["replay"], skipped_idx);
    assert_eq!(rc_skip, 3);
    assert!(out_skip.is_empty());

    // Mode B (`sse-envelope` with `--sse-preset openai`):
    let openai_sse = include_bytes!("../../../fixtures/sse_envelopes/openai_single_tool.sse");
    let (sc_b, ndjson_b, _) = run_pjp(
        &[
            "stream",
            "--input-format",
            "sse-envelope",
            "--sse-preset",
            "openai",
            "--chunk-size",
            "11",
        ],
        openai_sse,
    );
    assert_eq!(sc_b, 0);
    let (rc_b, replayed_b, _) = run_pjp(&["replay"], &ndjson_b);
    assert_eq!(rc_b, 0);
    assert_eq!(String::from_utf8(replayed_b).unwrap(), "{\"q\":\"rust\"}\n");
}

#[test]
fn cli_batch_splitting_across_tight_max_line_bytes_and_close_subcommand() {
    // A single chunk producing 6 array elements would exceed 140 bytes in one batch line,
    // so `--max-line-bytes 140` splits the batch across multiple valid NDJSON lines and replays cleanly!
    let arr_input = b"[100,200,300,400,500,600]";
    let (sc, split_ndjson, s_err) = run_pjp(
        &["stream", "--chunk-size", "64", "--max-line-bytes", "140"],
        arr_input,
    );
    assert_eq!(sc, 0, "stderr: {}", String::from_utf8_lossy(&s_err));
    let lines: Vec<&[u8]> = split_ndjson
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .collect();
    assert!(
        lines.len() >= 3,
        "expected batch to split into >= 3 lines, got {}",
        lines.len()
    );
    for line in &lines {
        assert!(
            line.len() < 140,
            "line exceeded 140 bytes: {}",
            line.len() + 1
        );
    }

    let (rc, replayed, r_err) = run_pjp(&["replay", "--max-line-bytes", "140"], &split_ndjson);
    assert_eq!(rc, 0, "stderr: {}", String::from_utf8_lossy(&r_err));
    assert_eq!(
        String::from_utf8(replayed).unwrap(),
        "[100,200,300,400,500,600]\n"
    );

    // If a single item exceeds `--max-line-bytes`, `pjp stream` fails closed with exit 4 (never silently dropping):
    let (sc_over, _, _) = run_pjp(
        &["stream", "--max-line-bytes", "60"],
        b"\"abcdefghijklmnopqrstuvwxyz0123456789\"",
    );
    assert_eq!(sc_over, 4);

    // `pjp close` distinguishes `pending`, `provisional`, and `complete`:
    let (c1, o1, _) = run_pjp(&["close"], b"   ");
    assert_eq!(c1, 0);
    assert_eq!(
        String::from_utf8(o1).unwrap(),
        "{\"complete\":false,\"state\":\"pending\",\"value\":null}\n"
    );

    let (c2, o2, _) = run_pjp(&["close"], b"{\"user\":\"ali\xF0\x9F");
    assert_eq!(c2, 0);
    assert_eq!(
        String::from_utf8(o2).unwrap(),
        "{\"complete\":false,\"state\":\"provisional\",\"value\":{\"user\":\"ali\"}}\n"
    );

    let (c3, o3, _) = run_pjp(&["close"], b"null");
    assert_eq!(c3, 0);
    assert_eq!(
        String::from_utf8(o3).unwrap(),
        "{\"complete\":true,\"state\":\"complete\",\"value\":null}\n"
    );
}

#[test]
fn cli_exit_codes_0_2_3_4_5_and_untrusted_replay_defenses() {
    // Exit 2: usage error
    let (code_u, _, _) = run_pjp(&["unknown-subcmd"], b"");
    assert_eq!(code_u, 2);

    // Exit 3: syntax/UTF-8 error in stream with JSON diagnostic on stderr
    let (code_s, _, err_s) = run_pjp(&["stream"], b"[1,]");
    assert_eq!(code_s, 3);
    let err_s_str = String::from_utf8(err_s).unwrap();
    assert!(err_s_str.contains("\"error_code\":\"TrailingComma\""));

    // Exit 4: limit breach in stream (`--max-depth 1` on `[[]]`)
    let (code_l, _, err_l) = run_pjp(&["stream", "--max-depth", "1"], b"[[]]");
    assert_eq!(code_l, 4);
    assert!(String::from_utf8(err_l)
        .unwrap()
        .contains("\"MaxDepthExceeded\""));

    // Exit 5: provisional log without `--allow-provisional`, vs Exit 0 with `--allow-provisional`:
    let prov_only = b"{\"seq\":0,\"phase\":\"provisional\",\"ops\":[{\"op\":\"add\",\"path\":\"\",\"value\":{\"a\":1}}]}\n";
    let (code_p5, out_p5, _) = run_pjp(&["replay"], prov_only);
    assert_eq!(code_p5, 5);
    assert!(out_p5.is_empty());

    let (code_p0, out_p0, _) = run_pjp(&["replay", "--allow-provisional"], prov_only);
    assert_eq!(code_p0, 0);
    assert_eq!(String::from_utf8(out_p0).unwrap(), "{\"a\":1}\n");

    // Untrusted replay: disallowed op `"remove"` -> Exit 3
    let bad_remove = b"{\"seq\":0,\"phase\":\"complete\",\"ops\":[{\"op\":\"remove\",\"path\":\"/a\",\"value\":null}]}\n";
    let (code_rem, _, err_rem) = run_pjp(&["replay"], bad_remove);
    assert_eq!(code_rem, 3);
    assert!(String::from_utf8(err_rem).unwrap().contains("DisallowedOp"));

    // Untrusted replay: sparse array gap `/5` -> Exit 3
    let bad_sparse = b"{\"seq\":0,\"phase\":\"complete\",\"ops\":[{\"op\":\"add\",\"path\":\"\",\"value\":[]},{\"op\":\"add\",\"path\":\"/5\",\"value\":1}]}\n";
    let (code_sp, _, err_sp) = run_pjp(&["replay"], bad_sparse);
    assert_eq!(code_sp, 3);
    assert!(String::from_utf8(err_sp)
        .unwrap()
        .contains("ArrayIndexOutOfBounds"));

    // Untrusted replay: oversized line -> Exit 4
    let (code_ml, _, err_ml) = run_pjp(&["replay", "--max-line-bytes", "32"], prov_only);
    assert_eq!(code_ml, 4);
    assert!(String::from_utf8(err_ml)
        .unwrap()
        .contains("MaxLineBytesExceeded"));
}

#[cfg(target_os = "linux")]
#[test]
fn cli_output_flush_failure_dev_full_and_exit_precedence() {
    use std::fs::OpenOptions;

    let run_to_dev_full = |args: &[&str], stdin_bytes: &[u8]| -> (i32, Vec<u8>) {
        let dev_full = OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .expect("open /dev/full");
        let mut child = Command::new(pjp_bin())
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::from(dev_full))
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn pjp -> /dev/full");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin_bytes)
            .expect("write stdin");
        let out = child.wait_with_output().expect("wait pjp");
        (out.status.code().unwrap_or(-1), out.stderr)
    };

    // Small valid buffered outputs MUST fail (non-zero, exit 3) when final flush hits /dev/full:
    let (rc_stream_raw, err_sr) = run_to_dev_full(&["stream"], b"{\"ok\":true}");
    assert_eq!(
        rc_stream_raw,
        3,
        "raw stream to /dev/full falsely succeeded: {:?}",
        String::from_utf8_lossy(&err_sr)
    );

    let (rc_stream_sse_a, _) =
        run_to_dev_full(&["stream", "--input-format", "sse-events"], b"data: 1\n\n");
    assert_eq!(
        rc_stream_sse_a, 3,
        "sse-events stream to /dev/full falsely succeeded"
    );

    let openai_sse = include_bytes!("../../../fixtures/sse_envelopes/openai_single_tool.sse");
    let (rc_stream_sse_b, _) = run_to_dev_full(
        &[
            "stream",
            "--input-format",
            "sse-envelope",
            "--sse-preset",
            "openai",
        ],
        openai_sse,
    );
    assert_eq!(
        rc_stream_sse_b, 3,
        "sse-envelope stream to /dev/full falsely succeeded"
    );

    let valid_log = b"{\"seq\":0,\"phase\":\"complete\",\"ops\":[{\"op\":\"add\",\"path\":\"\",\"value\":{\"k\":1}}]}\n";
    let (rc_replay, _) = run_to_dev_full(&["replay"], valid_log);
    assert_eq!(rc_replay, 3, "replay to /dev/full falsely succeeded");

    let (rc_close_comp, _) = run_to_dev_full(&["close"], b"{\"k\":1}");
    assert_eq!(
        rc_close_comp, 3,
        "close (complete) to /dev/full falsely succeeded"
    );

    let (rc_close_prov, _) = run_to_dev_full(&["close"], b"{\"k\":");
    assert_eq!(
        rc_close_prov, 3,
        "close (provisional) to /dev/full falsely succeeded"
    );

    // Documented exit precedence MUST be retained even when stdout points to /dev/full:
    let (rc_usage, _) = run_to_dev_full(&["unknown-subcmd"], b"");
    assert_eq!(rc_usage, 2);

    let (rc_limit, _) = run_to_dev_full(&["stream", "--max-depth", "1"], b"[[]]");
    assert_eq!(rc_limit, 4);

    let prov_log = b"{\"seq\":0,\"phase\":\"provisional\",\"ops\":[{\"op\":\"add\",\"path\":\"\",\"value\":1}]}\n";
    let (rc_incomp, _) = run_to_dev_full(&["replay"], prov_log);
    assert_eq!(rc_incomp, 5);
}

#[test]
fn cli_bench_smoke_suite_and_preflight_analytical_budget_skip() {
    let (rc, out, err) = run_pjp(&["bench", "--suite", "smoke"], b"");
    assert_eq!(rc, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let txt = String::from_utf8(out).unwrap();
    assert!(txt.contains("\"language\": \"rust\""));
    assert!(txt.contains("\"status\":\"ok\""));
    assert!(txt.contains("\"status\":\"skipped_analytical_budget\""));
    assert!(txt.contains("\"process_vmhwm_bytes\":"));
}

#[test]
fn s12_s17_cli_max_array_shifts_flag_grammar_and_parity() {
    // S17 real 5-op stream: root [] + 4 front adds (demands 0+1+2+3 = 6 shifts).
    let front_stream = b"{\"seq\":0,\"phase\":\"complete\",\"ops\":[\
        {\"op\":\"add\",\"path\":\"\",\"value\":[]},\
        {\"op\":\"add\",\"path\":\"/0\",\"value\":\"d\"},\
        {\"op\":\"add\",\"path\":\"/0\",\"value\":\"c\"},\
        {\"op\":\"add\",\"path\":\"/0\",\"value\":\"b\"},\
        {\"op\":\"add\",\"path\":\"/0\",\"value\":\"a\"}\
    ]}\n";

    // Limit 5 -> exit 4, empty stdout, exact MaxArrayShiftsExceeded error_code, no input excerpt
    let (rc5, out5, err5) = run_pjp(&["replay", "--max-array-shifts", "5"], front_stream);
    assert_eq!(rc5, 4);
    assert!(out5.is_empty(), "stdout must be empty on exit 4");
    let err5_str = String::from_utf8(err5).unwrap();
    assert!(err5_str.contains("\"error_code\":\"MaxArrayShiftsExceeded\""));
    assert!(err5_str.contains("\"layer\":\"replay\""));
    assert!(!err5_str.contains("\"a\""));
    assert!(!err5_str.contains("/0"));

    // Limit 6 -> exit 0, expected output
    let (rc6, out6, err6) = run_pjp(&["replay", "--max-array-shifts", "6"], front_stream);
    assert_eq!(rc6, 0, "stderr: {}", String::from_utf8_lossy(&err6));
    assert_eq!(
        String::from_utf8(out6).unwrap(),
        "[\"a\",\"b\",\"c\",\"d\"]\n"
    );
    assert!(err6.is_empty());

    // Default (no flag) -> exit 0
    let (rc_def, out_def, err_def) = run_pjp(&["replay"], front_stream);
    assert_eq!(rc_def, 0, "stderr: {}", String::from_utf8_lossy(&err_def));
    assert_eq!(
        String::from_utf8(out_def).unwrap(),
        "[\"a\",\"b\",\"c\",\"d\"]\n"
    );

    // Accepted boundary values: 0, 1, 9007199254740991
    let append_stream = b"{\"seq\":0,\"phase\":\"complete\",\"ops\":[\
        {\"op\":\"add\",\"path\":\"\",\"value\":[]},\
        {\"op\":\"add\",\"path\":\"/-\",\"value\":\"a\"},\
        {\"op\":\"add\",\"path\":\"/1\",\"value\":\"b\"},\
        {\"op\":\"add\",\"path\":\"/-\",\"value\":\"c\"},\
        {\"op\":\"add\",\"path\":\"/3\",\"value\":\"d\"}\
    ]}\n";
    for valid_val in ["0", "1", "9007199254740991"] {
        let (rc, out, err) = run_pjp(&["replay", "--max-array-shifts", valid_val], append_stream);
        assert_eq!(
            rc,
            0,
            "valid --max-array-shifts {valid_val} failed: {}",
            String::from_utf8_lossy(&err)
        );
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "[\"a\",\"b\",\"c\",\"d\"]\n"
        );
    }

    // S07 multi-doc CLI stream: doc 0 spends 3, doc 1 spends 0 ([]), doc 2 spends 0 ({}), doc 3 spends 3.
    let multi_doc = b"{\"doc_index\":0,\"seq\":0,\"phase\":\"complete\",\"ops\":[{\"op\":\"add\",\"path\":\"\",\"value\":[\"a\",\"b\",\"c\"]},{\"op\":\"add\",\"path\":\"/0\",\"value\":\"x\"}]}\n\
                      {\"doc_index\":1,\"seq\":0,\"phase\":\"complete\",\"ops\":[{\"op\":\"add\",\"path\":\"\",\"value\":[]}]}\n\
                      {\"doc_index\":2,\"seq\":0,\"phase\":\"complete\",\"ops\":[{\"op\":\"add\",\"path\":\"\",\"value\":{}}]}\n\
                      {\"doc_index\":3,\"seq\":0,\"phase\":\"complete\",\"ops\":[{\"op\":\"add\",\"path\":\"\",\"value\":[\"a\",\"b\",\"c\"]},{\"op\":\"add\",\"path\":\"/0\",\"value\":\"y\"}]}\n";
    for extra in [&[][..], &["--allow-provisional"][..]] {
        let mut args = vec!["replay", "--max-array-shifts", "5"];
        args.extend_from_slice(extra);
        let (rc_m5, out_m5, err_m5) = run_pjp(&args, multi_doc);
        assert_eq!(rc_m5, 4);
        assert!(out_m5.is_empty(), "must not leak earlier docs on exit 4");
        assert!(String::from_utf8(err_m5)
            .unwrap()
            .contains("\"error_code\":\"MaxArrayShiftsExceeded\""));
    }
    let (rc_m6, out_m6, err_m6) = run_pjp(&["replay", "--max-array-shifts", "6"], multi_doc);
    assert_eq!(rc_m6, 0, "stderr: {}", String::from_utf8_lossy(&err_m6));
    assert_eq!(
        String::from_utf8(out_m6).unwrap(),
        "[\"x\",\"a\",\"b\",\"c\"]\n[]\n{}\n[\"y\",\"a\",\"b\",\"c\"]\n"
    );

    // S12 CLI rejection matrix: EVERY invalid invocation rejected with exit 2 BEFORE opening nonexistent file,
    // empty stdout, and constant bounded stderr WITHOUT echoing argv values or file path.
    let missing_file = "/nonexistent-s12-probe-file-never-opened";
    let expected_invalid_msg = "error: invalid value for --max-array-shifts (expected canonical integer in 0..=9007199254740991)\n";
    let bad_values = [
        "+1",
        "-1",
        "-0",
        "01",
        "00",
        "1e2",
        "1.0",
        " 5",
        "5 ",
        "",
        "\u{0665}",
        "\u{FF15}",
        "9007199254740992",
        "18446744073709551616",
        "SECRET_ARGV_PROBE",
    ];
    for bad in bad_values {
        let (rc, out, err) = run_pjp(&["replay", "--max-array-shifts", bad, missing_file], b"");
        assert_eq!(rc, 2, "expected exit 2 for bad value {bad:?}");
        assert!(
            out.is_empty(),
            "expected empty stdout for bad value {bad:?}"
        );
        let err_str = String::from_utf8(err).unwrap();
        assert_eq!(
            err_str, expected_invalid_msg,
            "expected exact constant diagnostic without argv echo or file open for {bad:?}"
        );
    }

    // Missing value, duplicate flag, --max-array-shifts=5, and unknown option:
    let bad_invocations: &[(&[&str], &str)] = &[
        (
            &["replay", "--max-array-shifts"],
            "error: missing value for --max-array-shifts\n",
        ),
        (
            &[
                "replay",
                "--max-array-shifts",
                "5",
                "--max-array-shifts",
                "6",
                missing_file,
            ],
            "error: duplicate --max-array-shifts flag\n",
        ),
        (
            &["replay", "--max-array-shifts=5", missing_file],
            "error: --max-array-shifts requires a separate value argument\n",
        ),
        (
            &["replay", "--unknown-secret-opt-xyz", missing_file],
            "error: unknown replay flag\n",
        ),
        (
            &["replay", missing_file, "--max-array-shifts=5"],
            "error: --max-array-shifts requires a separate value argument\n",
        ),
    ];
    for (argv, expected_err) in bad_invocations {
        let (rc, out, err) = run_pjp(argv, b"");
        assert_eq!(rc, 2, "expected exit 2 for {argv:?}");
        assert!(out.is_empty(), "expected empty stdout for {argv:?}");
        let err_str = String::from_utf8(err).unwrap();
        assert_eq!(
            err_str, *expected_err,
            "expected exact constant diagnostic without argv echo or file open for {argv:?}"
        );
    }

    // CLI help documents --max-array-shifts and replay cost wording ("replaced or overwritten subtrees")
    let (rc_h, out_h, err_h) = run_pjp(&["replay", "--help"], b"");
    assert_eq!(rc_h, 0);
    assert!(out_h.is_empty());
    let help = String::from_utf8(err_h).unwrap();
    assert!(help.contains("--max-array-shifts"));
    assert!(help.contains("replaced or overwritten subtrees"));
}
