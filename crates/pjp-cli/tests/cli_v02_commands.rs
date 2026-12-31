//! End-to-end subprocess CLI tests for `pjp diff`, `pjp apply`, `pjp validate`,
//! `pjp stream --schema`, `pjp close` bounded-input & bare-scalar handling,
//! `/dev/full` flush errors, and stdout/stderr `EPIPE` broken-pipe safety.

use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn pjp_bin() -> &'static str {
    env!("CARGO_BIN_EXE_pjp")
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("pjp-cli-test-{tag}-{}-{id}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self { path: dir }
    }

    fn write(&self, name: &str, contents: &[u8]) -> PathBuf {
        let p = self.path.join(name);
        fs::write(&p, contents).expect("write temp fixture");
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_pjp(args: &[&str], stdin_bytes: &[u8]) -> (i32, Vec<u8>, Vec<u8>) {
    let mut child = Command::new(pjp_bin())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn pjp");
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(stdin_bytes);
    }
    let out = child.wait_with_output().expect("wait pjp");
    (out.status.code().unwrap_or(-1), out.stdout, out.stderr)
}

#[test]
fn cli_diff_and_apply_rfc6902_inverse_merge_patch_and_atomic_rollback() {
    let tmp = TempDir::new("diff-apply");
    let from_p = tmp.write(
        "from.json",
        br#"{"a":1,"b":[10,20,30],"keep":"yes","nested":{"x":true}}"#,
    );
    let to_p = tmp.write(
        "to.json",
        br#"{"a":2,"b":[10,99,30,40],"extra":"hi","nested":{"x":true}}"#,
    );
    let from_s = from_p.to_str().unwrap();
    let to_s = to_p.to_str().unwrap();

    // 1. Two-file RFC 6902 diff -> apply round-trip.
    let (rc_d, patch_bytes, err_d) = run_pjp(&["diff", from_s, to_s], b"");
    assert_eq!(rc_d, 0, "stderr: {}", String::from_utf8_lossy(&err_d));
    let patch_file = tmp.write("patch.json", &patch_bytes);
    let patch_s = patch_file.to_str().unwrap();

    let (rc_a, applied, err_a) = run_pjp(&["apply", "--patch", patch_s, from_s], b"");
    assert_eq!(rc_a, 0, "stderr: {}", String::from_utf8_lossy(&err_a));
    assert_eq!(
        String::from_utf8(applied).unwrap(),
        "{\"a\":2,\"b\":[10,99,30,40],\"extra\":\"hi\",\"nested\":{\"x\":true}}\n"
    );

    // 2. Bidirectional `--inverse --emit-test-guards` round-trips forward AND inverse.
    let (rc_inv, bidir_bytes, err_inv) = run_pjp(
        &["diff", "--inverse", "--emit-test-guards", from_s, to_s],
        b"",
    );
    assert_eq!(rc_inv, 0, "stderr: {}", String::from_utf8_lossy(&err_inv));
    let bidir_str = String::from_utf8(bidir_bytes).unwrap();
    assert!(bidir_str.contains("\"forward\":[") && bidir_str.contains("\"inverse\":["));
    assert!(bidir_str.contains("\"op\":\"test\""));

    // 3. RFC 7396 `--merge-patch` diff + apply round-trip.
    let (rc_md, mp_bytes, err_md) = run_pjp(&["diff", "--merge-patch", from_s, to_s], b"");
    assert_eq!(rc_md, 0, "stderr: {}", String::from_utf8_lossy(&err_md));
    let mp_file = tmp.write("mp.json", &mp_bytes);
    let (rc_ma, mp_out, err_ma) = run_pjp(
        &[
            "apply",
            "--merge-patch",
            "--patch",
            mp_file.to_str().unwrap(),
            from_s,
        ],
        b"",
    );
    assert_eq!(rc_ma, 0, "stderr: {}", String::from_utf8_lossy(&err_ma));
    assert_eq!(
        String::from_utf8(mp_out).unwrap(),
        "{\"a\":2,\"b\":[10,99,30,40],\"extra\":\"hi\",\"nested\":{\"x\":true}}\n"
    );

    // 4. Atomic zero-stdout rollback on TestFailed (exit 3).
    let fail_patch = tmp.write(
        "fail_test.json",
        br#"[{"op":"replace","path":"/a","value":999},{"op":"test","path":"/keep","value":"wrong"}]"#,
    );
    let (rc_f, out_f, err_f) = run_pjp(
        &["apply", "--patch", fail_patch.to_str().unwrap(), from_s],
        b"",
    );
    assert_eq!(rc_f, 3);
    assert!(out_f.is_empty(), "failed apply must emit zero stdout bytes");
    let err_f_str = String::from_utf8(err_f).unwrap();
    assert!(err_f_str.contains("\"error_code\":\"TestFailed\""));
    assert!(err_f_str.contains("\"layer\":\"apply\""));

    // 5. Usage checks: both `-`, missing `--patch`, `--max-line-bytes 0`, strict `--max-array-shifts`.
    let (rc_u1, _, _) = run_pjp(&["diff", "-", "-"], b"");
    assert_eq!(rc_u1, 2);
    let (rc_u2, _, _) = run_pjp(&["diff", "--jsonl", "--max-line-bytes", "0"], b"");
    assert_eq!(rc_u2, 2);
    let (rc_u3, _, _) = run_pjp(&["diff", "--jsonl", from_s, to_s], b"");
    assert_eq!(rc_u3, 2);
    let (rc_u4, _, _) = run_pjp(&["apply", from_s], b"");
    assert_eq!(rc_u4, 2);
    let (rc_u5, _, _) = run_pjp(&["apply", "--patch", "-", "-"], b"");
    assert_eq!(rc_u5, 2);
    let (rc_u6, _, err_u6) = run_pjp(
        &[
            "apply",
            "--max-array-shifts=5",
            "--patch",
            patch_s,
            "does_not_exist.json",
        ],
        b"",
    );
    assert_eq!(rc_u6, 2);
    assert_eq!(
        String::from_utf8(err_u6).unwrap(),
        "error: --max-array-shifts requires a separate value argument\n"
    );

    // 6. Per-transaction clone and traversal limits exit 4 with zero stdout.
    let big_doc = tmp.write(
        "big.json",
        format!("{{\"a\":\"{}\",\"b\":0}}", "x".repeat(4096)).as_bytes(),
    );
    let churn_patch = tmp.write(
        "churn.json",
        br#"[{"op":"copy","from":"/a","path":"/b"},{"op":"copy","from":"/a","path":"/b"},{"op":"copy","from":"/a","path":"/b"}]"#,
    );
    let (rc_cb, out_cb, err_cb) = run_pjp(
        &[
            "apply",
            "--max-tx-cloned-bytes",
            "5000",
            "--patch",
            churn_patch.to_str().unwrap(),
            big_doc.to_str().unwrap(),
        ],
        b"",
    );
    assert_eq!(rc_cb, 4);
    assert!(out_cb.is_empty());
    assert!(String::from_utf8(err_cb)
        .unwrap()
        .contains("MaxTxClonedBytesExceeded"));

    let (rc_tn, out_tn, err_tn) = run_pjp(
        &[
            "apply",
            "--max-tx-traversal-nodes",
            "1",
            "--patch",
            churn_patch.to_str().unwrap(),
            big_doc.to_str().unwrap(),
        ],
        b"",
    );
    assert_eq!(rc_tn, 4);
    assert!(out_tn.is_empty());
    assert!(String::from_utf8(err_tn)
        .unwrap()
        .contains("MaxTxTraversalNodesExceeded"));
}

#[test]
fn cli_jsonl_streaming_diff_and_validate_with_bounded_lines() {
    let tmp = TempDir::new("jsonl");
    let schema = tmp.write(
        "schema.json",
        br#"{"type":"object","properties":{"n":{"type":"integer","minimum":1}},"required":["n"],"additionalProperties":false}"#,
    );
    let schema_s = schema.to_str().unwrap();

    // 1. Bounded `diff --jsonl` emits pairs incrementally.
    let jsonl_in = b"{\"n\":1}\n{\"n\":2}\n{\"n\":2,\"k\":\"v\"}\n";
    let (rc_dj, out_dj, err_dj) = run_pjp(&["diff", "--jsonl", "-"], jsonl_in);
    assert_eq!(rc_dj, 0, "stderr: {}", String::from_utf8_lossy(&err_dj));
    let lines: Vec<&str> = std::str::from_utf8(&out_dj).unwrap().lines().collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(
        lines[0],
        "{\"pair_index\":0,\"op_count\":1,\"ops\":[{\"op\":\"replace\",\"path\":\"/n\",\"value\":2}]}"
    );
    assert_eq!(
        lines[1],
        "{\"pair_index\":1,\"op_count\":1,\"ops\":[{\"op\":\"add\",\"path\":\"/k\",\"value\":\"v\"}]}"
    );

    // 2. Oversized line in `diff --jsonl` fails closed with exit 4.
    let (rc_dl, _, err_dl) = run_pjp(
        &["diff", "--jsonl", "--max-line-bytes", "10", "-"],
        b"{\"n\":1234567890}\n",
    );
    assert_eq!(rc_dl, 4);
    assert!(String::from_utf8(err_dl)
        .unwrap()
        .contains("MaxLineBytesExceeded"));

    // 3. `validate --schema --jsonl` emits per-line diagnostics and exits 3 when any line fails.
    let val_in = b"{\"n\":5}\n{\"n\":0}\n{\"n\":9}\n";
    let (rc_vj, out_vj, _) = run_pjp(&["validate", "--schema", schema_s, "--jsonl", "-"], val_in);
    assert_eq!(rc_vj, 3);
    let vlines: Vec<&str> = std::str::from_utf8(&out_vj).unwrap().lines().collect();
    assert_eq!(vlines.len(), 3);
    assert!(vlines[0].contains("\"line_index\":0") && vlines[0].contains("\"status\":\"ok\""));
    assert!(
        vlines[1].contains("\"line_index\":1")
            && vlines[1].contains("\"error_code\":\"NumberBelowMinimum\"")
    );
    assert!(vlines[2].contains("\"line_index\":2") && vlines[2].contains("\"status\":\"ok\""));

    // 4. Invalid schema exits 2 before reading data.
    let bad_schema = tmp.write("bad_schema.json", br##"{"$ref":"#/defs/x"}"##);
    let (rc_bs, _, _) = run_pjp(
        &["validate", "--schema", bad_schema.to_str().unwrap(), "-"],
        b"{}",
    );
    assert_eq!(rc_bs, 2);
}

#[test]
fn cli_stream_schema_defaults_rejection_oversized_event_and_sse_mode_b() {
    let tmp = TempDir::new("stream-schema");
    let schema = tmp.write(
        "tool.json",
        br#"{"type":"object","properties":{"q":{"type":"string","maxLength":64},"n":{"type":"integer"}},"required":["q"],"additionalProperties":false}"#,
    );
    let schema_s = schema.to_str().unwrap();

    // 1. Default duplicate_keys with `--schema` is RejectDuplicate (rejects duplicate keys).
    let (rc_dup, _, err_dup) = run_pjp(
        &["stream", "--schema", schema_s, "-"],
        br#"{"q":"a","q":"b"}"#,
    );
    assert_eq!(rc_dup, 3);
    assert!(String::from_utf8(err_dup)
        .unwrap()
        .contains("DuplicateObjectKey"));

    // 2. Explicit `--duplicate-keys last-wins` with `--schema` exits 2 even on an existing valid input file.
    let valid_doc = tmp.write("valid_doc.json", br#"{"q":"ok"}"#);
    let (rc_lw, out_lw, err_lw) = run_pjp(
        &[
            "stream",
            "--schema",
            schema_s,
            "--duplicate-keys",
            "last-wins",
            valid_doc.to_str().unwrap(),
        ],
        b"",
    );
    assert_eq!(rc_lw, 2);
    assert!(out_lw.is_empty());
    assert!(String::from_utf8(err_lw)
        .unwrap()
        .contains("--duplicate-keys last-wins"));

    // 3. Oversized SchemaEvent flushes prior complete lines, writes ZERO bytes of the oversized
    //    line, emits MaxLineBytesExceeded to stderr, and exits 4.
    let payload = format!("{{\"q\":\"{}\"}}", "a".repeat(50));
    let (rc_ov, out_ov, err_ov) = run_pjp(
        &[
            "stream",
            "--schema",
            schema_s,
            "--string-mode",
            "atomic",
            "--max-line-bytes",
            "80",
            "-",
        ],
        payload.as_bytes(),
    );
    assert_eq!(rc_ov, 4);
    let out_str = String::from_utf8(out_ov).unwrap();
    // Every written line before the failure must be a complete newline-terminated JSON line <= 80 B.
    assert!(out_str.ends_with('\n') || out_str.is_empty());
    for line in out_str.lines() {
        assert!(line.len() < 80);
        assert!(line.starts_with('{') && line.ends_with('}'));
    }
    assert!(String::from_utf8(err_ov)
        .unwrap()
        .contains("MaxLineBytesExceeded"));

    // 4. SSE Mode B (`openai_single_tool.sse`) with `--schema`.
    let openai_schema = tmp.write(
        "openai_schema.json",
        br#"{"type":"object","properties":{"q":{"type":"string","minLength":1}},"required":["q"],"additionalProperties":false}"#,
    );
    let sse_bytes =
        fs::read(workspace_root().join("fixtures/sse_envelopes/openai_single_tool.sse")).unwrap();
    let (rc_sse, out_sse, err_sse) = run_pjp(
        &[
            "stream",
            "--input-format",
            "sse-envelope",
            "--sse-preset",
            "openai",
            "--schema",
            openai_schema.to_str().unwrap(),
            "--chunk-size",
            "7",
            "-",
        ],
        &sse_bytes,
    );
    assert_eq!(rc_sse, 0, "stderr: {}", String::from_utf8_lossy(&err_sse));
    let sse_out = String::from_utf8(out_sse).unwrap();
    assert!(sse_out.contains("\"kind\":\"required_fields_ready\""));
    assert!(sse_out.contains("\"kind\":\"field_completed\""));
}

#[test]
fn cli_close_bare_scalar_bounded_spaces_nul_and_dev_full() {
    // 1. Bare scalar `42` with no trailing newline prints complete value `42`.
    let (rc_42, out_42, err_42) = run_pjp(&["close"], b"42");
    assert_eq!(rc_42, 0, "stderr: {}", String::from_utf8_lossy(&err_42));
    assert_eq!(
        String::from_utf8(out_42).unwrap(),
        "{\"complete\":true,\"state\":\"complete\",\"value\":42}\n"
    );

    // 2. Bounded-input exit 4: 100 spaces with `--max-input-bytes 16`.
    let spaces = [b' '; 100];
    let (rc_sp, out_sp, err_sp) = run_pjp(&["close", "--max-input-bytes", "16"], &spaces);
    assert_eq!(rc_sp, 4);
    assert!(out_sp.is_empty());
    let err_sp_str = String::from_utf8(err_sp).unwrap();
    assert!(err_sp_str.contains("\"error_code\":\"MaxInputBytesExceeded\""));
    assert!(err_sp_str.contains("\"byte_offset\":16"));

    // 3. `/dev/zero` (or NUL prefix) with `--max-input-bytes 16` fails at byte 0 with exit 3.
    let zeros = [0u8; 100];
    let (rc_z, out_z, err_z) = run_pjp(&["close", "--max-input-bytes", "16"], &zeros);
    assert_eq!(rc_z, 3);
    assert!(out_z.is_empty());
    assert!(String::from_utf8(err_z)
        .unwrap()
        .contains("\"error_code\":\"UnexpectedByte\""));

    // 4. `/dev/full` stdout flush failure on Linux never returns 0 or 101.
    if let Ok(dev_full) = File::create("/dev/full") {
        let mut child = Command::new(pjp_bin())
            .args(["validate", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::from(dev_full))
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn pjp -> /dev/full");
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(b"{\"ok\":true}");
        }
        let out = child.wait_with_output().unwrap();
        let code = out.status.code().unwrap_or(-1);
        assert_eq!(code, 3);
        assert!(!String::from_utf8_lossy(&out.stderr).contains("panicked at"));
    }
}

#[test]
fn cli_epipe_broken_stdout_and_stderr_pipes_never_panic_across_all_subcommands() {
    let tmp = TempDir::new("epipe");
    let doc_a = tmp.write("a.json", br#"{"x":1,"pad":"0123456789"}"#);
    let doc_b = tmp.write("b.json", br#"{"x":2,"pad":"0123456789"}"#);
    let ok_patch = tmp.write("ok.json", br#"[{"op":"replace","path":"/x","value":2}]"#);
    let bad_patch = tmp.write("bad.json", br#"[{"op":"test","path":"/x","value":999}]"#);

    let a_s = doc_a.to_str().unwrap();
    let b_s = doc_b.to_str().unwrap();
    let ok_p = ok_patch.to_str().unwrap();
    let bad_p = bad_patch.to_str().unwrap();

    // 1. Broken STDERR pipe: every subcommand triggered to write diagnostics to stderr
    //    must exit cleanly (code != 101) and NEVER panic!
    let stderr_cases: Vec<(&str, Vec<&str>, &[u8])> = vec![
        ("stream", vec!["stream", "-"], b"[1,]"),
        ("replay", vec!["replay", "-"], b"not json\n"),
        ("diff", vec!["diff", "--jsonl", "-"], b"[1,]\n"),
        ("apply", vec!["apply", "--patch", bad_p, a_s], b""),
        ("validate", vec!["validate", "-"], b"[1,]"),
        ("close", vec!["close", "-"], b"[1,]"),
    ];

    for (label, args, stdin_bytes) in stderr_cases {
        let mut child = Command::new(pjp_bin())
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn pjp for stderr EPIPE");
        // Immediately close the read end of stderr to force EPIPE on every stderr write.
        drop(child.stderr.take());
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(stdin_bytes);
        }
        let status = child.wait().expect("wait pjp stderr EPIPE");
        let code = status.code().unwrap_or(-1);
        assert_ne!(
            code, 101,
            "{label}: panicked with exit 101 on broken stderr pipe"
        );
        assert_ne!(code, 0, "{label}: invalid input must not exit 0");
    }

    // 2. Broken STDOUT pipe: every subcommand writing normal output to stdout must handle
    //    stdout EPIPE cleanly (exit != 101 and zero "panicked at" text on stderr).
    let stdout_cases: Vec<(&str, Vec<&str>, &[u8])> = vec![
        ("stream", vec!["stream", "-"], br#"{"a":"hello world"}"#),
        (
            "replay",
            vec!["replay", "-"],
            b"{\"seq\":0,\"phase\":\"complete\",\"ops\":[{\"op\":\"add\",\"path\":\"\",\"value\":{\"a\":1}}]}\n",
        ),
        ("diff", vec!["diff", a_s, b_s], b""),
        ("apply", vec!["apply", "--patch", ok_p, a_s], b""),
        ("validate", vec!["validate", "-"], br#"{"a":1}"#),
        ("close", vec!["close", "-"], b"42"),
    ];

    for (label, args, stdin_bytes) in stdout_cases {
        let mut child = Command::new(pjp_bin())
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn pjp for stdout EPIPE");
        // Immediately close the read end of stdout to force EPIPE on stdout write.
        drop(child.stdout.take());
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(stdin_bytes);
        }
        let out = child.wait_with_output().expect("wait pjp stdout EPIPE");
        let code = out.status.code().unwrap_or(-1);
        let stderr_text = String::from_utf8_lossy(&out.stderr);
        assert_ne!(
            code, 101,
            "{label}: panicked with exit 101 on broken stdout pipe: {stderr_text}"
        );
        assert!(
            !stderr_text.contains("panicked at"),
            "{label}: panic output on broken stdout pipe: {stderr_text}"
        );
    }
}

#[test]
fn cli_long_key_amplification_enum_oversized_and_non_utf8_argv() {
    let tmp = TempDir::new("amplification");

    // 1. Long-key (60,000-char key, 10,000 elements) against diff, diff --inverse --emit-test-guards,
    //    diff --jsonl, stream --schema, validate --schema, and validate --schema --jsonl.
    let long_key = "k".repeat(60_000);
    let n = 10_000usize;
    let mut from_s = String::with_capacity(60_000 + n * 6 + 16);
    let mut to_s = String::with_capacity(60_000 + n * 6 + 16);
    from_s.push_str("{\"");
    from_s.push_str(&long_key);
    from_s.push_str("\":[");
    to_s.push_str("{\"");
    to_s.push_str(&long_key);
    to_s.push_str("\":[");
    for i in 0..n {
        if i > 0 {
            from_s.push(',');
            to_s.push(',');
        }
        from_s.push_str(&i.to_string());
        to_s.push_str(&(i + 1).to_string());
    }
    from_s.push_str("]}");
    to_s.push_str("]}");

    let from_file = tmp.write("from_amp.json", from_s.as_bytes());
    let to_file = tmp.write("to_amp.json", to_s.as_bytes());
    let jsonl_diff_file = tmp.write("diff_amp.jsonl", format!("{from_s}\n{to_s}\n").as_bytes());
    let any_schema = tmp.write("any_schema.json", b"{}");

    let f_str = from_file.to_str().unwrap();
    let t_str = to_file.to_str().unwrap();
    let jd_str = jsonl_diff_file.to_str().unwrap();
    let sc_str = any_schema.to_str().unwrap();

    // (a) `pjp diff` (default 256 MiB cap) -> exit 4, zero stdout
    let (rc_d, out_d, err_d) = run_pjp(&["diff", f_str, t_str], b"");
    assert_eq!(rc_d, 4, "stderr: {}", String::from_utf8_lossy(&err_d));
    assert!(out_d.is_empty());
    assert!(String::from_utf8(err_d)
        .unwrap()
        .contains("MaxOutputBytesExceeded"));

    // (b) `pjp diff --inverse --emit-test-guards` -> exit 4, zero stdout
    let (rc_di, out_di, err_di) = run_pjp(
        &["diff", "--inverse", "--emit-test-guards", f_str, t_str],
        b"",
    );
    assert_eq!(rc_di, 4, "stderr: {}", String::from_utf8_lossy(&err_di));
    assert!(out_di.is_empty());
    assert!(String::from_utf8(err_di)
        .unwrap()
        .contains("MaxOutputBytesExceeded"));

    // (c) `pjp diff --jsonl` -> exit 4, MaxOutputBytesExceeded
    let (rc_dj, out_dj, err_dj) = run_pjp(&["diff", "--jsonl", jd_str], b"");
    assert_eq!(rc_dj, 4, "stderr: {}", String::from_utf8_lossy(&err_dj));
    assert!(out_dj.is_empty());
    assert!(String::from_utf8(err_dj)
        .unwrap()
        .contains("MaxOutputBytesExceeded"));

    // (d) `pjp stream --schema` (tight --max-emitted-bytes AND default 256 MiB cap) -> exit 4
    let (rc_ss, _out_ss, err_ss) = run_pjp(
        &[
            "stream",
            "--schema",
            sc_str,
            "--max-emitted-bytes",
            "1048576",
            f_str,
        ],
        b"",
    );
    assert_eq!(rc_ss, 4, "stderr: {}", String::from_utf8_lossy(&err_ss));
    assert!(String::from_utf8(err_ss)
        .unwrap()
        .contains("MaxEmittedEventBytesExceeded"));

    let def_stream_out = Command::new(pjp_bin())
        .args(["stream", "--schema", sc_str, f_str])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn pjp stream --schema default cap");
    assert_eq!(def_stream_out.status.code(), Some(4));
    assert!(String::from_utf8(def_stream_out.stderr)
        .unwrap()
        .contains("MaxEmittedEventBytesExceeded"));

    // (e) `pjp validate --schema` uses verdict-only tracking: valid long-key doc passes cleanly
    //     with bounded completed_pointers sample (exit 0, < 70 KiB stdout).
    let (rc_vs, out_vs, err_vs) = run_pjp(&["validate", "--schema", sc_str, f_str], b"");
    assert_eq!(rc_vs, 0, "stderr: {}", String::from_utf8_lossy(&err_vs));
    assert!(
        out_vs.len() < 70_000,
        "validate output must stay strictly bounded, got {} bytes",
        out_vs.len()
    );
    let out_vs_str = String::from_utf8(out_vs).unwrap();
    assert!(out_vs_str.contains("\"status\":\"ok\""));
    assert!(out_vs_str.contains("\"completed_pointers_truncated\":true"));
    assert!(out_vs_str.contains("\"completed_count\":10002"));

    // (e1b) `pjp validate --schema --diagnostic-only` on 10,000 long-key violations still fails
    //       closed on cumulative emitted Violation wire bytes (exit 4).
    let bad_items_schema = tmp.write(
        "bad_items_schema.json",
        format!(
            "{{\"type\":\"object\",\"properties\":{{\"{long_key}\":{{\"type\":\"array\",\"items\":{{\"type\":\"string\"}}}}}},\"additionalProperties\":false}}"
        )
        .as_bytes(),
    );
    let (rc_vd, out_vd, err_vd) = run_pjp(
        &[
            "validate",
            "--schema",
            bad_items_schema.to_str().unwrap(),
            "--diagnostic-only",
            f_str,
        ],
        b"",
    );
    assert_eq!(rc_vd, 4, "stderr: {}", String::from_utf8_lossy(&err_vd));
    assert!(out_vd.is_empty());
    assert!(String::from_utf8(err_vd)
        .unwrap()
        .contains("MaxEmittedEventBytesExceeded"));

    // (e2) Valid medium long-key document bounds `validate` completed_pointers output (<= 64 KiB sample).
    let med_key = "m".repeat(20_000);
    let mut med_s = format!("{{\"{med_key}\":[");
    for i in 0..200 {
        if i > 0 {
            med_s.push(',');
        }
        med_s.push_str(&i.to_string());
    }
    med_s.push_str("]}");
    let med_file = tmp.write("med_amp.json", med_s.as_bytes());
    let (rc_vm, out_vm, err_vm) = run_pjp(
        &["validate", "--schema", sc_str, med_file.to_str().unwrap()],
        b"",
    );
    assert_eq!(rc_vm, 0, "stderr: {}", String::from_utf8_lossy(&err_vm));
    assert!(
        out_vm.len() < 70_000,
        "validate output must stay strictly bounded, got {} bytes",
        out_vm.len()
    );
    let out_vm_str = String::from_utf8(out_vm).unwrap();
    assert!(out_vm_str.contains("\"completed_pointers_truncated\":true"));
    assert!(out_vm_str.contains("\"completed_count\":202"));

    // (f) `pjp validate --schema --jsonl` passes valid long-key line with bounded output (exit 0),
    //     while `--max-output-bytes` strictly bounds emitted verdict bytes (exit 4).
    let val_jsonl_file = tmp.write("val_amp.jsonl", format!("{from_s}\n").as_bytes());
    let (rc_vj, out_vj, err_vj) = run_pjp(
        &[
            "validate",
            "--schema",
            sc_str,
            "--jsonl",
            val_jsonl_file.to_str().unwrap(),
        ],
        b"",
    );
    assert_eq!(rc_vj, 0, "stderr: {}", String::from_utf8_lossy(&err_vj));
    assert!(
        out_vj.len() < 70_000,
        "validate --jsonl output must stay strictly bounded, got {} bytes",
        out_vj.len()
    );
    let out_vj_str = String::from_utf8(out_vj).unwrap();
    assert!(out_vj_str.contains("\"status\":\"ok\""));
    assert!(out_vj_str.contains("\"completed_pointers_truncated\":true"));
    assert!(out_vj_str.contains("\"completed_count\":10002"));

    let (rc_vjo, out_vjo, err_vjo) = run_pjp(
        &[
            "validate",
            "--schema",
            sc_str,
            "--jsonl",
            "--max-output-bytes",
            "100",
            val_jsonl_file.to_str().unwrap(),
        ],
        b"",
    );
    assert_eq!(rc_vjo, 4, "stderr: {}", String::from_utf8_lossy(&err_vjo));
    assert!(out_vjo.is_empty());
    assert!(String::from_utf8(err_vjo)
        .unwrap()
        .contains("MaxOutputBytesExceeded"));

    // 2. Oversized 1.1 MiB enum string on `pjp stream --schema` fails closed with EnumMismatch (exit 3).
    let enum_schema = tmp.write(
        "enum_schema.json",
        br#"{"type":"object","properties":{"op":{"type":"string","enum":["read","list"]}},"required":["op"],"additionalProperties":false}"#,
    );
    let mut big_enum_payload = String::with_capacity(1_100_032);
    big_enum_payload.push_str("{\"op\":\"");
    for _ in 0..1_100_000 {
        big_enum_payload.push('x');
    }
    big_enum_payload.push_str("\"}");
    let big_enum_file = tmp.write("big_enum.json", big_enum_payload.as_bytes());
    let (rc_em, _out_em, err_em) = run_pjp(
        &[
            "stream",
            "--schema",
            enum_schema.to_str().unwrap(),
            big_enum_file.to_str().unwrap(),
        ],
        b"",
    );
    assert_eq!(rc_em, 3, "stderr: {}", String::from_utf8_lossy(&err_em));
    assert!(String::from_utf8(err_em)
        .unwrap()
        .contains("\"error_code\":\"EnumMismatch\""));

    // 3. Non-UTF-8 command-line argument exits 2 cleanly without panicking (never exit 101).
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let bad_arg = OsStr::from_bytes(b"\xff\xfe");
        let out = Command::new(pjp_bin())
            .arg(bad_arg)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("spawn pjp with non-utf8 arg");
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("panicked at"));
    }
}

#[test]
fn cli_validate_dense_7mb_array_passes_with_default_flags_and_enforces_limits() {
    let tmp = TempDir::new("dense-7mb");
    // 3,500,000 items of `0` -> `[0,0,...,0]` = 7,000,001 bytes (>= 7 MB).
    let item_count: usize = 3_500_000;
    let mut dense = Vec::with_capacity(item_count * 2 + 1);
    dense.push(b'[');
    for i in 0..item_count {
        if i > 0 {
            dense.push(b',');
        }
        dense.push(b'0');
    }
    dense.push(b']');
    assert_eq!(dense.len(), 7_000_001);

    let dense_file = tmp.write("dense_7mb.json", &dense);
    let dense_path = dense_file.to_str().unwrap();
    let int_arr_schema = tmp.write(
        "int_arr_schema.json",
        br#"{"type":"array","items":{"type":"integer","minimum":0,"maximum":10}}"#,
    );
    let schema_path = int_arr_schema.to_str().unwrap();

    // 1. Default `pjp validate` (no schema) passes with exit 0 and bounded pointer sample.
    let (rc_raw, out_raw, err_raw) = run_pjp(&["validate", dense_path], b"");
    assert_eq!(rc_raw, 0, "stderr: {}", String::from_utf8_lossy(&err_raw));
    assert!(
        out_raw.len() < 16_384,
        "validate output should be compact, got {} bytes",
        out_raw.len()
    );
    let raw_s = String::from_utf8(out_raw).unwrap();
    assert!(raw_s.contains("\"status\":\"ok\""));
    assert!(raw_s.contains("\"bytes\":7000001"));
    assert!(raw_s.contains("\"completed_count\":3500001"));
    assert!(raw_s.contains("\"completed_pointers_truncated\":true"));

    // 2. Default `pjp validate --schema` passes with exit 0 and bounded pointer sample.
    let (rc_sch, out_sch, err_sch) =
        run_pjp(&["validate", "--schema", schema_path, dense_path], b"");
    assert_eq!(rc_sch, 0, "stderr: {}", String::from_utf8_lossy(&err_sch));
    assert!(out_sch.len() < 16_384);
    let sch_s = String::from_utf8(out_sch).unwrap();
    assert!(sch_s.contains("\"status\":\"ok\""));
    assert!(sch_s.contains("\"completed_count\":3500001"));
    assert!(sch_s.contains("\"completed_pointers_truncated\":true"));

    // 3. Default `pjp validate --jsonl` passes with exit 0.
    let (rc_jl, out_jl, err_jl) = run_pjp(&["validate", "--jsonl", dense_path], b"");
    assert_eq!(rc_jl, 0, "stderr: {}", String::from_utf8_lossy(&err_jl));
    assert!(out_jl.len() < 16_384);
    let jl_s = String::from_utf8(out_jl).unwrap();
    assert!(jl_s.contains("\"line_index\":0"));
    assert!(jl_s.contains("\"status\":\"ok\""));
    assert!(jl_s.contains("\"completed_count\":3500001"));
    assert!(jl_s.contains("\"completed_pointers_truncated\":true"));

    // 4. `--max-input-bytes` remains strictly enforced (exit 4, zero stdout).
    let (rc_in, out_in, err_in) = run_pjp(
        &["validate", "--max-input-bytes", "1000000", dense_path],
        b"",
    );
    assert_eq!(rc_in, 4, "stderr: {}", String::from_utf8_lossy(&err_in));
    assert!(out_in.is_empty());
    assert!(String::from_utf8(err_in)
        .unwrap()
        .contains("MaxInputBytesExceeded"));

    // 5. `--max-output-bytes` remains strictly enforced (exit 4, zero stdout).
    let (rc_out, out_out, err_out) =
        run_pjp(&["validate", "--max-output-bytes", "100", dense_path], b"");
    assert_eq!(rc_out, 4, "stderr: {}", String::from_utf8_lossy(&err_out));
    assert!(out_out.is_empty());
    assert!(String::from_utf8(err_out)
        .unwrap()
        .contains("MaxOutputBytesExceeded"));
}
