//! Subcommands `diff`, `apply`, and `validate`, schema loader, and fallible
//! broken-pipe-safe stderr/NDJSON output helpers for `pjp`.

use std::fs::File;
use std::io::{self, BufWriter, Read, Write};

use partial_json_patch::value::{write_json_escaped_str, write_u64_ascii};
use partial_json_patch::{
    apply_merge_patch, diff_rfc6902, diff_rfc6902_with_inverse, for_each_bounded_line,
    generate_merge_patch, parse_full_patch_json, ArrayShiftLimit, DiffOptions, DuplicateKeyPolicy,
    FullPatchEngine, FullPatchError, FullPatchLimits, FullPatchOp, InFlightState, JsonValue,
    MergePatchLimits, MergePatchNullPolicy, NumberMode, OutputMode, ParseError, ParserConfig,
    ParserLimits, PartialJsonPatcher, ReplayError, ReplayLimits, SchemaError, SchemaEvent,
    SchemaEventMode, SchemaLimits, SchemaSpec, SchemaStreamTracker, SchemaToolCallError,
    SchemaToolCallPatcher, SchemaTrackerConfig, SchemaValidationMode, SplitBatchError,
    StringEmitMode, DEFAULT_DIFF_MAX_OUTPUT_BYTES, DEFAULT_MAX_EMITTED_SCHEMA_EVENT_BYTES,
};

use crate::{
    emit_parse_error_and_code, emit_split_error_and_code, flush_output, open_input,
    parse_canonical_array_shift_limit, parse_u64_flag, parse_usize_flag, print_usage,
    write_and_flush_bytes, EXIT_LIMIT, EXIT_OK, EXIT_SYNTAX_OR_PROTOCOL, EXIT_USAGE,
};

/// Writes raw bytes to stderr, ignoring `BrokenPipe` or any I/O error so the CLI
/// never panics (exit 101) when stderr is closed in a Unix pipeline.
pub(crate) fn write_stderr_bytes(bytes: &[u8]) {
    let stderr = io::stderr();
    let mut lock = stderr.lock();
    let _ = lock.write_all(bytes);
    let _ = lock.flush();
}

/// Writes a line to stderr (appending `\n`), ignoring `BrokenPipe` or any write error.
pub(crate) fn write_stderr_line(line: &str) {
    let stderr = io::stderr();
    let mut lock = stderr.lock();
    let _ = lock.write_all(line.as_bytes());
    let _ = lock.write_all(b"\n");
    let _ = lock.flush();
}

/// Loads and compiles a JSON Schema file up to 16 MiB before opening data inputs.
pub(crate) fn load_schema_file(path: &str) -> Result<SchemaSpec, u8> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| {
        write_stderr_line(&format!("error: cannot stat schema {path:?}: {e}"));
        EXIT_USAGE
    })?;
    if meta.is_dir() {
        write_stderr_line(&format!("error: schema path {path:?} is a directory"));
        return Err(EXIT_USAGE);
    }
    let max_schema_bytes: u64 = 16 * 1024 * 1024;
    let file = File::open(path).map_err(|e| {
        write_stderr_line(&format!("error: cannot open schema {path:?}: {e}"));
        EXIT_USAGE
    })?;
    let mut bytes = Vec::new();
    let mut limited = file.take(max_schema_bytes + 1);
    if let Err(e) = limited.read_to_end(&mut bytes) {
        write_stderr_line(&format!("error: cannot read schema {path:?}: {e}"));
        return Err(EXIT_USAGE);
    }
    if bytes.len() as u64 > max_schema_bytes {
        write_stderr_line("error: schema file exceeds 16 MiB cap");
        return Err(EXIT_USAGE);
    }
    SchemaSpec::from_json_bytes(&bytes, SchemaLimits::default()).map_err(|err| {
        write_stderr_line(&format!("error: invalid schema: {err}"));
        EXIT_USAGE
    })
}

pub(crate) fn emit_schema_error_and_code(err: &SchemaError) -> u8 {
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(b"{\"error_code\":");
    write_json_escaped_str(err.code(), &mut buf);
    buf.extend_from_slice(b",\"layer\":\"schema\"");
    if let SchemaError::StrictViolation { violation, .. } = err {
        buf.extend_from_slice(b",\"pointer\":");
        write_json_escaped_str(&violation.pointer, &mut buf);
        buf.extend_from_slice(b",\"detail\":");
        write_json_escaped_str(&violation.detail, &mut buf);
    } else {
        buf.extend_from_slice(b",\"detail\":");
        write_json_escaped_str(&err.to_string(), &mut buf);
    }
    buf.extend_from_slice(b"}\n");
    write_stderr_bytes(&buf);
    if err.is_limit_error() {
        EXIT_LIMIT
    } else {
        EXIT_SYNTAX_OR_PROTOCOL
    }
}

pub(crate) fn emit_full_patch_error_and_code(err: &FullPatchError, layer: &str) -> u8 {
    let mut diag = err.to_diagnostic_json(layer, None, None).into_bytes();
    diag.push(b'\n');
    write_stderr_bytes(&diag);
    if err.is_limit_error() {
        EXIT_LIMIT
    } else {
        EXIT_SYNTAX_OR_PROTOCOL
    }
}

/// Writes canonical `SchemaEvent` NDJSON lines, enforcing `max_line_bytes` BEFORE
/// writing any bytes of a line (flushing prior complete lines and exiting 4 on overflow).
pub(crate) fn write_schema_events_ndjson<W: Write>(
    writer: &mut W,
    events: &[SchemaEvent],
    max_line_bytes: usize,
) -> Result<(), u8> {
    let mut buf = Vec::new();
    for ev in events {
        buf.clear();
        ev.write_canonical_json(&mut buf);
        buf.push(b'\n');
        if buf.len() > max_line_bytes {
            let _ = writer.flush();
            return Err(emit_split_error_and_code(
                &SplitBatchError::SingleItemExceedsLineCap {
                    item_and_frame_bytes: buf.len(),
                    max_line_bytes,
                },
            ));
        }
        if let Err(e) = writer.write_all(&buf) {
            write_stderr_line(&format!("error: output write failed: {e}"));
            return Err(EXIT_SYNTAX_OR_PROTOCOL);
        }
    }
    Ok(())
}

fn parse_doc_from_reader<R: Read>(
    mut reader: R,
    max_depth: usize,
    max_input_bytes: u64,
) -> Result<JsonValue, u8> {
    let cfg = ParserConfig {
        output_mode: OutputMode::EventsOnly,
        string_emit_mode: StringEmitMode::Atomic,
        duplicate_keys: DuplicateKeyPolicy::RejectDuplicate,
        number_mode: NumberMode::RawLexeme,
        retain_document_tree: true,
        allow_utf8_bom: false,
        limits: ParserLimits {
            max_depth,
            max_total_input_bytes: max_input_bytes,
            max_emitted_bytes: u64::MAX,
            ..ParserLimits::default()
        },
        ..ParserConfig::default()
    };
    let mut patcher = PartialJsonPatcher::new(cfg);
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if let Err(err) = patcher.push(&buf[..n]) {
                    return Err(emit_parse_error_and_code(&err));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                write_stderr_line(&format!("error: read failed: {e}"));
                return Err(EXIT_SYNTAX_OR_PROTOCOL);
            }
        }
    }
    match patcher.finish() {
        Ok((_, Some(verified))) => Ok(verified.into_value()),
        Ok((_, None)) => unreachable!("retain_document_tree is true"),
        Err(err) => Err(emit_parse_error_and_code(&err)),
    }
}

fn parse_doc_from_slice(
    bytes: &[u8],
    max_depth: usize,
    max_input_bytes: u64,
) -> Result<JsonValue, ParseError> {
    let cfg = ParserConfig {
        output_mode: OutputMode::EventsOnly,
        string_emit_mode: StringEmitMode::Atomic,
        duplicate_keys: DuplicateKeyPolicy::RejectDuplicate,
        number_mode: NumberMode::RawLexeme,
        retain_document_tree: true,
        allow_utf8_bom: false,
        limits: ParserLimits {
            max_depth,
            max_total_input_bytes: max_input_bytes,
            max_emitted_bytes: u64::MAX,
            ..ParserLimits::default()
        },
        ..ParserConfig::default()
    };
    let mut patcher = PartialJsonPatcher::new(cfg);
    patcher.push(bytes)?;
    let (_, doc) = patcher.finish()?;
    Ok(doc.expect("retain_document_tree is true").into_value())
}

fn read_bounded_bytes<R: Read>(mut reader: R, max_bytes: usize) -> Result<Vec<u8>, u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len().saturating_add(n) > max_bytes {
                    let diag =
                        FullPatchError::MaxDocBytesExceeded.to_diagnostic_json("apply", None, None);
                    write_stderr_line(&diag);
                    return Err(EXIT_LIMIT);
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                write_stderr_line(&format!("error: read failed: {e}"));
                return Err(EXIT_SYNTAX_OR_PROTOCOL);
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// `pjp diff`
// ---------------------------------------------------------------------------

fn stream_full_patch_ops_json<W: Write>(
    ops: &[FullPatchOp],
    out: &mut W,
    scratch: &mut Vec<u8>,
) -> io::Result<usize> {
    let mut written = 0usize;
    out.write_all(b"[")?;
    written = written.saturating_add(1);
    for (idx, op) in ops.iter().enumerate() {
        if idx > 0 {
            out.write_all(b",")?;
            written = written.saturating_add(1);
        }
        scratch.clear();
        op.write_canonical_json(scratch);
        out.write_all(scratch)?;
        written = written.saturating_add(scratch.len());
    }
    out.write_all(b"]")?;
    written = written.saturating_add(1);
    Ok(written)
}

pub(crate) fn cmd_diff(args: &[String]) -> u8 {
    let mut inverse = false;
    let mut emit_test_guards = false;
    let mut merge_patch = false;
    let mut jsonl = false;
    let mut max_depth: usize = 256;
    let mut max_ops: usize = 1_000_000;
    let mut max_output_bytes: usize = DEFAULT_DIFF_MAX_OUTPUT_BYTES;
    let mut max_input_bytes: u64 = ParserLimits::default().max_total_input_bytes;
    let mut max_line_bytes: usize = ReplayLimits::default().max_replay_line_bytes;
    let mut positionals: Vec<String> = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" => {
                print_usage();
                return EXIT_OK;
            }
            "--inverse" => {
                inverse = true;
            }
            "--emit-test-guards" => {
                emit_test_guards = true;
            }
            "--merge-patch" => {
                merge_patch = true;
            }
            "--jsonl" => {
                jsonl = true;
            }
            "--max-depth" => {
                max_depth = match parse_usize_flag(args, &mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
            }
            "--max-ops" => {
                max_ops = match parse_usize_flag(args, &mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
            }
            "--max-output-bytes" => {
                max_output_bytes = match parse_usize_flag(args, &mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
            }
            "--max-input-bytes" => {
                max_input_bytes = match parse_u64_flag(args, &mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
            }
            "--max-line-bytes" => {
                max_line_bytes = match parse_usize_flag(args, &mut i, arg) {
                    Ok(0) => {
                        write_stderr_line("error: --max-line-bytes must be >= 1");
                        return EXIT_USAGE;
                    }
                    Ok(v) => v,
                    Err(c) => return c,
                };
            }
            _ if arg.starts_with("--") || (arg.starts_with('-') && arg != "-") => {
                write_stderr_line("error: unknown diff flag");
                return EXIT_USAGE;
            }
            _ => {
                positionals.push(arg.to_owned());
            }
        }
        i += 1;
    }

    if merge_patch && (inverse || emit_test_guards) {
        write_stderr_line(
            "error: --merge-patch cannot be combined with --inverse or --emit-test-guards",
        );
        return EXIT_USAGE;
    }

    if jsonl {
        if positionals.len() > 1 {
            write_stderr_line("error: diff --jsonl accepts at most one input file");
            return EXIT_USAGE;
        }
        let reader = match open_input(positionals.first().map(String::as_str)) {
            Ok(r) => r,
            Err(msg) => {
                write_stderr_line(&format!("error: {msg}"));
                return EXIT_USAGE;
            }
        };

        let stdout = io::stdout();
        let mut out = BufWriter::new(stdout.lock());
        let mut prev_doc: Option<JsonValue> = None;
        let mut pair_index: u64 = 0;
        let mut scratch: Vec<u8> = Vec::new();
        let mut header_buf: Vec<u8> = Vec::with_capacity(64);
        let mut remaining_output_bytes: usize = max_output_bytes;
        let mut fatal_code: Option<u8> = None;

        let res = for_each_bounded_line(reader, max_line_bytes, |raw_line| {
            let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
            if line.iter().all(|b| matches!(b, b' ' | b'\t')) {
                return Ok(());
            }
            let curr_doc = match parse_doc_from_slice(line, max_depth, max_input_bytes) {
                Ok(v) => v,
                Err(err) => {
                    fatal_code = Some(emit_parse_error_and_code(&err));
                    return Err(ReplayError::InvalidBatchJson(err.to_string()));
                }
            };
            if let Some(prev) = prev_doc.replace(curr_doc) {
                let curr_ref = prev_doc.as_ref().expect("just inserted");
                header_buf.clear();
                let write_res: io::Result<usize> = if merge_patch {
                    let merge_limits = MergePatchLimits {
                        max_depth,
                        max_doc_bytes: remaining_output_bytes.min(max_line_bytes.max(134_217_728)),
                    };
                    match generate_merge_patch(
                        &prev,
                        curr_ref,
                        merge_limits,
                        MergePatchNullPolicy::RejectExplicitNull,
                    ) {
                        Ok(mp) => {
                            header_buf.extend_from_slice(b"{\"pair_index\":");
                            write_u64_ascii(pair_index, &mut header_buf);
                            header_buf.extend_from_slice(b",\"merge_patch\":");
                            let total = header_buf
                                .len()
                                .saturating_add(mp.canonical_utf8_len())
                                .saturating_add(2);
                            if total > remaining_output_bytes {
                                fatal_code = Some(emit_full_patch_error_and_code(
                                    &FullPatchError::MaxOutputBytesExceeded,
                                    "diff",
                                ));
                                return Err(ReplayError::InvalidBatchJson(
                                    "max_output_bytes exceeded".to_owned(),
                                ));
                            }
                            scratch.clear();
                            mp.write_canonical_json(&mut scratch);
                            out.write_all(&header_buf)
                                .and_then(|()| out.write_all(&scratch))
                                .and_then(|()| out.write_all(b"}\n"))
                                .and_then(|()| out.flush())
                                .map(|()| total)
                        }
                        Err(err) => {
                            fatal_code = Some(emit_full_patch_error_and_code(&err, "diff"));
                            return Err(ReplayError::InvalidBatchJson(err.to_string()));
                        }
                    }
                } else if inverse {
                    let diff_opts = DiffOptions {
                        max_depth,
                        max_ops,
                        emit_test_guards,
                        max_output_bytes: remaining_output_bytes,
                    };
                    match diff_rfc6902_with_inverse(&prev, curr_ref, diff_opts) {
                        Ok(bidir) => {
                            header_buf.extend_from_slice(b"{\"pair_index\":");
                            write_u64_ascii(pair_index, &mut header_buf);
                            header_buf.extend_from_slice(b",\"op_count\":");
                            write_u64_ascii(bidir.forward.len() as u64, &mut header_buf);
                            header_buf.extend_from_slice(b",\"forward\":");
                            out.write_all(&header_buf).and_then(|()| {
                                let w1 = stream_full_patch_ops_json(
                                    &bidir.forward,
                                    &mut out,
                                    &mut scratch,
                                )?;
                                out.write_all(b",\"inverse\":")?;
                                let w2 = stream_full_patch_ops_json(
                                    &bidir.inverse,
                                    &mut out,
                                    &mut scratch,
                                )?;
                                out.write_all(b"}\n")?;
                                out.flush()?;
                                Ok(header_buf
                                    .len()
                                    .saturating_add(w1)
                                    .saturating_add(11)
                                    .saturating_add(w2)
                                    .saturating_add(2))
                            })
                        }
                        Err(err) => {
                            fatal_code = Some(emit_full_patch_error_and_code(&err, "diff"));
                            return Err(ReplayError::InvalidBatchJson(err.to_string()));
                        }
                    }
                } else {
                    let diff_opts = DiffOptions {
                        max_depth,
                        max_ops,
                        emit_test_guards,
                        max_output_bytes: remaining_output_bytes,
                    };
                    match diff_rfc6902(&prev, curr_ref, diff_opts) {
                        Ok(ops) => {
                            header_buf.extend_from_slice(b"{\"pair_index\":");
                            write_u64_ascii(pair_index, &mut header_buf);
                            header_buf.extend_from_slice(b",\"op_count\":");
                            write_u64_ascii(ops.len() as u64, &mut header_buf);
                            header_buf.extend_from_slice(b",\"ops\":");
                            out.write_all(&header_buf).and_then(|()| {
                                let w = stream_full_patch_ops_json(&ops, &mut out, &mut scratch)?;
                                out.write_all(b"}\n")?;
                                out.flush()?;
                                Ok(header_buf.len().saturating_add(w).saturating_add(2))
                            })
                        }
                        Err(err) => {
                            fatal_code = Some(emit_full_patch_error_and_code(&err, "diff"));
                            return Err(ReplayError::InvalidBatchJson(err.to_string()));
                        }
                    }
                };
                match write_res {
                    Ok(written) => {
                        remaining_output_bytes = remaining_output_bytes.saturating_sub(written);
                    }
                    Err(e) => {
                        write_stderr_line(&format!("error: output write failed: {e}"));
                        fatal_code = Some(EXIT_SYNTAX_OR_PROTOCOL);
                        return Err(ReplayError::InvalidBatchJson(
                            "output write failed".to_owned(),
                        ));
                    }
                }
                pair_index += 1;
            }
            Ok(())
        });

        if let Some(code) = fatal_code {
            let _ = out.flush();
            return code;
        }
        if let Err(err) = res {
            let _ = out.flush();
            if err == ReplayError::MaxLineBytesExceeded {
                write_stderr_line(
                    "{\"error_code\":\"MaxLineBytesExceeded\",\"layer\":\"diff\",\"detail\":\"max_line_bytes exceeded\"}",
                );
                return EXIT_LIMIT;
            }
            write_stderr_line(&format!(
                "{{\"error_code\":\"InvalidInput\",\"layer\":\"diff\",\"detail\":{:?}}}",
                err.to_string()
            ));
            return EXIT_SYNTAX_OR_PROTOCOL;
        }
        return flush_output(&mut out);
    }

    // Two-file mode: FROM_FILE TO_FILE
    if positionals.len() != 2 {
        write_stderr_line("error: diff requires FROM_FILE and TO_FILE (or --jsonl [FILE|-])");
        return EXIT_USAGE;
    }
    if positionals[0] == "-" && positionals[1] == "-" {
        write_stderr_line("error: FROM_FILE and TO_FILE cannot both be '-'");
        return EXIT_USAGE;
    }

    let from_reader = match open_input(Some(positionals[0].as_str())) {
        Ok(r) => r,
        Err(msg) => {
            write_stderr_line(&format!("error: {msg}"));
            return EXIT_USAGE;
        }
    };
    let to_reader = match open_input(Some(positionals[1].as_str())) {
        Ok(r) => r,
        Err(msg) => {
            write_stderr_line(&format!("error: {msg}"));
            return EXIT_USAGE;
        }
    };

    let from_doc = match parse_doc_from_reader(from_reader, max_depth, max_input_bytes) {
        Ok(v) => v,
        Err(c) => return c,
    };
    let to_doc = match parse_doc_from_reader(to_reader, max_depth, max_input_bytes) {
        Ok(v) => v,
        Err(c) => return c,
    };

    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    let mut scratch = Vec::new();

    if merge_patch {
        let merge_limits = MergePatchLimits {
            max_depth,
            max_doc_bytes: max_output_bytes.min(134_217_728),
        };
        let mp = match generate_merge_patch(
            &from_doc,
            &to_doc,
            merge_limits,
            MergePatchNullPolicy::RejectExplicitNull,
        ) {
            Ok(v) => v,
            Err(err) => return emit_full_patch_error_and_code(&err, "diff"),
        };
        mp.write_canonical_json(&mut scratch);
        scratch.push(b'\n');
        return write_and_flush_bytes(&mut out, &scratch);
    }

    let opts = DiffOptions {
        max_depth,
        max_ops,
        emit_test_guards,
        max_output_bytes,
    };

    let stream_res: io::Result<()> = if inverse {
        let bidir = match diff_rfc6902_with_inverse(&from_doc, &to_doc, opts) {
            Ok(b) => b,
            Err(err) => return emit_full_patch_error_and_code(&err, "diff"),
        };
        out.write_all(b"{\"forward\":")
            .and_then(|()| stream_full_patch_ops_json(&bidir.forward, &mut out, &mut scratch))
            .and_then(|_| out.write_all(b",\"inverse\":"))
            .and_then(|()| stream_full_patch_ops_json(&bidir.inverse, &mut out, &mut scratch))
            .and_then(|_| out.write_all(b"}\n"))
    } else {
        let ops = match diff_rfc6902(&from_doc, &to_doc, opts) {
            Ok(o) => o,
            Err(err) => return emit_full_patch_error_and_code(&err, "diff"),
        };
        stream_full_patch_ops_json(&ops, &mut out, &mut scratch).and_then(|_| out.write_all(b"\n"))
    };

    if let Err(e) = stream_res {
        write_stderr_line(&format!("error: output write failed: {e}"));
        return EXIT_SYNTAX_OR_PROTOCOL;
    }
    flush_output(&mut out)
}

// ---------------------------------------------------------------------------
// `pjp apply`
// ---------------------------------------------------------------------------

pub(crate) fn cmd_apply(args: &[String]) -> u8 {
    let mut merge_patch = false;
    let mut limits = FullPatchLimits::default();
    let mut max_array_shifts: Option<ArrayShiftLimit> = None;
    let mut patch_path: Option<String> = None;
    let mut doc_path: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" => {
                print_usage();
                return EXIT_OK;
            }
            "--merge-patch" => {
                merge_patch = true;
            }
            "--patch" => {
                if patch_path.is_some() {
                    write_stderr_line("error: duplicate --patch flag");
                    return EXIT_USAGE;
                }
                if i + 1 >= args.len() {
                    write_stderr_line("error: missing value for --patch");
                    return EXIT_USAGE;
                }
                i += 1;
                patch_path = Some(args[i].clone());
            }
            "--max-ops" => {
                limits.replay.max_replay_ops = match parse_usize_flag(args, &mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
            }
            "--max-depth" => {
                limits.replay.max_depth = match parse_usize_flag(args, &mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
            }
            "--max-doc-bytes" => {
                limits.replay.max_replay_doc_bytes = match parse_usize_flag(args, &mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
            }
            "--max-tx-cloned-bytes" => {
                limits.max_tx_cloned_bytes = match parse_usize_flag(args, &mut i, arg) {
                    Ok(v) => Some(v),
                    Err(c) => return c,
                };
            }
            "--max-tx-cloned-nodes" => {
                limits.max_tx_cloned_nodes = match parse_usize_flag(args, &mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
            }
            "--max-tx-traversal-nodes" => {
                limits.max_tx_traversal_nodes = match parse_usize_flag(args, &mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
            }
            "--max-array-shifts" => {
                if max_array_shifts.is_some() {
                    write_stderr_line("error: duplicate --max-array-shifts flag");
                    return EXIT_USAGE;
                }
                if i + 1 >= args.len() {
                    write_stderr_line("error: missing value for --max-array-shifts");
                    return EXIT_USAGE;
                }
                i += 1;
                match parse_canonical_array_shift_limit(args[i].as_str()) {
                    Ok(limit) => {
                        max_array_shifts = Some(limit);
                    }
                    Err(()) => {
                        write_stderr_line(
                            "error: invalid value for --max-array-shifts (expected canonical integer in 0..=9007199254740991)",
                        );
                        return EXIT_USAGE;
                    }
                }
            }
            _ if arg.starts_with("--max-array-shifts=") => {
                write_stderr_line("error: --max-array-shifts requires a separate value argument");
                return EXIT_USAGE;
            }
            _ if arg.starts_with("--") || (arg.starts_with('-') && arg != "-") => {
                write_stderr_line("error: unknown apply flag");
                return EXIT_USAGE;
            }
            _ => {
                if doc_path.is_some() {
                    write_stderr_line("error: multiple document input files specified");
                    return EXIT_USAGE;
                }
                doc_path = Some(arg.to_owned());
            }
        }
        i += 1;
    }

    let Some(patch_file) = patch_path else {
        write_stderr_line("error: apply requires --patch <PATCH_FILE|->");
        return EXIT_USAGE;
    };

    let doc_is_stdin = matches!(doc_path.as_deref(), None | Some("-"));
    if patch_file == "-" && doc_is_stdin {
        write_stderr_line("error: --patch and document input cannot both be '-'");
        return EXIT_USAGE;
    }

    let doc_reader = match open_input(doc_path.as_deref()) {
        Ok(r) => r,
        Err(msg) => {
            write_stderr_line(&format!("error: {msg}"));
            return EXIT_USAGE;
        }
    };
    let patch_reader = match open_input(Some(patch_file.as_str())) {
        Ok(r) => r,
        Err(msg) => {
            write_stderr_line(&format!("error: {msg}"));
            return EXIT_USAGE;
        }
    };

    let max_input = ParserLimits::default().max_total_input_bytes;
    let doc = match parse_doc_from_reader(doc_reader, limits.replay.max_depth, max_input) {
        Ok(v) => v,
        Err(c) => return c,
    };

    let result_doc = if merge_patch {
        let patch_val =
            match parse_doc_from_reader(patch_reader, limits.replay.max_depth, max_input) {
                Ok(v) => v,
                Err(c) => return c,
            };
        let merge_limits = MergePatchLimits {
            max_depth: limits.replay.max_depth,
            max_doc_bytes: limits.replay.max_replay_doc_bytes,
        };
        match apply_merge_patch(&doc, &patch_val, merge_limits) {
            Ok(v) => v,
            Err(err) => return emit_full_patch_error_and_code(&err, "apply"),
        }
    } else {
        let patch_bytes =
            match read_bounded_bytes(patch_reader, limits.replay.max_replay_line_bytes) {
                Ok(b) => b,
                Err(c) => return c,
            };
        let ops = match parse_full_patch_json(&patch_bytes, &limits) {
            Ok(o) => o,
            Err(err) => return emit_full_patch_error_and_code(&err, "apply"),
        };
        let mut engine = match FullPatchEngine::with_shift_limit(
            doc,
            limits,
            max_array_shifts.unwrap_or_default(),
        ) {
            Ok(e) => e,
            Err(err) => return emit_full_patch_error_and_code(&err, "apply"),
        };
        if let Err(err) = engine.apply_ops(&ops) {
            return emit_full_patch_error_and_code(&err, "apply");
        }
        engine.into_document()
    };

    let mut out_bytes = Vec::with_capacity(result_doc.canonical_utf8_len() + 1);
    result_doc.write_canonical_json(&mut out_bytes);
    out_bytes.push(b'\n');

    let stdout = io::stdout();
    let mut lock = stdout.lock();
    write_and_flush_bytes(&mut lock, &out_bytes)
}

// ---------------------------------------------------------------------------
// `pjp validate`
// ---------------------------------------------------------------------------

fn write_completed_pointers_field(state: &InFlightState, out: &mut Vec<u8>) {
    out.extend_from_slice(b",\"completed_pointers\":[");
    for (idx, p) in state.completed_pointers.iter().enumerate() {
        if idx > 0 {
            out.push(b',');
        }
        write_json_escaped_str(p, out);
    }
    out.push(b']');
    if state.completed_pointers_truncated {
        out.extend_from_slice(b",\"completed_count\":");
        write_u64_ascii(state.completed_count as u64, out);
        out.extend_from_slice(b",\"completed_pointers_truncated\":true");
    }
}

struct ValidateSliceOpts<'a> {
    schema_opt: Option<&'a SchemaSpec>,
    any_schema: &'a SchemaSpec,
    diagnostic_only: bool,
    max_depth: usize,
    max_input_bytes: u64,
    max_emitted_bytes: u64,
    chunk_size: usize,
}

fn validate_single_slice_jsonl(
    line_index: u64,
    line: &[u8],
    opts: &ValidateSliceOpts<'_>,
    out_buf: &mut Vec<u8>,
) -> u8 {
    let parser_cfg = ParserConfig {
        output_mode: OutputMode::EventsOnly,
        string_emit_mode: StringEmitMode::EveryChunk,
        duplicate_keys: DuplicateKeyPolicy::RejectDuplicate,
        number_mode: NumberMode::RawLexeme,
        retain_document_tree: false,
        allow_utf8_bom: false,
        limits: ParserLimits {
            max_depth: opts.max_depth,
            max_total_input_bytes: opts.max_input_bytes,
            max_emitted_bytes: u64::MAX,
            ..ParserLimits::default()
        },
        ..ParserConfig::default()
    };

    if let Some(schema) = opts.schema_opt {
        let tracker_cfg = SchemaTrackerConfig {
            validation_mode: if opts.diagnostic_only {
                SchemaValidationMode::DiagnosticCollect
            } else {
                SchemaValidationMode::StrictFailClosed
            },
            event_mode: SchemaEventMode::ViolationsOnly,
            retain_completed_values: false,
            max_emitted_event_bytes: opts.max_emitted_bytes,
            ..SchemaTrackerConfig::default()
        };
        let mut patcher = SchemaToolCallPatcher::new(schema.clone(), parser_cfg, tracker_cfg)
            .expect("validate enforces RejectDuplicate");
        let mut first_violation: Option<(String, &'static str, String)> = None;

        for chunk in line.chunks(opts.chunk_size.max(1)) {
            match patcher.push(chunk) {
                Ok(out) => {
                    if first_violation.is_none() {
                        for ev in out.schema_events {
                            if let SchemaEvent::Violation {
                                pointer,
                                code,
                                detail,
                            } = ev
                            {
                                first_violation = Some((pointer, code.as_str(), detail));
                                break;
                            }
                        }
                    }
                }
                Err(err) => {
                    return write_jsonl_tool_call_error(line_index, &err, out_buf);
                }
            }
        }
        match patcher.finish() {
            Ok(done) => {
                if first_violation.is_none() {
                    for ev in done.schema_events {
                        if let SchemaEvent::Violation {
                            pointer,
                            code,
                            detail,
                        } = ev
                        {
                            first_violation = Some((pointer, code.as_str(), detail));
                            break;
                        }
                    }
                }
                if let Some((ptr, code, detail)) = first_violation {
                    out_buf.extend_from_slice(b"{\"line_index\":");
                    write_u64_ascii(line_index, out_buf);
                    out_buf.extend_from_slice(b",\"status\":\"error\",\"error_code\":");
                    write_json_escaped_str(code, out_buf);
                    out_buf.extend_from_slice(b",\"layer\":\"schema\",\"pointer\":");
                    write_json_escaped_str(&ptr, out_buf);
                    out_buf.extend_from_slice(b",\"detail\":");
                    write_json_escaped_str(&detail, out_buf);
                    out_buf.extend_from_slice(b"}\n");
                    return EXIT_SYNTAX_OR_PROTOCOL;
                }
                let state = patcher.in_flight_state();
                out_buf.extend_from_slice(b"{\"line_index\":");
                write_u64_ascii(line_index, out_buf);
                out_buf.extend_from_slice(b",\"status\":\"ok\",\"bytes\":");
                write_u64_ascii(line.len() as u64, out_buf);
                write_completed_pointers_field(&state, out_buf);
                out_buf.extend_from_slice(b"}\n");
                EXIT_OK
            }
            Err(err) => write_jsonl_tool_call_error(line_index, &err, out_buf),
        }
    } else {
        // Pure syntax validation + bounded completed pointers via root Any schema tracker.
        let mut patcher = PartialJsonPatcher::new(parser_cfg);
        let mut tracker = SchemaStreamTracker::new(
            opts.any_schema.clone(),
            SchemaTrackerConfig {
                event_mode: SchemaEventMode::ViolationsOnly,
                retain_completed_values: false,
                max_emitted_event_bytes: opts.max_emitted_bytes,
                ..SchemaTrackerConfig::default()
            },
        );
        for chunk in line.chunks(opts.chunk_size.max(1)) {
            match patcher.push(chunk) {
                Ok(out) => {
                    if let Err(se) = tracker.ingest_events(&out.events) {
                        return write_jsonl_tool_call_error(
                            line_index,
                            &SchemaToolCallError::Schema(se),
                            out_buf,
                        );
                    }
                }
                Err(err) => return write_jsonl_parse_error(line_index, &err, out_buf),
            }
        }
        match patcher.finish_with_events() {
            Ok((_, events, _)) => {
                if let Err(se) = tracker.ingest_events(&events) {
                    return write_jsonl_tool_call_error(
                        line_index,
                        &SchemaToolCallError::Schema(se),
                        out_buf,
                    );
                }
                let state = tracker.in_flight_state(None);
                out_buf.extend_from_slice(b"{\"line_index\":");
                write_u64_ascii(line_index, out_buf);
                out_buf.extend_from_slice(b",\"status\":\"ok\",\"bytes\":");
                write_u64_ascii(patcher.bytes_consumed(), out_buf);
                write_completed_pointers_field(&state, out_buf);
                out_buf.extend_from_slice(b"}\n");
                EXIT_OK
            }
            Err(err) => write_jsonl_parse_error(line_index, &err, out_buf),
        }
    }
}

fn write_jsonl_parse_error(line_index: u64, err: &ParseError, out_buf: &mut Vec<u8>) -> u8 {
    out_buf.extend_from_slice(b"{\"line_index\":");
    write_u64_ascii(line_index, out_buf);
    out_buf.extend_from_slice(b",\"status\":\"error\",\"error_code\":");
    write_json_escaped_str(err.code.as_str(), out_buf);
    out_buf.extend_from_slice(b",\"layer\":");
    write_json_escaped_str(err.layer.as_str(), out_buf);
    out_buf.extend_from_slice(b",\"byte_offset\":");
    write_u64_ascii(err.byte_offset, out_buf);
    out_buf.extend_from_slice(b",\"line\":");
    write_u64_ascii(err.line, out_buf);
    out_buf.extend_from_slice(b",\"column\":");
    write_u64_ascii(err.column, out_buf);
    out_buf.extend_from_slice(b"}\n");
    if err.code.is_limit_error() {
        EXIT_LIMIT
    } else {
        EXIT_SYNTAX_OR_PROTOCOL
    }
}

fn write_jsonl_tool_call_error(
    line_index: u64,
    err: &SchemaToolCallError,
    out_buf: &mut Vec<u8>,
) -> u8 {
    match err {
        SchemaToolCallError::Parse(pe) => write_jsonl_parse_error(line_index, pe, out_buf),
        SchemaToolCallError::Schema(se) => {
            out_buf.extend_from_slice(b"{\"line_index\":");
            write_u64_ascii(line_index, out_buf);
            out_buf.extend_from_slice(b",\"status\":\"error\",\"error_code\":");
            write_json_escaped_str(se.code(), out_buf);
            out_buf.extend_from_slice(b",\"layer\":\"schema\"");
            if let SchemaError::StrictViolation { violation, .. } = se {
                out_buf.extend_from_slice(b",\"pointer\":");
                write_json_escaped_str(&violation.pointer, out_buf);
                out_buf.extend_from_slice(b",\"detail\":");
                write_json_escaped_str(&violation.detail, out_buf);
            } else {
                out_buf.extend_from_slice(b",\"detail\":");
                write_json_escaped_str(&se.to_string(), out_buf);
            }
            out_buf.extend_from_slice(b"}\n");
            if se.is_limit_error() {
                EXIT_LIMIT
            } else {
                EXIT_SYNTAX_OR_PROTOCOL
            }
        }
    }
}

pub(crate) fn cmd_validate(args: &[String]) -> u8 {
    let mut schema_path: Option<String> = None;
    let mut jsonl = false;
    let mut diagnostic_only = false;
    let mut chunk_size: usize = 4096;
    let mut max_depth: usize = 256;
    let mut max_input_bytes: u64 = ParserLimits::default().max_total_input_bytes;
    let mut max_output_bytes: usize = DEFAULT_DIFF_MAX_OUTPUT_BYTES;
    let mut max_emitted_bytes: u64 = DEFAULT_MAX_EMITTED_SCHEMA_EVENT_BYTES;
    let mut max_line_bytes: usize = ReplayLimits::default().max_replay_line_bytes;
    let mut input_path: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" => {
                print_usage();
                return EXIT_OK;
            }
            "--schema" => {
                if schema_path.is_some() {
                    write_stderr_line("error: duplicate --schema flag");
                    return EXIT_USAGE;
                }
                if i + 1 >= args.len() {
                    write_stderr_line("error: missing value for --schema");
                    return EXIT_USAGE;
                }
                i += 1;
                schema_path = Some(args[i].clone());
            }
            "--jsonl" => {
                jsonl = true;
            }
            "--diagnostic-only" => {
                diagnostic_only = true;
            }
            "--chunk-size" => {
                chunk_size = match parse_usize_flag(args, &mut i, arg) {
                    Ok(0) => {
                        write_stderr_line("error: --chunk-size must be >= 1");
                        return EXIT_USAGE;
                    }
                    Ok(v) => v,
                    Err(c) => return c,
                };
            }
            "--max-depth" => {
                max_depth = match parse_usize_flag(args, &mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
            }
            "--max-input-bytes" => {
                max_input_bytes = match parse_u64_flag(args, &mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
            }
            "--max-output-bytes" => {
                max_output_bytes = match parse_usize_flag(args, &mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
            }
            "--max-emitted-bytes" => {
                max_emitted_bytes = match parse_u64_flag(args, &mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
            }
            "--max-line-bytes" => {
                max_line_bytes = match parse_usize_flag(args, &mut i, arg) {
                    Ok(0) => {
                        write_stderr_line("error: --max-line-bytes must be >= 1");
                        return EXIT_USAGE;
                    }
                    Ok(v) => v,
                    Err(c) => return c,
                };
            }
            _ if arg.starts_with("--") || (arg.starts_with('-') && arg != "-") => {
                write_stderr_line("error: unknown validate flag");
                return EXIT_USAGE;
            }
            _ => {
                if input_path.is_some() {
                    write_stderr_line("error: multiple input files specified");
                    return EXIT_USAGE;
                }
                input_path = Some(arg.to_owned());
            }
        }
        i += 1;
    }

    let schema_opt = match schema_path.as_deref() {
        Some(path) => match load_schema_file(path) {
            Ok(s) => Some(s),
            Err(c) => return c,
        },
        None => None,
    };

    let mut reader = match open_input(input_path.as_deref()) {
        Ok(r) => r,
        Err(msg) => {
            write_stderr_line(&format!("error: {msg}"));
            return EXIT_USAGE;
        }
    };

    if jsonl {
        let any_schema = SchemaSpec::from_json_bytes(b"{}", SchemaLimits::default())
            .expect("empty object schema is valid");
        let stdout = io::stdout();
        let mut out = BufWriter::new(stdout.lock());
        let mut line_index: u64 = 0;
        let mut worst_code: u8 = EXIT_OK;
        let mut line_out = Vec::new();
        let mut emitted_output_bytes: usize = 0;
        let mut output_limit_exceeded = false;
        let mut write_failed = false;

        let slice_opts = ValidateSliceOpts {
            schema_opt: schema_opt.as_ref(),
            any_schema: &any_schema,
            diagnostic_only,
            max_depth,
            max_input_bytes,
            max_emitted_bytes,
            chunk_size,
        };
        let res = for_each_bounded_line(reader, max_line_bytes, |raw_line| {
            let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
            if line.iter().all(|b| matches!(b, b' ' | b'\t')) {
                return Ok(());
            }
            line_out.clear();
            let code = validate_single_slice_jsonl(line_index, line, &slice_opts, &mut line_out);
            let next_output_bytes = emitted_output_bytes.saturating_add(line_out.len());
            if next_output_bytes > max_output_bytes {
                let _ = out.flush();
                let _ = emit_full_patch_error_and_code(
                    &FullPatchError::MaxOutputBytesExceeded,
                    "validate",
                );
                output_limit_exceeded = true;
                return Err(ReplayError::InvalidBatchJson(
                    "max_output_bytes exceeded".to_owned(),
                ));
            }
            emitted_output_bytes = next_output_bytes;
            if code == EXIT_LIMIT || (code == EXIT_SYNTAX_OR_PROTOCOL && worst_code == EXIT_OK) {
                worst_code = code;
            }
            if let Err(e) = out.write_all(&line_out).and_then(|()| out.flush()) {
                write_stderr_line(&format!("error: output write failed: {e}"));
                write_failed = true;
                return Err(ReplayError::InvalidBatchJson(
                    "output write failed".to_owned(),
                ));
            }
            line_index += 1;
            Ok(())
        });

        if output_limit_exceeded {
            return EXIT_LIMIT;
        }
        if write_failed {
            return EXIT_SYNTAX_OR_PROTOCOL;
        }
        if let Err(err) = res {
            let _ = out.flush();
            if err == ReplayError::MaxLineBytesExceeded {
                write_stderr_line(
                    "{\"error_code\":\"MaxLineBytesExceeded\",\"layer\":\"validate\",\"detail\":\"max_line_bytes exceeded\"}",
                );
                return EXIT_LIMIT;
            }
            write_stderr_line(&format!(
                "{{\"error_code\":\"InvalidInput\",\"layer\":\"validate\",\"detail\":{:?}}}",
                err.to_string()
            ));
            return EXIT_SYNTAX_OR_PROTOCOL;
        }
        let flush_rc = flush_output(&mut out);
        if flush_rc != EXIT_OK {
            return flush_rc;
        }
        return worst_code;
    }

    // Raw single-document streaming validation mode.
    let parser_cfg = ParserConfig {
        output_mode: OutputMode::EventsOnly,
        string_emit_mode: StringEmitMode::EveryChunk,
        duplicate_keys: DuplicateKeyPolicy::RejectDuplicate,
        number_mode: NumberMode::RawLexeme,
        retain_document_tree: false,
        allow_utf8_bom: false,
        limits: ParserLimits {
            max_depth,
            max_total_input_bytes: max_input_bytes,
            max_emitted_bytes: u64::MAX,
            ..ParserLimits::default()
        },
        ..ParserConfig::default()
    };

    let mut buf = vec![0u8; chunk_size.min(1_048_576)];
    let mut total_bytes: u64 = 0;

    if let Some(schema) = schema_opt {
        let tracker_cfg = SchemaTrackerConfig {
            validation_mode: if diagnostic_only {
                SchemaValidationMode::DiagnosticCollect
            } else {
                SchemaValidationMode::StrictFailClosed
            },
            event_mode: SchemaEventMode::ViolationsOnly,
            retain_completed_values: false,
            max_emitted_event_bytes: max_emitted_bytes,
            ..SchemaTrackerConfig::default()
        };
        let mut patcher = SchemaToolCallPatcher::new(schema, parser_cfg, tracker_cfg)
            .expect("validate enforces RejectDuplicate");
        let mut violations: Vec<SchemaEvent> = Vec::new();

        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    total_bytes += n as u64;
                    match patcher.push(&buf[..n]) {
                        Ok(out) => {
                            for ev in out.schema_events {
                                if matches!(ev, SchemaEvent::Violation { .. }) {
                                    violations.push(ev);
                                }
                            }
                        }
                        Err(SchemaToolCallError::Parse(pe)) => {
                            return emit_parse_error_and_code(&pe);
                        }
                        Err(SchemaToolCallError::Schema(se)) => {
                            return emit_schema_error_and_code(&se);
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    write_stderr_line(&format!("error: read failed: {e}"));
                    return EXIT_SYNTAX_OR_PROTOCOL;
                }
            }
        }
        match patcher.finish() {
            Ok(done) => {
                for ev in done.schema_events {
                    if matches!(ev, SchemaEvent::Violation { .. }) {
                        violations.push(ev);
                    }
                }
                if !violations.is_empty() {
                    let mut diag_bytes: usize = 0;
                    for v in &violations {
                        let line = v.to_canonical_json();
                        diag_bytes = diag_bytes.saturating_add(line.len().saturating_add(1));
                        if diag_bytes > max_output_bytes {
                            return emit_full_patch_error_and_code(
                                &FullPatchError::MaxOutputBytesExceeded,
                                "validate",
                            );
                        }
                        write_stderr_line(&line);
                    }
                    return EXIT_SYNTAX_OR_PROTOCOL;
                }
                let state = patcher.in_flight_state();
                let mut out_bytes = Vec::new();
                out_bytes.extend_from_slice(b"{\"status\":\"ok\",\"bytes\":");
                write_u64_ascii(total_bytes, &mut out_bytes);
                write_completed_pointers_field(&state, &mut out_bytes);
                out_bytes.extend_from_slice(b"}\n");
                if out_bytes.len() > max_output_bytes {
                    return emit_full_patch_error_and_code(
                        &FullPatchError::MaxOutputBytesExceeded,
                        "validate",
                    );
                }
                let stdout = io::stdout();
                let mut lock = stdout.lock();
                write_and_flush_bytes(&mut lock, &out_bytes)
            }
            Err(SchemaToolCallError::Parse(pe)) => emit_parse_error_and_code(&pe),
            Err(SchemaToolCallError::Schema(se)) => emit_schema_error_and_code(&se),
        }
    } else {
        let any_schema = SchemaSpec::from_json_bytes(b"{}", SchemaLimits::default())
            .expect("empty object schema is valid");
        let mut patcher = PartialJsonPatcher::new(parser_cfg);
        let mut tracker = SchemaStreamTracker::new(
            any_schema,
            SchemaTrackerConfig {
                event_mode: SchemaEventMode::ViolationsOnly,
                retain_completed_values: false,
                max_emitted_event_bytes: max_emitted_bytes,
                ..SchemaTrackerConfig::default()
            },
        );
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => match patcher.push(&buf[..n]) {
                    Ok(out) => {
                        if let Err(se) = tracker.ingest_events(&out.events) {
                            return emit_schema_error_and_code(&se);
                        }
                    }
                    Err(err) => return emit_parse_error_and_code(&err),
                },
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    write_stderr_line(&format!("error: read failed: {e}"));
                    return EXIT_SYNTAX_OR_PROTOCOL;
                }
            }
        }
        match patcher.finish_with_events() {
            Ok((_, events, _)) => {
                if let Err(se) = tracker.ingest_events(&events) {
                    return emit_schema_error_and_code(&se);
                }
                let state = tracker.in_flight_state(None);
                let mut out_bytes = Vec::new();
                out_bytes.extend_from_slice(b"{\"status\":\"ok\",\"bytes\":");
                write_u64_ascii(patcher.bytes_consumed(), &mut out_bytes);
                write_completed_pointers_field(&state, &mut out_bytes);
                out_bytes.extend_from_slice(b"}\n");
                if out_bytes.len() > max_output_bytes {
                    return emit_full_patch_error_and_code(
                        &FullPatchError::MaxOutputBytesExceeded,
                        "validate",
                    );
                }
                let stdout = io::stdout();
                let mut lock = stdout.lock();
                write_and_flush_bytes(&mut lock, &out_bytes)
            }
            Err(err) => emit_parse_error_and_code(&err),
        }
    }
}
