#![forbid(unsafe_code)]

//! `pjp` Unix CLI: streaming partial-JSON patch emitter (`stream`), bounded
//! untrusted NDJSON replayer (`replay`), syntactic prefix closer (`close`),
//! RFC 6902/7396 `diff` and `apply`, streaming JSON/schema `validate`,
//! and reproducible benchmark runner (`bench`).

mod bench_harness;
mod commands;

use std::collections::HashMap;
use std::env;
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::process::ExitCode;

use partial_json_patch::value::write_json_escaped_str;
use partial_json_patch::{
    close_syntactic_reader, ArrayShiftLimit, BatchLogReplayer, DiscriminatorRule,
    DuplicateKeyPolicy, JsonValue, NumberMode, OutputMode, ParseError, ParserConfig, ParserLimits,
    PartialJsonPatcher, PatchBatch, ProvisionalRoot, ReplayError, ReplayLimits, ReplayOptions,
    SchemaStreamTracker, SchemaTrackerConfig, SchemaValidationMode, SplitBatchError,
    SseEnvelopeConfig, SseEofPolicy, SseJsonPatcher, StreamEvent, StringEmitMode, SurrogatePolicy,
};

use commands::{
    cmd_apply, cmd_diff, cmd_validate, emit_schema_error_and_code, load_schema_file,
    write_schema_events_ndjson, write_stderr_bytes, write_stderr_line,
};

pub(crate) const EXIT_OK: u8 = 0;
pub(crate) const EXIT_USAGE: u8 = 2;
pub(crate) const EXIT_SYNTAX_OR_PROTOCOL: u8 = 3;
pub(crate) const EXIT_LIMIT: u8 = 4;
pub(crate) const EXIT_INCOMPLETE_REPLAY: u8 = 5;

fn main() -> ExitCode {
    let mut args: Vec<String> = Vec::new();
    for raw in env::args_os().skip(1) {
        match raw.into_string() {
            Ok(s) => args.push(s),
            Err(_) => {
                write_stderr_line("error: non-UTF-8 command-line argument");
                return ExitCode::from(EXIT_USAGE);
            }
        }
    }
    if args.is_empty() {
        print_usage();
        return ExitCode::from(EXIT_USAGE);
    }
    if matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return ExitCode::from(EXIT_OK);
    }

    let code = match args[0].as_str() {
        "stream" => cmd_stream(&args[1..]),
        "replay" => cmd_replay(&args[1..]),
        "close" => cmd_close(&args[1..]),
        "diff" => cmd_diff(&args[1..]),
        "apply" => cmd_apply(&args[1..]),
        "validate" => cmd_validate(&args[1..]),
        "bench" => bench_harness::run_bench_cli(&args[1..]),
        _ => {
            write_stderr_line(&format!("error: unknown subcommand {:?}", args[0]));
            print_usage();
            EXIT_USAGE
        }
    };
    ExitCode::from(code)
}

pub(crate) fn print_usage() {
    write_stderr_line(
        "Usage:\n  \
         pjp stream   [FLAGS] [--schema FILE] [FILE|-]\n  \
         pjp replay   [FLAGS] [FILE|-]\n  \
         pjp close    [FLAGS] [FILE|-]\n  \
         pjp diff     [FLAGS] [FROM_FILE TO_FILE | --jsonl [FILE|-]]\n  \
         pjp apply    [FLAGS] --patch <PATCH_FILE|-> [DOC_FILE|-]\n  \
         pjp validate [FLAGS] [--schema FILE] [--jsonl] [FILE|-]\n  \
         pjp bench    [--suite smoke|full] [--json-out FILE]\n\n\
         Replay / Apply flags:\n  \
         --allow-provisional       accept replay logs without a terminal complete batch\n  \
         --max-line-bytes N        max NDJSON/JSONL line bytes (default 33554432)\n  \
         --max-ops N               max cumulative patch operations (default 1000000)\n  \
         --max-depth N             max container depth (default 256)\n  \
         --max-doc-bytes N         max cumulative canonical document bytes (default 134217728)\n  \
         --max-array-shifts N      max logical array-shift slots per session\n                            \
                                   (canonical ASCII integer 0..=9007199254740991, default 8388608)\n  \
         --max-tx-cloned-bytes N   max cumulative copy-cloned bytes per apply transaction\n  \
         --max-tx-cloned-nodes N   max cumulative copy-cloned nodes per apply transaction\n  \
         --max-tx-traversal-nodes N max cumulative measured subtree nodes per apply transaction\n  \
         --max-output-bytes N      max cumulative diff/validate output bytes (default 268435456)\n  \
         --max-emitted-bytes N     max cumulative stream/schema emitted bytes (default 268435456)\n\n\
         Replay cost note:\n  \
         Persistent replay avoids whole-document clones per batch, but still parses\n  \
         NDJSON, decodes paths, looks up keys, validates and copies values, may traverse\n  \
         replaced or overwritten subtrees for byte accounting, and shifts displaced array\n  \
         suffix slots (capped by --max-array-shifts; not a CPU or wall-time guarantee).\n\n\
         Exit codes:\n  \
         0 complete/valid   2 usage error   3 syntax/protocol/replay/test error\n  \
         4 limit exceeded   5 incomplete replay log (without --allow-provisional)",
    );
}

pub(crate) fn open_input(path_opt: Option<&str>) -> Result<Box<dyn Read>, String> {
    match path_opt {
        None | Some("-") => Ok(Box::new(io::stdin())),
        Some(path) => {
            let meta = std::fs::symlink_metadata(path)
                .map_err(|e| format!("cannot stat input {path:?}: {e}"))?;
            if meta.is_dir() {
                return Err(format!("input path {path:?} is a directory"));
            }
            let f = File::open(path).map_err(|e| format!("cannot open {path:?}: {e}"))?;
            Ok(Box::new(f))
        }
    }
}

pub(crate) fn emit_parse_error_and_code(err: &ParseError) -> u8 {
    write_stderr_line(&err.to_diagnostic_json());
    if err.code.is_limit_error() {
        EXIT_LIMIT
    } else {
        EXIT_SYNTAX_OR_PROTOCOL
    }
}

pub(crate) fn emit_split_error_and_code(err: &SplitBatchError) -> u8 {
    match err {
        SplitBatchError::SingleItemExceedsLineCap {
            item_and_frame_bytes,
            max_line_bytes,
        } => {
            write_stderr_line(&format!(
                "{{\"error_code\":\"MaxLineBytesExceeded\",\"layer\":\"stream_framing\",\
                 \"item_bytes\":{item_and_frame_bytes},\"max_line_bytes\":{max_line_bytes}}}"
            ));
        }
    }
    EXIT_LIMIT
}

fn emit_replay_error_and_code(err: &ReplayError) -> u8 {
    let mut diag = Vec::with_capacity(128);
    diag.extend_from_slice(b"{\"error_code\":");
    let code_name = match err {
        ReplayError::InvalidPointer => "InvalidPointer",
        ReplayError::InvalidArrayIndex => "InvalidArrayIndex",
        ReplayError::ArrayIndexOutOfBounds => "ArrayIndexOutOfBounds",
        ReplayError::MissingParentPointer => "MissingParentPointer",
        ReplayError::NonContainerParent => "NonContainerParent",
        ReplayError::MissingTargetKey => "MissingTargetKey",
        ReplayError::DisallowedOp => "DisallowedOp",
        ReplayError::MaxOpsExceeded => "MaxOpsExceeded",
        ReplayError::MaxDepthExceeded => "MaxDepthExceeded",
        ReplayError::MaxDocBytesExceeded => "MaxDocBytesExceeded",
        ReplayError::MaxLineBytesExceeded => "MaxLineBytesExceeded",
        ReplayError::MaxArrayShiftsExceeded => "MaxArrayShiftsExceeded",
        ReplayError::InvalidBatchJson(_) => "InvalidBatchJson",
        ReplayError::InvalidBatchSequence(_) => "InvalidBatchSequence",
        ReplayError::IncompleteStream => "IncompleteStream",
    };
    write_json_escaped_str(code_name, &mut diag);
    diag.extend_from_slice(b",\"layer\":\"replay\",\"detail\":");
    write_json_escaped_str(&err.to_string(), &mut diag);
    diag.extend_from_slice(b"}\n");
    write_stderr_bytes(&diag);

    if err.is_incomplete_stream() {
        EXIT_INCOMPLETE_REPLAY
    } else if err.is_limit_error() {
        EXIT_LIMIT
    } else {
        EXIT_SYNTAX_OR_PROTOCOL
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StreamInputFormat {
    Raw,
    SseEvents,
    SseEnvelope,
}

pub(crate) fn parse_usize_flag(args: &[String], idx: &mut usize, flag: &str) -> Result<usize, u8> {
    if *idx + 1 >= args.len() {
        write_stderr_line(&format!("error: missing value for {flag}"));
        return Err(EXIT_USAGE);
    }
    *idx += 1;
    args[*idx].parse::<usize>().map_err(|_| {
        write_stderr_line(&format!(
            "error: invalid integer for {flag}: {:?}",
            args[*idx]
        ));
        EXIT_USAGE
    })
}

pub(crate) fn parse_u64_flag(args: &[String], idx: &mut usize, flag: &str) -> Result<u64, u8> {
    if *idx + 1 >= args.len() {
        write_stderr_line(&format!("error: missing value for {flag}"));
        return Err(EXIT_USAGE);
    }
    *idx += 1;
    args[*idx].parse::<u64>().map_err(|_| {
        write_stderr_line(&format!(
            "error: invalid integer for {flag}: {:?}",
            args[*idx]
        ));
        EXIT_USAGE
    })
}

fn write_events_ndjson<W: Write>(
    writer: &mut W,
    events: &[StreamEvent],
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
        if writer.write_all(&buf).is_err() {
            return Err(EXIT_SYNTAX_OR_PROTOCOL);
        }
    }
    Ok(())
}

fn write_batch_bounded<W: Write>(
    writer: &mut W,
    batch: &PatchBatch,
    max_line_bytes: usize,
    seq_by_doc: &mut HashMap<Option<u64>, u64>,
) -> Result<(), u8> {
    let seq_counter = seq_by_doc.entry(batch.doc_index).or_insert(0);
    let mut lines = Vec::new();
    if let Err(split_err) =
        batch.write_bounded_ndjson_lines(max_line_bytes, seq_counter, &mut lines)
    {
        let _ = writer.flush();
        return Err(emit_split_error_and_code(&split_err));
    }
    for line in lines {
        if let Err(e) = writer.write_all(&line) {
            write_stderr_line(&format!("error: output write failed: {e}"));
            return Err(EXIT_SYNTAX_OR_PROTOCOL);
        }
    }
    Ok(())
}

pub(crate) fn flush_output<W: Write>(writer: &mut W) -> u8 {
    match writer.flush() {
        Ok(()) => EXIT_OK,
        Err(e) => {
            write_stderr_line(&format!("error: output flush failed: {e}"));
            EXIT_SYNTAX_OR_PROTOCOL
        }
    }
}

pub(crate) fn write_and_flush_bytes<W: Write>(writer: &mut W, bytes: &[u8]) -> u8 {
    if let Err(e) = writer.write_all(bytes) {
        write_stderr_line(&format!("error: output write failed: {e}"));
        return EXIT_SYNTAX_OR_PROTOCOL;
    }
    flush_output(writer)
}

fn write_replayed_docs<W: Write>(writer: &mut W, docs: &[JsonValue]) -> u8 {
    let mut line = Vec::new();
    for doc in docs {
        line.clear();
        doc.write_canonical_json(&mut line);
        line.push(b'\n');
        if let Err(e) = writer.write_all(&line) {
            write_stderr_line(&format!("error: output write failed: {e}"));
            return EXIT_SYNTAX_OR_PROTOCOL;
        }
    }
    flush_output(writer)
}

fn feed_schema_events<W: Write>(
    tracker: &mut SchemaStreamTracker,
    events: &[StreamEvent],
    out: &mut W,
    max_line_bytes: usize,
) -> Result<(), u8> {
    match tracker.ingest_events(events) {
        Ok(schema_events) => write_schema_events_ndjson(out, &schema_events, max_line_bytes),
        Err(err) => {
            let _ = out.flush();
            Err(emit_schema_error_and_code(&err))
        }
    }
}

fn cmd_stream(args: &[String]) -> u8 {
    let mut input_format = StreamInputFormat::Raw;
    let mut sse_preset: Option<String> = None;
    let mut sse_pointer: Option<String> = None;
    let mut sse_discriminator: Option<String> = None;
    let mut sse_done: Option<Option<String>> = None;
    let mut sse_eof = SseEofPolicy::StrictError;
    let mut sse_singleton = true;
    let mut schema_path: Option<String> = None;
    let mut diagnostic_only = false;
    let mut explicit_duplicate_keys: Option<DuplicateKeyPolicy> = None;
    let mut explicit_number_mode: Option<NumberMode> = None;

    let mut cfg = ParserConfig {
        retain_document_tree: false,
        ..ParserConfig::default()
    };
    let mut chunk_size: usize = 4096;
    let mut max_line_bytes: usize = ReplayLimits::default().max_replay_line_bytes;
    let mut input_path: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        let next_str = |idx: &mut usize, flag: &str| -> Result<String, u8> {
            if *idx + 1 >= args.len() {
                write_stderr_line(&format!("error: missing value for {flag}"));
                return Err(EXIT_USAGE);
            }
            *idx += 1;
            Ok(args[*idx].clone())
        };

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
                schema_path = match next_str(&mut i, arg) {
                    Ok(v) => Some(v),
                    Err(c) => return c,
                };
            }
            "--diagnostic-only" => {
                diagnostic_only = true;
            }
            "--input-format" => {
                let v = match next_str(&mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
                input_format = match v.as_str() {
                    "raw" => StreamInputFormat::Raw,
                    "sse-events" | "sse-mode-a" => StreamInputFormat::SseEvents,
                    "sse-envelope" | "sse-mode-b" => StreamInputFormat::SseEnvelope,
                    _ => {
                        write_stderr_line(&format!("error: invalid --input-format {v:?}"));
                        return EXIT_USAGE;
                    }
                };
            }
            "--sse-preset" => {
                sse_preset = match next_str(&mut i, arg) {
                    Ok(v) => Some(v),
                    Err(c) => return c,
                };
            }
            "--sse-pointer" => {
                sse_pointer = match next_str(&mut i, arg) {
                    Ok(v) => Some(v),
                    Err(c) => return c,
                };
            }
            "--sse-discriminator" => {
                sse_discriminator = match next_str(&mut i, arg) {
                    Ok(v) => Some(v),
                    Err(c) => return c,
                };
            }
            "--sse-done" => {
                let v = match next_str(&mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
                sse_done = Some(if v == "none" { None } else { Some(v) });
            }
            "--sse-eof" => {
                let v = match next_str(&mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
                sse_eof = match v.as_str() {
                    "strict" => SseEofPolicy::StrictError,
                    "discard-tail" => SseEofPolicy::DiscardIncompleteTail,
                    _ => {
                        write_stderr_line(&format!("error: invalid --sse-eof {v:?}"));
                        return EXIT_USAGE;
                    }
                };
            }
            "--no-sse-singleton-guard" => {
                sse_singleton = false;
            }
            "--output-mode" => {
                let v = match next_str(&mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
                cfg.output_mode = match v.as_str() {
                    "patches" | "patches-only" => OutputMode::PatchesOnly,
                    "events" | "events-only" => OutputMode::EventsOnly,
                    "both" | "patches-and-events" => OutputMode::PatchesAndEvents,
                    _ => {
                        write_stderr_line(&format!("error: invalid --output-mode {v:?}"));
                        return EXIT_USAGE;
                    }
                };
            }
            "--string-mode" => {
                let v = match next_str(&mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
                if v == "every-chunk" {
                    cfg.string_emit_mode = StringEmitMode::EveryChunk;
                } else if v == "atomic" {
                    cfg.string_emit_mode = StringEmitMode::Atomic;
                } else if v == "geometric" {
                    cfg.string_emit_mode = StringEmitMode::GeometricCoalesced {
                        min_delta_bytes: 64,
                    };
                } else if let Some(rest) = v.strip_prefix("geometric:") {
                    let Ok(delta) = rest.parse::<usize>() else {
                        write_stderr_line(&format!("error: invalid geometric delta {rest:?}"));
                        return EXIT_USAGE;
                    };
                    if delta == 0 {
                        write_stderr_line("error: geometric min_delta_bytes must be >= 1");
                        return EXIT_USAGE;
                    }
                    cfg.string_emit_mode = StringEmitMode::GeometricCoalesced {
                        min_delta_bytes: delta,
                    };
                } else {
                    write_stderr_line(&format!("error: invalid --string-mode {v:?}"));
                    return EXIT_USAGE;
                }
            }
            "--number-mode" => {
                let v = match next_str(&mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
                let parsed = match v.as_str() {
                    "ieee754-int64" => NumberMode::Ieee754AndInt64,
                    "i-json-safe" => NumberMode::IJsonSafeInt,
                    "raw-lexeme" => NumberMode::RawLexeme,
                    _ => {
                        write_stderr_line(&format!("error: invalid --number-mode {v:?}"));
                        return EXIT_USAGE;
                    }
                };
                cfg.number_mode = parsed;
                explicit_number_mode = Some(parsed);
            }
            "--duplicate-keys" => {
                let v = match next_str(&mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
                let parsed = match v.as_str() {
                    "last-wins" => DuplicateKeyPolicy::LastWins,
                    "reject" => DuplicateKeyPolicy::RejectDuplicate,
                    _ => {
                        write_stderr_line(&format!("error: invalid --duplicate-keys {v:?}"));
                        return EXIT_USAGE;
                    }
                };
                cfg.duplicate_keys = parsed;
                explicit_duplicate_keys = Some(parsed);
            }
            "--surrogates" => {
                let v = match next_str(&mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
                cfg.surrogate_policy = match v.as_str() {
                    "reject" => SurrogatePolicy::RejectLoneSurrogates,
                    "replace-fffd" => SurrogatePolicy::ReplaceWithFffd,
                    _ => {
                        write_stderr_line(&format!("error: invalid --surrogates {v:?}"));
                        return EXIT_USAGE;
                    }
                };
            }
            "--allow-bom" => {
                cfg.allow_utf8_bom = true;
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
            "--max-depth" => {
                cfg.limits.max_depth = match parse_usize_flag(args, &mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
            }
            "--max-string-bytes" => {
                cfg.limits.max_string_bytes = match parse_usize_flag(args, &mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
            }
            "--max-pointer-bytes" => {
                cfg.limits.max_pointer_bytes = match parse_usize_flag(args, &mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
            }
            "--max-input-bytes" => {
                cfg.limits.max_total_input_bytes = match parse_u64_flag(args, &mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
            }
            "--max-emitted-bytes" => {
                cfg.limits.max_emitted_bytes = match parse_u64_flag(args, &mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
            }
            _ if arg.starts_with("--") => {
                write_stderr_line(&format!("error: unknown flag {arg:?}"));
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

    // Validate `--schema` compatibility and load schema BEFORE opening input files.
    let mut schema_tracker: Option<SchemaStreamTracker> = if let Some(s_path) =
        schema_path.as_deref()
    {
        if explicit_duplicate_keys == Some(DuplicateKeyPolicy::LastWins) {
            write_stderr_line(
                "error: --schema requires duplicate key rejection and cannot be combined with --duplicate-keys last-wins",
            );
            return EXIT_USAGE;
        }
        cfg.duplicate_keys = DuplicateKeyPolicy::RejectDuplicate;
        if explicit_number_mode.is_none() {
            cfg.number_mode = NumberMode::RawLexeme;
        }
        cfg.output_mode = OutputMode::EventsOnly;
        let spec = match load_schema_file(s_path) {
            Ok(s) => s,
            Err(c) => return c,
        };
        let tracker_cfg = SchemaTrackerConfig {
            validation_mode: if diagnostic_only {
                SchemaValidationMode::DiagnosticCollect
            } else {
                SchemaValidationMode::StrictFailClosed
            },
            max_emitted_event_bytes: cfg.limits.max_emitted_bytes,
            ..SchemaTrackerConfig::default()
        };
        // Internal StreamEvents are consumed solely by the schema tracker and never written to stdout;
        // enforce `--max-emitted-bytes` strictly on the emitted SchemaEvents instead.
        cfg.limits.max_emitted_bytes = u64::MAX;
        Some(SchemaStreamTracker::new(spec, tracker_cfg))
    } else {
        None
    };

    let mut reader = match open_input(input_path.as_deref()) {
        Ok(r) => r,
        Err(msg) => {
            write_stderr_line(&format!("error: {msg}"));
            return EXIT_USAGE;
        }
    };

    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    let mut buf = vec![0u8; chunk_size.min(1_048_576)];
    let mut seq_by_doc: HashMap<Option<u64>, u64> = HashMap::new();

    match input_format {
        StreamInputFormat::Raw => {
            let mut patcher = PartialJsonPatcher::new(cfg.clone());
            loop {
                let n = match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        write_stderr_line(&format!("error: read failed: {e}"));
                        return EXIT_SYNTAX_OR_PROTOCOL;
                    }
                };
                match patcher.push(&buf[..n]) {
                    Ok(res) => {
                        if let Some(tracker) = schema_tracker.as_mut() {
                            if let Err(c) =
                                feed_schema_events(tracker, &res.events, &mut out, max_line_bytes)
                            {
                                return c;
                            }
                        } else {
                            if cfg.output_mode.emits_events() {
                                if let Err(c) =
                                    write_events_ndjson(&mut out, &res.events, max_line_bytes)
                                {
                                    return c;
                                }
                            }
                            if cfg.output_mode.emits_patches() {
                                if let Err(c) = write_batch_bounded(
                                    &mut out,
                                    &res.patches,
                                    max_line_bytes,
                                    &mut seq_by_doc,
                                ) {
                                    return c;
                                }
                            }
                        }
                    }
                    Err(err) => {
                        let _ = out.flush();
                        return emit_parse_error_and_code(&err);
                    }
                }
            }

            match patcher.finish_with_events() {
                Ok((fin_batch, fin_events, _)) => {
                    if let Some(tracker) = schema_tracker.as_mut() {
                        if let Err(c) =
                            feed_schema_events(tracker, &fin_events, &mut out, max_line_bytes)
                        {
                            return c;
                        }
                    } else {
                        if cfg.output_mode.emits_events() {
                            if let Err(c) =
                                write_events_ndjson(&mut out, &fin_events, max_line_bytes)
                            {
                                return c;
                            }
                        }
                        if cfg.output_mode.emits_patches() {
                            if let Err(c) = write_batch_bounded(
                                &mut out,
                                &fin_batch,
                                max_line_bytes,
                                &mut seq_by_doc,
                            ) {
                                return c;
                            }
                        }
                    }
                    flush_output(&mut out)
                }
                Err(err) => {
                    let _ = out.flush();
                    emit_parse_error_and_code(&err)
                }
            }
        }
        StreamInputFormat::SseEvents => {
            let done_sent = sse_done.unwrap_or(None);
            let mut sse =
                SseJsonPatcher::json_per_event_with_options(cfg.clone(), done_sent, sse_eof);
            loop {
                let n = match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        write_stderr_line(&format!("error: read failed: {e}"));
                        return EXIT_SYNTAX_OR_PROTOCOL;
                    }
                };
                match sse.push(&buf[..n]) {
                    Ok(res) => {
                        if let Some(tracker) = schema_tracker.as_mut() {
                            if let Err(c) =
                                feed_schema_events(tracker, &res.events, &mut out, max_line_bytes)
                            {
                                return c;
                            }
                        } else {
                            if cfg.output_mode.emits_events() {
                                if let Err(c) =
                                    write_events_ndjson(&mut out, &res.events, max_line_bytes)
                                {
                                    return c;
                                }
                            }
                            if cfg.output_mode.emits_patches() {
                                for b in &res.batches {
                                    if let Err(c) = write_batch_bounded(
                                        &mut out,
                                        b,
                                        max_line_bytes,
                                        &mut seq_by_doc,
                                    ) {
                                        return c;
                                    }
                                }
                            }
                        }
                    }
                    Err(err) => {
                        let _ = out.flush();
                        return emit_parse_error_and_code(&err);
                    }
                }
            }

            match sse.finish_with_events() {
                Ok((_, fin_events, _)) => {
                    if let Some(tracker) = schema_tracker.as_mut() {
                        if let Err(c) =
                            feed_schema_events(tracker, &fin_events, &mut out, max_line_bytes)
                        {
                            return c;
                        }
                    }
                    flush_output(&mut out)
                }
                Err(err) => {
                    let _ = out.flush();
                    emit_parse_error_and_code(&err)
                }
            }
        }
        StreamInputFormat::SseEnvelope => {
            let mut env_cfg = if let Some(preset) = sse_preset.as_deref() {
                match preset {
                    "openai" => SseEnvelopeConfig::openai_tool_calls(),
                    "anthropic" => SseEnvelopeConfig::anthropic_content_block(),
                    _ => {
                        write_stderr_line(&format!("error: unknown --sse-preset {preset:?}"));
                        return EXIT_USAGE;
                    }
                }
            } else if let Some(ptr) = sse_pointer {
                match SseEnvelopeConfig::new(ptr) {
                    Ok(c) => c,
                    Err(e) => {
                        write_stderr_line(&format!("error: invalid --sse-pointer: {e}"));
                        return EXIT_USAGE;
                    }
                }
            } else {
                write_stderr_line("error: sse-envelope requires --sse-pointer or --sse-preset");
                return EXIT_USAGE;
            };

            if let Some(disc_ptr) = sse_discriminator {
                env_cfg = match env_cfg
                    .with_discriminator(disc_ptr, DiscriminatorRule::BindFirstScalar)
                {
                    Ok(c) => c,
                    Err(e) => {
                        write_stderr_line(&format!("error: invalid --sse-discriminator: {e}"));
                        return EXIT_USAGE;
                    }
                };
            }
            if let Some(done_opt) = sse_done {
                env_cfg = env_cfg.with_done_sentinel(done_opt);
            }
            env_cfg = env_cfg
                .with_eof_policy(sse_eof)
                .with_singleton_array_guard(sse_singleton);

            let mut sse = SseJsonPatcher::envelope_pointer(cfg.clone(), env_cfg);
            loop {
                let n = match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        write_stderr_line(&format!("error: read failed: {e}"));
                        return EXIT_SYNTAX_OR_PROTOCOL;
                    }
                };
                match sse.push(&buf[..n]) {
                    Ok(res) => {
                        if let Some(tracker) = schema_tracker.as_mut() {
                            if let Err(c) =
                                feed_schema_events(tracker, &res.events, &mut out, max_line_bytes)
                            {
                                return c;
                            }
                        } else {
                            if cfg.output_mode.emits_events() {
                                if let Err(c) =
                                    write_events_ndjson(&mut out, &res.events, max_line_bytes)
                                {
                                    return c;
                                }
                            }
                            if cfg.output_mode.emits_patches() {
                                for b in &res.batches {
                                    if let Err(c) = write_batch_bounded(
                                        &mut out,
                                        b,
                                        max_line_bytes,
                                        &mut seq_by_doc,
                                    ) {
                                        return c;
                                    }
                                }
                            }
                        }
                    }
                    Err(err) => {
                        let _ = out.flush();
                        return emit_parse_error_and_code(&err);
                    }
                }
            }

            match sse.finish_with_events() {
                Ok((fin_batch, fin_events, _)) => {
                    if let Some(tracker) = schema_tracker.as_mut() {
                        if let Err(c) =
                            feed_schema_events(tracker, &fin_events, &mut out, max_line_bytes)
                        {
                            return c;
                        }
                    } else {
                        if cfg.output_mode.emits_events() {
                            if let Err(c) =
                                write_events_ndjson(&mut out, &fin_events, max_line_bytes)
                            {
                                return c;
                            }
                        }
                        if cfg.output_mode.emits_patches() {
                            if let Err(c) = write_batch_bounded(
                                &mut out,
                                &fin_batch,
                                max_line_bytes,
                                &mut seq_by_doc,
                            ) {
                                return c;
                            }
                        }
                    }
                    flush_output(&mut out)
                }
                Err(err) => {
                    let _ = out.flush();
                    emit_parse_error_and_code(&err)
                }
            }
        }
    }
}

pub(crate) fn parse_canonical_array_shift_limit(raw: &str) -> Result<ArrayShiftLimit, ()> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() {
        return Err(());
    }
    let value = if bytes == b"0" {
        0u64
    } else {
        if !(b'1'..=b'9').contains(&bytes[0]) {
            return Err(());
        }
        let mut acc = (bytes[0] - b'0') as u64;
        for &b in &bytes[1..] {
            if !b.is_ascii_digit() {
                return Err(());
            }
            acc = acc
                .checked_mul(10)
                .and_then(|v| v.checked_add((b - b'0') as u64))
                .ok_or(())?;
        }
        acc
    };
    ArrayShiftLimit::new(value).map_err(|_| ())
}

fn cmd_replay(args: &[String]) -> u8 {
    let mut opts = ReplayOptions::default();
    let mut max_array_shifts: Option<ArrayShiftLimit> = None;
    let mut input_path: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" => {
                print_usage();
                return EXIT_OK;
            }
            "--allow-provisional" => {
                opts.allow_provisional = true;
            }
            "--max-line-bytes" => {
                opts.limits.max_replay_line_bytes = match parse_usize_flag(args, &mut i, arg) {
                    Ok(0) => {
                        write_stderr_line("error: --max-line-bytes must be >= 1");
                        return EXIT_USAGE;
                    }
                    Ok(v) => v,
                    Err(c) => return c,
                };
            }
            "--max-ops" => {
                opts.limits.max_replay_ops = match parse_usize_flag(args, &mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
            }
            "--max-depth" => {
                opts.limits.max_depth = match parse_usize_flag(args, &mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
            }
            "--max-doc-bytes" => {
                opts.limits.max_replay_doc_bytes = match parse_usize_flag(args, &mut i, arg) {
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
                write_stderr_line("error: unknown replay flag");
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

    let reader = match open_input(input_path.as_deref()) {
        Ok(r) => r,
        Err(msg) => {
            write_stderr_line(&format!("error: {msg}"));
            return EXIT_USAGE;
        }
    };

    match BatchLogReplayer::replay_reader_with_shift_limit(
        reader,
        opts,
        max_array_shifts.unwrap_or_default(),
    ) {
        Ok(docs) => {
            let stdout = io::stdout();
            let mut out = BufWriter::new(stdout.lock());
            write_replayed_docs(&mut out, &docs)
        }
        Err(err) => emit_replay_error_and_code(&err),
    }
}

fn cmd_close(args: &[String]) -> u8 {
    let mut cfg = ParserConfig {
        output_mode: OutputMode::EventsOnly,
        retain_document_tree: true,
        limits: ParserLimits {
            max_emitted_bytes: u64::MAX,
            ..ParserLimits::default()
        },
        ..ParserConfig::default()
    };
    let mut input_path: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" => {
                print_usage();
                return EXIT_OK;
            }
            "--max-depth" => {
                cfg.limits.max_depth = match parse_usize_flag(args, &mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
            }
            "--max-input-bytes" => {
                cfg.limits.max_total_input_bytes = match parse_u64_flag(args, &mut i, arg) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
            }
            _ if arg.starts_with("--") => {
                write_stderr_line(&format!("error: unknown flag {arg:?}"));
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

    let reader = match open_input(input_path.as_deref()) {
        Ok(r) => r,
        Err(msg) => {
            write_stderr_line(&format!("error: {msg}"));
            return EXIT_USAGE;
        }
    };

    let stdout = io::stdout();
    let mut lock = stdout.lock();
    run_close_to_writer(reader, cfg, &mut lock)
}

fn run_close_to_writer<R: Read, W: Write>(reader: R, cfg: ParserConfig, out: &mut W) -> u8 {
    let outcome = match close_syntactic_reader(reader, cfg) {
        Ok(o) => o,
        Err(err) => return emit_parse_error_and_code(&err),
    };

    let mut out_bytes = Vec::new();
    if outcome.complete {
        match outcome.snapshot.root {
            ProvisionalRoot::Value(val) => {
                out_bytes
                    .extend_from_slice(b"{\"complete\":true,\"state\":\"complete\",\"value\":");
                val.write_canonical_json(&mut out_bytes);
                out_bytes.extend_from_slice(b"}\n");
            }
            ProvisionalRoot::Pending => {
                unreachable!("complete ClosureOutcome always carries finalized value")
            }
        }
    } else {
        match outcome.snapshot.root {
            ProvisionalRoot::Pending => {
                out_bytes.extend_from_slice(
                    b"{\"complete\":false,\"state\":\"pending\",\"value\":null}\n",
                );
            }
            ProvisionalRoot::Value(val) => {
                out_bytes
                    .extend_from_slice(b"{\"complete\":false,\"state\":\"provisional\",\"value\":");
                val.write_canonical_json(&mut out_bytes);
                out_bytes.extend_from_slice(b"}\n");
            }
        }
    }
    write_and_flush_bytes(out, &out_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use partial_json_patch::{BatchPhase, JsonNumber, PatchOp};

    struct FailingFlushWriter {
        buf: Vec<u8>,
    }

    impl Write for FailingFlushWriter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.buf.extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("simulated terminal flush error"))
        }
    }

    #[test]
    fn failing_flush_writer_never_returns_exit_ok() {
        let mut w1 = BufWriter::new(FailingFlushWriter { buf: Vec::new() });
        let mut seq_by_doc = HashMap::new();
        let batch = PatchBatch {
            doc_index: None,
            seq: Some(0),
            phase: BatchPhase::Complete,
            ops: vec![PatchOp::Add {
                path: String::new(),
                value: JsonValue::Number(JsonNumber::U64(1)),
            }],
        };
        write_batch_bounded(&mut w1, &batch, 4096, &mut seq_by_doc).unwrap();
        assert_eq!(flush_output(&mut w1), EXIT_SYNTAX_OR_PROTOCOL);

        let mut w2 = BufWriter::new(FailingFlushWriter { buf: Vec::new() });
        assert_eq!(
            write_replayed_docs(&mut w2, &[JsonValue::Bool(true)]),
            EXIT_SYNTAX_OR_PROTOCOL
        );

        let mut w3 = FailingFlushWriter { buf: Vec::new() };
        assert_eq!(
            write_and_flush_bytes(&mut w3, b"{\"complete\":true}\n"),
            EXIT_SYNTAX_OR_PROTOCOL
        );
    }

    #[test]
    fn close_prints_bare_scalar_and_enforces_bounded_input_limits() {
        let mut out = Vec::new();
        let rc = run_close_to_writer(&b"42"[..], ParserConfig::default(), &mut out);
        assert_eq!(rc, EXIT_OK);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "{\"complete\":true,\"state\":\"complete\",\"value\":42}\n"
        );

        let mut out_arr = Vec::new();
        let rc_arr = run_close_to_writer(&b"[42"[..], ParserConfig::default(), &mut out_arr);
        assert_eq!(rc_arr, EXIT_OK);
        assert_eq!(
            String::from_utf8(out_arr).unwrap(),
            "{\"complete\":false,\"state\":\"provisional\",\"value\":[]}\n"
        );

        let mut cfg = ParserConfig::default();
        cfg.limits.max_total_input_bytes = 16;

        let spaces = [b' '; 100];
        let mut out_spaces = Vec::new();
        let rc_spaces = run_close_to_writer(&spaces[..], cfg.clone(), &mut out_spaces);
        assert_eq!(rc_spaces, EXIT_LIMIT);
        assert!(out_spaces.is_empty());

        let zeros = [0u8; 100];
        let mut out_zeros = Vec::new();
        let rc_zeros = run_close_to_writer(&zeros[..], cfg, &mut out_zeros);
        assert_eq!(rc_zeros, EXIT_SYNTAX_OR_PROTOCOL);
        assert!(out_zeros.is_empty());
    }
}
