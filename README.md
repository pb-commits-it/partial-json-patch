# `partial-json-patch`

Zero-runtime-dependency Rust workspace (`partial-json-patch` crate + `pjp` CLI, `v0.2.0`) and TypeScript package (`partial-json-patch`, `v0.2.0`) for incremental $\Theta(n + m)$ streaming partial-JSON parsing, deterministic RFC 6902 diff/patch execution (`add`, `remove`, `replace`, `move`, `copy`, `test`), RFC 7396 JSON Merge Patch, schema-guided tool-call field completion, syntactic RFC 8259 prefix closure, strict streaming UTF-8 / UTF-16 ingestion, and Server-Sent Events (`text/event-stream`) extraction.

![Measured Streaming Linearity and Chunk-Size Scaling](./assets/bench-sweeps.svg)

![v0.2.0 Schema Streaming and RFC 6902/7396 Engine Scaling](./assets/bench-v02-engines.svg)

## Core Guarantees & Capabilities (`v0.2.0`)

- **Incremental $\Theta(n + m)$ byte & UTF-16 automaton:** Consumes arbitrarily partitioned UTF-8 byte slices (`&[u8]` / `Uint8Array`) and strict streaming UTF-16 code units (`PartialJsonPatcher::push_utf16`, `SseJsonPatcher::push_utf16`, and TypeScript `pushText(string)`) without re-lexing prior prefixes from byte `0`. Preserves authored `U+FFFD` (`0xEF 0xBF 0xBD` and `\uFFFD`) verbatim while never inventing `U+FFFD` on ill-formed UTF-8, pending BOM collisions, or unpaired UTF-16 surrogates.
- **Selectable streaming output channels (`OutputMode`):**
  - `PatchesOnly` / `"patches-only"` (default): RFC 6902 JSON Patch batches starting from `null` (initial operation always `add` at root `""`), defaulting to `GeometricCoalesced { min_delta_bytes: 64 }` (prompt first nonempty string preview, $\le 4S$ total emitted value bytes per string leaf across any chunking, plus `EveryChunk`, `Atomic`, and caller-driven `flush_pending()` / `flushPending()`).
  - `EventsOnly` / `"events-only"`: Path-free typed `StreamEvent`s with monotonic per-occurrence `id` and `StringAppend { id, delta }` suffixes.
  - `PatchesAndEvents` / `"patches-and-events"`: Shared preflight wire-byte accounting across both channels.
- **Full transactional RFC 6902 patching, linear-time bidirectional diff & RFC 7396 Merge Patch:**
  - `FullPatchEngine` executes all 6 RFC 6902 operations (`add`, `remove`, `replace`, `move`, `copy`, `test`) transactionally with LIFO atomic rollback on error (including `TestFailed`), segment-wise `MoveIntoDescendant` rejection, O(1) non-root `move` byte/undo accounting, and non-refunded per-transaction `FullPatchLimits` (`max_tx_cloned_bytes`, `max_tx_cloned_nodes`, `max_tx_traversal_nodes`, and `ArrayShiftLimit` across insertions and removals) alongside deterministic `FullPatchStats` counters.
  - `CanonicalDecimal` provides exact, overflow-free arbitrary-exponent decimal comparison (`cmp_canonical_decimal`, `is_mathematical_integer`) shared across RFC 6902 `test` equality (`json_rfc6902_equals`) and JSON Schema numeric bounds.
  - `diff_rfc6902`, `diff_rfc6902_with_inverse`, `diff_rfc6902_with_stats`, `apply_merge_patch`, and `generate_merge_patch` use an iterative two-phase randomly keyed 128-bit structural digest pass with pair-memoized exact verification for linear-time scaling immune to crafted digest collisions, plus recursive `MergePatchNullPolicy::RejectExplicitNull` (default, exact round-trip) and `DropExplicitNull`.
- **Schema-guided streaming tool-call validation & in-flight-aware default completion:**
  - `SchemaSpec` iteratively compiles a bounded JSON Schema subset (`Any`, `Null`, `Boolean`, `Integer`, `Number`, `String`, `Array`, `Object`, `Const`, `Enum`, `AnyOf`) into a flat non-recursive arena while failing closed on unsupported validation/applicator keywords (`$ref`, `pattern`, `oneOf`, `allOf`, `not`, etc.) and ignoring pure metadata annotations (`$schema`, `$id`, `title`, `description`, `examples`, `$comment`, `readOnly`, `writeOnly`, `deprecated`).
  - `SchemaStreamTracker` and `SchemaToolCallPatcher` (enforcing `DuplicateKeyPolicy::RejectDuplicate`) maintain de-duplicated `anyOf` candidate sets with child-to-parent branch provenance pruning bounded by `max_schema_nodes`, fixed-template locale-free diagnostics, and aggregate retained-value / in-flight memory caps (`max_tracked_value_bytes`, `max_total_retained_value_bytes`, `max_in_flight_value_bytes`).
  - `complete_provisional_with_schema` uses live `InFlightState` so schema defaults are never injected over actively streaming fields or partial strings, and never for pruned `anyOf` branches.
- **Compile-time & private-branded state separation and streaming `close_syntactic`:** On-demand `ProvisionalSnapshot` (`Pending` strictly distinct from `Value(null)`) is separated from `VerifiedDocument` (guarded by a private tuple field in Rust and `#verifiedBrand` in TypeScript, constructed solely by `finish()`). Streaming `close_syntactic_reader` / `close_syntactic` (and TypeScript `closeSyntactic`) close truncated prefixes in bounded memory while returning completed values on complete streams.
- **Prototype-safe own-data-property traversal & strict-UTF-8 SSE deframer (`SseJsonPatcher`):** TypeScript container traversals use plain-object guards, own-data-property checks, `Object.defineProperty`, and deep cloning on insert/copy so `__proto__`, `constructor`, and `prototype` keys never pollute `Object.prototype`. `SseJsonPatcher` supports Mode A (`JsonPerEvent`) and Mode B (`EnvelopePointer`) with pre-forwarding discriminator and singleton-array guards and fail-closed `SseEofPolicy::StrictError` (plus opt-in `DiscardIncompleteTail`).

## Cost Model, Memory & Untrusted Stream Guidance

- **Pointer, diff output & schema-event preflight bounds:** Escaped ancestor RFC 6901 pointers contribute $B_{\text{ptr}} = \sum_j P_j$ bytes, bounded in every `OutputMode` by `max_pointer_bytes` (`64 KiB` default). Cumulative compact UTF-8 JSON wire bytes are checked preflight before allocating:
  - Streaming parser (`ParserLimits.max_emitted_bytes` / CLI `--max-emitted-bytes`): `268,435,456` (`256 MiB`) default (`31` bytes fixed overhead for `add` and `35` bytes for `replace`; NDJSON batches split on item boundaries to fit `max_replay_line_bytes = 32 MiB`).
  - RFC 6902 diffing (`DiffOptions` defaults: `max_depth: 256`, `max_ops: 1_000_000`, `emit_test_guards: false`, `max_output_bytes: 268_435_456` / `256 MiB`, `DEFAULT_DIFF_MAX_OUTPUT_BYTES`; TypeScript `maxDepth`, `maxOps`, `emitTestGuards`, `maxOutputBytes`): bounds cumulative canonical JSON output bytes across emitted operations (including `inverse` operations) and fails closed with `MaxOutputBytesExceeded`; exposed on the CLI via `--max-output-bytes` on `pjp diff` and `pjp validate`.
  - Schema event tracking (`SchemaTrackerConfig.max_emitted_event_bytes` / `DEFAULT_MAX_EMITTED_SCHEMA_EVENT_BYTES` = `256 MiB`; TypeScript `maxEmittedEventBytes`): bounds cumulative canonical `SchemaEvent` wire bytes in `SchemaEventMode::AllEvents` (default, used by `pjp stream --schema` and `SchemaToolCallPatcher::with_defaults`). Setting `event_mode: SchemaEventMode::ViolationsOnly` (TypeScript `eventMode: "violations-only"`, used by `pjp validate` and `pjp validate --jsonl`) computes verdicts and the bounded pointer sample without building or charging discarded per-field events, charging only emitted `Violation` events against `max_emitted_event_bytes`.
- **Bounded `InFlightState` defaults & completed-pointer sampling:** `InFlightState::default()` initializes `active_pointer: None`, `partial_string_pointer: None`, `completed_pointers: []`, `completed_count: 0`, `completed_pointers_truncated: false`, `live_frames: []`, `root_completed: false`, `root_failed: false`, and `root_active_nodes: []` (TypeScript camelCase equivalents). `SchemaStreamTracker` caps retained `completed_pointers` at `max_completed_pointers = 1_024` (`DEFAULT_MAX_COMPLETED_POINTERS`) and `max_completed_pointer_bytes = 65_536` (`64 KiB`, `DEFAULT_MAX_COMPLETED_POINTER_BYTES`), always tracking the exact total in `completed_count` (`completedCount`) and setting `completed_pointers_truncated = true` (`completedPointersTruncated`) once either sample limit is reached; when truncated, `pjp validate` includes `"completed_count"` and `"completed_pointers_truncated":true` alongside the bounded `"completed_pointers"` sample.
- **DOM retention:** For untrusted or large streams consuming incremental patches or events, set **`retain_document_tree: false`** (`retainDocumentTree: false`, default in `pjp stream` and `pjp validate`). Retaining an in-memory tree allocates per-container structures whose allocator overhead varies across runtimes.
- **Replay & transactional patch limits:** `ReplayEngine` and `BatchLogReplayer` preserve the strict untrusted `add`/`replace` op whitelist and finite per-session `ArrayShiftLimit` (`8,388,608` default, domain `0..=9,007,199,254,740,991`, no rollback refunds). `FullPatchLimits::default()` sets `max_tx_cloned_bytes: None` so `effective_max_tx_cloned_bytes()` derives the per-transaction `copy` byte cap from `replay.max_replay_doc_bytes` (`134,217,728` / `128 MiB` by default, or any caller-configured `max_replay_doc_bytes`; TypeScript `maxTxClonedBytes` likewise defaults to the resolved `maxReplayDocBytes`), alongside `max_tx_cloned_nodes: 1_000_000` (`maxTxClonedNodes`) and `max_tx_traversal_nodes: 4_000_000` (`maxTxTraversalNodes`), with zero refunds on rollback.
- **Iterative stack safety:** Every tree traversal (`PartialJsonPatcher`, `ReplayEngine`, `FullPatchEngine`, `diff_rfc6902`, `apply_merge_patch`, `generate_merge_patch`, `json_rfc6902_equals`, `SchemaSpec::from_json_value`, `complete_provisional_with_schema`, and `JsonValue` drop/clone/eq/serialization) is iterative with explicit heap worklists and verified at 2,000+ nesting depth without stack overflow.
- **Duplicate keys & surrogates:** Security-sensitive consumers should configure `RejectDuplicate` + `RejectLoneSurrogates` and act only on `VerifiedDocument`. `SchemaToolCallPatcher` and `pjp stream --schema` enforce `RejectDuplicate` automatically.

## Measured Benchmark Summary

Recorded single-threaded on an AMD Ryzen 7 9700X (`Linux x86_64`, `rustc 1.100.1`, `Node.js v24.8.0`), seed `0x504A503632`, fresh subprocess per active cell for isolated `/proc/self/status` `VmHWM`, `256 MiB` preflight analytical byte-work cell cap:

- **Artifacts & SHA-256 Digests:**
  - `benchmarks/bench-results-rust.json`: `64afa97e649c5f8db3e0ae88ae0093e98441c7ea65cee18b940f8f6c11ec0f8c`
  - `benchmarks/bench-results-ts.json`: `7ce5ce5fbdf476efa291892a020bf933bb14c337ef8e4ec07256be4563282f3e`
  - `assets/bench-sweeps.svg`: `2b9db23e472271609688970e2d62ccc92484c839435e96c0fbed8fec3803608b`
  - `assets/bench-v02-engines.svg`: `02cf705b9cf6d42ff174a03b87e2591a742e9bc5ad78c1266a69cd80bc03d0bf`

### Streaming Parser Sweeps (`W1`–`W4`, `64 KiB..4 MiB`, `c = 512` B)

| Runtime | Workload | `Mode P` (`EventsOnly`) Slope $\hat{\alpha}$ | `Mode G` (`GeometricCoalesced(64)` + NDJSON) Slope $\hat{\alpha}$ | `1 MiB` `Mode G` Median Wall (`c = 512` B) | `1 MiB` `Mode G` Process `VmHWM` (`ΔVmHWM`) |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **Rust** | `W1_structured_records` | `1.060` | `1.052` | `69.11 ms` (`14.5 MiB/s`) | `4.2 MiB` (`+1.38 MiB`) |
| **Rust** | `W2_single_string` | `0.850` | `0.887` | `17.05 ms` (`58.6 MiB/s`) | `10.0 MiB` (`+7.14 MiB`) |
| **TypeScript** | `W1_structured_records` | `0.854` | `0.876` | `93.21 ms` (`10.7 MiB/s`) | `85.0 MiB` (`+29.68 MiB`) |
| **TypeScript** | `W2_single_string` | `0.981` | `1.036` | `54.75 ms` (`18.3 MiB/s`) | `262.1 MiB` (`+206.82 MiB`) |

- **Sweep B Adversary (`c = 1` B chunks):** At `c = 1` B on `1 MiB` `W2_single_string`, `Mode G` finishes in **`24.51 ms`** (Rust) and **`79.68 ms`** (TypeScript) by bounding emitted string bytes to $\le 4S$, whereas `Mode E` (`EveryChunk`) requires `549.8 GB` of analytical output (`> 256 MiB` preflight cap, emitted as `skipped_analytical_budget`). On bounded `16 KiB` `W1` at `c = 1` B, stateless full-prefix re-parsing takes `56.75 ms` (Rust) and `82.41 ms` (TypeScript)—slower on `16 KiB` than `Mode G` on `1 MiB` (`64x` larger input) in Rust (`55.34 ms`).

### `v0.2.0` Schema Streaming & RFC 6902/7396 Engine Scaling (`W5` & `W6`, `16 KiB..1 MiB`)

| Runtime | Workload | Mode | OLS Log-Log Slope $\hat{\alpha}$ | `1 MiB` Median Wall | `1 MiB` Throughput | `1 MiB` Process `VmHWM` (`ΔVmHWM`) |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| **Rust** | `W5_schema_toolcall_stream` | `schema_stream` (`c = 512` B) | `0.909` | `76.38 ms` | `13.1 MiB/s` | `12.2 MiB` (`+9.31 MiB`) |
| **Rust** | `W6_rfc6902_diff_apply_merge` | `diff_apply_merge` | `1.144` | `147.94 ms` | `6.8 MiB/s` | `101.1 MiB` (`+98.27 MiB`) |
| **TypeScript** | `W5_schema_toolcall_stream` | `schema_stream` (`c = 512` B) | `0.947` | `209.11 ms` | `4.8 MiB/s` | `231.3 MiB` (`+175.82 MiB`) |
| **TypeScript** | `W6_rfc6902_diff_apply_merge` | `diff_apply_merge` | `0.939` | `1225.22 ms` | `0.8 MiB/s` | `474.1 MiB` (`+418.92 MiB`) |

```bash
# Reproduce full Rust + TypeScript measurements and regenerate both SVG plates:
cargo run --release --offline --locked -p pjp-cli -- bench --suite full --json-out benchmarks/bench-results-rust.json
npm --prefix packages/partial-json-patch run bench:full -- --json-out ../../benchmarks/bench-results-ts.json
python3 -I -B scripts/render_bench_svg.py
```

## Rust Library Usage

```rust
use partial_json_patch::{
    apply_full_patch, diff_rfc6902_with_inverse, DiffOptions, FullPatchLimits, ParserConfig,
    PartialJsonPatcher, ReplayEngine, ReplayLimits, SchemaLimits, SchemaSpec,
    SchemaToolCallPatcher,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Streaming partial-JSON parsing + bounded incremental replay:
    let mut patcher = PartialJsonPatcher::new(ParserConfig::default());
    let mut replay = ReplayEngine::new(ReplayLimits::default());
    let out1 = patcher.push(b"{\"file\":\"a.rs\",\"note\":\"ok \xF0\x9F")?;
    replay.apply_ops(&out1.patches.ops)?;
    let out2 = patcher.push(b"\x98\x80\",\"lines\":42}")?;
    replay.apply_ops(&out2.patches.ops)?;
    let (final_batch, verified_doc) = patcher.finish()?;
    replay.apply_ops(&final_batch.ops)?;
    assert_eq!(
        replay.document().to_canonical_json(),
        verified_doc.as_ref().unwrap().to_canonical_json()
    );

    // 2. Linear-time bidirectional RFC 6902 diff + transactional apply:
    let from_doc = verified_doc.unwrap().into_value();
    let mut to_parser = PartialJsonPatcher::new(ParserConfig::default());
    to_parser.push(b"{\"file\":\"a.rs\",\"lines\":99,\"note\":\"done\"}")?;
    let (_, to_verified) = to_parser.finish()?;
    let to_doc = to_verified.unwrap().into_value();
    let bidir = diff_rfc6902_with_inverse(&from_doc, &to_doc, DiffOptions::default())?;
    let forward_res = apply_full_patch(&from_doc, &bidir.forward, FullPatchLimits::default())?;
    let inverse_res = apply_full_patch(&to_doc, &bidir.inverse, FullPatchLimits::default())?;
    assert_eq!(forward_res.to_canonical_json(), to_doc.to_canonical_json());
    assert_eq!(inverse_res.to_canonical_json(), from_doc.to_canonical_json());

    // 3. Schema-guided streaming tool-call validation & in-flight-aware default completion:
    let schema = SchemaSpec::from_json_bytes(
        br#"{"type":"object","properties":{"query":{"type":"string","minLength":1},"limit":{"type":"integer","default":10}},"required":["query","limit"],"additionalProperties":false}"#,
        SchemaLimits::default(),
    )?;
    let mut tool = SchemaToolCallPatcher::with_defaults(schema);
    tool.push(b"{\"query\":\"rust\",\"limit\":1")?;
    // `/limit` is in-flight so default `10` is NOT injected over it:
    let report = tool.snapshot_completed().unwrap()?;
    assert!(report.filled_defaults.is_empty());
    tool.push(b"5}")?;
    let done = tool.finish()?;
    assert_eq!(done.document.unwrap().to_canonical_json(), "{\"limit\":15,\"query\":\"rust\"}");
    Ok(())
}
```

## TypeScript Library Usage

```ts
import {
  PartialJsonPatcher,
  ReplayEngine,
  SchemaSpec,
  SchemaToolCallPatcher,
  applyFullPatch,
  diffRfc6902WithInverse,
  isVerifiedDocument,
  serializeCanonicalJson,
} from "partial-json-patch";

// 1. Streaming UTF-8 / UTF-16 parse + bounded replay:
const patcher = new PartialJsonPatcher({
  outputMode: "patches-only",
  stringEmitMode: { kind: "geometric-coalesced", minDeltaBytes: 64 },
});
const replay = new ReplayEngine();
for (const chunk of [
  new TextEncoder().encode('{"query":"stream '),
  new Uint8Array([0xf0, 0x9f]),
  new Uint8Array([0x98, 0x80, 0x22, 0x7d]),
]) {
  replay.applyOps(patcher.push(chunk).patches.ops);
}
const { patches: doneBatch, document: verified } = patcher.finish();
replay.applyOps(doneBatch.ops);
console.assert(isVerifiedDocument(verified));

// 2. Bidirectional RFC 6902 diff + transactional apply:
const bidir = diffRfc6902WithInverse(
  { a: 1, items: [10, 20] },
  { a: 2, items: [10, 30, 40] },
  { emitTestGuards: true },
);
console.assert(
  serializeCanonicalJson(applyFullPatch({ a: 1, items: [10, 20] }, bidir.forward)) ===
    '{"a":2,"items":[10,30,40]}',
);

// 3. Schema-guided tool-call streaming:
const spec = SchemaSpec.fromJsonBytes(
  '{"type":"object","properties":{"q":{"type":"string","minLength":1},"limit":{"type":"integer","default":10}},"required":["q","limit"],"additionalProperties":false}',
);
const tool = new SchemaToolCallPatcher(spec);
tool.pushText('{"q":"search","limit":25}');
const finished = tool.finish();
console.assert(finished.document?.toCanonicalJson() === '{"limit":25,"q":"search"}');
```

## CLI Usage (`pjp`)

All `pjp` subcommands use fallible stderr/stdout writers (zero panics on broken pipes `EPIPE` or `/dev/full`) and bounded streaming line readers (`O(max_line_bytes)` memory).

```bash
# 1. Stream chunked SSE JSON events (Mode A) or envelope fragments (Mode B) into bounded NDJSON batches:
cargo run --offline --locked -p pjp-cli -- stream \
  --input-format sse-events --chunk-size 4 \
  fixtures/sse_envelopes/mode_a_two_scalars.sse > patches.ndjson

# 2. Stream schema-guided typed SchemaEvents (defaults to RejectDuplicate, RawLexeme, and --max-emitted-bytes 268435456):
cargo run --offline --locked -p pjp-cli -- stream \
  --input-format sse-envelope --sse-preset openai \
  --schema tool_schema.json --max-emitted-bytes 268435456 \
  fixtures/sse_envelopes/openai_single_tool.sse

# 3. Replay untrusted NDJSON patch batches (add/replace whitelist + finite shift & byte caps):
cargo run --offline --locked -p pjp-cli -- replay --max-array-shifts 8388608 patches.ndjson

# 4. Generate RFC 6902 / bidirectional / RFC 7396 merge diffs (two-file or bounded --jsonl, --max-output-bytes defaults to 268435456):
cargo run --offline --locked -p pjp-cli -- diff --max-output-bytes 268435456 from.json to.json > patch.json
cargo run --offline --locked -p pjp-cli -- diff --inverse --emit-test-guards from.json to.json
cargo run --offline --locked -p pjp-cli -- diff --merge-patch from.json to.json > merge.json
cargo run --offline --locked -p pjp-cli -- diff --jsonl --max-line-bytes 65536 stream.jsonl

# 5. Apply full RFC 6902 patches (atomic rollback on TestFailed + clone/traversal caps) or RFC 7396 merge patches:
cargo run --offline --locked -p pjp-cli -- apply --patch patch.json --max-tx-cloned-bytes 1048576 from.json
cargo run --offline --locked -p pjp-cli -- apply --merge-patch --patch merge.json from.json

# 6. Validate raw JSON or bounded JSONL streams with optional JSON Schema (verdict-only tracking, bounded completed_pointers sample, --max-input-bytes & --max-output-bytes enforced):
cargo run --offline --locked -p pjp-cli -- validate --schema tool_schema.json --jsonl records.jsonl

# 7. Inspect syntactic RFC 8259 prefix closure in bounded memory:
printf '{"partial":"val' | cargo run --offline --locked -p pjp-cli -- close -

# 8. Run smoke benchmark suite:
cargo run --release --offline --locked -p pjp-cli -- bench --suite smoke
```

> **Note on `pjp replay`:** `pjp replay` verifies patch-log completeness (`"phase":"complete"` unless `--allow-provisional` is passed), monotone `doc_index`/`seq` framing, and bounded RFC 6902 `add`/`replace` replay validity; it does not prove that an arbitrary synthetic patch log originated from `pjp stream`.

## Offline Verification & Hygiene

```bash
PJP_REQUIRE_MSRV=1 ./scripts/verify.sh && PJP_STRICT_TREE=1 ./scripts/check_hygiene.sh
```

## License

MIT — see [`LICENSE`](./LICENSE).
