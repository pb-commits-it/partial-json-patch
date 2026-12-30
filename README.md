# `partial-json-patch`

Zero-runtime-dependency Rust workspace (`partial-json-patch` crate + `pjp` CLI) and TypeScript package (`partial-json-patch`) for incremental $\Theta(n + m)$ streaming partial-JSON parsing, deterministic RFC 6902 diff emission (`add` / `replace`), syntactic RFC 8259 prefix closure, and strict-UTF-8 Server-Sent Events (`text/event-stream`) extraction.

![Measured Streaming Linearity and Chunk-Size Scaling](./assets/bench-sweeps.svg)

## Core Guarantees & Capabilities

- **Incremental $\Theta(n + m)$ byte-state automaton:** Consumes arbitrarily partitioned UTF-8 byte slices (`&[u8]` / `Uint8Array`, plus strict UTF-16 code-unit pair validation in TypeScript `pushText(string)`) without re-lexing prior prefixes from byte `0`. Preserves authored `U+FFFD` (`0xEF 0xBF 0xBD` and `\uFFFD`) verbatim while never inventing `U+FFFD` on ill-formed UTF-8 or unpaired UTF-16 surrogates.
- **Selectable output channels (`OutputMode`):**
  - `PatchesOnly` / `"patches-only"` (default): RFC 6902 JSON Patch batches starting from `null` (initial operation always `add` at root `""`), defaulting to `GeometricCoalesced { min_delta_bytes: 64 }` (prompt first nonempty string preview, $\le 4S$ total emitted value bytes per string leaf across any chunking, plus `EveryChunk`, `Atomic`, and caller-driven `flush_pending()` / `flushPending()`).
  - `EventsOnly` / `"events-only"`: Path-free typed `StreamEvent`s with monotonic per-occurrence `id` and `StringAppend { id, delta }` suffixes.
  - `PatchesAndEvents` / `"patches-and-events"`: Shared preflight wire-byte accounting across both channels.
- **Compile-time & private-branded state separation:** On-demand `ProvisionalSnapshot` (`Pending` strictly distinct from `Value(null)`) is separated from `VerifiedDocument` (guarded by private tuple field in Rust and `#verifiedBrand` private class field in TypeScript, constructed solely by `finish()`). Raw numeric lexemes in TypeScript use `RawNumber` (`#lexeme` private class field), avoiding collision with user JSON objects such as `{"$rawNumber":"5"}`.
- **Prototype-safe own-data-property traversal & checked RFC 6902 replay:** TypeScript tree construction, syntactic closure, and `applyPatchBatch` validate plain-object/array containers and own enumerable data descriptors at every path step and write properties via `Object.defineProperty`, failing closed on unowned `/__proto__/x`, `/constructor/prototype/x`, or `/toString/x` traversal. Array operations validate strict RFC 6901/6902 indices (`0`, `[1-9][0-9]*`, or `-` for terminal `add`), displace suffix slots via bounds-checked shifting capped by a finite per-session logical forward shift budget (`8,388,608` default, inclusive domain `0..=9,007,199,254,740,991`, no rollback refunds) without sparse arrays or panics, and leave target state unchanged on error. TypeScript `BatchLogReplayer.finish()` is terminal (`open` / `failed` / `closed`), relinquishing mutable ownership before returning results and rejecting later calls with `ReplayClosed`.
- **Strict-UTF-8 SSE deframer (`SseJsonPatcher`):**
  - **Mode A (`JsonPerEvent` / `jsonPerEvent`):** One complete JSON document per dispatched SSE `data:` event with monotone `doc_index` (`0, 1, ...`), per-event `CompletedSseDocument`, and independent per-document replay.
  - **Mode B (`EnvelopePointer` / `envelopePointer`):** Single logical JSON stream assembled from string deltas at an RFC 6901 pointer, guarded *before* forwarding bytes by `discriminator_pointer` (`BindFirstScalar` or `Exact`) and singleton-array checks.
  - **Application EOF policy:** Defaults to fail-closed `SseEofPolicy::StrictError` (stricter than browser `EventSource`); opt-in `DiscardIncompleteTail` drops unfinished valid-UTF-8 SSE tails while still failing closed (`InvalidUtf8`) on truncated multi-byte UTF-8 sequences.

## Cost Model, Memory & Untrusted Stream Guidance

- **Pointer & preflight output bounds:** Escaped ancestor RFC 6901 pointers contribute $B_{\text{ptr}} = \sum_j P_j$ bytes, which container depth alone does not bound. `ParserLimits` tracks escaped pointer length in *every* `OutputMode` (`max_pointer_bytes = 64 KiB` default) and checks cumulative compact UTF-8 JSON item wire bytes preflight before allocating (`max_emitted_bytes = 256 MiB` default, counting full item JSON including braces: `31` bytes fixed overhead for `add` and `35` bytes for `replace`; NDJSON batch envelopes are split on item boundaries to fit `max_replay_line_bytes = 32 MiB`).
- **DOM retention & pathological tiny containers:** Retaining an in-memory value tree (`retain_document_tree: true` / `retainDocumentTree: true`) allocates per-container structures (`BTreeMap`/`Vec` in Rust; V8 JS objects/arrays in TypeScript). No universal `6–10x` heap upper bound holds across runtimes: pathological inputs with many tiny containers (such as `[{},{},...]`) incur substantially higher per-object allocator overhead than string-heavy documents, and measured process `VmHWM` reflects runtime/allocator high-water marks rather than analytical payload size. For untrusted or large streams that consume incremental patches or events, set **`retain_document_tree: false`** (`retainDocumentTree: false`, used by default in `pjp stream`), keeping parser state proportional to active ancestor depth, the current scalar buffer, and open-object key sets.
- **On-demand snapshots, incremental replay cost model & finite caps:** `snapshot_provisional()` / `snapshotProvisional()` clones the active prefix in $\Theta(|D_{\text{prefix}}|)$ time and memory per call—invoke it on demand rather than per chunk. Convenience one-shot helpers (`apply_patch_ops*` / `applyPatchBatch`) copy their input document once to return an owned value. Reusing a single persistent `ReplayEngine` (or `BatchLogReplayer` for NDJSON batch logs) avoids a full copy of the accumulated document per batch; it still parses incoming NDJSON, decodes paths, looks up keys, validates and copies values, and may traverse a replaced or overwritten subtree to compute canonical byte length (linear in that subtree's serialized size). Array insertions separately displace suffix slots (`n - i`, capped per session across all child paths by `ArrayShiftLimit` / `ReplayLimits.maxArrayShifts` / `--max-array-shifts`, default `8,388,608`, domain `0..=9,007,199,254,740,991`), and transactional rollback may shift them back in reverse without refunding spent shifts. Direct `ReplayEngine.document` is a live borrowed view (not a detached snapshot): TypeScript callers must neither mutate it or its nested data nor assume cross-call reference stability (untrusted data means parsed JSON, not hostile same-realm code). Memory includes live and retained documents, input, new values, and the undo journal. Configured limits are finite policy knobs for individual cost components—there is no unconditional $O(\text{ops})$, CPU, wall-time, allocation-growth, or cross-session aggregate guarantee.
- **Compatibility & migration (`0.2.0` target):** Enforcing a finite default array-shift budget (`8,388,608`), making TypeScript `BatchLogReplayer.finish()` terminal (`ReplayClosed`), and extending `ReplayError` / `ReplayErrorCode` (`MaxArrayShiftsExceeded`, `ReplayClosed`) target a `0.2.0` compatibility boundary (current manifests remain at `0.1.0` until a separate packaging release). Migration notes:
  - Configure TypeScript log shift budgets under nested `new BatchLogReplayer({ limits: { maxArrayShifts: 100_000 } })` (top-level `maxArrayShifts` on `ReplayOptions` is rejected with `ReplayConfigError`); in Rust use `BatchLogReplayer::with_shift_limit(opts, ArrayShiftLimit::new(100_000)?)` or `BatchLogReplayer::replay_reader_with_shift_limit(...)`.
  - Start a fresh `ReplayEngine` or `BatchLogReplayer` per independent workload (the session shift meter never resets across documents, root replacements, or sequences).
  - Trusted workloads needing more forward array shifts can pass a larger finite budget up to `9,007,199,254,740,991` via `ArrayShiftLimit::new(...)`, `limits.maxArrayShifts`, or `pjp replay --max-array-shifts N`.
- **Duplicate keys & surrogates:** Default `LastWins` compares decoded Unicode scalar keys (`"a"` == `"\u0061"`) and keeps the prior value in replay until its replacement is emitted. Security-sensitive consumers should configure `RejectDuplicate` + `RejectLoneSurrogates` and act only on `VerifiedDocument`.

## Measured Benchmark Summary

> **Scope note:** These streaming parser benchmarks measure incremental parsing and emission (`PartialJsonPatcher`), not `ReplayEngine` / `BatchLogReplayer` replay costs.

Recorded single-threaded on an AMD Ryzen 7 9700X (`Linux x86_64`, `rustc 1.100.1`, `Node.js v24.8.0`), seed `0x504A503632`, fresh subprocess per cell for isolated `/proc/self/status` `VmHWM`, `256 MiB` preflight analytical byte-work cell cap:

- **Artifacts:** `benchmarks/bench-results-rust.json` (SHA-256 `19cecf494f95ce80402a64be65623ded76c131c2314c6ed41f33dac77495444c`), `benchmarks/bench-results-ts.json` (SHA-256 `b100ae69cde536ae2c0fabfded2627303ee74d8e3d6ad05ba91a04cad79a7f5d`), `assets/bench-sweeps.svg` (SHA-256 `968a3100f08d8dd9f5aa310cf12802e6c75c72d78758b0e94ff078559a4688a4`).
- **Sweep A Input-Size Linearity (`64 KiB..4 MiB`, `c = 512` B, target OLS log-log slope $\hat{\alpha} \le 1.10$):**

| Runtime | Workload | `Mode P` (`EventsOnly`) Slope $\hat{\alpha}$ | `Mode G` (`GeometricCoalesced(64)` + NDJSON) Slope $\hat{\alpha}$ | `1 MiB` `Mode G` Median Wall (`c = 512` B) | `1 MiB` `Mode G` Process `VmHWM` (`ΔVmHWM`) |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **Rust** | `W1_structured_records` | `0.996` | `0.997` | `30.11 ms` (`33.2 MiB/s`) | `4.0 MiB` (`+1.21 MiB`) |
| **Rust** | `W2_single_string` | `1.001` | `1.037` | `8.45 ms` (`118.3 MiB/s`) | `9.7 MiB` (`+6.92 MiB`) |
| **TypeScript** | `W1_structured_records` | `0.985` | `0.998` | `79.27 ms` (`12.6 MiB/s`) | `86.9 MiB` (`+32.96 MiB`) |
| **TypeScript** | `W2_single_string` | `0.982` | `1.063` | `50.59 ms` (`19.8 MiB/s`) | `261.6 MiB` (`+208.17 MiB`) |

- **Sweep B Adversary (`c = 1` B chunks):** At `c = 1` B on `1 MiB` `W2_single_string`, `Mode G` finishes in **`17.20 ms`** (Rust) and **`77.31 ms`** (TypeScript) by bounding emitted string bytes to $\le 4S$, whereas `Mode E` (`EveryChunk`) requires `549.8 GB` of analytical output (`> 256 MiB` preflight cap, emitted as `skipped_analytical_budget`). On bounded `16 KiB` `W1` at `c = 1` B, stateless full-prefix re-parsing already takes `61.70 ms` (Rust) and `67.23 ms` (TypeScript)—slower on `16 KiB` than `Mode G` on `1 MiB` (`64x` larger input) in Rust (`49.84 ms`).

```bash
# Reproduce full Sweep A + Sweep B measurements and regenerate the SVG plot:
cargo run --release --offline --locked -p pjp-cli -- bench --suite full --json-out benchmarks/bench-results-rust.json
npm --prefix packages/partial-json-patch run bench:full -- --json-out ../../benchmarks/bench-results-ts.json
python3 scripts/render_bench_svg.py
```

## Rust Library Usage

```rust
use partial_json_patch::{ParserConfig, PartialJsonPatcher, ReplayEngine, ReplayLimits};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut patcher = PartialJsonPatcher::new(ParserConfig::default());
    // Reuse a single ReplayEngine across streaming chunks to avoid per-batch whole-document copies
    // (subject to finite per-session op, depth, byte, and array-shift limits):
    let mut replay = ReplayEngine::new(ReplayLimits::default());

    let out1 = patcher.push(b"{\"file\":\"a.rs\",\"note\":\"ok \xF0\x9F")?;
    assert!(out1.patches.seq.is_some());
    replay.apply_ops(&out1.patches.ops)?;

    let out2 = patcher.push(b"\x98\x80\",\"lines\":42}")?;
    replay.apply_ops(&out2.patches.ops)?;

    let (final_batch, verified_doc) = patcher.finish()?;
    replay.apply_ops(&final_batch.ops)?;
    assert!(final_batch.is_complete());
    assert_eq!(
        replay.document().to_canonical_json(),
        "{\"file\":\"a.rs\",\"lines\":42,\"note\":\"ok 😀\"}"
    );
    assert_eq!(
        verified_doc.unwrap().to_canonical_json(),
        "{\"file\":\"a.rs\",\"lines\":42,\"note\":\"ok 😀\"}"
    );
    Ok(())
}
```

## TypeScript Library Usage

```ts
import { PartialJsonPatcher, ReplayEngine, isVerifiedDocument } from "partial-json-patch";

const patcher = new PartialJsonPatcher({
  outputMode: "patches-only",
  stringEmitMode: { kind: "geometric-coalesced", minDeltaBytes: 64 },
});

// Reuse a single ReplayEngine across streaming chunks to avoid per-batch whole-document copies
// (`replay.document` is a live borrowed view; subject to finite per-session caps):
const replay = new ReplayEngine();
for (const chunk of [
  new TextEncoder().encode('{"query":"stream '),
  new Uint8Array([0xf0, 0x9f]),
  new Uint8Array([0x98, 0x80, 0x22, 0x7d]),
]) {
  const { patches } = patcher.push(chunk);
  replay.applyOps(patches.ops);
}

const { patches: doneBatch, document: verified } = patcher.finish();
replay.applyOps(doneBatch.ops);
console.assert(isVerifiedDocument(verified));
console.assert(JSON.stringify(replay.document) === '{"query":"stream 😀"}');
```

## CLI Usage (`pjp`)

```bash
# 1. Stream chunked SSE JSON events (Mode A) or envelope fragments (Mode B) into bounded NDJSON batches:
cargo run --offline --locked -p pjp-cli -- stream \
  --input-format sse-events \
  --chunk-size 4 \
  fixtures/sse_envelopes/mode_a_two_scalars.sse > patches.ndjson

printf 'data: {"id":0,"frag":"{\\"q\\":\\"ru"}\n\ndata: {"id":0,"frag":"st\\"}"}\n\ndata: [DONE]\n\n' | \
  cargo run --offline --locked -p pjp-cli -- stream \
    --input-format sse-envelope \
    --sse-pointer /frag \
    --sse-discriminator /id - > envelope_patches.ndjson

# 2. Safely replay untrusted NDJSON patch batches (add/replace whitelist, checked array
#    indices, line/op/depth/doc-byte/array-shift caps, and terminal phase="complete" check):
cargo run --offline --locked -p pjp-cli -- replay --max-array-shifts 8388608 patches.ndjson
cargo run --offline --locked -p pjp-cli -- replay envelope_patches.ndjson

# 3. Inspect syntactic RFC 8259 prefix closure (pending vs provisional vs complete):
printf '{"partial":"val' | cargo run --offline --locked -p pjp-cli -- close -

# 4. Run smoke benchmark suite (< 5 s):
cargo run --release --offline --locked -p pjp-cli -- bench --suite smoke
```

> **Note on `pjp replay`:** `pjp replay` verifies patch-log completeness (`"phase":"complete"` unless `--allow-provisional` is passed), monotone `doc_index`/`seq` framing, and bounded RFC 6902 replay validity; it does not prove that an arbitrary synthetic patch log originated from `pjp stream`.

## Offline Verification & Hygiene

```bash
./scripts/verify.sh && ./scripts/check_hygiene.sh
```

## License

MIT — see [`LICENSE`](./LICENSE).
