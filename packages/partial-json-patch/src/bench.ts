/**
 * Reproducible two-sweep Node.js / TypeScript benchmark harness.
 *
 * Mirrors `crates/pjp-cli/src/bench_harness.rs` with:
 * - Deterministic seed `0x504A503632` workloads (`W1`..`W4`)
 * - Modes `mode_p`, `mode_g` (forcing V8 string flattening via UTF-8 `Buffer.write`),
 *   `mode_e`, `full_prefix_baseline`, and `batch_ceiling` (`JSON.parse`)
 * - `256 MiB` (`268,435,456` B) preflight analytical byte-work cap
 * - Fresh child process per active cell (`--single-cell`) reading `/proc/self/status` `VmHWM`
 * - Thermal-pause contamination rejection via `PJP_GUARD_STATE_FILE`
 */

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import process from "node:process";
import { fileURLToPath } from "node:url";

import {
  DEFAULT_REPLAY_LIMITS,
  PartialJsonPatcher,
  RawNumber,
  SchemaSpec,
  SchemaToolCallPatcher,
  SseEnvelopeConfig,
  SseJsonPatcher,
  applyFullPatch,
  applyMergePatch,
  cloneJsonValue,
  defineOwnDataProperty,
  diffRfc6902,
  generateMergePatch,
  serializeCanonicalJson,
  serializeFullPatchOps,
  serializeSchemaEvent,
  utf8ByteLength,
  writeBoundedNdjsonLines,
  type JsonObject,
  type JsonValue,
  type StringEmitMode,
} from "./index.js";
import { sortedOwnDataKeys } from "./value.js";

export const ANALYTICAL_BUDGET_BYTES = 268_435_456n; // 256 MiB
const WORKLOAD_SEED = 0x504a_5036_32n;

export type WorkloadId =
  | "W1_structured_records"
  | "W2_single_string"
  | "W3_utf8_escapes_surrogates"
  | "W4_sse_toolcall"
  | "W5_schema_toolcall_stream"
  | "W6_rfc6902_diff_apply_merge";

export type BenchMode =
  | "mode_p"
  | "mode_g"
  | "mode_e"
  | "full_prefix_baseline"
  | "batch_ceiling"
  | "schema_stream"
  | "diff_apply_merge";

export interface CellSpec {
  readonly sweep: string;
  readonly workload: WorkloadId;
  readonly mode: BenchMode;
  readonly inputBytes: number;
  readonly chunkBytes: number;
}

export interface CellResult {
  readonly status: "ok" | "skipped_analytical_budget";
  readonly sweep: string;
  readonly language: "typescript";
  readonly mode: BenchMode;
  readonly workload: WorkloadId;
  readonly input_stream_bytes: number;
  readonly inner_json_bytes: number;
  readonly chunk_size_bytes: number;
  readonly chunk_count: number;
  readonly analytical_work_bytes: number;
  readonly analytical_emitted_bytes: number;
  readonly emitted_ops_or_events: number;
  readonly serialized_output_bytes: number;
  readonly output_to_input_ratio: number;
  readonly median_wall_ns: number;
  readonly p25_wall_ns: number;
  readonly p75_wall_ns: number;
  readonly min_wall_ns: number;
  readonly max_wall_ns: number;
  readonly median_in_memory_wall_ns: number;
  readonly median_thread_cpu_ns: number;
  readonly ns_per_input_byte: number;
  readonly ns_per_emitted_byte: number;
  readonly input_throughput_mib_s: number;
  readonly process_vmhwm_bytes: number;
  readonly delta_vmhwm_bytes: number;
  readonly discarded_pause_iterations: number;
}

class SplitMix64 {
  private s: bigint;
  constructor(seed: bigint) {
    this.s = seed & 0xffff_ffff_ffff_ffffn;
  }
  nextU64(): bigint {
    this.s = (this.s + 0x9e37_79b9_7f4a_7c15n) & 0xffff_ffff_ffff_ffffn;
    let z = this.s;
    z = ((z ^ (z >> 30n)) * 0xbf58_476d_1ce4_e5b9n) & 0xffff_ffff_ffff_ffffn;
    z = ((z ^ (z >> 27n)) * 0x94d0_49bb_1331_11ebn) & 0xffff_ffff_ffff_ffffn;
    return (z ^ (z >> 31n)) & 0xffff_ffff_ffff_ffffn;
  }
}

export function generateWorkload(
  workload: WorkloadId,
  targetBytes: number,
): { bytes: Uint8Array; innerJsonBytes: number } {
  const rng = new SplitMix64(WORKLOAD_SEED ^ BigInt(targetBytes));
  const enc = new TextEncoder();

  if (workload === "W1_structured_records") {
    const out = new Uint8Array(targetBytes);
    out[0] = 0x5b;
    let pos = 1;
    let idx = 0;
    while (true) {
      const score = (Number(rng.nextU64() % 10_000n) / 10).toFixed(1);
      const active = (idx & 1) === 0 ? "true" : "false";
      const recStr = `{"id":${idx},"name":"rec_${String(idx).padStart(6, "0")}","active":${active},"score":${score},"tags":["alpha","beta"]}`;
      const recBytes = enc.encode(recStr);
      const sep = idx > 0 ? 1 : 0;
      if (pos + sep + recBytes.length + 1 > targetBytes) break;
      if (sep === 1) {
        out[pos] = 0x2c;
        pos += 1;
      }
      out.set(recBytes, pos);
      pos += recBytes.length;
      idx += 1;
    }
    out.fill(0x20, pos, targetBytes - 1);
    out[targetBytes - 1] = 0x5d;
    return { bytes: out, innerJsonBytes: targetBytes };
  }

  if (workload === "W2_single_string") {
    const out = new Uint8Array(targetBytes);
    out[0] = 0x22;
    for (let i = 0; i < targetBytes - 2; i += 1) {
      out[1 + i] = 0x61 + (i % 26);
    }
    out[targetBytes - 1] = 0x22;
    return { bytes: out, innerJsonBytes: targetBytes };
  }

  if (workload === "W3_utf8_escapes_surrogates") {
    const tokens = [
      enc.encode('"café_€_😀_\\n_\\"_\\uD83D\\uDE00"'),
      enc.encode('"αβγ_\\t_\\\\_\\u0041_🚀"'),
      enc.encode('"line1\\r\\nline2_\\uD83D\\uDE80_end"'),
    ];
    const out = new Uint8Array(targetBytes);
    out[0] = 0x5b;
    let pos = 1;
    let idx = 0;
    while (true) {
      const tok = tokens[Number(rng.nextU64() % BigInt(tokens.length))]!;
      const sep = idx > 0 ? 1 : 0;
      if (pos + sep + tok.length + 1 > targetBytes) break;
      if (sep === 1) {
        out[pos] = 0x2c;
        pos += 1;
      }
      out.set(tok, pos);
      pos += tok.length;
      idx += 1;
    }
    out.fill(0x20, pos, targetBytes - 1);
    out[targetBytes - 1] = 0x5d;
    return { bytes: out, innerJsonBytes: targetBytes };
  }

  if (workload === "W5_schema_toolcall_stream") {
    const kinds = ["patch", "create", "delete"] as const;
    const prefix = enc.encode('{"tool":"batch_edit","version":2,"items":[');
    const out = new Uint8Array(targetBytes);
    out.set(prefix, 0);
    let pos = prefix.length;
    let idx = 0;
    while (true) {
      const lines = Number(rng.nextU64() % 5000n) + 1;
      const kind = kinds[idx % kinds.length]!;
      const recStr = `{"id":${idx},"path":"src/mod_${String(idx).padStart(5, "0")}.rs","lines":${lines},"kind":"${kind}"}`;
      const recBytes = enc.encode(recStr);
      const sep = idx > 0 ? 1 : 0;
      if (pos + sep + recBytes.length + 2 > targetBytes) break;
      if (sep === 1) {
        out[pos] = 0x2c;
        pos += 1;
      }
      out.set(recBytes, pos);
      pos += recBytes.length;
      idx += 1;
    }
    out.fill(0x20, pos, targetBytes - 2);
    out[targetBytes - 2] = 0x5d;
    out[targetBytes - 1] = 0x7d;
    return { bytes: out, innerJsonBytes: targetBytes };
  }

  if (workload === "W6_rfc6902_diff_apply_merge") {
    const prefix = enc.encode('{"meta":{"rev":1,"env":"prod"},"records":{');
    const out = new Uint8Array(targetBytes);
    out.set(prefix, 0);
    let pos = prefix.length;
    let idx = 0;
    while (true) {
      const v = Number(rng.nextU64() % 100_000n);
      const flag = (idx & 1) === 0 ? "true" : "false";
      const recStr = `"r${String(idx).padStart(5, "0")}":{"v":${v},"tag":"t_${String(idx % 32).padStart(2, "0")}","flag":${flag}}`;
      const recBytes = enc.encode(recStr);
      const sep = idx > 0 ? 1 : 0;
      if (pos + sep + recBytes.length + 2 > targetBytes) break;
      if (sep === 1) {
        out[pos] = 0x2c;
        pos += 1;
      }
      out.set(recBytes, pos);
      pos += recBytes.length;
      idx += 1;
    }
    out.fill(0x20, pos, targetBytes - 2);
    out[targetBytes - 2] = 0x7d;
    out[targetBytes - 1] = 0x7d;
    return { bytes: out, innerJsonBytes: targetBytes };
  }

  // W4_sse_toolcall
  const doneFrame = enc.encode("data: [DONE]\r\n\r\n");
  const envPrefix = enc.encode(
    'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"',
  );
  const envSuffix = enc.encode('"}}]}}]}\r\n\r\n');
  const closeFrameLen = envPrefix.length + 2 + envSuffix.length;

  const chunks: Uint8Array[] = [];
  let framesLen = 0;
  let innerBytes = 0;
  const pushFrag = (rawJson: string, escapedInEnv: string): void => {
    const mid = enc.encode(escapedInEnv);
    chunks.push(envPrefix, mid, envSuffix);
    framesLen += envPrefix.length + mid.length + envSuffix.length;
    innerBytes += rawJson.length;
  };

  pushFrag('{"items":[', '{\\"items\\":[');
  let idx = 0;
  while (true) {
    const rawTok =
      idx === 0
        ? `"item_${String(idx).padStart(5, "0")}"`
        : `,"item_${String(idx).padStart(5, "0")}"`;
    const escTok = rawTok.replace(/"/g, '\\"');
    const candLen = envPrefix.length + escTok.length + envSuffix.length;
    if (framesLen + candLen + closeFrameLen + doneFrame.length + 4 > targetBytes) break;
    pushFrag(rawTok, escTok);
    idx += 1;
  }
  pushFrag("]}", "]}");
  chunks.push(doneFrame);
  framesLen += doneFrame.length;

  const out = new Uint8Array(targetBytes);
  let writePos = 0;
  const rem = targetBytes - framesLen;
  if (rem >= 2) {
    out[0] = 0x3a;
    out.fill(0x70, 1, rem - 1);
    out[rem - 1] = 0x0a;
    writePos = rem;
  } else if (rem === 1) {
    out[0] = 0x0a;
    writePos = 1;
  }
  for (const ch of chunks) {
    out.set(ch, writePos);
    writePos += ch.length;
  }
  return { bytes: out, innerJsonBytes: innerBytes };
}

const W5_SCHEMA_JSON =
  '{"type":"object","properties":{"tool":{"type":"string","minLength":1,"maxLength":64},"version":{"type":"integer","minimum":1,"maximum":10},"items":{"type":"array","items":{"type":"object","properties":{"id":{"type":"integer","minimum":0},"path":{"type":"string","minLength":1,"maxLength":128},"lines":{"type":"integer","minimum":0,"maximum":100000},"kind":{"type":"string","enum":["patch","create","delete"]}},"required":["id","path","lines","kind"],"additionalProperties":false}}},"required":["tool","version","items"],"additionalProperties":false}';

function buildW6DocPairTs(fromBytes: Uint8Array): { fromDoc: JsonValue; toDoc: JsonValue } {
  const p = new PartialJsonPatcher({
    outputMode: "events-only",
    stringEmitMode: { kind: "atomic" },
    duplicateKeyPolicy: "reject-duplicate",
    numberMode: "raw-lexeme",
    retainDocumentTree: true,
    limits: { maxEmittedBytes: Number.MAX_SAFE_INTEGER },
  });
  p.push(fromBytes);
  const fromDoc = p.finish().document!.value;
  const toDoc = cloneJsonValue(fromDoc) as JsonObject;
  const meta = toDoc["meta"] as JsonObject;
  defineOwnDataProperty(meta, "rev", new RawNumber("2"));
  const records = toDoc["records"] as JsonObject;
  const keys = sortedOwnDataKeys(records);
  const toRemove: string[] = [];
  for (let idx = 0; idx < keys.length; idx += 1) {
    const k = keys[idx]!;
    if (idx % 50 === 1) {
      toRemove.push(k);
    } else if (idx % 10 === 0) {
      const rec = records[k] as JsonObject;
      defineOwnDataProperty(rec, "v", new RawNumber(String(idx + 999_000)));
    }
  }
  for (const k of toRemove) {
    delete records[k];
  }
  const addCount = Math.max(1, Math.floor(keys.length / 50));
  for (let a = 0; a < addCount; a += 1) {
    const rec: JsonObject = {};
    defineOwnDataProperty(rec, "flag", true);
    defineOwnDataProperty(rec, "tag", "added");
    defineOwnDataProperty(rec, "v", new RawNumber(String(a)));
    defineOwnDataProperty(records, `z_add_${String(a).padStart(5, "0")}`, rec);
  }
  return { fromDoc, toDoc };
}

function divCeilBig(a: bigint, b: bigint): bigint {
  return (a + b - 1n) / b;
}

export function estimateAnalyticalWork(spec: CellSpec): {
  workBytes: bigint;
  emittedBytes: bigint;
} {
  const n = BigInt(spec.inputBytes);
  const c = BigInt(Math.max(1, spec.chunkBytes));

  if (spec.mode === "batch_ceiling") {
    return { workBytes: n, emittedBytes: n };
  }
  if (spec.mode === "schema_stream") {
    return { workBytes: n * 3n, emittedBytes: n * 2n };
  }
  if (spec.mode === "diff_apply_merge") {
    return { workBytes: n * 4n, emittedBytes: n };
  }
  if (spec.mode === "mode_p") {
    const est = n * 2n;
    return { workBytes: n + est, emittedBytes: est };
  }
  if (spec.mode === "full_prefix_baseline") {
    const fullChunks = n / c;
    const series = (c * fullChunks * (fullChunks + 1n)) / 2n;
    const tail = n % c !== 0n ? n : 0n;
    return { workBytes: series + tail, emittedBytes: 0n };
  }
  if (spec.mode === "mode_g") {
    if (spec.workload === "W2_single_string") {
      const s = n > 2n ? n - 2n : 0n;
      if (s === 0n) return { workBytes: n + 33n, emittedBytes: 33n };
      let k = c < s ? c : s;
      let total = 33n + k;
      while (k < s) {
        const half = divCeilBig(k, 2n);
        const step = half > 64n ? half : 64n;
        const target = k + step < s ? k + step : s;
        const aligned = divCeilBig(target + 1n, c) * c - 1n;
        const nextK = aligned < s ? (aligned > target ? aligned : target) : s;
        total += 37n + nextK;
        k = nextK;
      }
      return { workBytes: n + total, emittedBytes: total };
    }
    const est = n * 3n;
    return { workBytes: n + est, emittedBytes: est };
  }

  // mode_e
  if (spec.workload === "W2_single_string") {
    const s = n > 2n ? n - 2n : 0n;
    const updates = s > 0n ? divCeilBig(s, c) : 1n;
    const full = s / c;
    const prefixSum = (c * full * (full + 1n)) / 2n + (s % c !== 0n ? s : 0n);
    const total = 37n * updates + prefixSum;
    return { workBytes: n + total, emittedBytes: total };
  }
  const factor = c === 1n ? 8n : c <= 8n ? 5n : 3n;
  const est = n * factor;
  return { workBytes: n + est, emittedBytes: est };
}

function parseFullPrefixBaselineTs(prefix: Uint8Array): number {
  let i = 0;
  const n = prefix.length;
  let nodes = 0;
  let depth = 0;
  while (i < n) {
    const b = prefix[i]!;
    if (b === 0x20 || b === 0x09 || b === 0x0a || b === 0x0d || b === 0x3a || b === 0x2c) {
      i += 1;
    } else if (b === 0x7b || b === 0x5b) {
      depth += 1;
      nodes += 1;
      i += 1;
    } else if (b === 0x7d || b === 0x5d) {
      if (depth > 0) depth -= 1;
      i += 1;
    } else if (b === 0x22) {
      nodes += 1;
      i += 1;
      while (i < n) {
        const ch = prefix[i]!;
        if (ch === 0x5c) i = Math.min(i + 2, n);
        else if (ch === 0x22) {
          i += 1;
          break;
        } else {
          i += 1;
        }
      }
    } else if (b === 0x2d || (b >= 0x30 && b <= 0x39)) {
      nodes += 1;
      i += 1;
      while (
        i < n &&
        ((prefix[i]! >= 0x30 && prefix[i]! <= 0x39) ||
          prefix[i] === 0x2e ||
          prefix[i] === 0x65 ||
          prefix[i] === 0x45 ||
          prefix[i] === 0x2b ||
          prefix[i] === 0x2d)
      ) {
        i += 1;
      }
    } else if (b === 0x74) {
      nodes += 1;
      i = Math.min(i + 4, n);
    } else if (b === 0x66) {
      nodes += 1;
      i = Math.min(i + 5, n);
    } else if (b === 0x6e) {
      nodes += 1;
      i = Math.min(i + 4, n);
    } else {
      i += 1;
    }
  }
  return nodes + depth;
}

function readProcStatusBytes(fieldPrefix: string): number {
  try {
    const txt = fs.readFileSync("/proc/self/status", "utf8");
    for (const line of txt.split("\n")) {
      if (line.startsWith(fieldPrefix)) {
        const m = line.match(/(\d+)/);
        if (m !== null) return Number(m[1]) * 1024;
      }
    }
  } catch {
    // non-Linux fallback
  }
  return 0;
}

function readThreadCpuNs(): number {
  try {
    const txt = fs.readFileSync("/proc/thread-self/sched", "utf8");
    for (const line of txt.split("\n")) {
      if (line.trimStart().startsWith("se.sum_exec_runtime")) {
        const colon = line.indexOf(":");
        if (colon >= 0) {
          const val = line.slice(colon + 1).trim();
          const [msPart, fracPart = "0"] = val.split(".");
          const ms = Number(msPart ?? "0");
          const nsFrac = Number(fracPart.padEnd(6, "0").slice(0, 6));
          return ms * 1_000_000 + nsFrac;
        }
      }
    }
  } catch {
    const u = process.cpuUsage();
    return (u.user + u.system) * 1000;
  }
  const u = process.cpuUsage();
  return (u.user + u.system) * 1000;
}

function readGuardPauseState(): { count: number; paused: boolean } {
  const statePath = process.env["PJP_GUARD_STATE_FILE"];
  if (!statePath) return { count: 0, paused: false };
  try {
    const parsed = JSON.parse(fs.readFileSync(statePath, "utf8")) as {
      thermal_pause_count?: number;
      own_thermal_paused?: boolean;
    };
    return {
      count: parsed.thermal_pause_count ?? 0,
      paused: Boolean(parsed.own_thermal_paused),
    };
  } catch {
    return { count: 0, paused: false };
  }
}

function sleepSyncMs(ms: number): void {
  const sab = new SharedArrayBuffer(4);
  const arr = new Int32Array(sab);
  Atomics.wait(arr, 0, 0, ms);
}

function waitUntilNotPaused(): void {
  while (readGuardPauseState().paused) {
    sleepSyncMs(200);
  }
}

const utf8DecoderBatch = new TextDecoder("utf-8", { fatal: true });

interface PrebuiltEngineDataTs {
  readonly w5Schema: SchemaSpec | null;
  readonly w6Pair: { readonly fromDoc: JsonValue; readonly toDoc: JsonValue } | null;
}

function runOneIterationTs(
  spec: CellSpec,
  data: Uint8Array,
  prebuilt: PrebuiltEngineDataTs,
  sinkBuf: Buffer,
): {
  wallNs: number;
  inMemNs: number;
  cpuNs: number;
  opsOrEvents: number;
  serializedBytes: number;
} {
  const maxLine = DEFAULT_REPLAY_LIMITS.maxReplayLineBytes;
  const c = Math.max(1, spec.chunkBytes);
  const cpu0 = readThreadCpuNs();
  const t0 = process.hrtime.bigint();

  let serNsAcc = 0n;
  let opsOrEvents = 0;
  let serializedBytes = 0;

  if (spec.mode === "mode_p") {
    const cfg = {
      outputMode: "events-only" as const,
      retainDocumentTree: false,
      limits: { maxEmittedBytes: Number.MAX_SAFE_INTEGER },
    };
    if (spec.workload === "W4_sse_toolcall") {
      const sse = SseJsonPatcher.envelopePointer(cfg, SseEnvelopeConfig.openaiToolCalls());
      for (let pos = 0; pos < data.length; pos += c) {
        const out = sse.push(data.subarray(pos, Math.min(pos + c, data.length)));
        opsOrEvents += out.events.length;
        for (const ev of out.events) {
          if (ev.kind === "append") serializedBytes += utf8ByteLength(ev.delta);
        }
      }
      opsOrEvents += sse.finishWithEvents().events.length;
    } else {
      const patcher = new PartialJsonPatcher(cfg);
      for (let pos = 0; pos < data.length; pos += c) {
        const out = patcher.push(data.subarray(pos, Math.min(pos + c, data.length)));
        opsOrEvents += out.events.length;
        for (const ev of out.events) {
          if (ev.kind === "append") serializedBytes += utf8ByteLength(ev.delta);
        }
      }
      opsOrEvents += patcher.finishWithEvents().events.length;
    }
  } else if (spec.mode === "mode_g" || spec.mode === "mode_e") {
    const strMode: StringEmitMode =
      spec.mode === "mode_g"
        ? { kind: "geometric-coalesced", minDeltaBytes: 64 }
        : { kind: "every-chunk" };
    const cfg = {
      outputMode: "patches-only" as const,
      stringEmitMode: strMode,
      retainDocumentTree: false,
      limits: { maxEmittedBytes: Number(ANALYTICAL_BUDGET_BYTES) },
    };
    const seqState = { nextSeq: 0 };

    const flushLineToSink = (line: string): void => {
      // Forces V8 lazy ConsString flattening into concrete UTF-8 bytes inside timed region!
      const need = Buffer.byteLength(line, "utf8");
      const targetBuf = need <= sinkBuf.length ? sinkBuf : Buffer.allocUnsafe(need);
      const written = targetBuf.write(line, 0, need, "utf8");
      serializedBytes += written;
    };

    if (spec.workload === "W4_sse_toolcall") {
      const sse = SseJsonPatcher.envelopePointer(cfg, SseEnvelopeConfig.openaiToolCalls());
      for (let pos = 0; pos < data.length; pos += c) {
        const out = sse.push(data.subarray(pos, Math.min(pos + c, data.length)));
        const ts0 = process.hrtime.bigint();
        for (const b of out.batches) {
          opsOrEvents += b.ops.length;
          for (const line of writeBoundedNdjsonLines(b, maxLine, seqState)) {
            flushLineToSink(line);
          }
        }
        serNsAcc += process.hrtime.bigint() - ts0;
      }
      const fin = sse.finish();
      const ts0 = process.hrtime.bigint();
      opsOrEvents += fin.patches.ops.length;
      for (const line of writeBoundedNdjsonLines(fin.patches, maxLine, seqState)) {
        flushLineToSink(line);
      }
      serNsAcc += process.hrtime.bigint() - ts0;
    } else {
      const patcher = new PartialJsonPatcher(cfg);
      for (let pos = 0; pos < data.length; pos += c) {
        const out = patcher.push(data.subarray(pos, Math.min(pos + c, data.length)));
        opsOrEvents += out.patches.ops.length;
        if (out.patches.ops.length > 0) {
          const ts0 = process.hrtime.bigint();
          for (const line of writeBoundedNdjsonLines(out.patches, maxLine, seqState)) {
            flushLineToSink(line);
          }
          serNsAcc += process.hrtime.bigint() - ts0;
        }
      }
      const fin = patcher.finish();
      opsOrEvents += fin.patches.ops.length;
      const ts0 = process.hrtime.bigint();
      for (const line of writeBoundedNdjsonLines(fin.patches, maxLine, seqState)) {
        flushLineToSink(line);
      }
      serNsAcc += process.hrtime.bigint() - ts0;
    }
  } else if (spec.mode === "full_prefix_baseline") {
    const acc = new Uint8Array(data.length);
    let filled = 0;
    for (let pos = 0; pos < data.length; pos += c) {
      const slice = data.subarray(pos, Math.min(pos + c, data.length));
      acc.set(slice, filled);
      filled += slice.length;
      opsOrEvents += parseFullPrefixBaselineTs(acc.subarray(0, filled));
    }
  } else if (spec.mode === "schema_stream") {
    const patcher = new SchemaToolCallPatcher(
      prebuilt.w5Schema!,
      {
        outputMode: "events-only",
        stringEmitMode: { kind: "every-chunk" },
        duplicateKeyPolicy: "reject-duplicate",
        numberMode: "raw-lexeme",
        retainDocumentTree: false,
        limits: { maxEmittedBytes: Number.MAX_SAFE_INTEGER },
      },
      { retainCompletedValues: false },
    );
    const flushLineToSink = (line: string): void => {
      const need = Buffer.byteLength(line, "utf8");
      const targetBuf = need <= sinkBuf.length ? sinkBuf : Buffer.allocUnsafe(need);
      serializedBytes += targetBuf.write(line, 0, need, "utf8");
    };
    for (let pos = 0; pos < data.length; pos += c) {
      const out = patcher.push(data.subarray(pos, Math.min(pos + c, data.length)));
      opsOrEvents += out.schemaEvents.length;
      const ts0 = process.hrtime.bigint();
      for (let j = 0; j < out.schemaEvents.length; j += 1) {
        flushLineToSink(`${serializeSchemaEvent(out.schemaEvents[j]!)}\n`);
      }
      serNsAcc += process.hrtime.bigint() - ts0;
    }
    const fin = patcher.finish();
    opsOrEvents += fin.schemaEvents.length;
    const ts0 = process.hrtime.bigint();
    for (let j = 0; j < fin.schemaEvents.length; j += 1) {
      flushLineToSink(`${serializeSchemaEvent(fin.schemaEvents[j]!)}\n`);
    }
    serNsAcc += process.hrtime.bigint() - ts0;
  } else if (spec.mode === "diff_apply_merge") {
    const { fromDoc, toDoc } = prebuilt.w6Pair!;
    const ops = diffRfc6902(fromDoc, toDoc);
    const patched = applyFullPatch(fromDoc, ops);
    const mp = generateMergePatch(fromDoc, toDoc);
    const merged = applyMergePatch(fromDoc, mp);
    opsOrEvents = ops.length + 2;
    const ts0 = process.hrtime.bigint();
    const serOps = serializeFullPatchOps(ops);
    const serMp = serializeCanonicalJson(mp);
    const needA = Buffer.byteLength(serOps, "utf8");
    const needB = Buffer.byteLength(serMp, "utf8");
    const bufA = needA <= sinkBuf.length ? sinkBuf : Buffer.allocUnsafe(needA);
    const bufB = needB <= sinkBuf.length ? sinkBuf : Buffer.allocUnsafe(needB);
    serializedBytes = bufA.write(serOps, 0, needA, "utf8") + bufB.write(serMp, 0, needB, "utf8");
    serNsAcc += process.hrtime.bigint() - ts0;
    if (patched === undefined || merged === undefined) {
      throw new Error("unreachable");
    }
  } else {
    // batch_ceiling: native V8 JSON.parse (or single-shot SSE envelope parse)
    if (spec.workload === "W4_sse_toolcall") {
      const sse = SseJsonPatcher.envelopePointer(
        {
          outputMode: "events-only",
          stringEmitMode: { kind: "atomic" },
          retainDocumentTree: true,
          limits: { maxEmittedBytes: Number.MAX_SAFE_INTEGER },
        },
        SseEnvelopeConfig.openaiToolCalls(),
      );
      const out = sse.push(data);
      const fin = sse.finish();
      opsOrEvents = out.events.length + (fin.document !== null ? 1 : 0);
    } else {
      const decoded = utf8DecoderBatch.decode(data);
      const parsed = JSON.parse(decoded) as unknown;
      opsOrEvents = parsed !== undefined ? 1 : 0;
    }
  }

  const totalWallBig = process.hrtime.bigint() - t0;
  const wallNs = Math.max(1, Number(totalWallBig));
  const inMemNs = Math.max(0, Number(totalWallBig > serNsAcc ? totalWallBig - serNsAcc : 0n));
  const cpuNs = Math.max(0, readThreadCpuNs() - cpu0);

  return { wallNs, inMemNs, cpuNs, opsOrEvents, serializedBytes };
}

export function executeSingleCellInProcessTs(spec: CellSpec): CellResult {
  const { workBytes, emittedBytes } = estimateAnalyticalWork(spec);
  const c = Math.max(1, spec.chunkBytes);
  const chunkCount = Math.ceil(spec.inputBytes / c);

  if (workBytes > ANALYTICAL_BUDGET_BYTES) {
    return {
      status: "skipped_analytical_budget",
      sweep: spec.sweep,
      language: "typescript",
      mode: spec.mode,
      workload: spec.workload,
      input_stream_bytes: spec.inputBytes,
      inner_json_bytes: spec.inputBytes,
      chunk_size_bytes: c,
      chunk_count: chunkCount,
      analytical_work_bytes: Number(workBytes),
      analytical_emitted_bytes: Number(emittedBytes),
      emitted_ops_or_events: 0,
      serialized_output_bytes: 0,
      output_to_input_ratio: Number(emittedBytes) / spec.inputBytes,
      median_wall_ns: 0,
      p25_wall_ns: 0,
      p75_wall_ns: 0,
      min_wall_ns: 0,
      max_wall_ns: 0,
      median_in_memory_wall_ns: 0,
      median_thread_cpu_ns: 0,
      ns_per_input_byte: 0,
      ns_per_emitted_byte: 0,
      input_throughput_mib_s: 0,
      process_vmhwm_bytes: 0,
      delta_vmhwm_bytes: 0,
      discarded_pause_iterations: 0,
    };
  }

  const vmrssBefore = readProcStatusBytes("VmRSS:");
  const { bytes: data, innerJsonBytes } = generateWorkload(spec.workload, spec.inputBytes);
  const prebuilt: PrebuiltEngineDataTs = {
    w5Schema: spec.mode === "schema_stream" ? SchemaSpec.fromJsonBytes(W5_SCHEMA_JSON) : null,
    w6Pair: spec.mode === "diff_apply_merge" ? buildW6DocPairTs(data) : null,
  };
  const sinkBuf = Buffer.allocUnsafe(131_072);

  const [warmups, timedRuns] =
    spec.sweep === "smoke"
      ? [1, 3]
      : c === 1 && spec.inputBytes >= 1_048_576
        ? [1, 5]
        : [2, 9];

  let discardedPauses = 0;
  const wallSamples: number[] = [];
  const inMemSamples: number[] = [];
  const cpuSamples: number[] = [];
  let lastOps = 0;
  let lastSer = 0;

  waitUntilNotPaused();
  for (let i = 0; i < warmups; i += 1) {
    runOneIterationTs(spec, data, prebuilt, sinkBuf);
  }

  while (wallSamples.length < timedRuns) {
    waitUntilNotPaused();
    const b = readGuardPauseState();
    if (b.paused) continue;
    const res = runOneIterationTs(spec, data, prebuilt, sinkBuf);
    const a = readGuardPauseState();
    if (a.paused || a.count !== b.count) {
      discardedPauses += 1;
      waitUntilNotPaused();
      for (let i = 0; i < warmups; i += 1) {
        runOneIterationTs(spec, data, prebuilt, sinkBuf);
      }
      continue;
    }
    wallSamples.push(res.wallNs);
    inMemSamples.push(res.inMemNs);
    cpuSamples.push(res.cpuNs);
    lastOps = res.opsOrEvents;
    lastSer = res.serializedBytes;
  }

  const vmhwmAfter = readProcStatusBytes("VmHWM:");
  const deltaVmhwm = Math.max(0, vmhwmAfter - vmrssBefore);

  wallSamples.sort((x, y) => x - y);
  inMemSamples.sort((x, y) => x - y);
  cpuSamples.sort((x, y) => x - y);

  const len = wallSamples.length;
  const medianWall = wallSamples[Math.floor(len / 2)]!;
  const p25Wall = wallSamples[Math.floor(len / 4)]!;
  const p75Wall = wallSamples[Math.floor((len * 3) / 4)]!;
  const minWall = wallSamples[0]!;
  const maxWall = wallSamples[len - 1]!;
  const medianInMem = inMemSamples[Math.floor(len / 2)]!;
  const medianCpu = cpuSamples[Math.floor(len / 2)]!;

  const nsPerInput = medianWall / spec.inputBytes;
  const nsPerEmitted = lastSer > 0 ? medianWall / lastSer : 0;
  const mib = spec.inputBytes / (1024 * 1024);
  const secs = medianWall / 1e9;

  return {
    status: "ok",
    sweep: spec.sweep,
    language: "typescript",
    mode: spec.mode,
    workload: spec.workload,
    input_stream_bytes: spec.inputBytes,
    inner_json_bytes: innerJsonBytes,
    chunk_size_bytes: c,
    chunk_count: chunkCount,
    analytical_work_bytes: Number(workBytes),
    analytical_emitted_bytes: Number(emittedBytes),
    emitted_ops_or_events: lastOps,
    serialized_output_bytes: lastSer,
    output_to_input_ratio: lastSer / spec.inputBytes,
    median_wall_ns: medianWall,
    p25_wall_ns: p25Wall,
    p75_wall_ns: p75Wall,
    min_wall_ns: minWall,
    max_wall_ns: maxWall,
    median_in_memory_wall_ns: medianInMem,
    median_thread_cpu_ns: medianCpu,
    ns_per_input_byte: Number(nsPerInput.toFixed(6)),
    ns_per_emitted_byte: Number(nsPerEmitted.toFixed(6)),
    input_throughput_mib_s: Number((mib / secs).toFixed(4)),
    process_vmhwm_bytes: vmhwmAfter,
    delta_vmhwm_bytes: deltaVmhwm,
    discarded_pause_iterations: discardedPauses,
  };
}

export function buildSuiteCellsTs(suite: string): CellSpec[] | null {
  const workloads: WorkloadId[] = [
    "W1_structured_records",
    "W2_single_string",
    "W3_utf8_escapes_surrogates",
    "W4_sse_toolcall",
  ];
  const cells: CellSpec[] = [];

  if (suite === "smoke") {
    for (const wl of workloads) {
      cells.push({ sweep: "smoke", workload: wl, mode: "mode_p", inputBytes: 65_536, chunkBytes: 512 });
      cells.push({ sweep: "smoke", workload: wl, mode: "mode_g", inputBytes: 65_536, chunkBytes: 512 });
    }
    cells.push({
      sweep: "smoke",
      workload: "W1_structured_records",
      mode: "full_prefix_baseline",
      inputBytes: 65_536,
      chunkBytes: 512,
    });
    cells.push({
      sweep: "smoke",
      workload: "W2_single_string",
      mode: "mode_e",
      inputBytes: 1_048_576,
      chunkBytes: 1,
    });
    cells.push({
      sweep: "smoke",
      workload: "W5_schema_toolcall_stream",
      mode: "schema_stream",
      inputBytes: 65_536,
      chunkBytes: 512,
    });
    cells.push({
      sweep: "smoke",
      workload: "W6_rfc6902_diff_apply_merge",
      mode: "diff_apply_merge",
      inputBytes: 65_536,
      chunkBytes: 65_536,
    });
    return cells;
  }

  if (suite === "full") {
    for (const wl of ["W1_structured_records", "W2_single_string"] as WorkloadId[]) {
      for (const n of [65_536, 262_144, 1_048_576, 4_194_304]) {
        for (const mode of ["mode_p", "mode_g", "full_prefix_baseline"] as BenchMode[]) {
          cells.push({ sweep: "sweep_a_linearity", workload: wl, mode, inputBytes: n, chunkBytes: 512 });
        }
      }
    }

    const nB = 1_048_576;
    for (const wl of workloads) {
      for (const c of [1, 8, 64, 512, 4_096, 65_536]) {
        for (const mode of ["mode_p", "mode_g", "mode_e", "full_prefix_baseline"] as BenchMode[]) {
          cells.push({ sweep: "sweep_b_chunks", workload: wl, mode, inputBytes: nB, chunkBytes: c });
        }
      }
      cells.push({ sweep: "sweep_b_chunks", workload: wl, mode: "batch_ceiling", inputBytes: nB, chunkBytes: nB });
    }

    for (const c of [7, 61, 509]) {
      for (const mode of ["mode_p", "mode_g"] as BenchMode[]) {
        cells.push({
          sweep: "sweep_b_prime_w3",
          workload: "W3_utf8_escapes_surrogates",
          mode,
          inputBytes: nB,
          chunkBytes: c,
        });
      }
    }

    for (const nSmall of [16_384, 65_536]) {
      for (const c of [1, 8, 64]) {
        cells.push({
          sweep: "sweep_baseline_bounded",
          workload: "W1_structured_records",
          mode: "full_prefix_baseline",
          inputBytes: nSmall,
          chunkBytes: c,
        });
      }
    }

    for (const nV02 of [16_384, 65_536, 262_144, 1_048_576]) {
      cells.push({
        sweep: "sweep_v02_engines",
        workload: "W5_schema_toolcall_stream",
        mode: "schema_stream",
        inputBytes: nV02,
        chunkBytes: 512,
      });
      cells.push({
        sweep: "sweep_v02_engines",
        workload: "W6_rfc6902_diff_apply_merge",
        mode: "diff_apply_merge",
        inputBytes: nV02,
        chunkBytes: nV02,
      });
    }

    return cells;
  }

  return null;
}

function olsLogLogSlope(pts: Array<[number, number]>): number {
  const xs = pts.map(([x]) => Math.log(x));
  const ys = pts.map(([, y]) => Math.log(y));
  const mx = xs.reduce((a, b) => a + b, 0) / xs.length;
  const my = ys.reduce((a, b) => a + b, 0) / ys.length;
  let num = 0;
  let den = 0;
  for (let i = 0; i < xs.length; i += 1) {
    const dx = xs[i]! - mx;
    num += dx * (ys[i]! - my);
    den += dx * dx;
  }
  return num / den;
}

function runBenchCliMain(): number {
  const args = process.argv.slice(2);
  let suite = "smoke";
  let jsonOut: string | null = null;
  let singleCell: string | null = null;

  for (let i = 0; i < args.length; i += 1) {
    const a = args[i]!;
    if (a === "--suite" && i + 1 < args.length) {
      i += 1;
      suite = args[i]!;
    } else if (a === "--json-out" && i + 1 < args.length) {
      i += 1;
      jsonOut = args[i]!;
    } else if (a === "--single-cell" && i + 1 < args.length) {
      i += 1;
      singleCell = args[i]!;
    } else {
      process.stderr.write(`Unknown or incomplete bench flag: ${a}\n`);
      return 2;
    }
  }

  if (singleCell !== null) {
    const parts = singleCell.split(":");
    if (parts.length !== 5) return 2;
    const spec: CellSpec = {
      sweep: parts[0]!,
      workload: parts[1] as WorkloadId,
      mode: parts[2] as BenchMode,
      inputBytes: Number(parts[3]),
      chunkBytes: Number(parts[4]),
    };
    const res = executeSingleCellInProcessTs(spec);
    process.stdout.write(`${JSON.stringify(res)}\n`);
    return 0;
  }

  const cells = buildSuiteCellsTs(suite);
  if (cells === null) {
    process.stderr.write(`Unknown --suite ${suite}\n`);
    return 2;
  }

  const selfScript = fileURLToPath(import.meta.url);
  const results: CellResult[] = [];

  for (const spec of cells) {
    const { workBytes } = estimateAnalyticalWork(spec);
    if (workBytes > ANALYTICAL_BUDGET_BYTES) {
      results.push(executeSingleCellInProcessTs(spec));
      continue;
    }

    const encoded = `${spec.sweep}:${spec.workload}:${spec.mode}:${spec.inputBytes}:${spec.chunkBytes}`;
    const child = spawnSync(process.execPath, [selfScript, "--single-cell", encoded], {
      encoding: "utf8",
      env: process.env,
    });
    if (child.status !== 0) {
      process.stderr.write(`Worker failed on ${encoded}: ${child.stderr}\n`);
      return 3;
    }
    results.push(JSON.parse(child.stdout.trim()) as CellResult);
  }

  const slopes: Array<{ workload: string; mode: string; ols_log_log_slope: number }> = [];
  if (suite === "full") {
    const slopeTargets: Array<[string, string, string]> = [
      ["sweep_a_linearity", "W1_structured_records", "mode_p"],
      ["sweep_a_linearity", "W1_structured_records", "mode_g"],
      ["sweep_a_linearity", "W2_single_string", "mode_p"],
      ["sweep_a_linearity", "W2_single_string", "mode_g"],
      ["sweep_v02_engines", "W5_schema_toolcall_stream", "schema_stream"],
      ["sweep_v02_engines", "W6_rfc6902_diff_apply_merge", "diff_apply_merge"],
    ];
    for (const [sw, wl, mode] of slopeTargets) {
      const pts = results
        .filter((r) => r.sweep === sw && r.workload === wl && r.mode === mode && r.status === "ok")
        .map((r): [number, number] => [r.input_stream_bytes, r.median_wall_ns]);
      if (pts.length >= 2) {
        slopes.push({
          workload: wl,
          mode,
          ols_log_log_slope: Number(olsLogLogSlope(pts).toFixed(6)),
        });
      }
    }
  }

  const doc = `${JSON.stringify(
    {
      language: "typescript",
      suite,
      analytical_budget_bytes: Number(ANALYTICAL_BUDGET_BYTES),
      linearity_slopes: slopes,
      cells: results,
    },
    null,
    2,
  )}\n`;

  if (jsonOut !== null) {
    fs.writeFileSync(jsonOut, doc, "utf8");
  } else {
    process.stdout.write(doc);
  }
  return 0;
}

const isMain = process.argv[1] !== undefined && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  process.exitCode = runBenchCliMain();
}
