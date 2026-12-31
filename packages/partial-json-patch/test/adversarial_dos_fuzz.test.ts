import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  FullPatchEngine,
  FullPatchError,
  ParseError,
  PartialJsonPatcher,
  PatchReplayError,
  ReplayEngine,
  SchemaError,
  SchemaSpec,
  SchemaToolCallPatcher,
  SseEnvelopeConfig,
  SseJsonPatcher,
  applyFullPatch,
  applyMergePatch,
  cloneJsonValue,
  decodeRfc6901Pointer,
  diffRfc6902,
  diffRfc6902WithInverse,
  diffRfc6902WithStats,
  generateMergePatch,
  hasOwnDataProperty,
  jsonValueEquals,
  parseFullPatchJson,
  serializeBidirectionalPatch,
  serializeCanonicalJson,
  serializeFullPatchOps,
  type FullPatchOp,
  type JsonObject,
  type JsonValue,
  type SseEofPolicy,
} from "../src/index.js";
import {
  readAndResetInternalWorkStats,
  setInternalWorkCounting,
} from "../src/value.js";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const WORKSPACE_ROOT = path.resolve(THIS_DIR, "../../../..");

function decodeHex(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function parseRawJson(input: string, maxDepth = 2048): JsonValue {
  const p = new PartialJsonPatcher({
    outputMode: "events-only",
    stringEmitMode: { kind: "atomic" },
    duplicateKeyPolicy: "reject-duplicate",
    numberMode: "raw-lexeme",
    retainDocumentTree: true,
    allowUtf8Bom: false,
    limits: { maxDepth, maxEmittedBytes: Number.MAX_SAFE_INTEGER },
  });
  p.pushText(input);
  return p.finish().document!.value;
}

function makeNestedArrays(depth: number, leaf: JsonValue): JsonValue {
  let curr: JsonValue = leaf;
  for (let i = 0; i < depth; i += 1) {
    curr = [curr];
  }
  return curr;
}

function makeNestedObjects(depth: number, leaf: JsonValue): JsonValue {
  let curr: JsonValue = leaf;
  for (let i = 0; i < depth; i += 1) {
    curr = { k: curr };
  }
  return curr;
}

function makeWideArray(len: number): JsonValue[] {
  const arr = new Array<JsonValue>(len);
  for (let i = 0; i < len; i += 1) {
    arr[i] = i;
  }
  return arr;
}

class FuzzRng {
  private state: bigint;

  constructor(seed: bigint) {
    this.state = seed & 0xffff_ffff_ffff_ffffn;
  }

  nextU64(): bigint {
    this.state = (this.state + 0x9e37_79b9_7f4a_7c15n) & 0xffff_ffff_ffff_ffffn;
    let z = this.state;
    z = ((z ^ (z >> 30n)) * 0xbf58_476d_1ce4_e5b9n) & 0xffff_ffff_ffff_ffffn;
    z = ((z ^ (z >> 27n)) * 0x94d0_49bb_1331_11ebn) & 0xffff_ffff_ffff_ffffn;
    return (z ^ (z >> 31n)) & 0xffff_ffff_ffff_ffffn;
  }

  range(upper: number): number {
    if (upper <= 1) return 0;
    return Number(this.nextU64() % BigInt(upper));
  }
}

describe("Adversarial anti-DoS hardening & deterministic mutation fuzzing suite", () => {
  it("enforces shared adversarial corpus: malformed pointers, prototype-pollution immunity & hostile SSE", () => {
    const corpus = JSON.parse(
      fs.readFileSync(path.join(WORKSPACE_ROOT, "fixtures/adversarial_corpus.json"), "utf8"),
    ) as {
      malformed_pointers: Array<{ name: string; pointer: string; expected_error: string }>;
      pointer_unescape_ordering: Array<{ name: string; pointer: string; expected_segments: string[] }>;
      invalid_array_index_ops: Array<{ name: string; doc: string; patch: string; expected_error: string }>;
      prototype_pollution_vectors: Array<{
        name: string;
        doc: string;
        patch?: string;
        merge_patch?: string;
        expected: string;
      }>;
      hostile_sse_vectors: Array<{
        name: string;
        mode: "mode_a" | "openai";
        eof_policy: SseEofPolicy;
        max_sse_line_bytes: number;
        max_sse_event_bytes: number;
        payload_hex: string;
        expected_code: string;
        expected_layer: string;
      }>;
    };

    for (const vec of corpus.malformed_pointers) {
      assert.throws(
        () => decodeRfc6901Pointer(vec.pointer),
        (err: unknown) => err instanceof PatchReplayError && err.code === vec.expected_error,
        vec.name,
      );
    }

    for (const vec of corpus.pointer_unescape_ordering) {
      assert.deepEqual(decodeRfc6901Pointer(vec.pointer), vec.expected_segments, vec.name);
    }

    for (const vec of corpus.invalid_array_index_ops) {
      const doc = parseRawJson(vec.doc, 64);
      const ops = parseFullPatchJson(vec.patch);
      assert.throws(
        () => applyFullPatch(doc, ops),
        (err: unknown) => err instanceof FullPatchError && err.code === vec.expected_error,
        vec.name,
      );
    }

    for (const vec of corpus.prototype_pollution_vectors) {
      const doc = parseRawJson(vec.doc, 64);
      let out: JsonValue;
      if (vec.patch !== undefined) {
        out = applyFullPatch(doc, parseFullPatchJson(vec.patch));
      } else {
        out = applyMergePatch(doc, parseRawJson(vec.merge_patch!, 64));
      }
      assert.equal(serializeCanonicalJson(out), vec.expected, vec.name);
      assert.equal(({} as Record<string, unknown>)["polluted"], undefined);
      assert.equal(({} as Record<string, unknown>)["pwn"], undefined);
      assert.equal(hasOwnDataProperty(out as JsonObject, "__proto__"), true);
    }

    // Schema engine prototype-pollution safety on __proto__/constructor/toString keys.
    const protoSchema = SchemaSpec.fromJsonBytes(
      '{"type":"object","properties":{"__proto__":{"type":"integer"},"constructor":{"type":"string"},"toString":{"type":"boolean"}},"required":["__proto__","constructor","toString"],"additionalProperties":false}',
    );
    const sp = new SchemaToolCallPatcher(protoSchema);
    sp.pushText('{"__proto__":7,"constructor":"ok","toString":true}');
    const sdone = sp.finish();
    assert.equal(
      sdone.document!.toCanonicalJson(),
      '{"__proto__":7,"constructor":"ok","toString":true}',
    );
    assert.equal(({} as Record<string, unknown>)["__proto__"] === 7, false);

    // Hostile SSE vectors
    for (const vec of corpus.hostile_sse_vectors) {
      const cfg = {
        limits: {
          maxSseLineBytes: vec.max_sse_line_bytes,
          maxSseEventBytes: vec.max_sse_event_bytes,
        },
      };
      const sse =
        vec.mode === "mode_a"
          ? SseJsonPatcher.jsonPerEvent(cfg, { doneSentinel: null, eofPolicy: vec.eof_policy })
          : SseJsonPatcher.envelopePointer(
              cfg,
              new SseEnvelopeConfig({
                valuePointer: "/choices/0/delta/tool_calls/0/function/arguments",
                discriminatorPointer: "/choices/0/delta/tool_calls/0/index",
                discriminatorRule: { kind: "bind-first-scalar" },
                enforceSingletonArraySteps: true,
                doneSentinel: "[DONE]",
                eofPolicy: vec.eof_policy,
              }),
            );
      const bytes = decodeHex(vec.payload_hex);
      let caught: unknown = null;
      try {
        sse.push(bytes);
        sse.finish();
      } catch (err) {
        caught = err;
      }
      assert.ok(caught instanceof ParseError, `${vec.name}: expected ParseError`);
      assert.equal(caught.code, vec.expected_code, vec.name);
      assert.equal(caught.layer.kind, vec.expected_layer, vec.name);
      assert.throws(
        () => sse.push(Buffer.from("data: {}\n\n", "utf8")),
        (e: unknown) => e instanceof ParseError && e.code === "AlreadyFailed",
        `${vec.name} fused`,
      );
    }
  });

  it("handles 2,000-level deep nesting iteratively and fails closed at max_depth + 1", () => {
    const cap = 64;
    const overJson = `${"[".repeat(cap + 1)}1${"]".repeat(cap + 1)}`;
    const parser = new PartialJsonPatcher({ limits: { maxDepth: cap } });
    assert.throws(
      () => parser.pushText(overJson),
      (e: unknown) => e instanceof ParseError && e.code === "MaxDepthExceeded",
    );

    const overVal = makeNestedArrays(cap + 1, 1);
    const replay = new ReplayEngine({ maxDepth: cap });
    assert.throws(
      () => replay.applyOp({ op: "add", path: "", value: overVal }),
      (e: unknown) => e instanceof PatchReplayError && e.code === "MaxDepthExceeded",
    );

    assert.throws(
      () => new FullPatchEngine(overVal, { maxDepth: cap }),
      (e: unknown) => e instanceof FullPatchError && e.code === "MaxDepthExceeded",
    );

    const overObj = makeNestedObjects(cap + 1, 1);
    assert.throws(
      () => applyMergePatch({}, overObj, { maxDepth: cap }),
      (e: unknown) => e instanceof FullPatchError && e.code === "MaxDepthExceeded",
    );
    assert.throws(
      () => diffRfc6902(overVal, overVal, { maxDepth: cap }),
      (e: unknown) => e instanceof FullPatchError && e.code === "MaxDepthExceeded",
    );

    let overSchema: JsonValue = { type: "integer" };
    for (let i = 0; i <= cap; i += 1) {
      overSchema = { type: "array", items: overSchema };
    }
    assert.throws(
      () => SchemaSpec.fromJsonValue(overSchema, { maxSchemaDepth: cap }),
      (e: unknown) => e instanceof SchemaError && e.code === "SchemaDepthExceeded",
    );

    // 2,000-level full round-trip at maxDepth = 2,048
    const depth = 2_000;
    const deepFromStr = `${'{"k":'.repeat(depth)}1${"}".repeat(depth)}`;
    const deepToStr = `${'{"k":'.repeat(depth)}2${"}".repeat(depth)}`;
    const deepFrom = parseRawJson(deepFromStr, 2_048);
    const deepTo = parseRawJson(deepToStr, 2_048);
    const cloned = cloneJsonValue(deepFrom);
    assert.equal(jsonValueEquals(deepFrom, cloned), true);
    assert.equal(serializeCanonicalJson(deepFrom), deepFromStr);

    const ops = diffRfc6902(deepFrom, deepTo, { maxDepth: 2_048 });
    assert.equal(ops.length, 1);
    const patched = applyFullPatch(deepFrom, ops, { maxDepth: 2_048 });
    assert.equal(serializeCanonicalJson(patched), deepToStr);

    const mp = generateMergePatch(deepFrom, deepTo, { maxDepth: 2_048, maxDocBytes: 16_777_216 });
    const merged = applyMergePatch(deepFrom, mp, { maxDepth: 2_048, maxDocBytes: 16_777_216 });
    assert.equal(serializeCanonicalJson(merged), deepToStr);
  });

  it("enforces deterministic copy-churn, move ping-pong, and array shift-bomb bounds (cross-checked against InternalWorkStats)", () => {
    // 1. Doubling copy bomb (25 doubling copies)
    const bombEngine = new FullPatchEngine(
      { x: "0123456789abcdef" },
      { maxReplayDocBytes: 65_536, maxDepth: 64, maxTxClonedBytes: 65_536 },
    );
    const bombOps: FullPatchOp[] = [];
    for (let step = 0; step < 25; step += 1) {
      bombOps.push({ op: "copy", from: "", path: `/k${step}` });
    }
    assert.throws(
      () => bombEngine.applyOps(bombOps),
      (e: unknown) =>
        e instanceof FullPatchError &&
        (e.code === "MaxDocBytesExceeded" ||
          e.code === "MaxDepthExceeded" ||
          e.code === "MaxTxClonedBytesExceeded"),
    );
    assert.ok(bombEngine.lastTxStats().clonedBytes <= 65_536);

    // 2. Copy-overwrite churn: 64 KiB string x 200 copies, cap 262_144
    const doc1: JsonObject = { a: "a".repeat(65_536), b: 0 };
    const canon1 = serializeCanonicalJson(doc1);
    const eng1 = new FullPatchEngine(doc1, { maxTxClonedBytes: 262_144 });
    const ops1: FullPatchOp[] = Array.from({ length: 200 }, () => ({
      op: "copy",
      from: "/a",
      path: "/b",
    }));
    setInternalWorkCounting(true);
    assert.throws(
      () => eng1.applyOps(ops1),
      (e: unknown) => e instanceof FullPatchError && e.code === "MaxTxClonedBytesExceeded",
    );
    const w1 = readAndResetInternalWorkStats();
    setInternalWorkCounting(false);
    assert.equal(serializeCanonicalJson(eng1.document), canon1);
    assert.ok(eng1.lastTxStats().clonedBytes <= 262_144);
    assert.ok(w1.clonedStringBytes <= 262_144);
    assert.equal(w1.clonedNodes, eng1.lastTxStats().clonedNodes);

    // 3. Copy + remove churn: 64 KiB string x 200 cycles, cap 262_144
    const doc2: JsonObject = { a: "b".repeat(65_536) };
    const canon2 = serializeCanonicalJson(doc2);
    const eng2 = new FullPatchEngine(doc2, { maxTxClonedBytes: 262_144 });
    const ops2: FullPatchOp[] = [];
    for (let i = 0; i < 200; i += 1) {
      ops2.push({ op: "copy", from: "/a", path: "/tmp" });
      ops2.push({ op: "remove", path: "/tmp" });
    }
    setInternalWorkCounting(true);
    assert.throws(
      () => eng2.applyOps(ops2),
      (e: unknown) => e instanceof FullPatchError && e.code === "MaxTxClonedBytesExceeded",
    );
    const w2 = readAndResetInternalWorkStats();
    setInternalWorkCounting(false);
    assert.equal(serializeCanonicalJson(eng2.document), canon2);
    assert.ok(eng2.lastTxStats().clonedBytes <= 262_144);
    assert.ok(w2.clonedStringBytes <= 262_144);

    // 4a. Same-depth move ping-pong: 10,000-node tree, 500 cycles -> 0 clones, 0 traversals
    const eng3 = new FullPatchEngine({ a: makeWideArray(10_000) });
    const ops3: FullPatchOp[] = [];
    for (let i = 0; i < 500; i += 1) {
      ops3.push({ op: "move", from: "/a", path: "/b" });
      ops3.push({ op: "move", from: "/b", path: "/a" });
    }
    setInternalWorkCounting(true);
    eng3.applyOps(ops3);
    const w3 = readAndResetInternalWorkStats();
    setInternalWorkCounting(false);
    assert.equal(w3.clonedNodes, 0);
    assert.equal(eng3.lastTxStats().clonedNodes, 0);
    assert.equal(eng3.lastTxStats().traversalNodes, 0);

    // 4b. Cross-depth move ping-pong under maxTxTraversalNodes = 50_000
    const doc4: JsonObject = { a: makeWideArray(10_000), w: {} };
    const canon4 = serializeCanonicalJson(doc4);
    const eng4 = new FullPatchEngine(doc4, { maxTxTraversalNodes: 50_000 });
    const ops4: FullPatchOp[] = [];
    for (let i = 0; i < 500; i += 1) {
      ops4.push({ op: "move", from: "/a", path: "/w/a" });
      ops4.push({ op: "move", from: "/w/a", path: "/a" });
    }
    assert.throws(
      () => eng4.applyOps(ops4),
      (e: unknown) => e instanceof FullPatchError && e.code === "MaxTxTraversalNodesExceeded",
    );
    assert.equal(serializeCanonicalJson(eng4.document), canon4);
    assert.ok(eng4.lastTxStats().traversalNodes <= 50_000);

    // 5. Array shift bombs on 2,000-element array + 0-shift self-move regression
    const arr2000 = makeWideArray(2_000);
    const arr2000Canon = serializeCanonicalJson(arr2000);

    const engSelf = new FullPatchEngine(arr2000, { maxArrayShifts: 0 });
    engSelf.applyOp({ op: "move", from: "/0", path: "/0" });
    assert.equal(engSelf.lastTxStats().arrayShifts, 0);

    const engMv = new FullPatchEngine(arr2000, { maxArrayShifts: 3_997 });
    assert.throws(
      () =>
        engMv.applyOps([
          { op: "move", from: "/0", path: "/1999" },
          { op: "move", from: "/1999", path: "/0" },
        ]),
      (e: unknown) => e instanceof FullPatchError && e.code === "MaxArrayShiftsExceeded",
    );
    assert.equal(serializeCanonicalJson(engMv.document), arr2000Canon);
    assert.equal(engMv.lastTxStats().arrayShifts, 1_999);
    // No refund on rollback:
    assert.throws(
      () => engMv.applyOp({ op: "remove", path: "/0" }),
      (e: unknown) => e instanceof FullPatchError && e.code === "MaxArrayShiftsExceeded",
    );

    const engAddRm = new FullPatchEngine(arr2000, { maxArrayShifts: 3_998 });
    assert.throws(
      () =>
        engAddRm.applyOps([
          { op: "add", path: "/0", value: 99 },
          { op: "remove", path: "/0" },
        ]),
      (e: unknown) => e instanceof FullPatchError && e.code === "MaxArrayShiftsExceeded",
    );
    assert.equal(serializeCanonicalJson(engAddRm.document), arr2000Canon);
  });

  it("proves linear diff at depth 2,048, bounded 16x32 anyOf, retained caps & escape/pointer amplification", () => {
    const fromSibs: JsonValue[] = [];
    const toSibs: JsonValue[] = [];
    for (let k = 0; k < 8; k += 1) {
      fromSibs.push(makeNestedArrays(2_048, k));
      toSibs.push(makeNestedArrays(2_048, k + 100));
    }
    const { ops, stats } = diffRfc6902WithStats(fromSibs, toSibs, { maxDepth: 2_100 });
    assert.equal(ops.length, 8);
    assert.ok(
      stats.nodeVisits <= 4 * (stats.fromNodes + stats.toNodes),
      `non-linear diff at depth 2048: ${JSON.stringify(stats)}`,
    );

    // Deep nested anyOf: 16 branches x depth 32
    let schemaStr = '{"anyOf":[{"type":"string","maxLength":3},{"type":"integer","minimum":0}]}';
    for (let lvl = 0; lvl < 32; lvl += 1) {
      const branches: string[] = [
        `{"type":"object","properties":{"k${lvl}":${schemaStr}},"additionalProperties":false}`,
      ];
      for (let b = 1; b < 16; b += 1) {
        branches.push(
          `{"type":"object","properties":{"alt_${lvl}_${b}":{"type":"integer"}},"additionalProperties":false}`,
        );
      }
      schemaStr = `{"anyOf":[${branches.join(",")}]}`;
    }
    const spec = SchemaSpec.fromJsonBytes(schemaStr, {
      maxSchemaDepth: 128,
      maxSchemaNodes: 4_096,
      maxAnyOfBranches: 16,
    });
    let goodPayload = '"ok"';
    let badPayload = '"toolong"';
    for (let lvl = 0; lvl < 32; lvl += 1) {
      goodPayload = `{"k${lvl}":${goodPayload}}`;
      badPayload = `{"k${lvl}":${badPayload}}`;
    }
    const okP = new SchemaToolCallPatcher(spec);
    okP.pushText(goodPayload);
    assert.ok(okP.tracker.maxActiveCandidates() <= spec.maxSchemaNodes);
    okP.finish();

    const badP = new SchemaToolCallPatcher(spec);
    assert.throws(
      () => badP.pushText(badPayload),
      (e: unknown) => e instanceof SchemaError && e.code === "AnyOfNoMatch",
    );

    // Aggregate retained-value & in-flight caps under omit-value and fail-closed
    const anySpec = SchemaSpec.fromJsonBytes("{}");
    const deepStr = `{"a":{"b":{"c":"${"s".repeat(256)}"}}}`;
    const omitP = new SchemaToolCallPatcher(
      anySpec,
      { outputMode: "events-only", duplicateKeyPolicy: "reject-duplicate", retainDocumentTree: false },
      {
        maxTrackedValueBytes: 512,
        maxTotalRetainedValueBytes: 128,
        maxInFlightValueBytes: 128,
        retainedValueOverflow: "omit-value",
      },
    );
    const r1 = omitP.pushText(deepStr);
    const r2 = omitP.finish();
    assert.ok(omitP.tracker.totalRetainedBytes <= 128);
    assert.ok([...r1.schemaEvents, ...r2.schemaEvents].some((e) => e.kind === "field_completed" && !e.hasValue));

    const failP = new SchemaToolCallPatcher(
      anySpec,
      { outputMode: "events-only", duplicateKeyPolicy: "reject-duplicate", retainDocumentTree: false },
      {
        maxTrackedValueBytes: 512,
        maxTotalRetainedValueBytes: 128,
        maxInFlightValueBytes: 128,
        retainedValueOverflow: "fail-closed",
      },
    );
    assert.throws(
      () => failP.pushText(deepStr),
      (e: unknown) => e instanceof SchemaError && e.code === "RetainedValueBudgetExceeded",
    );

    // 6x escape expansion + pointer amplification + surrogate chain limits
    const ctrlEsc = `"${"\\u0001".repeat(40)}"`;
    const pEmit = new PartialJsonPatcher({
      outputMode: "patches-only",
      stringEmitMode: { kind: "atomic" },
      limits: { maxEmittedBytes: 100 },
    });
    assert.throws(
      () => pEmit.pushText(ctrlEsc),
      (e: unknown) => e instanceof ParseError && e.code === "MaxEmittedBytesExceeded",
    );

    const keyAmp = `{"${"~/".repeat(60)}":1}`;
    const pPtr = new PartialJsonPatcher({
      outputMode: "events-only",
      limits: { maxPointerBytes: 200 },
    });
    assert.throws(
      () => pPtr.pushText(keyAmp),
      (e: unknown) => e instanceof ParseError && e.code === "MaxPointerBytesExceeded",
    );

    const surChain = `"${"\\uD83D\\uDE00".repeat(30)}"`;
    const pStr = new PartialJsonPatcher({ limits: { maxStringBytes: 100 } });
    assert.throws(
      () => pStr.pushText(surChain),
      (e: unknown) => e instanceof ParseError && e.code === "MaxStringBytesExceeded",
    );
  });

  it("runs 4,000 deterministic seeded mutations (seed 0x504A50_0205) with zero uncaught non-protocol errors", () => {
    const rng = new FuzzRng(0x0000_0050_4a50_0205n);

    // 1. 2,000 mutated byte streams
    const baseSeeds = [
      Buffer.from('{"a":[1,2,3],"s":"hi \\uD83D\\uDE00","n":-0}', "utf8"),
      Buffer.from('[{"k":"v","nested":{"x":true,"y":null}}]', "utf8"),
      Buffer.from('"hello\\n\\t\\u0000world"', "utf8"),
      Buffer.from([0xef, 0xbb, 0xbf, ...Buffer.from('{"bom":1e400}', "utf8")]),
      Buffer.from("1234567890.123e-45", "utf8"),
      Buffer.from('{"__proto__":1,"~0/1":false}', "utf8"),
    ];
    for (let iter = 0; iter < 2_000; iter += 1) {
      const arr = Array.from(baseSeeds[iter % baseSeeds.length]!);
      const muts = 1 + rng.range(5);
      for (let m = 0; m < muts; m += 1) {
        const op = rng.range(4);
        if (op === 0 && arr.length > 0) {
          arr[rng.range(arr.length)] = Number(rng.nextU64() & 0xffn);
        } else if (op === 1 && arr.length < 128) {
          arr.splice(rng.range(arr.length + 1), 0, Number(rng.nextU64() & 0xffn));
        } else if (op === 2 && arr.length > 0) {
          arr.splice(rng.range(arr.length), 1);
        } else if (arr.length > 0) {
          arr.length = rng.range(arr.length + 1);
        }
      }
      const data = new Uint8Array(arr);
      const patcher = new PartialJsonPatcher({
        outputMode: "patches-and-events",
        allowUtf8Bom: iter % 2 === 0,
        limits: {
          maxDepth: 16,
          maxStringBytes: 256,
          maxNumberBytes: 64,
          maxPointerBytes: 256,
          maxTotalInputBytes: 256,
          maxEmittedBytes: 4096,
        },
      });
      const stride = 1 + rng.range(7);
      let failed = false;
      try {
        for (let pos = 0; pos < data.length; pos += stride) {
          patcher.push(data.subarray(pos, Math.min(pos + stride, data.length)));
        }
        patcher.finish();
      } catch (err) {
        assert.ok(err instanceof ParseError, `unexpected non-ParseError: ${String(err)}`);
        failed = true;
      }
      if (failed) {
        assert.throws(
          () => patcher.push(new Uint8Array([0x20])),
          (e: unknown) => e instanceof ParseError && e.code === "AlreadyFailed",
        );
      }
    }

    // 2. 1,000 mutated RFC 6902 & RFC 7396 payloads
    const patchSeeds = [
      '[{"op":"add","path":"/a","value":1},{"op":"copy","from":"/a","path":"/b"}]',
      '[{"op":"move","from":"/x","path":"/y"},{"op":"remove","path":"/y"}]',
      '[{"op":"replace","path":"/0","value":null},{"op":"test","path":"/0","value":null}]',
      '{"a":{"b":1,"c":null},"d":[1,2]}',
    ];
    const targetDoc = parseRawJson('{"a":1,"x":{"k":2},"arr":[1,2,3]}', 32);
    const tightLimits = {
      maxReplayLineBytes: 512,
      maxReplayOps: 32,
      maxDepth: 16,
      maxReplayDocBytes: 1024,
      maxArrayShifts: 32,
      maxTxClonedBytes: 1024,
      maxTxClonedNodes: 256,
      maxTxTraversalNodes: 1024,
    };
    for (let iter = 0; iter < 1_000; iter += 1) {
      const bytes = Array.from(Buffer.from(patchSeeds[iter % patchSeeds.length]!, "utf8"));
      for (let m = 0; m < 1 + rng.range(4); m += 1) {
        if (bytes.length > 0) {
          bytes[rng.range(bytes.length)] = Number(rng.nextU64() & 0x7fn);
        }
      }
      const raw = new Uint8Array(bytes);
      try {
        const ops = parseFullPatchJson(raw, tightLimits);
        const engine = new FullPatchEngine(targetDoc, tightLimits);
        const before = serializeCanonicalJson(engine.document);
        try {
          engine.applyOps(ops);
        } catch (err) {
          assert.ok(err instanceof FullPatchError, `unexpected error: ${String(err)}`);
          assert.equal(serializeCanonicalJson(engine.document), before);
        }
      } catch (err) {
        assert.ok(err instanceof FullPatchError, `unexpected parse error: ${String(err)}`);
      }
      try {
        const p = new PartialJsonPatcher({
          limits: { maxDepth: 16, maxTotalInputBytes: 512 },
        });
        p.push(raw);
        const done = p.finish();
        if (done.document !== null) {
          applyMergePatch(targetDoc, done.document.value, { maxDepth: 16, maxDocBytes: 1024 });
        }
      } catch (err) {
        assert.ok(
          err instanceof ParseError || err instanceof FullPatchError,
          `unexpected merge error: ${String(err)}`,
        );
      }
    }

    // 3. 500 mutated pointers
    const alphabet = "/~01239a-bc_";
    for (let iter = 0; iter < 500; iter += 1) {
      const len = rng.range(24);
      let ptr = "";
      for (let j = 0; j < len; j += 1) {
        ptr += alphabet.charAt(rng.range(alphabet.length));
      }
      try {
        decodeRfc6901Pointer(ptr);
      } catch (err) {
        assert.ok(err instanceof PatchReplayError, `unexpected pointer error: ${String(err)}`);
      }
    }

    // 4. 500 mutated schemas
    const schemaSeeds = [
      '{"type":"object","properties":{"a":{"type":"integer","minimum":0}},"required":["a"]}',
      '{"anyOf":[{"type":"string","maxLength":5},{"type":"array","items":{"type":"boolean"}}]}',
      '{"const":123,"type":"integer"}',
      '{"type":"string","enum":["a","b"],"minLength":1}',
    ];
    for (let iter = 0; iter < 500; iter += 1) {
      const bytes = Array.from(Buffer.from(schemaSeeds[iter % schemaSeeds.length]!, "utf8"));
      for (let m = 0; m < 1 + rng.range(4); m += 1) {
        if (bytes.length > 0) {
          bytes[rng.range(bytes.length)] = Number(rng.nextU64() & 0x7fn);
        }
      }
      let spec: SchemaSpec | null = null;
      try {
        spec = SchemaSpec.fromJsonBytes(new Uint8Array(bytes), {
          maxSchemaDepth: 16,
          maxSchemaNodes: 256,
          maxAnyOfBranches: 8,
        });
      } catch (err) {
        assert.ok(err instanceof SchemaError, `unexpected schema compile error: ${String(err)}`);
      }
      if (spec !== null) {
        const patcher = new SchemaToolCallPatcher(spec);
        let failed = false;
        try {
          patcher.pushText('{"a":1}');
          patcher.finish();
        } catch (err) {
          assert.ok(
            err instanceof SchemaError || err instanceof ParseError,
            `unexpected schema stream error: ${String(err)}`,
          );
          failed = true;
        }
        if (failed) {
          assert.throws(
            () => patcher.pushText(" "),
            (e: unknown) => e instanceof SchemaError && e.code === "AlreadyFailed",
          );
        }
      }
    }
  });

  it("fails closed on long-key pointer amplification in diffRfc6902, serializeFullPatchOps, and SchemaToolCallPatcher", () => {
    const longKey = "k".repeat(60_000);
    const n = 10_000;
    const fromArr: JsonValue[] = new Array<JsonValue>(n);
    const toArr: JsonValue[] = new Array<JsonValue>(n);
    for (let i = 0; i < n; i += 1) {
      fromArr[i] = i;
      toArr[i] = i + 1;
    }
    const fromDoc: JsonObject = { [longKey]: fromArr };
    const toDoc: JsonObject = { [longKey]: toArr };

    // 1. Default diffRfc6902 (256 MiB output cap) fails closed with typed MaxOutputBytesExceeded.
    assert.throws(
      () => diffRfc6902(fromDoc, toDoc),
      (err: unknown) =>
        err instanceof FullPatchError &&
        err.code === "MaxOutputBytesExceeded" &&
        err.isLimitError(),
    );

    // 2. Inverse + test guards fails closed under explicit tight budget.
    assert.throws(
      () =>
        diffRfc6902WithInverse(fromDoc, toDoc, {
          emitTestGuards: true,
          maxOutputBytes: 1_048_576,
        }),
      (err: unknown) =>
        err instanceof FullPatchError &&
        err.code === "MaxOutputBytesExceeded" &&
        err.isLimitError(),
    );

    // 3. serializeFullPatchOps / serializeBidirectionalPatch fail closed with typed limit error (never RangeError).
    const bigOps: FullPatchOp[] = new Array<FullPatchOp>(n);
    for (let i = 0; i < n; i += 1) {
      bigOps[i] = { op: "replace", path: `/${longKey}/${i}`, value: i + 1 };
    }
    assert.throws(
      () => serializeFullPatchOps(bigOps),
      (err: unknown) =>
        err instanceof FullPatchError &&
        err.code === "MaxOutputBytesExceeded" &&
        err.isLimitError(),
    );
    assert.throws(
      () => serializeBidirectionalPatch({ forward: bigOps, inverse: [] }),
      (err: unknown) =>
        err instanceof FullPatchError &&
        err.code === "MaxOutputBytesExceeded" &&
        err.isLimitError(),
    );

    // 4. Default SchemaToolCallPatcher fails closed with MaxEmittedEventBytesExceeded on long-key amplification.
    const anySchema = SchemaSpec.fromJsonBytes("{}");
    const jsonStr = `{"${longKey}":[${fromArr.join(",")}]}`;
    const tool = new SchemaToolCallPatcher(anySchema);
    assert.throws(
      () => {
        for (let pos = 0; pos < jsonStr.length; pos += 4096) {
          tool.pushText(jsonStr.slice(pos, pos + 4096));
        }
        tool.finish();
      },
      (err: unknown) =>
        err instanceof SchemaError &&
        err.code === "MaxEmittedEventBytesExceeded" &&
        err.isLimitError(),
    );
  });
});
