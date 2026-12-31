import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  FullPatchEngine,
  FullPatchError,
  PartialJsonPatcher,
  RawNumber,
  ReplayConfigError,
  applyFullPatch,
  applyMergePatch,
  canonicalDecimalFromJsonNumber,
  cmpCanonicalDecimal,
  defineOwnDataProperty,
  diffRfc6902,
  diffRfc6902WithInverse,
  diffRfc6902WithStats,
  formatCanonicalDecimal,
  generateMergePatch,
  hasOwnDataProperty,
  isMathematicalInteger,
  jsonRfc6902Equals,
  parseCanonicalDecimalLexeme,
  parseFullPatchJson,
  serializeBidirectionalPatch,
  serializeCanonicalJson,
  type FullPatchOp,
  type JsonObject,
  type JsonValue,
  type MergePatchNullPolicy,
} from "../src/index.js";
import {
  diffRfc6902ForcedCollisionForTest,
  generateMergePatchForcedCollisionForTest,
} from "../src/rfc_patch.js";
import {
  readAndResetInternalWorkStats,
  setInternalWorkCounting,
} from "../src/value.js";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const WORKSPACE_ROOT = path.resolve(THIS_DIR, "../../../..");

function parseRawJson(input: string): JsonValue {
  const p = new PartialJsonPatcher({
    outputMode: "events-only",
    stringEmitMode: { kind: "atomic" },
    duplicateKeyPolicy: "reject-duplicate",
    numberMode: "raw-lexeme",
    retainDocumentTree: true,
    allowUtf8Bom: false,
    limits: {
      maxDepth: 2048,
      maxEmittedBytes: Number.MAX_SAFE_INTEGER,
    },
  });
  p.pushText(input);
  return p.finish().document!.value;
}

class SplitMix64 {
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

function generateSeededJson(rng: SplitMix64, depth: number): string {
  if (depth >= 3) {
    const pick = rng.range(9);
    if (pick === 0) return "null";
    if (pick === 1) return "true";
    if (pick === 2) return "false";
    if (pick === 3) return "-0";
    if (pick === 4) return "0";
    if (pick === 5) return "1e400";
    if (pick === 6) return String(rng.range(2000) - 1000);
    if (pick === 7) return "9007199254740993";
    const strings = [
      '""',
      '"alpha"',
      '"hello\\nworld"',
      '"😀\\uFFFD~0/k"',
      '"~1/a"',
    ];
    return strings[rng.range(strings.length)]!;
  }

  const kind = rng.range(4);
  if (kind === 0) {
    const pool = ["a", "b", "c", "d", "~0/k", "", "😀", "\\uFFFD", "__proto__"];
    const count = rng.range(5);
    const used = new Array<boolean>(pool.length).fill(false);
    const parts: string[] = [];
    for (let i = 0; i < count; i += 1) {
      const idx = rng.range(pool.length);
      if (used[idx]) continue;
      used[idx] = true;
      parts.push(`"${pool[idx]!}":${generateSeededJson(rng, depth + 1)}`);
    }
    return `{${parts.join(",")}}`;
  }
  if (kind === 1) {
    const count = rng.range(5);
    const items: string[] = [];
    for (let i = 0; i < count; i += 1) {
      items.push(generateSeededJson(rng, depth + 1));
    }
    return `[${items.join(",")}]`;
  }
  return generateSeededJson(rng, 3);
}

describe("Full RFC 6902 patch/diff, CanonicalDecimal & RFC 7396 merge patch", () => {
  it("passes all shared golden RFC 7396, RFC 6902, move, member & numeric vectors", () => {
    const goldenPath = path.join(WORKSPACE_ROOT, "fixtures/v02_rfc_patch_golden.json");
    const golden = JSON.parse(fs.readFileSync(goldenPath, "utf8")) as {
      rfc7396_appendix_a: Array<{ name: string; target: string; patch: string; expected: string }>;
      merge_patch_null_policy: Array<{
        name: string;
        from: string;
        to: string;
        policy: MergePatchNullPolicy;
        expected_error?: string;
        expected_error_path?: string;
        expected_patch?: string;
        expected_applied?: string;
      }>;
      rfc6902_appendix_a: Array<{
        name: string;
        doc: string;
        patch: string;
        expected?: string;
        expected_error?: string;
      }>;
      segment_move_vectors: Array<{
        name: string;
        doc: string;
        patch: string;
        expected?: string;
        expected_error?: string;
        expected_after_rollback?: string;
      }>;
      patch_member_and_array_vectors: Array<{
        name: string;
        doc: string;
        patch: string;
        expected?: string;
        expected_error?: string;
      }>;
      numeric_equality_vectors: Array<{
        name: string;
        lhs: string;
        rhs: string;
        equal: boolean;
        lhs_integer: boolean;
        rhs_integer: boolean;
      }>;
    };

    // 1. All 15 RFC 7396 Appendix A vectors.
    assert.equal(golden.rfc7396_appendix_a.length, 15);
    for (const vec of golden.rfc7396_appendix_a) {
      const target = parseRawJson(vec.target);
      const patch = parseRawJson(vec.patch);
      const out = applyMergePatch(target, patch);
      assert.equal(serializeCanonicalJson(out), vec.expected, vec.name);
    }

    // 2. Merge patch null policy vectors.
    for (const vec of golden.merge_patch_null_policy) {
      const from = parseRawJson(vec.from);
      const to = parseRawJson(vec.to);
      if (vec.expected_error !== undefined) {
        assert.throws(
          () => generateMergePatch(from, to, undefined, vec.policy),
          (err: unknown) => {
            assert.ok(err instanceof FullPatchError, vec.name);
            assert.equal(err.code, vec.expected_error, vec.name);
            if (vec.expected_error_path !== undefined) {
              assert.equal(err.path, vec.expected_error_path, vec.name);
            }
            return true;
          },
        );
      } else {
        const patch = generateMergePatch(from, to, undefined, vec.policy);
        assert.equal(serializeCanonicalJson(patch), vec.expected_patch, vec.name);
        const applied = applyMergePatch(from, patch);
        assert.equal(serializeCanonicalJson(applied), vec.expected_applied, vec.name);
      }
    }

    // 3. All 16 RFC 6902 Appendix A vectors + move + member/array vectors.
    assert.equal(golden.rfc6902_appendix_a.length, 16);
    const allPatchVecs = [
      ...golden.rfc6902_appendix_a,
      ...golden.segment_move_vectors,
      ...golden.patch_member_and_array_vectors,
    ];
    for (const vec of allPatchVecs) {
      const doc = parseRawJson(vec.doc);
      if (vec.expected_error !== undefined) {
        const engine = new FullPatchEngine(doc);
        let caught: unknown = null;
        try {
          const ops = parseFullPatchJson(vec.patch);
          engine.applyOps(ops);
        } catch (err) {
          caught = err;
        }
        assert.ok(caught instanceof FullPatchError, `${vec.name}: expected FullPatchError`);
        assert.equal(caught.code, vec.expected_error, vec.name);
        if (
          "expected_after_rollback" in vec &&
          typeof vec.expected_after_rollback === "string"
        ) {
          assert.equal(
            serializeCanonicalJson(engine.document),
            vec.expected_after_rollback,
            `${vec.name} rollback`,
          );
          assert.equal(engine.documentBytes, vec.expected_after_rollback.length);
          assert.equal(engine.appliedCount, 0);
        }
      } else {
        const ops = parseFullPatchJson(vec.patch);
        const engine = new FullPatchEngine(doc);
        engine.applyOps(ops);
        assert.equal(serializeCanonicalJson(engine.document), vec.expected, vec.name);
        assert.equal(engine.documentBytes, vec.expected!.length, `${vec.name} bytes`);
        if (vec.name === "move_to_root_replaces_document") {
          assert.ok(engine.lastTxStats().traversalNodes > 0);
          assert.equal(engine.lastTxStats().clonedNodes, 0);
        }
      }
    }

    // 4. Numeric equality vectors + double 0.1 vs raw "0.1" + 4000-digit exponent.
    for (const vec of golden.numeric_equality_vectors) {
      const lhs = parseRawJson(vec.lhs);
      const rhs = parseRawJson(vec.rhs);
      assert.equal(jsonRfc6902Equals(lhs, rhs), vec.equal, vec.name);
      const dl = parseCanonicalDecimalLexeme(vec.lhs);
      const dr = parseCanonicalDecimalLexeme(vec.rhs);
      assert.equal(isMathematicalInteger(dl), vec.lhs_integer, `${vec.name} lhs_integer`);
      assert.equal(isMathematicalInteger(dr), vec.rhs_integer, `${vec.name} rhs_integer`);
    }

    assert.equal(jsonRfc6902Equals(0.1, new RawNumber("0.1")), true);
    assert.equal(
      formatCanonicalDecimal(canonicalDecimalFromJsonNumber(0.1)),
      "0.1",
    );
    assert.equal(
      formatCanonicalDecimal(parseCanonicalDecimalLexeme("1e400")),
      "1e+400",
    );
    const hugeA = new RawNumber(`1e${"9".repeat(4000)}`);
    const hugeB = new RawNumber(`10e${"9".repeat(3999)}8`);
    const hugeC = new RawNumber(`1e${"9".repeat(3999)}8`);
    assert.equal(jsonRfc6902Equals(hugeA, hugeB), true);
    assert.equal(jsonRfc6902Equals(hugeA, hugeC), false);
    assert.equal(
      cmpCanonicalDecimal(
        canonicalDecimalFromJsonNumber(hugeA),
        canonicalDecimalFromJsonNumber(hugeC),
      ),
      1,
    );

    // diffRfc6902 keeps -0 vs 0 distinct for canonical round-trip.
    const negZero = parseRawJson("-0");
    const posZero = parseRawJson("0");
    assert.equal(jsonRfc6902Equals(negZero, posZero), true);
    const zOps = diffRfc6902(negZero, posZero);
    assert.equal(zOps.length, 1);
    assert.equal(serializeCanonicalJson(applyFullPatch(negZero, zOps)), "0");
  });

  it("matches committed SHA-256 across 500 seeded bidirectional forward & inverse patches", () => {
    const goldenPath = path.join(WORKSPACE_ROOT, "fixtures/v02_rfc_patch_golden.json");
    const golden = JSON.parse(fs.readFileSync(goldenPath, "utf8")) as {
      seeded_diff: { seed_hex: string; pair_count: number; sha256: string };
    };
    assert.equal(golden.seeded_diff.pair_count, 500);

    const rng = new SplitMix64(0x0000_0050_4a50_0201n);
    const hash = createHash("sha256");

    for (let i = 0; i < golden.seeded_diff.pair_count; i += 1) {
      const fromDoc = parseRawJson(generateSeededJson(rng, 0));
      const toDoc = parseRawJson(generateSeededJson(rng, 0));
      const bidir = diffRfc6902WithInverse(fromDoc, toDoc, {
        maxDepth: 64,
        maxOps: 100_000,
        emitTestGuards: i % 2 === 1,
      });

      const fwd = applyFullPatch(fromDoc, bidir.forward);
      assert.equal(
        serializeCanonicalJson(fwd),
        serializeCanonicalJson(toDoc),
        `pair ${i} forward mismatch`,
      );
      const inv = applyFullPatch(toDoc, bidir.inverse);
      assert.equal(
        serializeCanonicalJson(inv),
        serializeCanonicalJson(fromDoc),
        `pair ${i} inverse mismatch`,
      );

      hash.update(`${serializeBidirectionalPatch(bidir)}\n`, "utf8");
    }

    const actualSha = hash.digest("hex");
    assert.equal(
      actualSha,
      golden.seeded_diff.sha256,
      `500-pair SHA-256 mismatch (actual=${actualSha})`,
    );
  });

  it("enforces atomic rollback, non-refunded budgets, zero-clone move, and non-aliasing/prototype safety", () => {
    // 1. Self-move passes at maxArrayShifts = 0 with 0 shifts and 0 clones.
    const zeroEng = new FullPatchEngine([10, 20, 30], { maxArrayShifts: 0 });
    setInternalWorkCounting(true);
    zeroEng.applyOp({ op: "move", from: "/0", path: "/0" });
    const zeroWork = readAndResetInternalWorkStats();
    setInternalWorkCounting(false);
    assert.equal(zeroWork.clonedNodes, 0);
    assert.equal(zeroEng.lastTxStats().arrayShifts, 0);
    assert.equal(zeroEng.lastTxStats().traversalNodes, 0);

    // 2. Multi-op rollback with add, copy, move, remove, failing test.
    const doc = parseRawJson('{"a":[1,2,3],"b":{"x":10},"c":"keep"}');
    const origCanon = serializeCanonicalJson(doc);
    const eng = new FullPatchEngine(doc, { maxArrayShifts: 10 });
    const ops: FullPatchOp[] = [
      { op: "add", path: "/a/0", value: 99 },
      { op: "copy", from: "/b", path: "/b_copy" },
      { op: "move", from: "/c", path: "/c_moved" },
      { op: "remove", path: "/a/1" },
      { op: "test", path: "/b_copy/x", value: 999 },
    ];
    assert.throws(
      () => eng.applyOps(ops),
      (err: unknown) =>
        err instanceof FullPatchError &&
        err.code === "TestFailed" &&
        err.opIndex === 4 &&
        err.path === "/b_copy/x",
    );
    assert.equal(serializeCanonicalJson(eng.document), origCanon);
    assert.equal(eng.documentBytes, origCanon.length);
    assert.equal(eng.appliedCount, 0);
    assert.equal(eng.lastTxStats().arrayShifts, 5);
    assert.equal(eng.lastTxStats().clonedNodes, 2);

    // 3. Config validation rejects invalid negative/non-integer clone/traversal caps.
    assert.throws(() => new FullPatchEngine({}, { maxTxClonedBytes: -1 }), ReplayConfigError);
    assert.throws(() => new FullPatchEngine({}, { maxTxClonedNodes: 1.5 }), ReplayConfigError);
    assert.throws(
      () => new FullPatchEngine({}, { maxTxTraversalNodes: Number.NaN }),
      ReplayConfigError,
    );

    // 4. Non-aliasing on add/copy/merge AND prototype pollution safety.
    const payload: JsonObject = { nested: { v: 1 } };
    const aliasEng = new FullPatchEngine({});
    aliasEng.applyOp({ op: "add", path: "/p", value: payload });
    (payload["nested"] as JsonObject)["v"] = 999;
    assert.equal(serializeCanonicalJson(aliasEng.document), '{"p":{"nested":{"v":1}}}');

    const protoPatch = parseFullPatchJson(
      '[{"op":"add","path":"/__proto__","value":{"polluted":true}},{"op":"add","path":"/constructor","value":123}]',
    );
    const protoDoc = applyFullPatch({}, protoPatch) as JsonObject;
    assert.equal(({} as Record<string, unknown>)["polluted"], undefined);
    assert.equal(hasOwnDataProperty(protoDoc, "__proto__"), true);
    assert.equal(
      serializeCanonicalJson(protoDoc),
      '{"__proto__":{"polluted":true},"constructor":123}',
    );

    const mpTarget: JsonObject = {};
    const mpPatch: JsonObject = {};
    const innerProto: JsonObject = {};
    defineOwnDataProperty(innerProto, "evil", true);
    defineOwnDataProperty(mpPatch, "__proto__", innerProto);
    const merged = applyMergePatch(mpTarget, mpPatch) as JsonObject;
    innerProto["evil"] = false;
    assert.equal(({} as Record<string, unknown>)["evil"], undefined);
    assert.equal(hasOwnDataProperty(merged, "__proto__"), true);
    assert.equal(serializeCanonicalJson(merged), '{"__proto__":{"evil":true}}');
  });

  it("proves linear diff work counter at depth 256, collision immunity, and 1,000-level iterative depth", () => {
    const makeChain = (depth: number, leaf: number): JsonValue => {
      let curr: JsonValue = leaf;
      for (let i = 0; i < depth; i += 1) {
        curr = [curr];
      }
      return curr;
    };

    const fromItems: JsonValue[] = [];
    const toItems: JsonValue[] = [];
    for (let k = 0; k < 64; k += 1) {
      fromItems.push(makeChain(256, k));
      toItems.push(makeChain(256, k + 1000));
    }
    const { ops, stats } = diffRfc6902WithStats(fromItems, toItems, { maxDepth: 512 });
    assert.equal(ops.length, 64);
    assert.ok(
      stats.nodeVisits <= 4 * (stats.fromNodes + stats.toNodes),
      `expected linear visits, got ${JSON.stringify(stats)}`,
    );

    // Forced hash collision stays strictly linear and exact for both diff & merge patch.
    const colFrom = [makeChain(256, 1), makeChain(256, 2)];
    const colTo = [makeChain(256, 1), makeChain(256, 9)];
    const colRes = diffRfc6902ForcedCollisionForTest(colFrom, colTo, { maxDepth: 512 });
    assert.equal(colRes.patch.forward.length, 1);
    assert.ok(colRes.stats.nodeVisits <= 4 * (colRes.stats.fromNodes + colRes.stats.toNodes));
    assert.equal(
      serializeCanonicalJson(applyFullPatch(colFrom, colRes.patch.forward, { maxDepth: 512 })),
      serializeCanonicalJson(colTo),
    );

    const buildNestedObj = (depth: number, leaf: number): JsonValue => {
      let curr: JsonValue = leaf;
      for (let i = 0; i < depth; i += 1) {
        curr = { k: curr };
      }
      return curr;
    };
    const objFrom256 = buildNestedObj(256, 1);
    const objTo256 = buildNestedObj(256, 2);
    const colMp = generateMergePatchForcedCollisionForTest(objFrom256, objTo256, { maxDepth: 512 });
    assert.ok(colMp.stats.nodeVisits <= 4 * (colMp.stats.fromNodes + colMp.stats.toNodes));
    assert.equal(
      serializeCanonicalJson(applyMergePatch(objFrom256, colMp.patch, { maxDepth: 512 })),
      serializeCanonicalJson(objTo256),
    );

    // 1,000-level iterative diff and merge patch.
    const deepFrom = buildNestedObj(1000, 1);
    const deepTo = buildNestedObj(1000, 2);
    assert.throws(
      () => diffRfc6902(deepFrom, deepTo, { maxDepth: 64 }),
      (e: unknown) => e instanceof FullPatchError && e.code === "MaxDepthExceeded",
    );
    assert.throws(
      () => generateMergePatch(deepFrom, deepTo, { maxDepth: 64 }),
      (e: unknown) => e instanceof FullPatchError && e.code === "MaxDepthExceeded",
    );
    const deepOps = diffRfc6902(deepFrom, deepTo, { maxDepth: 1024 });
    assert.equal(deepOps.length, 1);
    assert.equal(
      serializeCanonicalJson(applyFullPatch(deepFrom, deepOps, { maxDepth: 1024 })),
      serializeCanonicalJson(deepTo),
    );
    const deepMp = generateMergePatch(deepFrom, deepTo, { maxDepth: 1024 });
    assert.equal(
      serializeCanonicalJson(applyMergePatch(deepFrom, deepMp, { maxDepth: 1024 })),
      serializeCanonicalJson(deepTo),
    );
  });

  it("rejects unknown or ill-shaped ops before any mutation with typed InvalidPatchJson", () => {
    // 1. Single unknown op via applyOp (with or without path) throws InvalidPatchJson without mutating.
    const eng1 = new FullPatchEngine({ a: 1 });
    assert.throws(
      () => eng1.applyOp({ op: "bogus" } as unknown as FullPatchOp),
      (err: unknown) => err instanceof FullPatchError && err.code === "InvalidPatchJson",
    );
    assert.equal(serializeCanonicalJson(eng1.document), '{"a":1}');
    assert.equal(eng1.appliedCount, 0);

    assert.throws(
      () => eng1.applyOp({ op: "bogus", path: "/a" } as unknown as FullPatchOp),
      (err: unknown) => err instanceof FullPatchError && err.code === "InvalidPatchJson",
    );
    assert.equal(serializeCanonicalJson(eng1.document), '{"a":1}');
    assert.equal(eng1.appliedCount, 0);

    // 2. Multi-op batch with valid op, unknown op, and failing test rejects before any mutation.
    const eng2 = new FullPatchEngine({ keep: true });
    assert.throws(
      () =>
        eng2.applyOps([
          { op: "add", path: "/a", value: 1 },
          { op: "bogus", path: "/b" } as unknown as FullPatchOp,
          { op: "test", path: "/a", value: 2 },
        ]),
      (err: unknown) => err instanceof FullPatchError && err.code === "InvalidPatchJson",
    );
    assert.equal(serializeCanonicalJson(eng2.document), '{"keep":true}');
    assert.equal(eng2.appliedCount, 0);

    // 3. Ill-shaped ops (missing value/from, non-string path, non-object op) reject cleanly.
    const badOps: unknown[] = [
      null,
      { op: "add", path: "/x" },
      { op: "replace", path: "/x" },
      { op: "test", path: "/x" },
      { op: "copy", path: "/x" },
      { op: "move", path: "/x" },
      { op: "remove", path: 123 },
    ];
    for (const bad of badOps) {
      assert.throws(
        () => eng2.applyOp(bad as FullPatchOp),
        (err: unknown) => err instanceof FullPatchError && err.code === "InvalidPatchJson",
      );
      assert.equal(serializeCanonicalJson(eng2.document), '{"keep":true}');
      assert.equal(eng2.appliedCount, 0);
    }
  });
});
