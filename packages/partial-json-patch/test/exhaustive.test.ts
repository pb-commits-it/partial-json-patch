import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  applyPatchBatch,
  isVerifiedDocument,
  jsonValueEquals,
  ParseError,
  PartialJsonPatcher,
  serializeCanonicalJson,
  type JsonValue,
  type PatchOp,
  type ProvisionalRoot,
} from "../src/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
// In compiled dist/test/exhaustive.test.js, repo root is 4 levels up:
const REPO_ROOT = path.resolve(__dirname, "..", "..", "..", "..");

function decodeHex(hex: string): Uint8Array {
  if (hex.length === 0) return new Uint8Array(0);
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function partitionsForFixture(bytes: Uint8Array): Uint8Array[][] {
  const n = bytes.length;
  if (n === 0) {
    return [[new Uint8Array(0)]];
  }
  const out: Uint8Array[][] = [];
  if (n <= 14) {
    const masks = 1 << (n - 1);
    for (let mask = 0; mask < masks; mask += 1) {
      const parts: Uint8Array[] = [];
      let start = 0;
      for (let i = 0; i < n - 1; i += 1) {
        if ((mask & (1 << i)) !== 0) {
          parts.push(bytes.subarray(start, i + 1));
          start = i + 1;
        }
      }
      parts.push(bytes.subarray(start));
      out.push(parts);
    }
  } else {
    out.push([bytes]);
    out.push(Array.from(bytes, (b) => Uint8Array.of(b)));
    for (let c1 = 1; c1 < n; c1 += 1) {
      out.push([bytes.subarray(0, c1), bytes.subarray(c1)]);
    }
    for (const stride of [2, 3, 5, 7]) {
      const parts: Uint8Array[] = [];
      for (let pos = 0; pos < n; pos += stride) {
        parts.push(bytes.subarray(pos, Math.min(pos + stride, n)));
      }
      out.push(parts);
    }
  }
  return out;
}

function rootsEqual(a: ProvisionalRoot, b: ProvisionalRoot): boolean {
  if (a.kind !== b.kind) return false;
  if (a.kind === "pending" && b.kind === "pending") return true;
  if (a.kind === "value" && b.kind === "value") {
    return jsonValueEquals(a.value, b.value);
  }
  return false;
}

describe("Exhaustive micro-corpus partitions & emission schedules", () => {
  it("verifies all 15 micro_valid fixtures across all 2^(n-1) splits (n <= 14) + empty chunks", () => {
    const raw = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, "fixtures", "micro_valid.json"), "utf8"),
    ) as { fixtures: Array<{ id: string; hex: string; expected_canonical: string }> };
    assert.equal(raw.fixtures.length, 15);

    const empty = new Uint8Array(0);

    for (const fx of raw.fixtures) {
      const bytes = decodeHex(fx.hex);
      const partsList = partitionsForFixture(bytes);

      // Reference Atomic op sequence
      const refAtomic = (() => {
        const p = new PartialJsonPatcher({ stringEmitMode: { kind: "atomic" } });
        const o1 = p.push(bytes);
        const fin = p.finish();
        return [...o1.patches.ops, ...fin.patches.ops];
      })();

      // Reference snapshots for every prefix 0..=bytes.length
      const refSnaps: ProvisionalRoot[] = [];
      for (let k = 0; k <= bytes.length; k += 1) {
        const p = new PartialJsonPatcher();
        p.push(bytes.subarray(0, k));
        const snap = p.snapshotProvisional()!;
        assert.equal(isVerifiedDocument(snap), false);
        refSnaps.push(snap.root);
      }

      for (const parts of partsList) {
        // 1. Atomic partition invariance + snapshot prefix invariance + 0-byte chunks
        {
          const p = new PartialJsonPatcher({ stringEmitMode: { kind: "atomic" } });
          const ops: PatchOp[] = [];
          let consumed = 0;
          assert.ok(rootsEqual(p.snapshotProvisional()!.root, refSnaps[0]!));
          for (const part of parts) {
            const e1 = p.push(empty);
            assert.equal(e1.patches.ops.length, 0);
            assert.equal(e1.patches.seq, null);
            ops.push(...p.push(part).patches.ops);
            consumed += part.length;
            assert.ok(
              rootsEqual(p.snapshotProvisional()!.root, refSnaps[consumed]!),
              `snapshot mismatch on ${fx.id}`,
            );
          }
          p.push(empty);
          const { patches: fin, document } = p.finish();
          assert.ok(isVerifiedDocument(document));
          ops.push(...fin.ops);
          assert.equal(ops.length, refAtomic.length, `Atomic op count drift on ${fx.id}`);
          for (let i = 0; i < ops.length; i += 1) {
            assert.equal(ops[i]!.op, refAtomic[i]!.op);
            assert.equal(ops[i]!.path, refAtomic[i]!.path);
            assert.ok(jsonValueEquals(ops[i]!.value, refAtomic[i]!.value));
          }
          assert.equal(document!.toCanonicalJson(), fx.expected_canonical);
        }

        // 2. EveryChunk replay after every push equals snapshotProvisional()
        {
          const p = new PartialJsonPatcher({ stringEmitMode: { kind: "every-chunk" } });
          let replayState: JsonValue = null;
          let hasAnyOp = false;
          for (const part of parts) {
            const out = p.push(part);
            if (out.patches.ops.length > 0) {
              hasAnyOp = true;
              replayState = applyPatchBatch(replayState, out.patches.ops);
            }
            const snap = p.snapshotProvisional()!.root;
            if (snap.kind === "pending") {
              assert.equal(hasAnyOp, false);
            } else {
              assert.equal(hasAnyOp, true);
              assert.ok(jsonValueEquals(replayState, snap.value), `EveryChunk != snap on ${fx.id}`);
            }
          }
          const fin = p.finish();
          if (fin.patches.ops.length > 0) {
            replayState = applyPatchBatch(replayState, fin.patches.ops);
          }
          assert.equal(serializeCanonicalJson(replayState), fx.expected_canonical);
        }

        // 3. GeometricCoalesced(64) + StreamEvent StringAppend concatenation
        {
          const p = new PartialJsonPatcher({
            outputMode: "patches-and-events",
            stringEmitMode: { kind: "geometric-coalesced", minDeltaBytes: 64 },
          });
          let state: JsonValue = null;
          const strDeltas = new Map<number, string>();
          for (const part of parts) {
            const out = p.push(part);
            state = applyPatchBatch(state, out.patches.ops);
            for (const ev of out.events) {
              if (ev.kind === "append") {
                strDeltas.set(ev.id, (strDeltas.get(ev.id) ?? "") + ev.delta);
              }
            }
          }
          const fin = p.finishWithEvents();
          state = applyPatchBatch(state, fin.patches.ops);
          for (const ev of fin.events) {
            if (ev.kind === "append") {
              strDeltas.set(ev.id, (strDeltas.get(ev.id) ?? "") + ev.delta);
            }
          }
          assert.equal(serializeCanonicalJson(state), fx.expected_canonical);
        }
      }
    }
  });

  it("verifies all 23 micro_invalid fixtures report identical (code, offset, line, col) across splits", () => {
    const raw = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, "fixtures", "micro_invalid.json"), "utf8"),
    ) as {
      fixtures: Array<{
        id: string;
        hex: string;
        code: string;
        byte_offset: number;
        line: number;
        column: number;
      }>;
    };
    assert.equal(raw.fixtures.length, 23);
    const empty = new Uint8Array(0);

    for (const fx of raw.fixtures) {
      const bytes = decodeHex(fx.hex);
      for (const parts of partitionsForFixture(bytes)) {
        const p = new PartialJsonPatcher();
        let caught: unknown = null;
        p.push(empty);
        for (const part of parts) {
          try {
            p.push(part);
            p.push(empty);
          } catch (err) {
            caught = err;
            break;
          }
        }
        if (caught === null) {
          try {
            p.finish();
          } catch (err) {
            caught = err;
          }
        }
        assert.ok(caught instanceof ParseError, `expected ParseError on ${fx.id}`);
        assert.deepEqual(
          [caught.code, caught.byteOffset, caught.line, caught.column],
          [fx.code, fx.byte_offset, fx.line, fx.column],
          `error mismatch on ${fx.id}`,
        );
      }
    }
  });

  it("enforces GeometricCoalesced(64) growth law, flushPending(), and EveryChunk non-duplication", () => {
    const input = new Uint8Array(514);
    input[0] = 0x22;
    input.fill(0x61, 1, 513);
    input[513] = 0x22;

    const patcher = new PartialJsonPatcher();
    const emittedLengths: number[] = [];
    for (let i = 0; i < input.length; i += 1) {
      const out = patcher.push(input.subarray(i, i + 1));
      for (const op of out.patches.ops) {
        assert.equal(typeof op.value, "string");
        emittedLengths.push((op.value as string).length);
      }
    }
    const fin = patcher.finish();
    assert.equal(fin.patches.ops.length, 0);
    assert.deepEqual(emittedLengths, [1, 65, 129, 194, 291, 437, 512]);

    // flushPending() idle flush and no-op repeat
    const pIdle = new PartialJsonPatcher();
    assert.equal(pIdle.pushText('"a').patches.ops.length, 1);
    assert.equal(pIdle.pushText("bcde").patches.ops.length, 0);
    const flushed = pIdle.flushPending();
    assert.equal(flushed.patches.ops.length, 1);
    assert.equal(flushed.patches.ops[0]!.value, "abcde");
    const noop = pIdle.flushPending();
    assert.equal(noop.patches.ops.length, 0);
    assert.equal(noop.patches.seq, null);
    assert.equal(pIdle.pushText('"').patches.ops.length, 0);
    pIdle.finish();

    // EveryChunk does not emit duplicate replace on incomplete \u00 escape
    const pEc = new PartialJsonPatcher({ stringEmitMode: { kind: "every-chunk" } });
    assert.equal(pEc.pushText('"x').patches.ops.length, 1);
    assert.equal(pEc.pushText("\\u00").patches.ops.length, 0);
    const closed = pEc.pushText('41"');
    assert.equal(closed.patches.ops.length, 1);
    assert.equal(closed.patches.ops[0]!.value, "xA");
    pEc.finish();
  });
});
