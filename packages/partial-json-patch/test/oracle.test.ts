import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  applyPatchBatch,
  ParseError,
  PartialJsonPatcher,
  serializeCanonicalJson,
  type NumberMode,
  type PartialParserConfig,
  type PatchOp,
  type StringEmitMode,
} from "../src/index.js";
import {
  oracleDeepEqual,
  oracleReplayFromNull,
  referenceClassifyTs,
} from "./helpers/own_prop_oracle.js";

class SplitMixRng {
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

function generateValidJson(rng: SplitMixRng, depth: number, rawMode: boolean): string {
  if (depth >= 3) {
    const pick = rng.range(7);
    if (pick === 0) return "null";
    if (pick === 1) return "true";
    if (pick === 2) return "false";
    if (pick === 3) return "-0";
    if (pick === 4) return rawMode && rng.range(2) === 0 ? "1e400" : "1e16";
    if (pick === 5) return String(rng.range(1_000_000) - 500_000);
    const samples = [
      '""',
      '"hello\\nworld"',
      '"😀\ufffd~0/x"',
      '"\\uD83D\\uDE00\\uFFFD"',
    ];
    return samples[rng.range(samples.length)]!;
  }

  const kind = rng.range(4);
  if (kind === 0) {
    const count = rng.range(4);
    const keys = ["a", "\\u0061", "~0/k", "", "__proto__", "\ufffd", "num"];
    const parts: string[] = [];
    for (let i = 0; i < count; i += 1) {
      const k = keys[rng.range(keys.length)]!;
      parts.push(`"${k}": ${generateValidJson(rng, depth + 1, rawMode)}`);
    }
    return `{${parts.join(", ")}}`;
  }
  if (kind === 1) {
    const count = rng.range(4);
    const items: string[] = [];
    for (let i = 0; i < count; i += 1) {
      items.push(generateValidJson(rng, depth + 1, rawMode));
    }
    return `[${items.join(",")}]`;
  }
  return generateValidJson(rng, 3, rawMode);
}

describe("1,000 valid L(cfg) + 300 out-of-L(cfg) differential oracle suite", () => {
  it("verifies 100% classification and own-property replay parity across 1,300 seeded streams", () => {
    const rng = new SplitMixRng(0x504a_5036_3200_0002n);
    const empty = new Uint8Array(0);
    let validChecked = 0;
    let invalidChecked = 0;

    const numModes: NumberMode[] = ["ieee754", "i-json-safe", "raw-lexeme"];
    const strModes: StringEmitMode[] = [
      { kind: "geometric-coalesced", minDeltaBytes: 64 },
      { kind: "every-chunk" },
      { kind: "atomic" },
    ];

    for (let caseIdx = 0; caseIdx < 1_000; caseIdx += 1) {
      const numberMode = numModes[caseIdx % 3]!;
      const stringEmitMode = strModes[Math.floor(caseIdx / 3) % 3]!;
      const cfg: PartialParserConfig = {
        outputMode: "patches-and-events",
        stringEmitMode,
        numberMode,
      };

      const docText = generateValidJson(rng, 0, numberMode === "raw-lexeme");
      const bytes = new TextEncoder().encode(docText);
      assert.ok(bytes.length <= 32_768);

      const refRes = referenceClassifyTs(bytes, cfg);
      assert.equal(refRes.ok, true, `generator produced invalid L(cfg): ${docText}`);
      if (!refRes.ok) continue;

      for (let scheme = 0; scheme < 3; scheme += 1) {
        const patcher = new PartialJsonPatcher(cfg);
        const allOps: PatchOp[] = [];
        let pos = 0;
        if (rng.range(3) === 0) patcher.push(empty);
        while (pos < bytes.length) {
          if (rng.range(4) === 0) patcher.push(empty);
          const step = scheme === 0 ? 1 : scheme === 1 ? 7 : 1 + rng.range(13);
          const end = Math.min(pos + step, bytes.length);
          const out = patcher.push(bytes.subarray(pos, end));
          allOps.push(...out.patches.ops);
          pos = end;
        }
        const fin = patcher.finish();
        allOps.push(...fin.patches.ops);

        const oracleReplayed = oracleReplayFromNull(allOps);
        const libReplayed = applyPatchBatch(null, allOps);
        const vdoc = fin.document!.value;

        assert.ok(oracleDeepEqual(oracleReplayed, refRes.value), `oracle replay mismatch #${caseIdx}`);
        assert.ok(oracleDeepEqual(libReplayed, refRes.value), `lib replay mismatch #${caseIdx}`);
        assert.ok(oracleDeepEqual(vdoc, refRes.value), `verified doc mismatch #${caseIdx}`);
        assert.equal(
          serializeCanonicalJson(oracleReplayed),
          serializeCanonicalJson(refRes.value),
        );

        // Also compare against V8 JSON.parse on non-RawLexeme streams:
        if (numberMode !== "raw-lexeme") {
          const v8Parsed = JSON.parse(docText) as unknown;
          assert.ok(oracleDeepEqual(vdoc, v8Parsed), `V8 JSON.parse mismatch #${caseIdx}`);
        }
      }
      validChecked += 1;
    }
    assert.equal(validChecked, 1_000);

    for (let badIdx = 0; badIdx < 300; badIdx += 1) {
      const base = generateValidJson(rng, 0, false);
      const cfg: PartialParserConfig = {
        numberMode: "i-json-safe",
        duplicateKeyPolicy: "reject-duplicate",
        limits: {},
      };

      let mutated: Uint8Array;
      switch (badIdx % 10) {
        case 0: {
          const raw = new TextEncoder().encode(`{"k":${base}`);
          const cut = 1 + rng.range(raw.length);
          const sliced = raw.subarray(0, cut);
          mutated = referenceClassifyTs(sliced, cfg).ok
            ? new TextEncoder().encode('{"unclosed":[1,2')
            : sliced;
          break;
        }
        case 1: {
          const raw = Array.from(new TextEncoder().encode(base));
          raw.splice(rng.range(Math.max(1, raw.length)), 0, 0xff);
          mutated = Uint8Array.from(raw);
          break;
        }
        case 2:
          mutated = new TextEncoder().encode(`${base} trailing`);
          break;
        case 3:
          mutated = new TextEncoder().encode("[1, 1e400]");
          break;
        case 4:
          mutated = new TextEncoder().encode("[9007199254740992]");
          break;
        case 5:
          mutated = new TextEncoder().encode('{"s":"\\uD83D"}');
          break;
        case 6:
          mutated = new TextEncoder().encode('{"a":1,"\\u0061":2}');
          break;
        case 7:
          cfg.limits = { maxDepth: 2 };
          mutated = new TextEncoder().encode("[[[1]]]");
          break;
        case 8:
          cfg.limits = { maxStringBytes: 3 };
          mutated = new TextEncoder().encode('"abcd"');
          break;
        default:
          cfg.limits = { maxPointerBytes: 3 };
          mutated = new TextEncoder().encode('{"abcd":1}');
          break;
      }

      assert.equal(referenceClassifyTs(mutated, cfg).ok, false);

      let expectedSig: string | null = null;
      for (let scheme = 0; scheme < 4; scheme += 1) {
        const patcher = new PartialJsonPatcher(cfg);
        let caught: ParseError | null = null;
        let pos = 0;
        while (pos < mutated.length) {
          if (scheme === 3 && rng.range(3) === 0) {
            try {
              patcher.push(empty);
            } catch (e) {
              if (e instanceof ParseError) {
                caught = e;
                break;
              }
              throw e;
            }
          }
          const step =
            scheme === 0 ? 1 : scheme === 1 ? 5 : scheme === 2 ? mutated.length : 1 + rng.range(11);
          const end = Math.min(pos + step, mutated.length);
          try {
            patcher.push(mutated.subarray(pos, end));
          } catch (e) {
            if (e instanceof ParseError) {
              caught = e;
              break;
            }
            throw e;
          }
          pos = end;
        }
        if (caught === null) {
          try {
            patcher.finish();
          } catch (e) {
            if (e instanceof ParseError) caught = e;
            else throw e;
          }
        }
        assert.ok(caught !== null, `expected ParseError on invalid #${badIdx}`);
        const sig = caught!.toDiagnosticJson();
        if (expectedSig === null) expectedSig = sig;
        else assert.equal(sig, expectedSig, `coordinate drift across splits on invalid #${badIdx}`);
      }
      invalidChecked += 1;
    }
    assert.equal(invalidChecked, 300);
  });
});
