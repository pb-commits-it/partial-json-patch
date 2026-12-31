import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  BatchLogReplayer,
  DEFAULT_REPLAY_LIMITS,
  ParseError,
  PartialJsonPatcher,
  PatchReplayError,
  SchemaSpec,
  SchemaToolCallPatcher,
  SseEnvelopeConfig,
  SseJsonPatcher,
  applyFullPatch,
  applyMergePatch,
  diffRfc6902,
  diffRfc6902WithInverse,
  generateMergePatch,
  parseFullPatchJson,
  serializeBidirectionalPatch,
  serializeCanonicalJson,
  serializeFullPatchOps,
  serializePatchBatchNdjson,
  serializeSchemaEvent,
  serializeStreamEvent,
  writeBoundedNdjsonLines,
  type OutputMode,
  type PartialParserConfig,
  type PatchBatch,
  type StringEmitMode,
} from "../src/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..", "..", "..", "..");

function resolvePjpBinary(): string {
  const targetDir = path.resolve(REPO_ROOT, process.env["CARGO_TARGET_DIR"] || "target");
  const debugBin = path.join(targetDir, "debug", "pjp");
  if (fs.existsSync(debugBin)) {
    return debugBin;
  }
  const releaseBin = path.join(targetDir, "release", "pjp");
  if (fs.existsSync(releaseBin)) {
    return releaseBin;
  }
  execFileSync("cargo", ["build", "--offline", "--locked", "-p", "pjp-cli"], {
    cwd: REPO_ROOT,
    stdio: "inherit",
  });
  return debugBin;
}

function decodeHex(hex: string): Uint8Array {
  if (hex.length === 0) return new Uint8Array(0);
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function runTsRawStreamToNdjson(
  bytes: Uint8Array,
  chunkSize: number,
  cfg: PartialParserConfig,
): { ok: true; stdout: string } | { ok: false; diagJson: string } {
  const patcher = new PartialJsonPatcher({ ...cfg, retainDocumentTree: false });
  const outputMode: OutputMode = cfg.outputMode ?? "patches-only";
  const wantEvents = outputMode === "events-only" || outputMode === "patches-and-events";
  const wantPatches = outputMode === "patches-only" || outputMode === "patches-and-events";
  const seqState = { nextSeq: 0 };
  const maxLine = DEFAULT_REPLAY_LIMITS.maxReplayLineBytes;
  const outChunks: string[] = [];

  try {
    for (let pos = 0; pos < bytes.length; pos += chunkSize) {
      const slice = bytes.subarray(pos, Math.min(pos + chunkSize, bytes.length));
      const res = patcher.push(slice);
      if (wantEvents) {
        for (const ev of res.events) {
          outChunks.push(`${serializeStreamEvent(ev)}\n`);
        }
      }
      if (wantPatches) {
        outChunks.push(...writeBoundedNdjsonLines(res.patches, maxLine, seqState));
      }
    }
    const fin = patcher.finishWithEvents();
    if (wantEvents) {
      for (const ev of fin.events) {
        outChunks.push(`${serializeStreamEvent(ev)}\n`);
      }
    }
    if (wantPatches) {
      outChunks.push(...writeBoundedNdjsonLines(fin.patches, maxLine, seqState));
    }
    return { ok: true, stdout: outChunks.join("") };
  } catch (err) {
    if (err instanceof ParseError) {
      return { ok: false, diagJson: err.toDiagnosticJson() };
    }
    throw err;
  }
}

class ParityRng {
  private s: bigint;
  constructor(seed: bigint) {
    this.s = seed;
  }
  next(): number {
    this.s = (this.s + 0x9e37_79b9_7f4a_7c15n) & 0xffff_ffff_ffff_ffffn;
    let z = this.s;
    z = ((z ^ (z >> 30n)) * 0xbf58_476d_1ce4_e5b9n) & 0xffff_ffff_ffff_ffffn;
    z = ((z ^ (z >> 27n)) * 0x94d0_49bb_1331_11ebn) & 0xffff_ffff_ffff_ffffn;
    return Number((z ^ (z >> 31n)) & 0x7fff_ffffn);
  }
  range(n: number): number {
    return n <= 1 ? 0 : this.next() % n;
  }
}

function genParityDoc(rng: ParityRng, depth: number, rawLexeme: boolean): string {
  if (depth >= 2) {
    switch (rng.range(8)) {
      case 0:
        return "null";
      case 1:
        return "true";
      case 2:
        return "-0";
      case 3:
        return "1e-7";
      case 4:
        return "1e21";
      case 5:
        return rawLexeme ? "1e400" : "1e16";
      case 6:
        return String(rng.range(200_000) - 100_000);
      default:
        return ['""', '"😀\\n\ufffd"', '"~0/a\\\\\\"b"', '"a"'.repeat(1)][rng.range(3)]!;
    }
  }
  if (rng.range(2) === 0) {
    const keys = ["a", "\\u0061", "😀", "\ufffd", "~0/x", ""];
    const cnt = 1 + rng.range(4);
    const members: string[] = [];
    for (let i = 0; i < cnt; i += 1) {
      const k = keys[rng.range(keys.length)]!;
      members.push(`"${k}":${genParityDoc(rng, depth + 1, rawLexeme)}`);
    }
    return `{${members.join(",")}}`;
  }
  const cnt = rng.range(4);
  const elems: string[] = [];
  for (let i = 0; i < cnt; i += 1) {
    elems.push(genParityDoc(rng, depth + 1, rawLexeme));
  }
  return `[${elems.join(",")}]`;
}

describe("Scoped cross-language Rust <-> TypeScript byte-level NDJSON & error parity", () => {
  it("emits byte-identical NDJSON and identical error JSON across micro fixtures, SSE & 200 seeded streams", () => {
    const pjpBin = resolvePjpBinary();
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pjp-parity-"));
    const tmpInput = path.join(tmpDir, "input.bin");

    try {
      const runRustFile = (bytes: Uint8Array, args: string[]): { rc: number; stdout: string; stderr: string } => {
        fs.writeFileSync(tmpInput, bytes);
        const proc = spawnSync(pjpBin, [...args, tmpInput], { encoding: "utf8" });
        return {
          rc: proc.status ?? -1,
          stdout: proc.stdout ?? "",
          stderr: (proc.stderr ?? "").trim(),
        };
      };

      // 1. All 15 micro_valid.json fixtures under both i-json-safe & raw-lexeme
      const microValid = JSON.parse(
        fs.readFileSync(path.join(REPO_ROOT, "fixtures", "micro_valid.json"), "utf8"),
      ) as { fixtures: Array<{ id: string; hex: string }> };

      for (const fx of microValid.fixtures) {
        const bytes = decodeHex(fx.hex);
        for (const numMode of ["i-json-safe", "raw-lexeme"] as const) {
          for (const chunkSz of [1, 3, 64]) {
            const rust = runRustFile(bytes, [
              "stream",
              "--number-mode",
              numMode,
              "--chunk-size",
              String(chunkSz),
              "--output-mode",
              "both",
            ]);
            const ts = runTsRawStreamToNdjson(bytes, chunkSz, {
              numberMode: numMode,
              outputMode: "patches-and-events",
            });
            assert.equal(rust.rc, 0, `rust failed on ${fx.id}: ${rust.stderr}`);
            assert.equal(ts.ok, true);
            if (ts.ok) {
              assert.equal(ts.stdout, rust.stdout, `NDJSON mismatch on ${fx.id} (c=${chunkSz}, ${numMode})`);
            }
          }
        }
      }

      // 2. All 23 micro_invalid.json fixtures: identical error diagnostic JSON
      const microInvalid = JSON.parse(
        fs.readFileSync(path.join(REPO_ROOT, "fixtures", "micro_invalid.json"), "utf8"),
      ) as { fixtures: Array<{ id: string; hex: string }> };

      for (const fx of microInvalid.fixtures) {
        const bytes = decodeHex(fx.hex);
        for (const chunkSz of [1, 4]) {
          const rust = runRustFile(bytes, [
            "stream",
            "--number-mode",
            "i-json-safe",
            "--chunk-size",
            String(chunkSz),
          ]);
          const ts = runTsRawStreamToNdjson(bytes, chunkSz, { numberMode: "i-json-safe" });
          assert.notEqual(rust.rc, 0);
          assert.equal(ts.ok, false);
          if (!ts.ok) {
            assert.equal(ts.diagJson, rust.stderr, `error JSON mismatch on ${fx.id}`);
          }
        }
      }

      // 3. SSE fixtures (Mode A & Mode B) byte-identical NDJSON and error diagnostics:
      const modeABytes = fs.readFileSync(
        path.join(REPO_ROOT, "fixtures", "sse_envelopes", "mode_a_two_scalars.sse"),
      );
      {
        const rustA = runRustFile(modeABytes, [
          "stream",
          "--input-format",
          "sse-events",
          "--number-mode",
          "i-json-safe",
          "--chunk-size",
          "3",
        ]);
        const sseTsA = SseJsonPatcher.jsonPerEvent({
          numberMode: "i-json-safe",
          retainDocumentTree: false,
        });
        const seqByDoc = new Map<number | null, { nextSeq: number }>();
        const tsLinesA: string[] = [];
        for (let pos = 0; pos < modeABytes.length; pos += 3) {
          const out = sseTsA.push(modeABytes.subarray(pos, Math.min(pos + 3, modeABytes.length)));
          for (const b of out.batches) {
            let st = seqByDoc.get(b.docIndex);
            if (!st) {
              st = { nextSeq: 0 };
              seqByDoc.set(b.docIndex, st);
            }
            tsLinesA.push(...writeBoundedNdjsonLines(b, DEFAULT_REPLAY_LIMITS.maxReplayLineBytes, st));
          }
        }
        sseTsA.finish();
        assert.equal(tsLinesA.join(""), rustA.stdout);
      }

      const openaiSingle = fs.readFileSync(
        path.join(REPO_ROOT, "fixtures", "sse_envelopes", "openai_single_tool.sse"),
      );
      {
        const rustB = runRustFile(openaiSingle, [
          "stream",
          "--input-format",
          "sse-envelope",
          "--sse-preset",
          "openai",
          "--number-mode",
          "i-json-safe",
          "--chunk-size",
          "7",
        ]);
        const sseTsB = SseJsonPatcher.envelopePointer(
          { numberMode: "i-json-safe", retainDocumentTree: false },
          SseEnvelopeConfig.openaiToolCalls(),
        );
        const st = { nextSeq: 0 };
        const tsLinesB: string[] = [];
        for (let pos = 0; pos < openaiSingle.length; pos += 7) {
          const out = sseTsB.push(openaiSingle.subarray(pos, Math.min(pos + 7, openaiSingle.length)));
          for (const b of out.batches) {
            tsLinesB.push(...writeBoundedNdjsonLines(b, DEFAULT_REPLAY_LIMITS.maxReplayLineBytes, st));
          }
        }
        const finB = sseTsB.finish();
        tsLinesB.push(...writeBoundedNdjsonLines(finB.patches, DEFAULT_REPLAY_LIMITS.maxReplayLineBytes, st));
        assert.equal(tsLinesB.join(""), rustB.stdout);
      }

      const openaiCollision = fs.readFileSync(
        path.join(REPO_ROOT, "fixtures", "sse_envelopes", "openai_two_call_collision.sse"),
      );
      {
        const rustCol = runRustFile(openaiCollision, [
          "stream",
          "--input-format",
          "sse-envelope",
          "--sse-preset",
          "openai",
          "--chunk-size",
          "5",
        ]);
        const sseTsCol = SseJsonPatcher.envelopePointer({}, SseEnvelopeConfig.openaiToolCalls());
        let tsDiag = "";
        try {
          for (let pos = 0; pos < openaiCollision.length; pos += 5) {
            sseTsCol.push(openaiCollision.subarray(pos, Math.min(pos + 5, openaiCollision.length)));
          }
          sseTsCol.finish();
        } catch (e) {
          if (e instanceof ParseError) tsDiag = e.toDiagnosticJson();
          else throw e;
        }
        assert.equal(tsDiag, rustCol.stderr);
      }

      // 4. 200 seeded streams (160 valid + 40 invalid incl multi-line CRLF errors) across i-json-safe & raw-lexeme:
      const rng = new ParityRng(0x504a_5036_32ac_1000n);
      let seededCount = 0;
      const strConfigs: Array<[string, StringEmitMode]> = [
        ["geometric:64", { kind: "geometric-coalesced", minDeltaBytes: 64 }],
        ["every-chunk", { kind: "every-chunk" }],
        ["atomic", { kind: "atomic" }],
      ];

      for (let i = 0; i < 200; i += 1) {
        const numMode = i % 2 === 0 ? ("i-json-safe" as const) : ("raw-lexeme" as const);
        const [cliStrMode, tsStrMode] = strConfigs[i % 3]!;
        const chunkSz = [1, 5, 13, 64][i % 4]!;

        let bytes: Uint8Array;
        if (i < 160) {
          const doc = genParityDoc(rng, 0, numMode === "raw-lexeme");
          bytes = new TextEncoder().encode(doc);
        } else {
          const badSamples = [
            '{\r\n  "ok": 1,\r\n  "bad": [1,]\r\n}',
            '{\r"line2": "\\uD83D\\u12G"}',
            "[\n  9007199254740992\n]",
            '{"dup":1,\r\n"\\u0064up":2,}',
          ];
          bytes = new TextEncoder().encode(badSamples[i % badSamples.length]!);
        }

        const rust = runRustFile(bytes, [
          "stream",
          "--number-mode",
          numMode,
          "--string-mode",
          cliStrMode,
          "--chunk-size",
          String(chunkSz),
        ]);
        const ts = runTsRawStreamToNdjson(bytes, chunkSz, {
          numberMode: numMode,
          stringEmitMode: tsStrMode,
          outputMode: "patches-only",
        });

        if (rust.rc === 0) {
          assert.equal(ts.ok, true, `TS failed where Rust succeeded on seeded #${i}`);
          if (ts.ok) {
            assert.equal(ts.stdout, rust.stdout, `NDJSON parity mismatch on seeded #${i}`);
          }
        } else {
          assert.equal(ts.ok, false, `TS succeeded where Rust failed on seeded #${i}`);
          if (!ts.ok) {
            assert.equal(ts.diagJson, rust.stderr, `error JSON mismatch on seeded #${i}`);
          }
        }
        seededCount += 1;
      }
      assert.equal(seededCount, 200);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("enforces S17 cross-language Rust CLI <-> TypeScript array-shift budget parity", () => {
    const pjpBin = resolvePjpBinary();
    const runReplayCli = (
      batches: readonly PatchBatch[],
      extraArgs: readonly string[],
    ): { rc: number; stdout: string; stderr: string } => {
      const ndjson = batches.map((b) => `${serializePatchBatchNdjson(b)}\n`).join("");
      const proc = spawnSync(pjpBin, ["replay", ...extraArgs], {
        input: ndjson,
        encoding: "utf8",
      });
      return {
        rc: proc.status ?? -1,
        stdout: proc.stdout ?? "",
        stderr: (proc.stderr ?? "").trim(),
      };
    };

    const runReplayTs = (
      batches: readonly PatchBatch[],
      maxArrayShifts?: number,
    ): { ok: true; stdout: string } | { ok: false; code: string; isLimit: boolean } => {
      const rep = new BatchLogReplayer(
        maxArrayShifts === undefined ? {} : { limits: { maxArrayShifts } },
      );
      try {
        for (const b of batches) rep.applyParsedBatch(b);
        const docs = rep.finish();
        return { ok: true, stdout: docs.map((d) => `${serializeCanonicalJson(d)}\n`).join("") };
      } catch (err) {
        if (err instanceof PatchReplayError) {
          return { ok: false, code: err.code, isLimit: err.isLimitError() };
        }
        throw err;
      }
    };

    // 1. Real 5-op S10/S17 stream: [] root + 4 front adds = 6 shifts
    const frontBatches: PatchBatch[] = [
      {
        docIndex: null,
        seq: 0,
        phase: "complete",
        ops: [
          { op: "add", path: "", value: [] },
          { op: "add", path: "/0", value: "d" },
          { op: "add", path: "/0", value: "c" },
          { op: "add", path: "/0", value: "b" },
          { op: "add", path: "/0", value: "a" },
        ],
      },
    ];

    const cli5 = runReplayCli(frontBatches, ["--max-array-shifts", "5"]);
    const ts5 = runReplayTs(frontBatches, 5);
    assert.equal(cli5.rc, 4);
    assert.equal(cli5.stdout, "");
    assert.equal((JSON.parse(cli5.stderr) as { error_code: string }).error_code, "MaxArrayShiftsExceeded");
    assert.deepEqual(ts5, { ok: false, code: "MaxArrayShiftsExceeded", isLimit: true });

    const cli6 = runReplayCli(frontBatches, ["--max-array-shifts", "6"]);
    const ts6 = runReplayTs(frontBatches, 6);
    assert.equal(cli6.rc, 0);
    assert.deepEqual(ts6, { ok: true, stdout: cli6.stdout });
    assert.equal(cli6.stdout, '["a","b","c","d"]\n');

    const cliDef = runReplayCli(frontBatches, []);
    const tsDef = runReplayTs(frontBatches);
    assert.equal(cliDef.rc, 0);
    assert.deepEqual(tsDef, { ok: true, stdout: cliDef.stdout });

    // 2. Zero-cost appends at limit 0
    const appendBatches: PatchBatch[] = [
      {
        docIndex: null,
        seq: 0,
        phase: "complete",
        ops: [
          { op: "add", path: "", value: [] },
          { op: "add", path: "/-", value: "a" },
          { op: "add", path: "/1", value: "b" },
          { op: "add", path: "/-", value: "c" },
          { op: "add", path: "/3", value: "d" },
        ],
      },
    ];
    const cli0 = runReplayCli(appendBatches, ["--max-array-shifts", "0"]);
    const ts0 = runReplayTs(appendBatches, 0);
    assert.equal(cli0.rc, 0);
    assert.deepEqual(ts0, { ok: true, stdout: cli0.stdout });

    // 3. Multi-doc S07 shared meter across doc0 (3) + doc1 ([]) + doc2 ({}) + doc3 (3)
    const multiDocBatches: PatchBatch[] = [
      {
        docIndex: 0,
        seq: 0,
        phase: "complete",
        ops: [
          { op: "add", path: "", value: ["a", "b", "c"] },
          { op: "add", path: "/0", value: "x" },
        ],
      },
      { docIndex: 1, seq: 0, phase: "complete", ops: [{ op: "add", path: "", value: [] }] },
      { docIndex: 2, seq: 0, phase: "complete", ops: [{ op: "add", path: "", value: {} }] },
      {
        docIndex: 3,
        seq: 0,
        phase: "complete",
        ops: [
          { op: "add", path: "", value: ["a", "b", "c"] },
          { op: "add", path: "/0", value: "y" },
        ],
      },
    ];
    const cliM5 = runReplayCli(multiDocBatches, ["--max-array-shifts", "5"]);
    const tsM5 = runReplayTs(multiDocBatches, 5);
    assert.equal(cliM5.rc, 4);
    assert.equal(cliM5.stdout, "");
    assert.equal((JSON.parse(cliM5.stderr) as { error_code: string }).error_code, "MaxArrayShiftsExceeded");
    assert.deepEqual(tsM5, { ok: false, code: "MaxArrayShiftsExceeded", isLimit: true });

    const cliM6 = runReplayCli(multiDocBatches, ["--max-array-shifts", "6"]);
    const tsM6 = runReplayTs(multiDocBatches, 6);
    assert.equal(cliM6.rc, 0);
    assert.deepEqual(tsM6, { ok: true, stdout: cliM6.stdout });

    // 4. S11 >= 2^64 textual overflow parity at limit 0
    const overflowBatches: PatchBatch[] = [
      {
        docIndex: null,
        seq: 0,
        phase: "complete",
        ops: [
          { op: "add", path: "", value: ["a"] },
          { op: "add", path: "/18446744073709551616", value: "x" },
        ],
      },
    ];
    const cliOv = runReplayCli(overflowBatches, ["--max-array-shifts", "0"]);
    const tsOv = runReplayTs(overflowBatches, 0);
    assert.equal(cliOv.rc, 3);
    assert.equal(cliOv.stdout, "");
    assert.equal((JSON.parse(cliOv.stderr) as { error_code: string }).error_code, "InvalidArrayIndex");
    assert.deepEqual(tsOv, { ok: false, code: "InvalidArrayIndex", isLimit: false });
  });

  it("enforces live Rust CLI <-> TypeScript parity for diff, apply, validate, and stream --schema", () => {
    const pjpBin = resolvePjpBinary();
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pjp-v02-parity-"));

    try {
      const fromJson = '{"a":1,"arr":[10,20,30],"big":9007199254740993,"keep":"😀","rm":true}';
      const toJson = '{"a":2,"added":{"k":"v"},"arr":[10,99,30,40],"big":9007199254740994,"keep":"😀"}';
      const fromPath = path.join(tmpDir, "from.json");
      const toPath = path.join(tmpDir, "to.json");
      fs.writeFileSync(fromPath, fromJson, "utf8");
      fs.writeFileSync(toPath, toJson, "utf8");

      const parseRaw = (txt: string) => {
        const p = new PartialJsonPatcher({
          outputMode: "events-only",
          duplicateKeyPolicy: "reject-duplicate",
          numberMode: "raw-lexeme",
          retainDocumentTree: true,
        });
        p.pushText(txt);
        return p.finish().document!.value;
      };
      const fromDoc = parseRaw(fromJson);
      const toDoc = parseRaw(toJson);

      // 1. `pjp diff` <-> TS `diffRfc6902`
      const cliDiff = spawnSync(pjpBin, ["diff", fromPath, toPath], { encoding: "utf8" });
      assert.equal(cliDiff.status, 0, cliDiff.stderr);
      const tsOps = diffRfc6902(fromDoc, toDoc);
      assert.equal(cliDiff.stdout, `${serializeFullPatchOps(tsOps)}\n`);

      // 2. `pjp diff --inverse --emit-test-guards` <-> TS `diffRfc6902WithInverse`
      const cliInv = spawnSync(
        pjpBin,
        ["diff", "--inverse", "--emit-test-guards", fromPath, toPath],
        { encoding: "utf8" },
      );
      assert.equal(cliInv.status, 0, cliInv.stderr);
      const tsBidir = diffRfc6902WithInverse(fromDoc, toDoc, { emitTestGuards: true });
      assert.equal(cliInv.stdout, `${serializeBidirectionalPatch(tsBidir)}\n`);

      // 3. `pjp diff --merge-patch` <-> TS `generateMergePatch`
      const cliMp = spawnSync(pjpBin, ["diff", "--merge-patch", fromPath, toPath], {
        encoding: "utf8",
      });
      assert.equal(cliMp.status, 0, cliMp.stderr);
      const tsMp = generateMergePatch(fromDoc, toDoc);
      assert.equal(cliMp.stdout, `${serializeCanonicalJson(tsMp)}\n`);

      // 4. `pjp apply` <-> TS `applyFullPatch`
      const patchPath = path.join(tmpDir, "patch.json");
      fs.writeFileSync(patchPath, cliDiff.stdout, "utf8");
      const cliApply = spawnSync(pjpBin, ["apply", "--patch", patchPath, fromPath], {
        encoding: "utf8",
      });
      assert.equal(cliApply.status, 0, cliApply.stderr);
      const tsApplied = applyFullPatch(fromDoc, parseFullPatchJson(cliDiff.stdout));
      assert.equal(cliApply.stdout, `${serializeCanonicalJson(tsApplied)}\n`);

      // 5. `pjp apply --merge-patch` <-> TS `applyMergePatch`
      const mpPath = path.join(tmpDir, "mp.json");
      fs.writeFileSync(mpPath, cliMp.stdout, "utf8");
      const cliMpApply = spawnSync(
        pjpBin,
        ["apply", "--merge-patch", "--patch", mpPath, fromPath],
        { encoding: "utf8" },
      );
      assert.equal(cliMpApply.status, 0, cliMpApply.stderr);
      const tsMpApplied = applyMergePatch(fromDoc, parseRaw(cliMp.stdout));
      assert.equal(cliMpApply.stdout, `${serializeCanonicalJson(tsMpApplied)}\n`);

      // 6. `pjp stream --schema` & `pjp validate --schema` <-> TS `SchemaToolCallPatcher`
      const schemaJson =
        '{"type":"object","properties":{"query":{"type":"string","minLength":1,"maxLength":32},"limit":{"type":"integer","minimum":1,"maximum":100}},"required":["query","limit"],"additionalProperties":false}';
      const schemaPath = path.join(tmpDir, "schema.json");
      fs.writeFileSync(schemaPath, schemaJson, "utf8");

      const callJson = '{"query":"hello 😀","limit":42}';
      const callPath = path.join(tmpDir, "call.json");
      fs.writeFileSync(callPath, callJson, "utf8");

      const cliStreamSchema = spawnSync(
        pjpBin,
        ["stream", "--schema", schemaPath, "--string-mode", "every-chunk", "--chunk-size", "5", callPath],
        { encoding: "utf8" },
      );
      assert.equal(cliStreamSchema.status, 0, cliStreamSchema.stderr);

      const tsSpec = SchemaSpec.fromJsonBytes(schemaJson);
      const tsPatcher = new SchemaToolCallPatcher(tsSpec, {
        outputMode: "events-only",
        stringEmitMode: { kind: "every-chunk" },
        duplicateKeyPolicy: "reject-duplicate",
        numberMode: "raw-lexeme",
        retainDocumentTree: false,
      });
      const callBytes = Buffer.from(callJson, "utf8");
      const tsEventLines: string[] = [];
      for (let pos = 0; pos < callBytes.length; pos += 5) {
        const out = tsPatcher.push(callBytes.subarray(pos, Math.min(pos + 5, callBytes.length)));
        for (const ev of out.schemaEvents) {
          tsEventLines.push(`${serializeSchemaEvent(ev)}\n`);
        }
      }
      const fin = tsPatcher.finish();
      for (const ev of fin.schemaEvents) {
        tsEventLines.push(`${serializeSchemaEvent(ev)}\n`);
      }
      assert.equal(cliStreamSchema.stdout, tsEventLines.join(""));

      // 7. `pjp validate --schema` valid + invalid check
      const cliValOk = spawnSync(pjpBin, ["validate", "--schema", schemaPath, callPath], {
        encoding: "utf8",
      });
      assert.equal(cliValOk.status, 0, cliValOk.stderr);
      const parsedValOk = JSON.parse(cliValOk.stdout) as {
        status: string;
        bytes: number;
        completed_pointers: string[];
      };
      assert.equal(parsedValOk.status, "ok");
      assert.equal(parsedValOk.bytes, callBytes.length);
      assert.deepEqual(parsedValOk.completed_pointers, ["", "/limit", "/query"]);

      const cliValBad = spawnSync(pjpBin, ["validate", "--schema", schemaPath, "-"], {
        input: '{"query":"ok","limit":999}',
        encoding: "utf8",
      });
      assert.equal(cliValBad.status, 3);
      assert.equal(
        (JSON.parse(cliValBad.stderr) as { error_code: string }).error_code,
        "NumberAboveMaximum",
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
