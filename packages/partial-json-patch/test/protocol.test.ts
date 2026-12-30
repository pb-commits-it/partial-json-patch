import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  ADD_WIRE_OVERHEAD_BYTES,
  applyPatchBatch,
  BatchLogReplayer,
  closeSyntactic,
  DEFAULT_REPLAY_LIMITS,
  hasOwnDataProperty,
  isRawNumber,
  isVerifiedDocument,
  jsonValueEquals,
  ParseError,
  PartialJsonPatcher,
  PatchReplayError,
  patchOpWireLen,
  RawNumber,
  REPLACE_WIRE_OVERHEAD_BYTES,
  ReplayConfigError,
  ReplayEngine,
  serializeCanonicalJson,
  serializePatchOp,
  SplitBatchError,
  SseEnvelopeConfig,
  SseJsonPatcher,
  streamEventWireLen,
  serializeStreamEvent,
  VerifiedDocument,
  writeBoundedNdjsonLines,
  type JsonObject,
  type JsonValue,
  type OutputMode,
  type PatchBatch,
  type PatchOp,
  type ReplayLimits,
  type ReplayOptions,
} from "../src/index.js";
import { ShiftMeter } from "../src/patch.js";
import {
  readAndResetInternalWorkStats,
  setInternalWorkCounting,
} from "../src/value.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..", "..", "..", "..");

describe("Protocol, brands, own-property & SSE contracts", () => {
  it("validates pushText split UTF-16 surrogates and rejects lone surrogates even under replace-with-fffd", () => {
    // Valid split surrogate pair across pushText chunks: "\uD83D" + "\uDE00" -> "😀" (4 UTF-8 bytes)
    const pOk = new PartialJsonPatcher();
    pOk.pushText('{"e":"\ud83d');
    pOk.pushText('\ude00"}');
    const { document } = pOk.finish();
    assert.equal(document!.toCanonicalJson(), '{"e":"😀"}');

    // Lone high surrogate followed by ASCII, lone low surrogate, trailing high at finish(),
    // and high surrogate followed by byte push(Uint8Array) MUST fail closed with InvalidUtf8!
    for (const surPolicy of ["reject-lone-surrogates", "replace-with-fffd"] as const) {
      // 1. Interior lone high surrogate at virtual UTF-8 offset 6 (`{"a":"` = 6 B)
      const p1 = new PartialJsonPatcher({ surrogatePolicy: surPolicy });
      assert.throws(
        () => p1.pushText('{"a":"\ud83dx"}'),
        (err: unknown) =>
          err instanceof ParseError &&
          err.code === "InvalidUtf8" &&
          err.byteOffset === 6 &&
          err.line === 1 &&
          err.column === 7,
      );

      // 2. Leading lone low surrogate at offset 1 (`"` = 1 B)
      const p2 = new PartialJsonPatcher({ surrogatePolicy: surPolicy });
      assert.throws(
        () => p2.pushText('"\udc00"'),
        (err: unknown) =>
          err instanceof ParseError &&
          err.code === "InvalidUtf8" &&
          err.byteOffset === 1 &&
          err.column === 2,
      );

      // 3. Trailing lone high surrogate at finish()
      const p3 = new PartialJsonPatcher({ surrogatePolicy: surPolicy });
      p3.pushText('"abc\ud83d');
      assert.throws(
        () => p3.finish(),
        (err: unknown) =>
          err instanceof ParseError && err.code === "InvalidUtf8" && err.byteOffset === 4,
      );

      // 4. Buffered high surrogate followed by byte-mode push(Uint8Array)
      const p4 = new PartialJsonPatcher({ surrogatePolicy: surPolicy });
      p4.pushText('"\ud83d');
      assert.throws(
        () => p4.push(new Uint8Array([0x22])),
        (err: unknown) =>
          err instanceof ParseError && err.code === "InvalidUtf8" && err.byteOffset === 1,
      );
    }
  });

  it("enforces RawNumber (#lexeme) and VerifiedDocument (#verifiedBrand) non-collision & non-forgery", () => {
    // Ordinary JSON `{"$rawNumber":"5"}` is a plain object, NOT a RawNumber!
    for (const numberMode of ["ieee754", "raw-lexeme"] as const) {
      const p = new PartialJsonPatcher({ numberMode });
      p.pushText('{"$rawNumber":"5","n":1e400}'.replace("1e400", numberMode === "raw-lexeme" ? "1e400" : "42"));
      const { document } = p.finish();
      const root = document!.value as JsonObject;
      assert.equal(isRawNumber(root), false);
      assert.equal(isRawNumber(root["$rawNumber"]), false);
      assert.equal(root["$rawNumber"], "5");
      if (numberMode === "raw-lexeme") {
        assert.equal(isRawNumber(root["n"]), true);
        assert.equal((root["n"] as RawNumber).lexeme, "1e400");
        assert.equal(document!.toCanonicalJson(), '{"$rawNumber":"5","n":1e400}');
      }
    }

    // VerifiedDocument cannot be forged from ProvisionalSnapshot or constructed externally:
    const snap = closeSyntactic('{"x":1');
    assert.equal(isVerifiedDocument(snap), false);
    assert.equal(isVerifiedDocument({ value: { x: 1 } }), false);
    assert.throws(() => {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      new (VerifiedDocument as any)(Symbol("fake"), {});
    }, TypeError);

    // -0 sign bit preserved & 1e400 rejected in ieee754 / i-json-safe:
    const pNeg = new PartialJsonPatcher();
    pNeg.pushText("[-0,1e-7,1e21]");
    const negDoc = pNeg.finish().document!;
    const arr = negDoc.value as JsonValue[];
    assert.ok(Object.is(arr[0], -0));
    assert.equal(negDoc.toCanonicalJson(), "[-0,1e-7,1e+21]");

    for (const mode of ["ieee754", "i-json-safe"] as const) {
      const pBig = new PartialJsonPatcher({ numberMode: mode });
      pBig.pushText("1e400");
      assert.throws(
        () => pBig.finish(),
        (e: unknown) => e instanceof ParseError && e.code === "NumberOutOfRange" && e.byteOffset === 0,
      );
    }
  });

  it("defends Object.prototype against /__proto__/x traversal while preserving own '__proto__' keys", () => {
    // Parsing JSON with "__proto__" creates an own enumerable data property without polluting Object.prototype:
    const p = new PartialJsonPatcher();
    const out = p.pushText('{"__proto__":{"safeOwn":7},"constructor":{"prototype":{"ok":true}}}');
    const fin = p.finish();
    const replayed = applyPatchBatch(null, [...out.patches.ops, ...fin.patches.ops]) as JsonObject;
    assert.equal(Object.getPrototypeOf(replayed), Object.prototype);
    assert.equal(hasOwnDataProperty(replayed, "__proto__"), true);
    assert.equal(({} as Record<string, unknown>)["safeOwn"], undefined);
    assert.notEqual(replayed, fin.document!.value); // detached object references

    // Adversarial patch traversal through unowned /__proto__/polluted, /constructor/prototype/polluted, /toString/x MUST fail closed!
    const adversarialPaths = [
      "/__proto__/polluted",
      "/constructor/prototype/polluted",
      "/toString/polluted",
    ];
    for (const badPath of adversarialPaths) {
      assert.throws(
        () => applyPatchBatch({}, [{ op: "add", path: badPath, value: "pwned" }]),
        (e: unknown) =>
          e instanceof PatchReplayError &&
          (e.code === "MissingParentPointer" || e.code === "NonContainerParent"),
      );
      assert.equal(({} as Record<string, unknown>)["polluted"], undefined);
    }
  });

  it("enforces checked array indices, non-mutation on failed ops, LastWins duplicate keys, and multi-doc bounds", () => {
    const engine = new ReplayEngine({ maxReplayDocBytes: 64, maxReplayOps: 32, maxDepth: 8 });
    engine.applyOp({ op: "add", path: "", value: ["a", "b"] });
    engine.applyOp({ op: "add", path: "/1", value: "x" });
    assert.deepEqual(engine.document, ["a", "x", "b"]);
    engine.applyOp({ op: "add", path: "/-", value: "z" });
    assert.deepEqual(engine.document, ["a", "x", "b", "z"]);

    const beforeBytes = engine.documentBytes;
    const badOps: Array<[PatchOp, string]> = [
      [{ op: "add", path: "/01", value: "v" }, "InvalidArrayIndex"],
      [{ op: "add", path: "/-1", value: "v" }, "InvalidArrayIndex"],
      [{ op: "add", path: "/5", value: "v" }, "ArrayIndexOutOfBounds"],
      [{ op: "add", path: "/1000000000", value: "v" }, "ArrayIndexOutOfBounds"],
      [{ op: "replace", path: "/-", value: "v" }, "InvalidArrayIndex"],
      [{ op: "replace", path: "/4", value: "v" }, "ArrayIndexOutOfBounds"],
      [{ op: "add", path: "/-", value: "x".repeat(80) }, "MaxDocBytesExceeded"],
    ];
    for (const [op, expectedCode] of badOps) {
      assert.throws(
        () => engine.applyOp(op),
        (e: unknown) => e instanceof PatchReplayError && e.code === expectedCode,
      );
      assert.deepEqual(engine.document, ["a", "x", "b", "z"]);
      assert.equal(engine.documentBytes, beforeBytes);
    }

    // Duplicate-key LastWins: {"a":{},"a":"x"} at exact open-quote cut (13 B) keeps prior `{}` in replay under default mode:
    const dupKeyBytes = new TextEncoder().encode('{"a":{},"a":"x"}');
    const pDupKey = new PartialJsonPatcher();
    const g1 = pDupKey.push(dupKeyBytes.subarray(0, 13));
    const midState = applyPatchBatch(null, g1.patches.ops);
    assert.equal(serializeCanonicalJson(midState), '{"a":{}}');
    const g2 = pDupKey.push(dupKeyBytes.subarray(13));
    const endState = applyPatchBatch(midState, g2.patches.ops);
    assert.equal(serializeCanonicalJson(endState), '{"a":"x"}');
    pDupKey.finish();

    // Multi-doc cumulative maxReplayDocBytes and empty provisional batch rejection:
    const rep = new BatchLogReplayer({ limits: { maxReplayDocBytes: 10, maxReplayOps: 10 } });
    assert.throws(
      () => rep.applyParsedBatch({ docIndex: 0, seq: 0, phase: "provisional", ops: [] }),
      PatchReplayError,
    );
    const rep2 = new BatchLogReplayer({ limits: { maxReplayDocBytes: 10, maxReplayOps: 10 } });
    rep2.applyParsedBatch({
      docIndex: 0,
      seq: 0,
      phase: "complete",
      ops: [{ op: "add", path: "", value: "hello" }],
    });
    assert.throws(
      () =>
        rep2.applyParsedBatch({
          docIndex: 1,
          seq: 0,
          phase: "complete",
          ops: [{ op: "add", path: "", value: "world" }],
        }),
      (e: unknown) => e instanceof PatchReplayError && e.code === "MaxDocBytesExceeded",
    );
    assert.throws(() => rep2.finish(), PatchReplayError);
  });

  it("verifies SSE splits (1,024 / 16,384 / 131,072), Mode B guards before forwarding & EOF policies", () => {
    // 1. 1,024 splits of `data: 1\r\n\r\n`
    const f1 = new TextEncoder().encode("data: 1\r\n\r\n");
    let c1024 = 0;
    for (let mask = 0; mask < 1 << (f1.length - 1); mask += 1) {
      c1024 += 1;
      const sse = SseJsonPatcher.jsonPerEvent();
      const docs = [];
      let start = 0;
      for (let i = 0; i < f1.length - 1; i += 1) {
        if ((mask & (1 << i)) !== 0) {
          docs.push(...sse.push(f1.subarray(start, i + 1)).completedDocuments);
          start = i + 1;
        }
      }
      docs.push(...sse.push(f1.subarray(start)).completedDocuments);
      sse.finish();
      assert.equal(docs.length, 1);
      assert.equal(docs[0]!.docIndex, 0);
      assert.equal(docs[0]!.document!.value, 1);
    }
    assert.equal(c1024, 1_024);

    // 2. 16,384 splits of `:ok\r\ndata: {}\n\n`
    const f2 = new TextEncoder().encode(":ok\r\ndata: {}\n\n");
    let c16384 = 0;
    const sseReuse2 = SseJsonPatcher.jsonPerEvent();
    for (let mask = 0; mask < 1 << (f2.length - 1); mask += 1) {
      c16384 += 1;
      sseReuse2.reset();
      const docs = [];
      let start = 0;
      for (let i = 0; i < f2.length - 1; i += 1) {
        if ((mask & (1 << i)) !== 0) {
          docs.push(...sseReuse2.push(f2.subarray(start, i + 1)).completedDocuments);
          start = i + 1;
        }
      }
      docs.push(...sseReuse2.push(f2.subarray(start)).completedDocuments);
      sseReuse2.finish();
      assert.equal(docs.length, 1);
      assert.equal(docs[0]!.document!.toCanonicalJson(), "{}");
    }
    assert.equal(c16384, 16_384);

    // 3. 131,072 splits of `data: 1\r\rdata: 2\n\n` -> independent [1, 2] (never 12)
    const f3 = new TextEncoder().encode("data: 1\r\rdata: 2\n\n");
    let c131072 = 0;
    const sseReuse3 = SseJsonPatcher.jsonPerEvent();
    for (let mask = 0; mask < 1 << (f3.length - 1); mask += 1) {
      c131072 += 1;
      sseReuse3.reset();
      const batches: PatchBatch[] = [];
      const docs = [];
      let start = 0;
      for (let i = 0; i < f3.length - 1; i += 1) {
        if ((mask & (1 << i)) !== 0) {
          const r = sseReuse3.push(f3.subarray(start, i + 1));
          batches.push(...r.batches);
          docs.push(...r.completedDocuments);
          start = i + 1;
        }
      }
      const rEnd = sseReuse3.push(f3.subarray(start));
      batches.push(...rEnd.batches);
      docs.push(...rEnd.completedDocuments);
      sseReuse3.finish();

      assert.equal(docs.length, 2);
      assert.equal(docs[0]!.docIndex, 0);
      assert.equal(docs[0]!.document!.value, 1);
      assert.equal(docs[1]!.docIndex, 1);
      assert.equal(docs[1]!.document!.value, 2);

      const rep = new BatchLogReplayer();
      for (const b of batches) rep.applyParsedBatch(b);
      assert.deepEqual(rep.finish(), [1, 2]);
    }
    assert.equal(c131072, 131_072);

    // Mode B discriminator change & singleton array checks BEFORE forwarding
    const collisionBytes = fs.readFileSync(
      path.join(REPO_ROOT, "fixtures", "sse_envelopes", "openai_two_call_collision.sse"),
    );
    const sseB = SseJsonPatcher.envelopePointer({}, SseEnvelopeConfig.openaiToolCalls());
    assert.throws(
      () => sseB.push(collisionBytes),
      (e: unknown) => e instanceof ParseError && e.code === "SseEnvelopeIdentityError",
    );

    // EOF tail UTF-8 error beats discard-incomplete-tail:
    const sseTail = SseJsonPatcher.jsonPerEvent({}, { eofPolicy: "discard-incomplete-tail" });
    sseTail.push(new Uint8Array([...new TextEncoder().encode("data: 1\n\ndata: "), 0xf0, 0x9f]));
    assert.throws(
      () => sseTail.finish(),
      (e: unknown) => e instanceof ParseError && e.code === "InvalidUtf8" && e.byteOffset === 15,
    );
  });

  it("verifies 31/35 wire constants, mode-independent pointer caps, batch split, partialOutput & 1500-depth", () => {
    assert.equal(ADD_WIRE_OVERHEAD_BYTES, 31);
    assert.equal(REPLACE_WIRE_OVERHEAD_BYTES, 35);
    const sampleOp: PatchOp = { op: "add", path: "", value: 0 };
    assert.equal(serializePatchOp(sampleOp), '{"op":"add","path":"","value":0}');
    assert.equal(patchOpWireLen(sampleOp), 32);

    // Exact vs minus-one maxEmittedBytes across all 3 OutputModes:
    const modes: OutputMode[] = ["patches-only", "events-only", "patches-and-events"];
    for (const outputMode of modes) {
      const probe = new PartialJsonPatcher({ outputMode });
      const o = probe.pushText('{"k":"hi"}');
      const f = probe.finishWithEvents();
      const allEvents = [...o.events, ...f.events];
      const allOps = [...o.patches.ops, ...f.patches.ops];
      if (outputMode === "patches-only") assert.equal(allEvents.length, 0);
      if (outputMode === "events-only") assert.equal(allOps.length, 0);
      const wireSum =
        allEvents.reduce((s, e) => s + Buffer.byteLength(serializeStreamEvent(e), "utf8"), 0) +
        allOps.reduce((s, x) => s + Buffer.byteLength(serializePatchOp(x), "utf8"), 0);
      for (const e of allEvents) {
        assert.equal(streamEventWireLen(e), Buffer.byteLength(serializeStreamEvent(e), "utf8"));
      }
      assert.equal(probe.cumulativeEmittedBytes(), wireSum);

      const exactP = new PartialJsonPatcher({ outputMode, limits: { maxEmittedBytes: wireSum } });
      exactP.pushText('{"k":"hi"}');
      exactP.finish();

      const underP = new PartialJsonPatcher({
        outputMode,
        limits: { maxEmittedBytes: wireSum - 1 },
      });
      assert.throws(
        () => {
          underP.pushText('{"k":"hi"}');
          underP.finish();
        },
        (e: unknown) => e instanceof ParseError && e.code === "MaxEmittedBytesExceeded",
      );

      // Mode-independent pointer limits across all modes:
      const ptrFail = new PartialJsonPatcher({ outputMode, limits: { maxPointerBytes: 2 } });
      assert.throws(
        () => ptrFail.pushText('{"~":1}'),
        (e: unknown) =>
          e instanceof ParseError && e.code === "MaxPointerBytesExceeded" && e.byteOffset === 3,
      );
    }

    // Precedence collisions, [1,2,X partialOutput, AlreadyFailed, and reset():
    const pCol1 = new PartialJsonPatcher({ limits: { maxTotalInputBytes: 3 } });
    assert.throws(
      () => pCol1.pushText("[1,]"),
      (e: unknown) => e instanceof ParseError && e.code === "MaxInputBytesExceeded" && e.byteOffset === 3,
    );
    const pCol2 = new PartialJsonPatcher({ limits: { maxNumberBytes: 1 } });
    assert.throws(
      () => pCol2.pushText("01"),
      (e: unknown) => e instanceof ParseError && e.code === "InvalidNumber" && e.byteOffset === 1,
    );

    const pPart = new PartialJsonPatcher();
    assert.throws(
      () => pPart.pushText("[1,2,X"),
      (e: unknown) => {
        if (!(e instanceof ParseError)) return false;
        assert.equal(e.code, "UnexpectedByte");
        assert.equal(e.byteOffset, 5);
        assert.deepEqual(e.partialOutput.partialOps, [
          { op: "add", path: "", value: [] },
          { op: "add", path: "/0", value: 1 },
          { op: "add", path: "/1", value: 2 },
        ]);
        return true;
      },
    );
    assert.throws(
      () => pPart.pushText("]"),
      (e: unknown) =>
        e instanceof ParseError &&
        e.code === "AlreadyFailed" &&
        e.byteOffset === 5 &&
        e.partialOutput.partialOps.length === 0,
    );
    pPart.reset();
    pPart.pushText('{"ok":true}');
    assert.equal(pPart.finish().document!.toCanonicalJson(), '{"ok":true}');

    // Bounded NDJSON batch splitting
    const pSplit = new PartialJsonPatcher();
    const bOut = pSplit.pushText("[100,200,300,400,500,600]");
    const bFin = pSplit.finish();
    const seqState = { nextSeq: 0 };
    const lines = [
      ...writeBoundedNdjsonLines(bOut.patches, 140, seqState),
      ...writeBoundedNdjsonLines(bFin.patches, 140, seqState),
    ];
    assert.ok(lines.length >= 3);
    for (const l of lines) {
      assert.ok(Buffer.byteLength(l, "utf8") <= 140);
    }
    assert.throws(
      () =>
        writeBoundedNdjsonLines(
          {
            docIndex: null,
            seq: 0,
            phase: "complete",
            ops: [{ op: "add", path: "", value: "a".repeat(80) }],
          },
          60,
          { nextSeq: 0 },
        ),
      SplitBatchError,
    );

    // 1,500-deep iterative safety
    const depth = 1_500;
    const deepStr = "[".repeat(depth) + "42" + "]".repeat(depth);
    const pDeep = new PartialJsonPatcher({ limits: { maxDepth: depth } });
    pDeep.pushText(deepStr);
    const deepDoc = pDeep.finish().document!;
    assert.equal(deepDoc.toCanonicalJson(), deepStr);
    assert.ok(jsonValueEquals(deepDoc.value, deepDoc.value));
  });

  it("covers SSE pushText, BOM, Anthropic exact discriminator, post-DONE errors & multi-step log replay", () => {
    // SSE leading BOM + comment + pushText split surrogate pair:
    const sseBom = SseJsonPatcher.jsonPerEvent();
    sseBom.push(new Uint8Array([0xef]));
    sseBom.push(new Uint8Array([0xbb, 0xbf]));
    sseBom.pushText(": keep-alive\r\nevent: ping\r\n\r\ndata: \"hi \ud83d");
    const bOut = sseBom.pushText('\ude00"\n\n');
    sseBom.finish();
    assert.equal(bOut.completedDocuments.length, 1);
    assert.equal(bOut.completedDocuments[0]!.document!.value, "hi 😀");

    // SSE pushText lone surrogate fails closed with InvalidUtf8:
    const sseBadText = SseJsonPatcher.jsonPerEvent();
    assert.throws(
      () => sseBadText.pushText('data: "\ud83dx"\n\n'),
      (e: unknown) => e instanceof ParseError && e.code === "InvalidUtf8",
    );

    // Anthropic preset with exact discriminator, 2-element array ambiguity, post-[DONE] TrailingBytes,
    // InvalidSseEnvelope, and SsePointerTypeMismatch:
    const anthCfg = new SseEnvelopeConfig({
      valuePointer: SseEnvelopeConfig.anthropicContentBlock().valuePointer,
      discriminatorPointer: "/index",
      discriminatorRule: { kind: "exact", expected: { kind: "number", canonical: "0" } },
    });
    const sseAnth = SseJsonPatcher.envelopePointer({}, anthCfg);
    sseAnth.pushText('data: {"index":0,"delta":{"partial_json":"{\\"x\\":1}"}}\n\n');
    sseAnth.pushText("data: [DONE]\n\n");
    sseAnth.pushText(": comment after done\n\n");
    assert.throws(
      () => sseAnth.pushText('data: {"index":0}\n\n'),
      (e: unknown) => e instanceof ParseError && e.code === "TrailingBytes",
    );

    const sseTwoArr = SseJsonPatcher.envelopePointer({}, SseEnvelopeConfig.openaiToolCalls());
    assert.throws(
      () =>
        sseTwoArr.pushText(
          'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{"}},{"index":1,"function":{"arguments":"}"}}]}}]}\n\n',
        ),
      (e: unknown) => e instanceof ParseError && e.code === "SseEnvelopeIdentityError",
    );

    const sseBadEnv = SseJsonPatcher.envelopePointer({}, SseEnvelopeConfig.openaiToolCalls());
    assert.throws(
      () => sseBadEnv.pushText("data: [1,2]\n\n"),
      (e: unknown) => e instanceof ParseError && e.code === "InvalidSseEnvelope",
    );

    const sseBadType = SseJsonPatcher.envelopePointer(
      {},
      new SseEnvelopeConfig({ valuePointer: "/payload" }),
    );
    assert.throws(
      () => sseBadType.pushText('data: {"payload":123}\n\n'),
      (e: unknown) => e instanceof ParseError && e.code === "SsePointerTypeMismatch",
    );

    // BatchLogReplayer multi-step SingleDoc & MultiDoc sequence paths:
    const repS = new BatchLogReplayer();
    repS.applyParsedBatch({
      docIndex: null,
      seq: 0,
      phase: "provisional",
      ops: [{ op: "add", path: "", value: { a: 1 } }],
    });
    repS.applyParsedBatch({
      docIndex: null,
      seq: 1,
      phase: "complete",
      ops: [{ op: "add", path: "/b", value: 2 }],
    });
    assert.deepEqual(repS.finish(), [{ a: 1, b: 2 }]);

    const repM = new BatchLogReplayer({ allowProvisional: true });
    repM.applyParsedBatch({
      docIndex: 0,
      seq: 0,
      phase: "provisional",
      ops: [{ op: "add", path: "", value: {} }],
    });
    repM.applyParsedBatch({
      docIndex: 0,
      seq: 1,
      phase: "complete",
      ops: [{ op: "add", path: "/k", value: "v" }],
    });
    repM.applyParsedBatch({
      docIndex: 1,
      seq: 0,
      phase: "provisional",
      ops: [{ op: "add", path: "", value: [10] }],
    });
    assert.deepEqual(repM.finish(), [{ k: "v" }, [10]]);
  });

  it("verifies bounded incremental replay without whole-doc clones, O(K) object key checks, and LIFO multi-op rollback", () => {
    try {
      // 1. BatchLogReplayer: M = 2,000 array items, N = 500 batches must be O(N) cloned nodes, not O(N * M)!
      const bigArr = new Array<number>(2_000).fill(0);
      const rep = new BatchLogReplayer();
      rep.applyParsedBatch({
        docIndex: null,
        seq: 0,
        phase: "provisional",
        ops: [{ op: "add", path: "", value: { a: 0, arr: bigArr } }],
      });

      setInternalWorkCounting(true);
      const batchesN = 500;
      for (let k = 1; k <= batchesN; k += 1) {
        rep.applyParsedBatch({
          docIndex: null,
          seq: k,
          phase: "provisional",
          ops: [{ op: "replace", path: "/a", value: k }],
        });
      }
      rep.applyParsedBatch({
        docIndex: null,
        seq: batchesN + 1,
        phase: "complete",
        ops: [],
      });
      const logStats = readAndResetInternalWorkStats();
      const finished = rep.finish();
      assert.equal((finished[0] as JsonObject)["a"], batchesN);
      assert.ok(
        logStats.clonedNodes <= batchesN + 5,
        `BatchLogReplayer cloned ${logStats.clonedNodes} nodes across ${batchesN} scalar batches (expected <= ${batchesN + 5})`,
      );

      // ReplayEngine.applyOps: multi-op transactional batches + LIFO rollback without whole-document clones!
      const txEngine = new ReplayEngine({}, { value: { a: 0, arr: new Array<number>(2_000).fill(7) } });
      setInternalWorkCounting(true);
      for (let k = 1; k <= 100; k += 1) {
        txEngine.applyOps([
          { op: "replace", path: "/a", value: k },
          { op: "replace", path: "/arr/0", value: k * 2 },
        ]);
      }
      const txStats = readAndResetInternalWorkStats();
      assert.ok(
        txStats.clonedNodes <= 210,
        `ReplayEngine.applyOps cloned ${txStats.clonedNodes} nodes across 100 2-op batches (expected <= 210)`,
      );

      const snapCanonical = serializeCanonicalJson(txEngine.document);
      const bytesBefore = txEngine.documentBytes;
      const opsBefore = txEngine.appliedCount;

      setInternalWorkCounting(true);
      assert.throws(
        () =>
          txEngine.applyOps([
            { op: "add", path: "/__proto__", value: { temp: 1 } },
            { op: "add", path: "/__proto__/temp2", value: 2 },
            { op: "replace", path: "/a", value: 999999 },
            { op: "add", path: "/arr/3", value: 42 },
            { op: "replace", path: "/arr/10", value: 88 },
            { op: "add", path: "/missing_parent/x", value: 1 },
          ]),
        (e: unknown) => e instanceof PatchReplayError && e.code === "MissingParentPointer",
      );
      const rbStats = readAndResetInternalWorkStats();
      assert.ok(rbStats.clonedNodes <= 12);
      assert.equal(serializeCanonicalJson(txEngine.document), snapCanonical);
      assert.equal(txEngine.documentBytes, bytesBefore);
      assert.equal(txEngine.appliedCount, opsBefore);
      assert.equal(hasOwnDataProperty(txEngine.document as JsonObject, "__proto__"), false);
      assert.equal(Object.getPrototypeOf(txEngine.document), Object.prototype);
    } finally {
      setInternalWorkCounting(false);
    }
  });

  it("verifies O(K) object key checks without repeated key enumeration", () => {
    try {
      const keyEngine = new ReplayEngine({ maxReplayOps: 100_000 });
      keyEngine.applyOp({ op: "add", path: "", value: {} });
      setInternalWorkCounting(true);
      const keyCount = 4_000;
      for (let i = 0; i < keyCount; i += 1) {
        keyEngine.applyOp({ op: "add", path: `/k${i}`, value: i });
      }
      const keyStats = readAndResetInternalWorkStats();
      assert.ok(
        keyStats.ownKeyChecks <= keyCount * 2,
        `ReplayEngine performed ${keyStats.ownKeyChecks} ownKeyChecks for ${keyCount} inserts (expected <= ${keyCount * 2})`,
      );

      // Verify 65,536-member object (default maxObjectKeys) executes in strict O(K) checks (exact 1 check/insert):
      const maxKeyEngine = new ReplayEngine({ maxReplayOps: 100_000 });
      maxKeyEngine.applyOp({ op: "add", path: "", value: {} });
      setInternalWorkCounting(true);
      const fullKeys = 65_536;
      for (let i = 0; i < fullKeys; i += 1) {
        maxKeyEngine.applyOp({ op: "add", path: `/m${i}`, value: i });
      }
      const fullKeyStats = readAndResetInternalWorkStats();
      assert.equal(
        fullKeyStats.ownKeyChecks,
        fullKeys,
        `expected exact ${fullKeys} ownKeyChecks on 65,536 inserts, got ${fullKeyStats.ownKeyChecks}`,
      );

      // Verify 10,000 batches over M = 10,000 array items in MultiDoc BatchLogReplayer:
      const rep10k = new BatchLogReplayer({ limits: { maxReplayOps: 100_000 } });
      rep10k.applyParsedBatch({
        docIndex: 0,
        seq: 0,
        phase: "provisional",
        ops: [{ op: "add", path: "", value: { a: 0, arr: new Array<number>(10_000).fill(1) } }],
      });
      setInternalWorkCounting(true);
      for (let k = 1; k <= 10_000; k += 1) {
        rep10k.applyParsedBatch({
          docIndex: 0,
          seq: k,
          phase: "provisional",
          ops: [{ op: "replace", path: "/a", value: k }],
        });
      }
      rep10k.applyParsedBatch({ docIndex: 0, seq: 10_001, phase: "complete", ops: [] });
      rep10k.applyParsedBatch({
        docIndex: 1,
        seq: 0,
        phase: "complete",
        ops: [{ op: "add", path: "", value: 99 }],
      });
      const stats10k = readAndResetInternalWorkStats();
      assert.equal(stats10k.clonedNodes, 10_001);
      const docs10k = rep10k.finish();
      assert.equal(docs10k.length, 2);
      assert.equal((docs10k[0] as JsonObject)["a"], 10_000);
      assert.equal(docs10k[1], 99);
    } finally {
      setInternalWorkCounting(false);
    }
  });

  it("enforces shift-budget verification matrix S01..S11 across ReplayEngine, applyPatchBatch, and BatchLogReplayer", () => {
    // S01: [a,b,c], add /1 (2) + add /0 (4) = 6 at limit 6 (single batch, two batches, one-shot helper)
    {
      const eng = new ReplayEngine({ maxArrayShifts: 6 }, { value: ["a", "b", "c"] });
      eng.applyOps([
        { op: "add", path: "/1", value: "x" },
        { op: "add", path: "/0", value: "y" },
      ]);
      assert.deepEqual(eng.document, ["y", "a", "x", "b", "c"]);
      assert.throws(
        () => eng.applyOp({ op: "add", path: "/4", value: "z" }),
        (e: unknown) =>
          e instanceof PatchReplayError &&
          e.code === "MaxArrayShiftsExceeded" &&
          e.isLimitError() === true,
      );
      // Zero-cost append still allowed at spent === limit
      eng.applyOp({ op: "add", path: "/-", value: "end" });
      assert.deepEqual(eng.document, ["y", "a", "x", "b", "c", "end"]);

      // Two separate batches yield identical result
      const eng2 = new ReplayEngine({ maxArrayShifts: 6 }, { value: ["a", "b", "c"] });
      eng2.applyOps([{ op: "add", path: "/1", value: "x" }]);
      eng2.applyOps([{ op: "add", path: "/0", value: "y" }]);
      assert.deepEqual(eng2.document, ["y", "a", "x", "b", "c"]);

      // One-shot helper applyPatchBatch
      const out = applyPatchBatch(
        ["a", "b", "c"],
        [
          { op: "add", path: "/1", value: "x" },
          { op: "add", path: "/0", value: "y" },
        ],
        { maxArrayShifts: 6 },
      );
      assert.deepEqual(out, ["y", "a", "x", "b", "c"]);
      assert.throws(
        () =>
          applyPatchBatch(
            ["a", "b", "c"],
            [
              { op: "add", path: "/1", value: "x" },
              { op: "add", path: "/0", value: "y" },
            ],
            { maxArrayShifts: 5 },
          ),
        (e: unknown) =>
          e instanceof PatchReplayError &&
          e.code === "MaxArrayShiftsExceeded" &&
          e.isLimitError(),
      );
    }

    // S02: [a,b,c], same two adds in one direct batch at limit 5 -> rollback first, spent=2, rem=3
    {
      const eng = new ReplayEngine({ maxArrayShifts: 5 }, { value: ["a", "b", "c"] });
      const bytesBefore = eng.documentBytes;
      const opsBefore = eng.appliedCount;
      assert.throws(
        () =>
          eng.applyOps([
            { op: "add", path: "/1", value: "x" },
            { op: "add", path: "/0", value: "y" },
          ]),
        (e: unknown) => e instanceof PatchReplayError && e.code === "MaxArrayShiftsExceeded",
      );
      assert.deepEqual(eng.document, ["a", "b", "c"]);
      assert.equal(eng.documentBytes, bytesBefore);
      assert.equal(eng.appliedCount, opsBefore);
      assert.equal(eng.hasRoot(), true);
      // Remaining budget is exactly 3
      eng.applyOp({ op: "add", path: "/0", value: "k" });
      assert.deepEqual(eng.document, ["k", "a", "b", "c"]);
      assert.throws(
        () => eng.applyOp({ op: "add", path: "/3", value: "q" }),
        (e: unknown) => e instanceof PatchReplayError && e.code === "MaxArrayShiftsExceeded",
      );
    }

    // S03: [a,b,c], separate direct batches at limit 5 -> first commits (2), second rejected (4>3), add /1 (3) succeeds
    {
      const eng = new ReplayEngine({ maxArrayShifts: 5 }, { value: ["a", "b", "c"] });
      eng.applyOps([{ op: "add", path: "/1", value: "x" }]);
      assert.throws(
        () => eng.applyOps([{ op: "add", path: "/0", value: "y" }]),
        (e: unknown) => e instanceof PatchReplayError && e.code === "MaxArrayShiftsExceeded",
      );
      assert.deepEqual(eng.document, ["a", "x", "b", "c"]);
      eng.applyOps([{ op: "add", path: "/1", value: "m" }]);
      assert.deepEqual(eng.document, ["a", "m", "x", "b", "c"]);
      assert.throws(
        () => eng.applyOp({ op: "add", path: "/4", value: "n" }),
        (e: unknown) => e instanceof PatchReplayError && e.code === "MaxArrayShiftsExceeded",
      );
    }

    // S04: [a,b,c], add /1 (2) + replace /99 (invalid) at limit 2 -> out-of-bounds wins, unwind with 0 rem, retry denied
    {
      const eng = new ReplayEngine({ maxArrayShifts: 2 }, { value: ["a", "b", "c"] });
      const bytesBefore = eng.documentBytes;
      const opsBefore = eng.appliedCount;
      const batch: PatchOp[] = [
        { op: "add", path: "/1", value: "x" },
        { op: "replace", path: "/99", value: "z" },
      ];
      assert.throws(
        () => eng.applyOps(batch),
        (e: unknown) => e instanceof PatchReplayError && e.code === "ArrayIndexOutOfBounds",
      );
      assert.deepEqual(eng.document, ["a", "b", "c"]);
      assert.equal(eng.documentBytes, bytesBefore);
      assert.equal(eng.appliedCount, opsBefore);
      assert.throws(
        () => eng.applyOps(batch),
        (e: unknown) => e instanceof PatchReplayError && e.code === "MaxArrayShiftsExceeded",
      );
      assert.deepEqual(eng.document, ["a", "b", "c"]);
    }

    // S05: [a,b,c] at limit 0 -> append /3, append /-, replace /0 allowed; front add rejected
    {
      const eng = new ReplayEngine({ maxArrayShifts: 0 }, { value: ["a", "b", "c"] });
      eng.applyOp({ op: "add", path: "/3", value: "d" });
      eng.applyOp({ op: "add", path: "/-", value: "e" });
      eng.applyOp({ op: "replace", path: "/0", value: "A" });
      assert.deepEqual(eng.document, ["A", "b", "c", "d", "e"]);
      assert.throws(
        () => eng.applyOp({ op: "add", path: "/0", value: "front" }),
        (e: unknown) => e instanceof PatchReplayError && e.code === "MaxArrayShiftsExceeded",
      );
    }

    // S06: {} at limit 0 -> object keys "0" and "-", then replace root by []
    {
      const eng = new ReplayEngine({ maxArrayShifts: 0 }, { value: {} });
      eng.applyOp({ op: "add", path: "/0", value: "zero" });
      eng.applyOp({ op: "add", path: "/-", value: "dash" });
      assert.equal(serializeCanonicalJson(eng.document), '{"-":"dash","0":"zero"}');
      eng.applyOp({ op: "replace", path: "", value: [] });
      assert.deepEqual(eng.document, []);
    }

    // S07: multi-doc shared meter across doc0 ([a,b,c] + /0), doc1 ([]), doc2 ({}), doc3 ([a,b,c] + /0),
    // rootless complete batch -> InvalidBatchSequence, provisional mode never leaks partial docs
    {
      const rootless = new BatchLogReplayer({ limits: { maxArrayShifts: 5 } });
      assert.throws(
        () => rootless.applyParsedBatch({ docIndex: null, seq: 0, phase: "complete", ops: [] }),
        (e: unknown) => e instanceof PatchReplayError && e.code === "InvalidBatchSequence",
      );
      assert.throws(
        () => rootless.finish(),
        (e: unknown) => e instanceof PatchReplayError && e.code === "InvalidBatchSequence",
      );

      const batches: PatchBatch[] = [
        {
          docIndex: 0,
          seq: 0,
          phase: "provisional",
          ops: [
            { op: "add", path: "", value: ["a", "b", "c"] },
            { op: "add", path: "/0", value: "x" },
          ],
        },
        { docIndex: 0, seq: 1, phase: "complete", ops: [] },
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

      for (const allowProvisional of [false, true]) {
        const rep5 = new BatchLogReplayer({ allowProvisional, limits: { maxArrayShifts: 5 } });
        for (let i = 0; i < 4; i += 1) rep5.applyParsedBatch(batches[i]!);
        assert.throws(
          () => rep5.applyParsedBatch(batches[4]!),
          (e: unknown) => e instanceof PatchReplayError && e.code === "MaxArrayShiftsExceeded",
        );
        assert.throws(
          () => rep5.finish(),
          (e: unknown) => e instanceof PatchReplayError && e.code === "MaxArrayShiftsExceeded",
        );
      }

      const rep6 = new BatchLogReplayer({ limits: { maxArrayShifts: 6 } });
      for (const b of batches) rep6.applyParsedBatch(b);
      assert.deepEqual(rep6.finish(), [["x", "a", "b", "c"], [], {}, ["y", "a", "b", "c"]]);
    }

    // S08: [a,b,c], add /1 (2), root replace [a,b,c] (0, no reset), add /0 (3) at limit 4
    {
      const eng = new ReplayEngine({ maxArrayShifts: 4 }, { value: ["a", "b", "c"] });
      const bytesBefore = eng.documentBytes;
      assert.throws(
        () =>
          eng.applyOps([
            { op: "add", path: "/1", value: "x" },
            { op: "replace", path: "", value: ["a", "b", "c"] },
            { op: "add", path: "/0", value: "y" },
          ]),
        (e: unknown) => e instanceof PatchReplayError && e.code === "MaxArrayShiftsExceeded",
      );
      assert.deepEqual(eng.document, ["a", "b", "c"]);
      assert.equal(eng.documentBytes, bytesBefore);

      const rep = new BatchLogReplayer({ limits: { maxArrayShifts: 4 } });
      assert.throws(
        () =>
          rep.applyParsedBatch({
            docIndex: null,
            seq: 0,
            phase: "complete",
            ops: [
              { op: "add", path: "", value: ["a", "b", "c"] },
              { op: "add", path: "/1", value: "x" },
              { op: "replace", path: "", value: ["a", "b", "c"] },
              { op: "add", path: "/0", value: "y" },
            ],
          }),
        (e: unknown) => e instanceof PatchReplayError && e.code === "MaxArrayShiftsExceeded",
      );
      assert.throws(
        () => rep.finish(),
        (e: unknown) => e instanceof PatchReplayError && e.code === "MaxArrayShiftsExceeded",
      );
    }

    // S09: {a:[a,b,c]}, add /a/1 (2), replace /a {}, add /a/k "v", replace /a/absent "w" at limit 2
    {
      const eng = new ReplayEngine({ maxArrayShifts: 2 }, { value: { a: ["a", "b", "c"] } });
      const bytesBefore = eng.documentBytes;
      const opsBefore = eng.appliedCount;
      const tx: PatchOp[] = [
        { op: "add", path: "/a/1", value: "x" },
        { op: "replace", path: "/a", value: {} },
        { op: "add", path: "/a/k", value: "v" },
        { op: "replace", path: "/a/absent", value: "w" },
      ];
      assert.throws(
        () => eng.applyOps(tx),
        (e: unknown) => e instanceof PatchReplayError && e.code === "MissingTargetKey",
      );
      assert.deepEqual(eng.document, { a: ["a", "b", "c"] });
      assert.equal(eng.documentBytes, bytesBefore);
      assert.equal(eng.appliedCount, opsBefore);
      assert.throws(
        () => eng.applyOps(tx),
        (e: unknown) => e instanceof PatchReplayError && e.code === "MaxArrayShiftsExceeded",
      );
      assert.deepEqual(eng.document, { a: ["a", "b", "c"] });
    }

    // S10: [] + 4 front adds (0,1,2,3 = 6) vs 4 appends (0)
    {
      const frontOps: PatchOp[] = [
        { op: "add", path: "", value: [] },
        { op: "add", path: "/0", value: "d" },
        { op: "add", path: "/0", value: "c" },
        { op: "add", path: "/0", value: "b" },
        { op: "add", path: "/0", value: "a" },
      ];
      const eng5 = new ReplayEngine({ maxArrayShifts: 5 });
      assert.throws(
        () => eng5.applyOps(frontOps),
        (e: unknown) => e instanceof PatchReplayError && e.code === "MaxArrayShiftsExceeded",
      );
      assert.equal(eng5.hasRoot(), false);
      assert.equal(eng5.documentBytes, 0);
      assert.equal(eng5.appliedCount, 0);

      const eng6 = new ReplayEngine({ maxArrayShifts: 6 });
      eng6.applyOps(frontOps);
      assert.deepEqual(eng6.document, ["a", "b", "c", "d"]);

      const eng0 = new ReplayEngine({ maxArrayShifts: 0 });
      eng0.applyOps([
        { op: "add", path: "", value: [] },
        { op: "add", path: "/-", value: "a" },
        { op: "add", path: "/-", value: "b" },
        { op: "add", path: "/-", value: "c" },
        { op: "add", path: "/-", value: "d" },
      ]);
      assert.deepEqual(eng0.document, ["a", "b", "c", "d"]);
    }

    // S11: invalid/overflow indices, dash replace, missing parent, depth, bytes, op-count beat shift cap with 0 spend
    {
      const eng = new ReplayEngine(
        { maxArrayShifts: 1, maxDepth: 2, maxReplayDocBytes: 24, maxReplayOps: 5 },
        { value: ["a"] },
      );
      const invalidCases: Array<[PatchOp, string]> = [
        [{ op: "add", path: "/-1", value: "x" }, "InvalidArrayIndex"],
        [{ op: "add", path: "/01", value: "x" }, "InvalidArrayIndex"],
        [{ op: "add", path: "/18446744073709551616", value: "x" }, "InvalidArrayIndex"],
        [{ op: "replace", path: "/-", value: "x" }, "InvalidArrayIndex"],
        [{ op: "add", path: "/missing/0", value: "x" }, "InvalidArrayIndex"],
      ];
      for (const [op, code] of invalidCases) {
        assert.throws(
          () => eng.applyOp(op),
          (e: unknown) => e instanceof PatchReplayError && e.code === code,
        );
      }
      // Missing parent on object root
      const objEng = new ReplayEngine({ maxArrayShifts: 0 }, { value: {} });
      assert.throws(
        () => objEng.applyOp({ op: "add", path: "/missing/0", value: "x" }),
        (e: unknown) => e instanceof PatchReplayError && e.code === "MissingParentPointer",
      );
      // Depth, doc bytes, whole-batch op count beat shift limit 0
      const prec = new ReplayEngine(
        { maxArrayShifts: 0, maxDepth: 1, maxReplayDocBytes: 12, maxReplayOps: 1 },
        { value: ["a"] },
      );
      assert.throws(
        () => prec.applyOp({ op: "add", path: "/0", value: [] }),
        (e: unknown) => e instanceof PatchReplayError && e.code === "MaxDepthExceeded",
      );
      assert.throws(
        () => prec.applyOp({ op: "add", path: "/0", value: "0123456789abcdef" }),
        (e: unknown) => e instanceof PatchReplayError && e.code === "MaxDocBytesExceeded",
      );
      assert.throws(
        () =>
          prec.applyOps([
            { op: "add", path: "/0", value: "x" },
            { op: "add", path: "/0", value: "y" },
          ]),
        (e: unknown) => e instanceof PatchReplayError && e.code === "MaxOpsExceeded",
      );
      // Confirm earlier invalid ops on `eng` did not spend its 1-shift budget
      eng.applyOp({ op: "add", path: "/0", value: "b" });
      assert.deepEqual(eng.document, ["b", "a"]);
    }
  });

  it("enforces S12..S16: TS config domain, single-read constructor, ownership, and terminal BatchLogReplayer", () => {
    // S12 numeric domain, error-classification parity, bag validation, and S13 API types/re-exports
    assert.equal(Object.isFrozen(DEFAULT_REPLAY_LIMITS), true);
    const defaultShiftVal: number = DEFAULT_REPLAY_LIMITS.maxArrayShifts;
    assert.equal(defaultShiftVal, 8_388_608);

    // Existing 4-field literal ReplayLimits, explicit defined, and explicit undefined overrides type-check
    const literal4: ReplayLimits = {
      maxReplayLineBytes: 1024,
      maxReplayOps: 100,
      maxDepth: 16,
      maxReplayDocBytes: 4096,
    };
    const literalUndef: ReplayLimits = { ...literal4, maxArrayShifts: undefined };
    const literalDef: ReplayLimits = { ...literal4, maxArrayShifts: 8_388_608 };
    const optOk: ReplayOptions = { allowProvisional: false, limits: literalUndef };
    assert.deepEqual(
      applyPatchBatch(["a", "b"], [{ op: "add", path: "/0", value: "z" }], literal4),
      applyPatchBatch(["a", "b"], [{ op: "add", path: "/0", value: "z" }], literalDef),
    );
    assert.deepEqual(
      applyPatchBatch(["a", "b"], [{ op: "add", path: "/0", value: "z" }], literalUndef),
      ["z", "a", "b"],
    );
    assert.equal(new BatchLogReplayer(optOk) instanceof BatchLogReplayer, true);

    // PatchReplayError.isLimitError() parity
    assert.equal(new PatchReplayError("MaxArrayShiftsExceeded").isLimitError(), true);
    assert.equal(new PatchReplayError("ReplayClosed").isLimitError(), false);

    // Accepted numeric values: 0, -0 (normalized to +0), 1, default, MAX_SAFE_INTEGER, undefined, omitted
    for (const valid of [0, -0, 1, 8_388_608, 9_007_199_254_740_991, undefined]) {
      const e = new ReplayEngine({ maxArrayShifts: valid }, { value: [] });
      e.applyOp({ op: "add", path: "/-", value: 1 });
      assert.deepEqual(e.document, [1]);
      if (valid === 0 || Object.is(valid, -0)) {
        assert.throws(
          () => e.applyOp({ op: "add", path: "/0", value: 2 }),
          (err: unknown) => err instanceof PatchReplayError && err.code === "MaxArrayShiftsExceeded",
        );
      }
      const rep = new BatchLogReplayer({ limits: { maxArrayShifts: valid } });
      rep.applyParsedBatch({ docIndex: null, seq: 0, phase: "complete", ops: [{ op: "add", path: "", value: [] }] });
      assert.deepEqual(rep.finish(), [[]]);
    }

    // Rejected values & non-object / null limits bags: must throw ReplayConfigError (RangeError, NOT PatchReplayError)
    const assertConfigError = (fn: () => unknown): void => {
      assert.throws(fn, (err: unknown) => {
        return (
          err instanceof ReplayConfigError &&
          err instanceof RangeError &&
          !(err instanceof PatchReplayError) &&
          err.code === "InvalidArrayShiftLimit"
        );
      });
    };

    const badValues: unknown[] = [
      null,
      -1,
      -0.5,
      1.5,
      Number.NaN,
      Number.POSITIVE_INFINITY,
      Number.NEGATIVE_INFINITY,
      true,
      false,
      "5",
      5n,
      new Number(5),
      9_007_199_254_740_992,
      1e20,
      {},
      [],
    ];
    for (const bad of badValues) {
      assertConfigError(() => new ReplayEngine({ maxArrayShifts: bad as number }));
      assertConfigError(() => applyPatchBatch([], [], { maxArrayShifts: bad as number }));
      assertConfigError(() => new BatchLogReplayer({ limits: { maxArrayShifts: bad as number } }));
    }

    // Non-object / null limits or options bag, plus Proxy traps
    for (const badBag of [null, 42, "str", true, []]) {
      assertConfigError(() => new ReplayEngine(badBag as unknown as Partial<ReplayLimits>));
      assertConfigError(() => applyPatchBatch([], [], badBag as unknown as Partial<ReplayLimits>));
      assertConfigError(() => new BatchLogReplayer({ limits: badBag as unknown as Partial<ReplayLimits> }));
      assertConfigError(() => new BatchLogReplayer(badBag as unknown as ReplayOptions));
    }
    const hostileProxy = new Proxy({}, {
      getOwnPropertyDescriptor() {
        throw new Error("secret trap");
      },
    });
    assertConfigError(() => new ReplayEngine(hostileProxy as Partial<ReplayLimits>));
    assertConfigError(() => new BatchLogReplayer({ limits: hostileProxy as Partial<ReplayLimits> }));
    assertConfigError(() => new BatchLogReplayer(hostileProxy as ReplayOptions));

    // S12 private unit ShiftMeter overflow boundary (spent = MAX - 1) & invalid spent > limit fail closed
    {
      const max = 9_007_199_254_740_991;
      const meter = new ShiftMeter(max);
      meter.charge(max - 1);
      assert.throws(
        () => meter.charge(2),
        (e: unknown) => e instanceof PatchReplayError && e.code === "MaxArrayShiftsExceeded",
      );
      meter.charge(1);
      meter.charge(0);
      assert.throws(
        () => meter.charge(1),
        (e: unknown) => e instanceof PatchReplayError && e.code === "MaxArrayShiftsExceeded",
      );

      // Invalid state spent > limit fails closed even on delta 0
      const badMeter = new ShiftMeter(5);
      (badMeter as unknown as { spent: number }).spent = 6;
      assert.throws(
        () => badMeter.checkCanCharge(0),
        (e: unknown) => e instanceof PatchReplayError && e.code === "MaxArrayShiftsExceeded",
      );
      assert.throws(
        () => badMeter.charge(0),
        (e: unknown) => e instanceof PatchReplayError && e.code === "MaxArrayShiftsExceeded",
      );
    }

    // S14 TS constructor: single read, throwing getter, top-level override, inherited prop, pre-root ordering, child isolation
    {
      // Changing getter on limits.maxArrayShifts: read ONCE -> value 2 wins, post-construction mutation ignored
      let reads = 0;
      const toctouLimits: Partial<ReplayLimits> = {
        get maxArrayShifts(): number {
          reads += 1;
          return reads === 1 ? 2 : 999_999;
        },
      };
      const eng = new ReplayEngine(toctouLimits, { value: ["a", "b", "c"] });
      assert.equal(reads, 1);
      // 3-shift insert MUST fail (proving limit is 2, not 999_999)
      assert.throws(
        () => eng.applyOp({ op: "add", path: "/0", value: "z" }),
        (e: unknown) => e instanceof PatchReplayError && e.code === "MaxArrayShiftsExceeded",
      );
      assert.equal(reads, 1);

      // Changing getter on BatchLogReplayer options.limits & child engines never reread caller options
      let optReads = 0;
      let shiftReads = 0;
      const mutableBag: Partial<ReplayLimits> = {
        get maxArrayShifts(): number {
          shiftReads += 1;
          return shiftReads === 1 ? 5 : 999_999;
        },
      };
      const logOpts: ReplayOptions = {
        get limits(): Partial<ReplayLimits> {
          optReads += 1;
          return optReads === 1 ? mutableBag : { maxArrayShifts: 999_999 };
        },
      };
      const rep = new BatchLogReplayer(logOpts);
      assert.equal(optReads, 1);
      assert.equal(shiftReads, 1);
      // Mutate options bag property after construction
      Object.defineProperty(mutableBag, "maxArrayShifts", { value: 999_999, configurable: true });
      rep.applyParsedBatch({
        docIndex: 0,
        seq: 0,
        phase: "complete",
        ops: [
          { op: "add", path: "", value: ["a", "b", "c"] },
          { op: "add", path: "/0", value: "x" },
        ],
      });
      // Child engine for docIndex 1 must NOT reread caller options and must share spent=3/limit=5
      assert.throws(
        () =>
          rep.applyParsedBatch({
            docIndex: 1,
            seq: 0,
            phase: "complete",
            ops: [
              { op: "add", path: "", value: ["a", "b", "c"] },
              { op: "add", path: "/0", value: "y" },
            ],
          }),
        (e: unknown) => e instanceof PatchReplayError && e.code === "MaxArrayShiftsExceeded",
      );
      assert.equal(optReads, 1);
      assert.equal(shiftReads, 1);

      // Throwing getters -> bounded ReplayConfigError (no raw leak)
      assertConfigError(
        () =>
          new ReplayEngine({
            get maxArrayShifts(): number {
              throw new Error("getter-boom-secret");
            },
          }),
      );
      assertConfigError(
        () =>
          new BatchLogReplayer({
            get limits(): Partial<ReplayLimits> {
              throw new Error("limits-boom-secret");
            },
          }),
      );

      // Unsupported own top-level maxArrayShifts on BatchLogReplayer (alone, undefined, or alongside limits.maxArrayShifts)
      assertConfigError(() => new BatchLogReplayer({ maxArrayShifts: 5 } as unknown as ReplayOptions));
      assertConfigError(
        () => new BatchLogReplayer({ maxArrayShifts: undefined } as unknown as ReplayOptions),
      );
      assertConfigError(
        () =>
          new BatchLogReplayer({
            maxArrayShifts: 5,
            limits: { maxArrayShifts: 5 },
          } as unknown as ReplayOptions),
      );

      // Inherited maxArrayShifts on prototype is ignored (falls back to default 8_388_608)
      const inheritedLimits = Object.create({ maxArrayShifts: 0 }) as Partial<ReplayLimits>;
      const engInh = new ReplayEngine(inheritedLimits, { value: ["a", "b"] });
      engInh.applyOp({ op: "add", path: "/0", value: "x" }); // 2 shifts allowed under default!
      assert.deepEqual(engInh.document, ["x", "a", "b"]);

      // Bad config rejected BEFORE reading/cloning initialRoot, BEFORE depth/size check, and BEFORE inspecting ops
      let rootRead = false;
      const trappedRoot = {
        get value(): JsonValue {
          rootRead = true;
          return [[[[[]]]]];
        },
      };
      assertConfigError(() => new ReplayEngine({ maxArrayShifts: -1, maxDepth: 1, maxReplayDocBytes: 1 }, trappedRoot));
      assert.equal(rootRead, false);

      assertConfigError(() =>
        applyPatchBatch(
          [[[[[]]]]],
          [{ op: "remove" as "add", path: "bad", value: null }],
          { maxArrayShifts: -1, maxDepth: 1, maxReplayDocBytes: 1 },
        ),
      );
    }

    // S15 ownership: caller mutations isolated, direct view is live borrowed view, own properties/counts preserved on rollback
    {
      const callerRoot = { nested: ["a", "b", "c"] };
      const callerPayload = { tag: "orig" };
      const eng = new ReplayEngine({ maxArrayShifts: 5 }, { value: callerRoot });
      callerRoot.nested.push("MUTATED_INPUT");
      eng.applyOp({ op: "add", path: "/nested/-", value: callerPayload });
      callerPayload.tag = "MUTATED_PAYLOAD";
      assert.deepEqual(eng.document, { nested: ["a", "b", "c", { tag: "orig" }] });

      // Live borrowed view reflects subsequent valid edits on ReplayEngine
      const liveView = eng.document as JsonObject;
      eng.applyOp({ op: "add", path: "/added", value: 123 });
      assert.equal(liveView["added"], 123);

      // Rollback preserves unusual own keys (__proto__, constructor, toString), own-key counts, bytes, and array order
      const rbEng = new ReplayEngine({ maxArrayShifts: 2 }, { value: { arr: ["a", "b", "c"] } });
      const snapBefore = serializeCanonicalJson(rbEng.document);
      const bytesBefore = rbEng.documentBytes;
      assert.throws(
        () =>
          rbEng.applyOps([
            { op: "add", path: "/__proto__", value: { own: 1 } },
            { op: "add", path: "/constructor", value: "c" },
            { op: "add", path: "/arr/1", value: "x" }, // spends 2 (limit reached)
            { op: "add", path: "/arr/0", value: "y" }, // needs 4 -> MaxArrayShiftsExceeded -> rollback!
          ]),
        (e: unknown) => e instanceof PatchReplayError && e.code === "MaxArrayShiftsExceeded",
      );
      assert.equal(serializeCanonicalJson(rbEng.document), snapBefore);
      assert.equal(rbEng.documentBytes, bytesBefore);
      assert.equal(hasOwnDataProperty(rbEng.document as JsonObject, "__proto__"), false);
      assert.equal(hasOwnDataProperty(rbEng.document as JsonObject, "constructor"), false);
      assert.equal(Object.getPrototypeOf(rbEng.document), Object.prototype);
      // Confirm ownKeyCount restored accurately by adding a fresh key and verifying exact byte accounting
      rbEng.applyOp({ op: "add", path: "/k", value: 1 });
      assert.equal(rbEng.documentBytes, Buffer.byteLength(serializeCanonicalJson(rbEng.document), "utf8"));
    }

    // S16 terminal BatchLogReplayer: complete, provisional single, provisional multi, failed finish, pre-finish denial
    {
      const assertClosedAndUntouched = (rep: BatchLogReplayer, docs: JsonValue[], expectedJson: string): void => {
        // 1. Late valid apply -> ReplayClosed before touching input
        let getterTouched = false;
        const trapBatch = new Proxy(
          { docIndex: null, seq: 99, phase: "complete" as const, ops: [] },
          {
            get() {
              getterTouched = true;
              throw new Error("should never read batch after close");
            },
          },
        );
        assert.throws(
          () => rep.applyParsedBatch(trapBatch),
          (e: unknown) =>
            e instanceof PatchReplayError && e.code === "ReplayClosed" && !e.isLimitError(),
        );
        assert.equal(getterTouched, false);

        // 2. Malformed apply -> ReplayClosed (NOT InvalidBatchJson / TypeError)
        assert.throws(
          () => rep.applyParsedBatch(null as unknown as PatchBatch),
          (e: unknown) =>
            e instanceof PatchReplayError && e.code === "ReplayClosed" && !e.isLimitError(),
        );

        // 3. Second finish() -> ReplayClosed
        assert.throws(
          () => rep.finish(),
          (e: unknown) =>
            e instanceof PatchReplayError && e.code === "ReplayClosed" && !e.isLimitError(),
        );

        // Delivered results remain byte-identical
        assert.equal(JSON.stringify(docs.map(serializeCanonicalJson)), expectedJson);
      };

      // Case A: complete single-doc
      const repComplete = new BatchLogReplayer();
      repComplete.applyParsedBatch({
        docIndex: null,
        seq: 0,
        phase: "complete",
        ops: [{ op: "add", path: "", value: { ok: [1, 2] } }],
      });
      const outA = repComplete.finish();
      assertClosedAndUntouched(repComplete, outA, JSON.stringify(['{"ok":[1,2]}']));

      // Case B: allowed provisional single-doc
      const repProvSingle = new BatchLogReplayer({ allowProvisional: true });
      repProvSingle.applyParsedBatch({
        docIndex: null,
        seq: 0,
        phase: "provisional",
        ops: [{ op: "add", path: "", value: ["p"] }],
      });
      const outB = repProvSingle.finish();
      assertClosedAndUntouched(repProvSingle, outB, JSON.stringify(['["p"]']));

      // Case C: allowed provisional multi-doc
      const repProvMulti = new BatchLogReplayer({ allowProvisional: true });
      repProvMulti.applyParsedBatch({
        docIndex: 0,
        seq: 0,
        phase: "complete",
        ops: [{ op: "add", path: "", value: { d: 0 } }],
      });
      repProvMulti.applyParsedBatch({
        docIndex: 1,
        seq: 0,
        phase: "provisional",
        ops: [{ op: "add", path: "", value: { d: 1 } }],
      });
      const outC = repProvMulti.finish();
      assertClosedAndUntouched(repProvMulti, outC, JSON.stringify(['{"d":0}', '{"d":1}']));

      // Case D: failed finish() (IncompleteStream) fuses permanently -> failed takes precedence over closed
      const repFailFinish = new BatchLogReplayer({ allowProvisional: false });
      repFailFinish.applyParsedBatch({
        docIndex: 0,
        seq: 0,
        phase: "complete",
        ops: [{ op: "add", path: "", value: { d: 0 } }],
      });
      repFailFinish.applyParsedBatch({
        docIndex: 1,
        seq: 0,
        phase: "provisional",
        ops: [{ op: "add", path: "", value: { d: 1 } }],
      });
      assert.throws(
        () => repFailFinish.finish(),
        (e: unknown) => e instanceof PatchReplayError && e.code === "IncompleteStream",
      );
      assert.throws(
        () =>
          repFailFinish.applyParsedBatch({
            docIndex: 1,
            seq: 1,
            phase: "complete",
            ops: [],
          }),
        (e: unknown) => e instanceof PatchReplayError && e.code === "IncompleteStream",
      );
      assert.throws(
        () => repFailFinish.finish(),
        (e: unknown) => e instanceof PatchReplayError && e.code === "IncompleteStream",
      );

      // Case E: pre-finish denial retains first error forever, even with allowProvisional: true and earlier completed doc
      const repFailEarly = new BatchLogReplayer({
        allowProvisional: true,
        limits: { maxArrayShifts: 2 },
      });
      repFailEarly.applyParsedBatch({
        docIndex: 0,
        seq: 0,
        phase: "complete",
        ops: [{ op: "add", path: "", value: ["a", "b", "c"] }],
      });
      assert.throws(
        () =>
          repFailEarly.applyParsedBatch({
            docIndex: 1,
            seq: 0,
            phase: "complete",
            ops: [
              { op: "add", path: "", value: ["a", "b", "c"] },
              { op: "add", path: "/0", value: "boom" },
            ],
          }),
        (e: unknown) => e instanceof PatchReplayError && e.code === "MaxArrayShiftsExceeded",
      );
      assert.throws(
        () => repFailEarly.applyParsedBatch(null as unknown as PatchBatch),
        (e: unknown) => e instanceof PatchReplayError && e.code === "MaxArrayShiftsExceeded",
      );
      assert.throws(
        () => repFailEarly.finish(),
        (e: unknown) => e instanceof PatchReplayError && e.code === "MaxArrayShiftsExceeded",
      );
    }
  });
});
