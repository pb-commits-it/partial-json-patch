import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  ParseError,
  PartialJsonPatcher,
  ReplayEngine,
  SchemaSpec,
  SchemaToolCallPatcher,
  SseEnvelopeConfig,
  SseJsonPatcher,
  closeSyntactic,
  closeSyntacticOutcome,
  serializeCanonicalJson,
  serializeSchemaEvent,
  type PartialParserConfig,
  type PatchOp,
  type StreamEvent,
  type StringEmitMode,
  type SurrogatePolicy,
} from "../src/index.js";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const WORKSPACE_ROOT = path.resolve(THIS_DIR, "../../../..");

function unitsToString(units: readonly number[]): string {
  let out = "";
  for (let i = 0; i < units.length; i += 1) {
    out += String.fromCharCode(units[i]!);
  }
  return out;
}

function runRawBytesStride(
  bytes: Uint8Array,
  cfg: PartialParserConfig,
  stride: number,
): { verified: string; replayed: string; ops: PatchOp[]; events: StreamEvent[] } {
  const patcher = new PartialJsonPatcher(cfg);
  const replay = new ReplayEngine();
  const allOps: PatchOp[] = [];
  const allEvents: StreamEvent[] = [];

  if (stride === 0 || stride >= bytes.length) {
    const out = patcher.push(bytes);
    replay.applyOps(out.patches.ops);
    allOps.push(...out.patches.ops);
    allEvents.push(...out.events);
  } else {
    for (let i = 0; i < bytes.length; i += stride) {
      const out = patcher.push(bytes.subarray(i, i + stride));
      replay.applyOps(out.patches.ops);
      allOps.push(...out.patches.ops);
      allEvents.push(...out.events);
    }
  }
  const done = patcher.finishWithEvents();
  replay.applyOps(done.patches.ops);
  allOps.push(...done.patches.ops);
  allEvents.push(...done.events);
  return {
    verified: done.document!.toCanonicalJson(),
    replayed: serializeCanonicalJson(replay.document),
    ops: allOps,
    events: allEvents,
  };
}

function runRawTextStride(
  text: string,
  cfg: PartialParserConfig,
  stride: number,
): { verified: string; replayed: string } {
  const patcher = new PartialJsonPatcher(cfg);
  const replay = new ReplayEngine();

  if (stride === 0 || stride >= text.length) {
    const out = patcher.pushText(text);
    replay.applyOps(out.patches.ops);
  } else {
    for (let i = 0; i < text.length; i += stride) {
      const out = patcher.pushText(text.slice(i, i + stride));
      replay.applyOps(out.patches.ops);
    }
  }
  const done = patcher.finishWithEvents();
  replay.applyOps(done.patches.ops);
  return {
    verified: done.document!.toCanonicalJson(),
    replayed: serializeCanonicalJson(replay.document),
  };
}

function errTuple(err: ParseError): [string, string, number, number, number] {
  return [err.code, err.layer.kind, err.byteOffset, err.line, err.column];
}

describe("Strict UTF-16 streaming & 1-byte / 1-code-unit chunk-boundary equivalence (Theorems 1-6)", () => {
  it("matches all shared golden UTF-16, cap-precedence, mixed-encoding BOM, and Theorem 6 divergence vectors", () => {
    const goldenPath = path.join(WORKSPACE_ROOT, "fixtures/v02_utf16_boundary_golden.json");
    const golden = JSON.parse(fs.readFileSync(goldenPath, "utf8")) as {
      valid_utf16_vectors: Array<{
        name: string;
        allow_utf8_bom: boolean;
        surrogate_policy: SurrogatePolicy;
        units: number[];
        expected_canonical_json: string;
      }>;
      invalid_utf16_vectors: Array<{
        name: string;
        surface: "raw" | "sse";
        max_total_input_bytes: number;
        units: number[];
        expected_code: string;
        expected_layer: string;
        expected_byte_offset: number;
        expected_line: number;
        expected_column: number;
      }>;
      mixed_encoding_collision_vectors: Array<{
        name: string;
        surface: "raw" | "sse";
        first_kind: "bytes" | "utf16";
        first_bytes?: number[];
        first_units?: number[];
        second_kind: "bytes" | "utf16";
        second_bytes?: number[];
        second_units?: number[];
        expected_code: string;
        expected_layer: string;
        expected_byte_offset: number;
        expected_line: number;
        expected_column: number;
      }>;
      theorem6_cap_minus_1_divergence: Array<{
        name: string;
        encoding: "bytes" | "utf16";
        max_total_input_bytes: number;
        bytes?: number[];
        units?: number[];
        expected_code: string;
        expected_byte_offset: number;
        expected_line: number;
        expected_column: number;
      }>;
      close_syntactic_vectors: Array<{
        name: string;
        input: string;
        expected_complete: boolean;
        expected_state: "pending" | "value";
        expected_canonical_json: string | null;
      }>;
    };

    // 1. Valid UTF-16 vectors (Theorem 5).
    for (const vec of golden.valid_utf16_vectors) {
      const text = unitsToString(vec.units);
      const cfg: PartialParserConfig = {
        outputMode: "patches-and-events",
        stringEmitMode: { kind: "every-chunk" },
        surrogatePolicy: vec.surrogate_policy,
        allowUtf8Bom: vec.allow_utf8_bom,
      };
      for (const stride of [0, 1, 2, 3, 5, 7, 13]) {
        const res = runRawTextStride(text, cfg, stride);
        assert.equal(res.verified, vec.expected_canonical_json, `${vec.name} stride ${stride}`);
        assert.equal(res.replayed, vec.expected_canonical_json, `${vec.name} replay ${stride}`);
      }
      const utf8Bytes = Buffer.from(text, "utf8");
      const utf8Res = runRawBytesStride(utf8Bytes, cfg, 1);
      assert.equal(utf8Res.verified, vec.expected_canonical_json, `${vec.name} utf8 1-byte`);
    }

    // 2. Invalid UTF-16 vectors (within-encoding invariance across strides).
    for (const vec of golden.invalid_utf16_vectors) {
      const text = unitsToString(vec.units);
      const expected: [string, string, number, number, number] = [
        vec.expected_code,
        vec.expected_layer,
        vec.expected_byte_offset,
        vec.expected_line,
        vec.expected_column,
      ];
      const cfg: PartialParserConfig = {
        limits: { maxTotalInputBytes: vec.max_total_input_bytes },
      };

      for (const stride of [0, 1, 2]) {
        let caught: unknown = null;
        try {
          if (vec.surface === "raw") {
            runRawTextStride(text, cfg, stride);
          } else {
            const sse = SseJsonPatcher.jsonPerEvent(cfg);
            if (stride === 0 || stride >= text.length) {
              sse.pushText(text);
            } else {
              for (let i = 0; i < text.length; i += stride) {
                sse.pushText(text.slice(i, i + stride));
              }
            }
            sse.finish();
          }
        } catch (err) {
          caught = err;
        }
        assert.ok(caught instanceof ParseError, `${vec.name} stride ${stride} expected ParseError`);
        assert.deepEqual(errTuple(caught), expected, `${vec.name} stride ${stride}`);
      }
    }

    // 3. Mixed push / pushText collisions including SSE BOM saw-ef / saw-ef-bb guards.
    for (const vec of golden.mixed_encoding_collision_vectors) {
      const expected: [string, string, number, number, number] = [
        vec.expected_code,
        vec.expected_layer,
        vec.expected_byte_offset,
        vec.expected_line,
        vec.expected_column,
      ];
      let caught: unknown = null;
      try {
        if (vec.surface === "raw") {
          const p = new PartialJsonPatcher();
          if (vec.first_kind === "bytes") {
            p.push(new Uint8Array(vec.first_bytes!));
          } else {
            p.pushText(unitsToString(vec.first_units!));
          }
          if (vec.second_kind === "bytes") {
            p.push(new Uint8Array(vec.second_bytes!));
          } else {
            p.pushText(unitsToString(vec.second_units!));
          }
        } else {
          const sse = SseJsonPatcher.jsonPerEvent();
          if (vec.first_kind === "bytes") {
            sse.push(new Uint8Array(vec.first_bytes!));
          } else {
            sse.pushText(unitsToString(vec.first_units!));
          }
          if (vec.second_kind === "bytes") {
            sse.push(new Uint8Array(vec.second_bytes!));
          } else {
            sse.pushText(unitsToString(vec.second_units!));
          }
        }
      } catch (err) {
        caught = err;
      }
      assert.ok(caught instanceof ParseError, `${vec.name} expected ParseError`);
      assert.deepEqual(errTuple(caught), expected, vec.name);
    }

    // 4. Theorem 6 cap - 1 divergence table.
    for (const vec of golden.theorem6_cap_minus_1_divergence) {
      const expected: [string, string, number, number, number] = [
        vec.expected_code,
        "raw_json",
        vec.expected_byte_offset,
        vec.expected_line,
        vec.expected_column,
      ];
      const cfg: PartialParserConfig = {
        limits: { maxTotalInputBytes: vec.max_total_input_bytes },
      };
      for (const stride of [0, 1, 2]) {
        let caught: unknown = null;
        try {
          if (vec.encoding === "bytes") {
            runRawBytesStride(new Uint8Array(vec.bytes!), cfg, stride);
          } else {
            runRawTextStride(unitsToString(vec.units!), cfg, stride);
          }
        } catch (err) {
          caught = err;
        }
        assert.ok(caught instanceof ParseError, `${vec.name} stride ${stride}`);
        assert.deepEqual(errTuple(caught), expected, `${vec.name} stride ${stride}`);
      }
    }

    // 5. Syntactic closure vectors including complete bare root scalars (string and bytes).
    for (const vec of golden.close_syntactic_vectors) {
      const outcomeStr = closeSyntacticOutcome(vec.input);
      const outcomeBytes = closeSyntacticOutcome(Buffer.from(vec.input, "utf8"));
      assert.equal(outcomeStr.complete, vec.expected_complete, `${vec.name} str complete`);
      assert.equal(outcomeBytes.complete, vec.expected_complete, `${vec.name} bytes complete`);

      const snapStr = closeSyntactic(vec.input);
      const snapBytes = closeSyntactic(Buffer.from(vec.input, "utf8"));
      assert.equal(snapStr.root.kind, vec.expected_state, `${vec.name} str state`);
      assert.equal(snapBytes.root.kind, vec.expected_state, `${vec.name} bytes state`);
      if (vec.expected_state === "value") {
        assert.ok(snapStr.root.kind === "value" && snapBytes.root.kind === "value");
        assert.equal(
          serializeCanonicalJson(snapStr.root.value),
          vec.expected_canonical_json,
          `${vec.name} str canonical JSON`,
        );
        assert.equal(
          serializeCanonicalJson(snapBytes.root.value),
          vec.expected_canonical_json,
          `${vec.name} bytes canonical JSON`,
        );
      }
    }
  });

  it("proves Theorems 1-6 across prime strides, StringAppend monotonicity, SchemaToolCallPatcher, and Mode B SSE", () => {
    const bomPayload =
      '\uFEFF{"ké中😀":"héllo 世界 😀 \\uD83D\\uDE00 \\uFFFD \uFFFD","n":-0,"arr":[true,false,null,42,"\\uD83D\\uD83D\\uDE00"]}';
    const payloadBytes = Buffer.from(bomPayload, "utf8");

    const modes: StringEmitMode[] = [
      { kind: "geometric-coalesced", minDeltaBytes: 8 },
      { kind: "every-chunk" },
      { kind: "atomic" },
    ];

    for (const strMode of modes) {
      const cfg: PartialParserConfig = {
        outputMode: "patches-and-events",
        stringEmitMode: strMode,
        surrogatePolicy: "replace-with-fffd",
        allowUtf8Bom: true,
      };
      const baseline = runRawBytesStride(payloadBytes, cfg, 0);
      assert.equal(baseline.verified, baseline.replayed);

      for (const stride of [1, 2, 3, 5, 7, 13]) {
        const res = runRawBytesStride(payloadBytes, cfg, stride);
        assert.equal(res.verified, baseline.verified, `Theorem 1 stride ${stride}`);
        assert.equal(res.replayed, baseline.verified, `Theorem 2 stride ${stride}`);

        // Theorem 3: StringAppend delta concatenation & provisional scalar-prefix monotonicity.
        const acc = new Map<number, string>();
        for (const ev of res.events) {
          if (ev.kind === "append") {
            acc.set(ev.id, (acc.get(ev.id) ?? "") + ev.delta);
          }
        }
        const prevByPath = new Map<string, string>();
        for (const op of res.ops) {
          if (typeof op.value === "string") {
            const prev = prevByPath.get(op.path);
            if (prev !== undefined) {
              assert.ok(op.value.startsWith(prev), `non-monotonic prefix at ${op.path}`);
            }
            prevByPath.set(op.path, op.value);
          }
        }
        const firstAcc = acc.values().next().value as string;
        assert.equal(firstAcc, "héllo 世界 😀 😀 \uFFFD \uFFFD");
      }

      // Theorem 5: 1-UTF-16-code-unit split matches byte streaming byte-for-byte.
      for (const uStride of [0, 1, 2, 3, 5]) {
        const uRes = runRawTextStride(bomPayload, cfg, uStride);
        assert.equal(uRes.verified, baseline.verified, `Theorem 5 uStride ${uStride}`);
        assert.equal(uRes.replayed, baseline.verified, `Theorem 5 replay ${uStride}`);
      }
    }

    // Theorem 4: SchemaToolCallPatcher FieldCompleted & RequiredFieldsReady equivalence.
    const schema = SchemaSpec.fromJsonBytes(
      '{"type":"object","properties":{"msg":{"type":"string","minLength":1,"maxLength":32},"count":{"type":"integer","minimum":1}},"required":["msg","count"],"additionalProperties":false}',
    );
    const toolBytes = Buffer.from('{"msg":"hi 😀 \\uD83D\\uDE00","count":7}', "utf8");
    const collectKeySchemaEvents = (stride: number): string[] => {
      const p = new SchemaToolCallPatcher(schema);
      const outLines: string[] = [];
      const feed = (buf: Uint8Array) => {
        const r = p.push(buf);
        for (const ev of r.schemaEvents) {
          if (ev.kind === "field_completed" || ev.kind === "required_fields_ready") {
            outLines.push(serializeSchemaEvent(ev));
          }
        }
      };
      if (stride === 0) {
        feed(toolBytes);
      } else {
        for (let i = 0; i < toolBytes.length; i += stride) {
          feed(toolBytes.subarray(i, i + stride));
        }
      }
      const done = p.finish();
      for (const ev of done.schemaEvents) {
        if (ev.kind === "field_completed" || ev.kind === "required_fields_ready") {
          outLines.push(serializeSchemaEvent(ev));
        }
      }
      return outLines;
    };
    assert.deepEqual(collectKeySchemaEvents(0), collectKeySchemaEvents(1));

    // SSE Mode B with \uD83D\uDE00 split across 6 envelopes + leading BOM + CRLF.
    const sseModeB =
      '\uFEFFdata: {"id":"c1","frag":"{\\"e\\":\\"\\\\u"}\r\n\r\n' +
      'data: {"id":"c1","frag":"D8"}\r\n\r\n' +
      'data: {"id":"c1","frag":"3D"}\r\n\r\n' +
      'data: {"id":"c1","frag":"\\\\uD"}\r\n\r\n' +
      'data: {"id":"c1","frag":"E00"}\r\n\r\n' +
      'data: {"id":"c1","frag":"😀\\"}"}\r\n\r\n' +
      "data: [DONE]\r\n\r\n";
    const sseBytes = Buffer.from(sseModeB, "utf8");
    const makeSse = () =>
      SseJsonPatcher.envelopePointer(
        {},
        new SseEnvelopeConfig({
          valuePointer: "/frag",
          discriminatorPointer: "/id",
          discriminatorRule: { kind: "bind-first-scalar" },
          doneSentinel: "[DONE]",
          eofPolicy: "strict-error",
        }),
      );
    for (const stride of [0, 1, 2, 3, 5]) {
      const sse = makeSse();
      if (stride === 0) {
        sse.push(sseBytes);
      } else {
        for (let i = 0; i < sseBytes.length; i += stride) {
          sse.push(sseBytes.subarray(i, i + stride));
        }
      }
      assert.equal(sse.finish().document!.toCanonicalJson(), '{"e":"😀😀"}');
    }
    for (const stride of [0, 1, 3]) {
      const sse = makeSse();
      if (stride === 0) {
        sse.pushText(sseModeB);
      } else {
        for (let i = 0; i < sseModeB.length; i += stride) {
          sse.pushText(sseModeB.slice(i, i + stride));
        }
      }
      assert.equal(sse.finish().document!.toCanonicalJson(), '{"e":"😀😀"}');
    }

    // Theorem 6 cross-encoding scalar-valued syntax/escape/limit error equivalence.
    const crossCases: Array<[string, string, number]> = [
      ["trailing_comma", "[1,]", 1024],
      ["lone_json_escape_surrogate", '"\\uD83D"', 1024],
      ["invalid_number", "01", 1024],
      ["cap_exceeded", '{"a":"abcdefgh"}', 8],
    ];
    for (const [label, text, cap] of crossCases) {
      const cfg: PartialParserConfig = { limits: { maxTotalInputBytes: cap } };
      const getErr = (fn: () => void): [string, string, number, number, number] => {
        try {
          fn();
        } catch (err) {
          assert.ok(err instanceof ParseError, label);
          return errTuple(err);
        }
        assert.fail(`${label} should have thrown`);
      };
      const bytes = Buffer.from(text, "utf8");
      const u8Whole = getErr(() => runRawBytesStride(bytes, cfg, 0));
      const u8One = getErr(() => runRawBytesStride(bytes, cfg, 1));
      const u16Whole = getErr(() => runRawTextStride(text, cfg, 0));
      const u16One = getErr(() => runRawTextStride(text, cfg, 1));
      assert.deepEqual(u8Whole, u8One, `${label} utf8`);
      assert.deepEqual(u8Whole, u16Whole, `${label} cross whole`);
      assert.deepEqual(u8Whole, u16One, `${label} cross 1-unit`);
    }
  });
});
