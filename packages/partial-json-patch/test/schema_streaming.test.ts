import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  SchemaError,
  SchemaSpec,
  SchemaStreamTracker,
  SchemaToolCallPatcher,
  serializeCompletionReport,
  serializeSchemaEvent,
  type SchemaEvent,
  type SchemaValidationMode,
  type StreamEvent,
} from "../src/index.js";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const WORKSPACE_ROOT = path.resolve(THIS_DIR, "../../../..");

describe("Schema-guided streaming tool-call validation & in-flight-aware default completion", () => {
  it("matches all shared golden stream vectors, snapshots, and invalid keyword rejections byte-for-byte", () => {
    const goldenPath = path.join(WORKSPACE_ROOT, "fixtures/v02_schema_golden.json");
    const golden = JSON.parse(fs.readFileSync(goldenPath, "utf8")) as {
      stream_vectors: Array<{
        name: string;
        schema: string;
        mode: SchemaValidationMode;
        chunks: string[];
        snapshots_after_chunk?: Array<{ chunk_index: number; expected_report: string }>;
        expected_strict_error?: string;
        expected_events: string[];
      }>;
      retention_independent_vectors: Array<{
        name: string;
        schema: string;
        payload_prefix: string;
        repeat_char: string;
        repeat_count: number;
        payload_suffix: string;
        retain_completed_values: boolean;
        max_tracked_value_bytes: number;
        test_one_byte_chunks: boolean;
        expected_strict_error?: string;
        expected_pointer?: string;
        expect_required_ready?: boolean;
      }>;
      invalid_schemas: Array<{ name: string; schema: string }>;
    };

    for (const vec of golden.stream_vectors) {
      const spec = SchemaSpec.fromJsonBytes(vec.schema);
      const patcher = new SchemaToolCallPatcher(
        spec,
        {
          outputMode: "events-only",
          stringEmitMode: { kind: "every-chunk" },
          duplicateKeyPolicy: "reject-duplicate",
          numberMode: "raw-lexeme",
          retainDocumentTree: true,
          allowUtf8Bom: false,
          limits: { maxEmittedBytes: Number.MAX_SAFE_INTEGER },
        },
        { validationMode: vec.mode },
      );

      const allEvents: string[] = [];
      let strictErr: SchemaError | null = null;

      for (let idx = 0; idx < vec.chunks.length; idx += 1) {
        try {
          const out = patcher.push(Buffer.from(vec.chunks[idx]!, "utf8"));
          for (const ev of out.schemaEvents) {
            allEvents.push(serializeSchemaEvent(ev));
          }
          if (vec.snapshots_after_chunk !== undefined) {
            for (const chk of vec.snapshots_after_chunk) {
              if (chk.chunk_index === idx) {
                const rep = patcher.snapshotCompleted();
                assert.ok(rep !== null, `${vec.name} snapshot after chunk ${idx}`);
                assert.equal(
                  serializeCompletionReport(rep),
                  chk.expected_report,
                  `${vec.name} snapshot after chunk ${idx}`,
                );
              }
            }
          }
        } catch (err) {
          assert.ok(err instanceof SchemaError, `${vec.name}: expected SchemaError, got ${String(err)}`);
          if (err.partialEvents !== undefined) {
            for (const ev of err.partialEvents) {
              allEvents.push(serializeSchemaEvent(ev));
            }
          }
          strictErr = err;
          break;
        }
      }

      if (strictErr === null) {
        try {
          const done = patcher.finish();
          for (const ev of done.schemaEvents) {
            allEvents.push(serializeSchemaEvent(ev));
          }
        } catch (err) {
          assert.ok(err instanceof SchemaError, `${vec.name}: expected SchemaError on finish`);
          if (err.partialEvents !== undefined) {
            for (const ev of err.partialEvents) {
              allEvents.push(serializeSchemaEvent(ev));
            }
          }
          strictErr = err;
        }
      }

      assert.deepEqual(allEvents, vec.expected_events, `vector ${vec.name} events mismatch`);

      if (vec.expected_strict_error !== undefined) {
        assert.ok(strictErr !== null, `${vec.name}: expected strict violation`);
        assert.equal(strictErr.code, vec.expected_strict_error, vec.name);
        assert.throws(
          () => patcher.push(Buffer.from(" ", "utf8")),
          (e: unknown) => e instanceof SchemaError && e.code === "AlreadyFailed",
        );
      } else {
        assert.equal(strictErr, null, `${vec.name}: unexpected strict error`);
      }
    }

    for (const vec of golden.retention_independent_vectors) {
      const spec = SchemaSpec.fromJsonBytes(vec.schema);
      const payload =
        vec.payload_prefix + vec.repeat_char.repeat(vec.repeat_count) + vec.payload_suffix;
      const payloadBytes = Buffer.from(payload, "utf8");
      const strides = vec.test_one_byte_chunks ? [0, 1] : [0];

      for (const stride of strides) {
        const patcher = new SchemaToolCallPatcher(
          spec,
          {
            outputMode: "events-only",
            stringEmitMode: { kind: "every-chunk" },
            duplicateKeyPolicy: "reject-duplicate",
            numberMode: "raw-lexeme",
            retainDocumentTree: false,
            allowUtf8Bom: false,
          },
          {
            validationMode: "strict-fail-closed",
            retainCompletedValues: vec.retain_completed_values,
            maxTrackedValueBytes: vec.max_tracked_value_bytes,
          },
        );

        const events: SchemaEvent[] = [];
        let caught: SchemaError | null = null;
        try {
          if (stride === 0) {
            events.push(...patcher.push(payloadBytes).schemaEvents);
          } else {
            for (let i = 0; i < payloadBytes.length; i += stride) {
              events.push(...patcher.push(payloadBytes.subarray(i, i + stride)).schemaEvents);
            }
          }
          events.push(...patcher.finish().schemaEvents);
        } catch (err) {
          assert.ok(
            err instanceof SchemaError,
            `${vec.name} stride ${stride}: expected SchemaError, got ${String(err)}`,
          );
          caught = err;
          if (err.partialEvents !== undefined) {
            events.push(...err.partialEvents);
          }
        }

        if (vec.expected_strict_error !== undefined) {
          assert.ok(caught !== null, `${vec.name} stride ${stride}: expected strict error`);
          assert.equal(caught.code, vec.expected_strict_error, `${vec.name} stride ${stride}`);
          if (vec.expected_pointer !== undefined) {
            assert.equal(
              caught.violation?.pointer,
              vec.expected_pointer,
              `${vec.name} stride ${stride}`,
            );
          }
          assert.equal(
            events.some((e) => e.kind === "required_fields_ready"),
            false,
            `${vec.name} stride ${stride}: required_fields_ready must not fire on mismatch`,
          );
        } else {
          assert.equal(caught, null, `${vec.name} stride ${stride}: unexpected error`);
          if (vec.expect_required_ready) {
            assert.ok(
              events.some((e) => e.kind === "required_fields_ready"),
              `${vec.name} stride ${stride}: expected required_fields_ready`,
            );
          }
        }
      }
    }

    for (const inv of golden.invalid_schemas) {
      assert.throws(
        () => SchemaSpec.fromJsonBytes(inv.schema),
        (err: unknown) => err instanceof SchemaError && err.code === "InvalidSchema",
        inv.name,
      );
    }
  });

  it("enforces RejectDuplicate, deep bounded anyOf, and aggregate retained-value budgets", () => {
    const simpleSpec = SchemaSpec.fromJsonBytes(
      '{"type":"object","properties":{"a":{"type":"integer"}},"required":["a"]}',
    );
    assert.throws(
      () => new SchemaToolCallPatcher(simpleSpec, { duplicateKeyPolicy: "last-wins" }),
      (e: unknown) => e instanceof SchemaError && e.code === "DuplicateKeysMustBeRejected",
    );

    // Raw event feed duplicate key detection
    const tracker = new SchemaStreamTracker(simpleSpec, {
      validationMode: "diagnostic-collect",
    });
    const rawEvents: StreamEvent[] = [
      { kind: "start", id: 1, parentId: null, slot: { kind: "root" }, valueKind: "object" },
      { kind: "scalar", id: 2, parentId: 1, slot: { kind: "key", key: "a" }, value: 1 },
      { kind: "scalar", id: 3, parentId: 1, slot: { kind: "key", key: "a" }, value: 2 },
      { kind: "end", id: 1 },
    ];
    const emitted = tracker.ingestEvents(rawEvents);
    assert.ok(
      emitted.some(
        (ev) => ev.kind === "violation" && ev.pointer === "/a" && ev.code === "DuplicateKey",
      ),
    );

    // Deep nested anyOf (4 branches x depth 16) stays <= maxSchemaNodes
    let deepSchema =
      '{"anyOf":[{"type":"string","maxLength":4},{"type":"integer","minimum":0}]}';
    for (let lvl = 0; lvl < 16; lvl += 1) {
      const k = `k${lvl}`;
      deepSchema = `{"anyOf":[{"type":"object","properties":{"${k}":${deepSchema}},"additionalProperties":false},{"type":"object","properties":{"${k}":{"type":"boolean"}},"additionalProperties":false},{"type":"object","properties":{"${k}":{"type":"null"}},"additionalProperties":false},{"type":"object","properties":{"${k}":{"type":"array","items":{"type":"integer"}}},"additionalProperties":false}]}`;
    }
    const deepSpec = SchemaSpec.fromJsonBytes(deepSchema, {
      maxSchemaDepth: 64,
      maxSchemaNodes: 4_096,
      maxAnyOfBranches: 16,
    });
    let validPayload = '"ok"';
    let badPayload = '"toolong"';
    for (let lvl = 0; lvl < 16; lvl += 1) {
      validPayload = `{"k${lvl}":${validPayload}}`;
      badPayload = `{"k${lvl}":${badPayload}}`;
    }
    const okPatcher = new SchemaToolCallPatcher(deepSpec);
    okPatcher.pushText(validPayload);
    assert.ok(okPatcher.tracker.maxActiveCandidates() <= deepSpec.maxSchemaNodes);
    okPatcher.finish();

    const badPatcher = new SchemaToolCallPatcher(deepSpec);
    assert.throws(
      () => badPatcher.pushText(badPayload),
      (e: unknown) => e instanceof SchemaError && e.code === "AnyOfNoMatch",
    );

    // Aggregate retained-value budget (omit-value vs fail-closed)
    const retSpec = SchemaSpec.fromJsonBytes(
      '{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"string"},"c":{"type":"string"}}}',
    );
    const payload = `{"a":"${"x".repeat(40)}","b":"${"y".repeat(40)}","c":"${"z".repeat(40)}"}`;
    const omitPatcher = new SchemaToolCallPatcher(retSpec, undefined, {
      maxTrackedValueBytes: 1_024,
      maxTotalRetainedValueBytes: 100,
      maxInFlightValueBytes: 1_024,
      retainedValueOverflow: "omit-value",
    });
    const out1 = omitPatcher.pushText(payload);
    const out2 = omitPatcher.finish();
    const all: SchemaEvent[] = [...out1.schemaEvents, ...out2.schemaEvents];
    assert.ok(omitPatcher.tracker.totalRetainedBytes <= 100);
    assert.equal(omitPatcher.tracker.inFlightBytes, 0);
    assert.ok(all.some((e) => e.kind === "field_completed" && !e.hasValue));

    const failPatcher = new SchemaToolCallPatcher(retSpec, undefined, {
      maxTrackedValueBytes: 1_024,
      maxTotalRetainedValueBytes: 100,
      maxInFlightValueBytes: 1_024,
      retainedValueOverflow: "fail-closed",
    });
    assert.throws(
      () => failPatcher.pushText(payload),
      (e: unknown) => e instanceof SchemaError && e.code === "RetainedValueBudgetExceeded",
    );
  });

  it("stays linear and fast on >= 17,000-char pointer prefixes with thousands of elements", () => {
    const spec = SchemaSpec.fromJsonBytes("{}");
    const longPrefixKey = "p".repeat(17_500);
    const elemCount = 3_000;
    const nums: string[] = new Array<string>(elemCount);
    for (let i = 0; i < elemCount; i += 1) {
      nums[i] = String(i);
    }
    const payload = `{"${longPrefixKey}":[${nums.join(",")}]}`;

    const t0 = performance.now();
    const patcher = new SchemaToolCallPatcher(
      spec,
      {
        outputMode: "events-only",
        stringEmitMode: { kind: "every-chunk" },
        duplicateKeyPolicy: "reject-duplicate",
        numberMode: "raw-lexeme",
        retainDocumentTree: false,
      },
      {
        retainCompletedValues: false,
      },
    );
    patcher.pushText(payload);
    patcher.finish();
    const elapsedMs = performance.now() - t0;

    assert.ok(
      elapsedMs < 1_000,
      `expected bounded linear time (<1000ms) for 17.5k-char pointer prefix x ${elemCount} elements, took ${elapsedMs.toFixed(1)}ms`,
    );
    const state = patcher.inFlightState();
    assert.equal(state.completedCount, elemCount + 2);
    assert.equal(state.completedPointersTruncated, true);
    let totalPtrBytes = 0;
    for (const p of state.completedPointers) {
      totalPtrBytes += Buffer.byteLength(p, "utf8");
    }
    assert.ok(totalPtrBytes <= 65_536);

    // Also verify hundreds of distinct >= 17,000-char sibling keys stay fast without hash collisions.
    const keyBase = "q".repeat(17_000);
    const members: string[] = [];
    for (let i = 0; i < 300; i += 1) {
      members.push(`"${keyBase}_${String(i).padStart(4, "0")}":${i}`);
    }
    const widePayload = `{${members.join(",")}}`;
    const t1 = performance.now();
    const widePatcher = new SchemaToolCallPatcher(
      spec,
      {
        outputMode: "events-only",
        duplicateKeyPolicy: "reject-duplicate",
        numberMode: "raw-lexeme",
        retainDocumentTree: false,
      },
      { retainCompletedValues: false },
    );
    widePatcher.pushText(widePayload);
    widePatcher.finish();
    const wideElapsedMs = performance.now() - t1;
    assert.ok(
      wideElapsedMs < 1_000,
      `expected bounded linear time (<1000ms) for 300 x 17k-char sibling keys, took ${wideElapsedMs.toFixed(1)}ms`,
    );
  });

  it("supports violations-only eventMode without charging discarded per-field events while bounding violations", () => {
    const spec = SchemaSpec.fromJsonBytes(
      '{"type":"array","items":{"type":"integer","minimum":0}}',
    );
    const items = new Array<string>(5_000).fill("0");
    const payload = `[${items.join(",")}]`;
    const parserCfg = {
      outputMode: "events-only" as const,
      stringEmitMode: { kind: "every-chunk" as const },
      duplicateKeyPolicy: "reject-duplicate" as const,
      numberMode: "raw-lexeme" as const,
      retainDocumentTree: false,
      limits: { maxEmittedBytes: Number.MAX_SAFE_INTEGER },
    };

    const okPatcher = new SchemaToolCallPatcher(spec, parserCfg, {
      validationMode: "strict-fail-closed",
      eventMode: "violations-only",
      retainCompletedValues: false,
      maxEmittedEventBytes: 1_024,
    });
    for (let pos = 0; pos < payload.length; pos += 512) {
      const out = okPatcher.pushText(payload.slice(pos, pos + 512));
      assert.equal(out.schemaEvents.length, 0);
    }
    const done = okPatcher.finish();
    assert.equal(done.schemaEvents.length, 0);
    assert.equal(okPatcher.tracker.emittedEventBytes, 0);
    const st = okPatcher.inFlightState();
    assert.equal(st.completedCount, 5_001);
    assert.equal(st.completedPointersTruncated, true);
    assert.equal(st.completedPointers.length, 1_024);
    assert.equal(st.rootCompleted, true);
    assert.equal(st.rootFailed, false);

    const strictBad = new SchemaToolCallPatcher(spec, parserCfg, {
      validationMode: "strict-fail-closed",
      eventMode: "violations-only",
      retainCompletedValues: false,
      maxEmittedEventBytes: 1_024,
    });
    assert.throws(
      () => strictBad.pushText("[0,1,-5]"),
      (err: unknown) =>
        err instanceof SchemaError &&
        err.code === "NumberBelowMinimum" &&
        err.violation?.pointer === "/2",
    );

    const diagBad = new SchemaToolCallPatcher(spec, parserCfg, {
      validationMode: "diagnostic-collect",
      eventMode: "violations-only",
      retainCompletedValues: false,
      maxEmittedEventBytes: 512,
    });
    assert.throws(
      () => diagBad.pushText("[-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1]"),
      (err: unknown) => err instanceof SchemaError && err.code === "MaxEmittedEventBytesExceeded",
    );
  });
});
