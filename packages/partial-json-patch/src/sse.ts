/**
 * Strict-UTF-8 Server-Sent Events (`text/event-stream`) deframer and JSON extractors
 * for Mode A (`json-per-event` with `docIndex`) and Mode B (`envelope-pointer` with
 * pre-forwarding discriminator and singleton-array ambiguity guards).
 */

import type { ProvisionalSnapshot } from "./closure.js";
import {
  initialCoords,
  LineTracker,
  OUTER_STREAM_LAYER,
  ParseError,
  type ErrorCode,
  type ErrorLayer,
  type SourceCoords,
} from "./error.js";
import {
  PartialJsonPatcher,
  resolveParserConfig,
  type ParserConfig,
  type PartialParserConfig,
} from "./index.js";
import { decodeRfc6901Pointer, type PatchBatch, type PatchOp, type StreamEvent } from "./patch.js";
import { encodeCodePointToUtf8, Utf8Decoder, type PendingUtf16High } from "./utf8.js";
import {
  formatCanonicalNumber,
  getOwnDataProperty,
  isPlainJsonObject,
  isRawNumber,
  type JsonObject,
  type JsonValue,
  type VerifiedDocument,
} from "./value.js";

export type SseEofPolicy = "strict-error" | "discard-incomplete-tail";

export type ScalarDiscriminator =
  | { readonly kind: "bool"; readonly value: boolean }
  | { readonly kind: "number"; readonly canonical: string }
  | { readonly kind: "string"; readonly value: string };

export function scalarDiscriminatorFromJson(val: JsonValue): ScalarDiscriminator | null {
  if (typeof val === "boolean") {
    return { kind: "bool", value: val };
  }
  if (typeof val === "number" || isRawNumber(val)) {
    return { kind: "number", canonical: formatCanonicalNumber(val) };
  }
  if (typeof val === "string") {
    return { kind: "string", value: val };
  }
  return null;
}

export function scalarDiscriminatorsEqual(
  a: ScalarDiscriminator,
  b: ScalarDiscriminator,
): boolean {
  if (a.kind !== b.kind) return false;
  if (a.kind === "bool" && b.kind === "bool") return a.value === b.value;
  if (a.kind === "number" && b.kind === "number") return a.canonical === b.canonical;
  if (a.kind === "string" && b.kind === "string") return a.value === b.value;
  return false;
}

export type DiscriminatorRule =
  | { readonly kind: "bind-first-scalar" }
  | { readonly kind: "exact"; readonly expected: ScalarDiscriminator };

export interface SseEnvelopeOptions {
  valuePointer: string;
  discriminatorPointer?: string | null;
  discriminatorRule?: DiscriminatorRule;
  enforceSingletonArraySteps?: boolean;
  doneSentinel?: string | null;
  eofPolicy?: SseEofPolicy;
}

export class SseEnvelopeConfig {
  readonly valuePointer: string;
  readonly valueSegments: readonly string[];
  readonly discriminatorPointer: string | null;
  readonly discriminatorSegments: readonly string[] | null;
  readonly discriminatorRule: DiscriminatorRule;
  readonly enforceSingletonArraySteps: boolean;
  readonly doneSentinel: string | null;
  readonly eofPolicy: SseEofPolicy;

  constructor(options: SseEnvelopeOptions) {
    this.valuePointer = options.valuePointer;
    this.valueSegments = decodeRfc6901Pointer(options.valuePointer);
    this.discriminatorPointer = options.discriminatorPointer ?? null;
    this.discriminatorSegments =
      this.discriminatorPointer !== null
        ? decodeRfc6901Pointer(this.discriminatorPointer)
        : null;
    this.discriminatorRule = options.discriminatorRule ?? { kind: "bind-first-scalar" };
    this.enforceSingletonArraySteps = options.enforceSingletonArraySteps ?? true;
    this.doneSentinel = options.doneSentinel === undefined ? "[DONE]" : options.doneSentinel;
    this.eofPolicy = options.eofPolicy ?? "strict-error";
  }

  static openaiToolCalls(): SseEnvelopeConfig {
    return new SseEnvelopeConfig({
      valuePointer: "/choices/0/delta/tool_calls/0/function/arguments",
      discriminatorPointer: "/choices/0/delta/tool_calls/0/index",
      discriminatorRule: { kind: "bind-first-scalar" },
    });
  }

  static anthropicContentBlock(): SseEnvelopeConfig {
    return new SseEnvelopeConfig({
      valuePointer: "/delta/partial_json",
      discriminatorPointer: "/index",
      discriminatorRule: { kind: "bind-first-scalar" },
    });
  }
}

export interface CompletedSseDocument {
  readonly docIndex: number;
  readonly document: VerifiedDocument | null;
}

export interface SsePushOutput {
  readonly batches: PatchBatch[];
  readonly events: StreamEvent[];
  readonly completedDocuments: CompletedSseDocument[];
}

type SseModeInternal =
  | {
      readonly kind: "json-per-event";
      readonly doneSentinel: string | null;
      readonly eofPolicy: SseEofPolicy;
    }
  | {
      readonly kind: "envelope-pointer";
      readonly envCfg: SseEnvelopeConfig;
    };

type BomState =
  | { readonly kind: "at-start" }
  | { readonly kind: "saw-ef"; readonly startCoords: SourceCoords }
  | { readonly kind: "saw-ef-bb"; readonly startCoords: SourceCoords }
  | { readonly kind: "done" };

interface FusedSseErr {
  readonly code: ErrorCode;
  readonly layer: ErrorLayer;
  readonly coords: SourceCoords;
}

const STRICT_INDEX_RE = /^(?:0|[1-9][0-9]*)$/;

function parsePointerArrayStep(seg: string): number | null {
  if (!STRICT_INDEX_RE.test(seg) || seg.length > 10) return null;
  const n = Number(seg);
  return Number.isSafeInteger(n) && n >= 0 ? n : null;
}

function resolveOwnPointerValue(root: JsonValue, segments: readonly string[]): JsonValue | undefined {
  let curr: JsonValue = root;
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i]!;
    if (Array.isArray(curr)) {
      const idx = parsePointerArrayStep(seg);
      if (idx === null || idx >= curr.length) return undefined;
      curr = curr[idx]!;
    } else if (isPlainJsonObject(curr)) {
      const next = getOwnDataProperty(curr, seg);
      if (next === undefined) return undefined;
      curr = next;
    } else {
      return undefined;
    }
  }
  return curr;
}

function extractEnvelopeStringFragment(
  root: JsonObject,
  segments: readonly string[],
  enforceSingleton: boolean,
): { ok: true; fragment: string | null } | { ok: false; code: ErrorCode } {
  let curr: JsonValue = root;
  for (let depth = 0; depth < segments.length; depth += 1) {
    const seg = segments[depth]!;
    const suffix = segments.slice(depth + 1);
    if (Array.isArray(curr)) {
      const idx = parsePointerArrayStep(seg);
      if (idx === null) return { ok: true, fragment: null };
      if (enforceSingleton && curr.length > 1) {
        for (let k = 0; k < curr.length; k += 1) {
          const resolved = resolveOwnPointerValue(curr[k]!, suffix);
          if (resolved !== undefined && resolved !== null) {
            return { ok: false, code: "SseEnvelopeIdentityError" };
          }
        }
      }
      if (idx >= curr.length) return { ok: true, fragment: null };
      curr = curr[idx]!;
    } else if (isPlainJsonObject(curr)) {
      const next = getOwnDataProperty(curr, seg);
      if (next === undefined) return { ok: true, fragment: null };
      curr = next;
    } else {
      return { ok: true, fragment: null };
    }
  }

  if (curr === null) {
    return { ok: true, fragment: null };
  }
  if (typeof curr === "string") {
    return { ok: true, fragment: curr };
  }
  return { ok: false, code: "SsePointerTypeMismatch" };
}

function parseStrictEnvelopeObject(
  envelopeBytes: Uint8Array,
  baseCfg: ParserConfig,
): JsonObject | null {
  try {
    const parser = new PartialJsonPatcher({
      outputMode: "events-only",
      stringEmitMode: { kind: "atomic" },
      surrogatePolicy: baseCfg.surrogatePolicy,
      duplicateKeyPolicy: "last-wins",
      numberMode: "raw-lexeme",
      retainDocumentTree: true,
      allowUtf8Bom: false,
      limits: {
        ...baseCfg.limits,
        maxEmittedBytes: Number.MAX_SAFE_INTEGER,
      },
    });
    parser.push(envelopeBytes);
    const { document } = parser.finish();
    if (document !== null && isPlainJsonObject(document.value)) {
      return document.value;
    }
    return null;
  } catch {
    return null;
  }
}

const FATAL_UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });

function asciiOrUtf8BytesToString(bytes: readonly number[]): string {
  for (let i = 0; i < bytes.length; i += 1) {
    if (bytes[i]! > 0x7f) {
      return FATAL_UTF8_DECODER.decode(Uint8Array.from(bytes));
    }
  }
  return String.fromCharCode(...bytes);
}

function encodeValidScalarStringToUtf8(s: string): Uint8Array {
  const out: number[] = [];
  for (let i = 0; i < s.length; ) {
    const cp = s.codePointAt(i)!;
    encodeCodePointToUtf8(cp, out);
    i += cp > 0xffff ? 2 : 1;
  }
  return Uint8Array.from(out);
}

export class SseJsonPatcher {
  private readonly innerCfg: ParserConfig;
  private readonly mode: SseModeInternal;
  private readonly inner: PartialJsonPatcher;

  private readonly outerTracker = new LineTracker();
  private bomState: BomState = { kind: "at-start" };
  private readonly sseUtf8 = new Utf8Decoder();
  private pendingUtf16High: PendingUtf16High | null = null;
  private sseSawCr = false;
  private lineBuf: number[] = [];
  private sseLineBytes = 0;
  private sseEventBytes = 0;

  private eventHasAnyField = false;
  private eventStartCoords: SourceCoords = initialCoords();
  private outerEventIndex = 0;
  private eventType = "";
  private dataBuf: number[] = [];
  private hasDataLine = false;

  private nextDocIndex = 0;
  private boundDiscriminator: ScalarDiscriminator | null = null;
  private terminal = false;
  private finalizedAtDone: {
    patches: PatchBatch;
    events: StreamEvent[];
    document: VerifiedDocument | null;
  } | null = null;
  private finished = false;
  private fusedError: FusedSseErr | null = null;

  private constructor(config: PartialParserConfig, mode: SseModeInternal) {
    this.innerCfg = resolveParserConfig(config);
    this.mode = mode;
    const initDocIdx = mode.kind === "json-per-event" ? 0 : null;
    this.inner = new PartialJsonPatcher(
      this.innerCfg,
      { kind: "inner_json", outerEventIndex: 0, outerEventOffset: 0 },
      initDocIdx,
    );
  }

  static jsonPerEvent(
    config: PartialParserConfig = {},
    options: { doneSentinel?: string | null; eofPolicy?: SseEofPolicy } = {},
  ): SseJsonPatcher {
    return new SseJsonPatcher(config, {
      kind: "json-per-event",
      doneSentinel: options.doneSentinel ?? null,
      eofPolicy: options.eofPolicy ?? "strict-error",
    });
  }

  static envelopePointer(
    config: PartialParserConfig,
    envConfig: SseEnvelopeConfig,
  ): SseJsonPatcher {
    return new SseJsonPatcher(config, {
      kind: "envelope-pointer",
      envCfg: envConfig,
    });
  }

  reset(): void {
    const initDocIdx = this.mode.kind === "json-per-event" ? 0 : null;
    this.inner.resetForDocIndexInternal(initDocIdx, {
      kind: "inner_json",
      outerEventIndex: 0,
      outerEventOffset: 0,
    });
    this.outerTracker.reset();
    this.bomState = { kind: "at-start" };
    this.sseUtf8.reset();
    this.pendingUtf16High = null;
    this.sseSawCr = false;
    this.lineBuf.length = 0;
    this.sseLineBytes = 0;
    this.sseEventBytes = 0;
    this.eventHasAnyField = false;
    this.eventStartCoords = initialCoords();
    this.outerEventIndex = 0;
    this.eventType = "";
    this.dataBuf.length = 0;
    this.hasDataLine = false;
    this.nextDocIndex = 0;
    this.boundDiscriminator = null;
    this.terminal = false;
    this.finalizedAtDone = null;
    this.finished = false;
    this.fusedError = null;
  }

  snapshotProvisional(): ProvisionalSnapshot | null {
    if (this.fusedError !== null) return null;
    if (this.mode.kind === "json-per-event") return null;
    return this.inner.snapshotProvisional();
  }

  private ensureNotFused(): void {
    if (this.fusedError !== null) {
      throw new ParseError("AlreadyFailed", this.fusedError.layer, this.fusedError.coords);
    }
    if (this.finished) {
      throw new ParseError("AlreadyFailed", OUTER_STREAM_LAYER, this.outerTracker.current());
    }
  }

  private fuseOuterAndThrow(
    code: ErrorCode,
    coords: SourceCoords,
    priorBatches: readonly PatchBatch[],
    priorEvents: StreamEvent[],
  ): never {
    this.fusedError = { code, layer: OUTER_STREAM_LAYER, coords };
    const partialOps: PatchOp[] = [];
    for (let i = 0; i < priorBatches.length; i += 1) {
      partialOps.push(...priorBatches[i]!.ops);
    }
    throw new ParseError(code, OUTER_STREAM_LAYER, coords, {
      partialOps,
      partialEvents: priorEvents,
    });
  }

  private fuseInnerAndThrow(
    innerErr: ParseError,
    priorBatches: readonly PatchBatch[],
    priorEvents: StreamEvent[],
  ): never {
    const coords: SourceCoords = {
      byteOffset: innerErr.byteOffset,
      line: innerErr.line,
      column: innerErr.column,
    };
    this.fusedError = { code: innerErr.code, layer: innerErr.layer, coords };
    const combinedOps: PatchOp[] = [];
    for (let i = 0; i < priorBatches.length; i += 1) {
      combinedOps.push(...priorBatches[i]!.ops);
    }
    combinedOps.push(...innerErr.partialOutput.partialOps);
    const combinedEvents = [...priorEvents, ...innerErr.partialOutput.partialEvents];
    throw new ParseError(innerErr.code, innerErr.layer, coords, {
      partialOps: combinedOps,
      partialEvents: combinedEvents,
    });
  }

  private feedPostBomByte(
    byte: number,
    byteCoords: SourceCoords,
    out: SsePushOutput,
  ): void {
    if (byte === 0x0d) {
      const pending = this.sseUtf8.pendingStartCoords();
      if (pending !== null) {
        this.fuseOuterAndThrow("InvalidUtf8", pending, out.batches, out.events.splice(0));
      }
      this.sseSawCr = true;
      this.completeLine(out);
      return;
    }

    if (byte === 0x0a) {
      if (this.sseSawCr) {
        this.sseSawCr = false;
        return;
      }
      const pending = this.sseUtf8.pendingStartCoords();
      if (pending !== null) {
        this.fuseOuterAndThrow("InvalidUtf8", pending, out.batches, out.events.splice(0));
      }
      this.completeLine(out);
      return;
    }

    this.sseSawCr = false;

    if (this.sseLineBytes + 1 > this.innerCfg.limits.maxSseLineBytes) {
      this.fuseOuterAndThrow(
        "MaxSseLineBytesExceeded",
        byteCoords,
        out.batches,
        out.events.splice(0),
      );
    }

    const isCommentLine =
      this.lineBuf.length === 0 ? byte === 0x3a : this.lineBuf[0] === 0x3a;

    if (!isCommentLine && this.sseEventBytes + 1 > this.innerCfg.limits.maxSseEventBytes) {
      this.fuseOuterAndThrow(
        "MaxSseEventBytesExceeded",
        byteCoords,
        out.batches,
        out.events.splice(0),
      );
    }

    const uStep = this.sseUtf8.pushByte(byte, byteCoords);
    if (uStep.kind === "invalid") {
      this.fuseOuterAndThrow(
        "InvalidUtf8",
        uStep.startCoords,
        out.batches,
        out.events.splice(0),
      );
    }

    if (!isCommentLine) {
      if (!this.eventHasAnyField && this.lineBuf.length === 0) {
        this.eventStartCoords = byteCoords;
      }
      this.sseEventBytes += 1;
    }
    this.sseLineBytes += 1;
    this.lineBuf.push(byte);
  }

  private completeLine(out: SsePushOutput): void {
    this.sseLineBytes = 0;

    if (this.lineBuf.length === 0) {
      this.sseEventBytes = 0;
      const shouldDispatch = this.hasDataLine;
      const evStart = this.eventStartCoords;
      const evIdx = this.outerEventIndex;
      if (shouldDispatch) {
        this.outerEventIndex += 1;
      }
      this.eventHasAnyField = false;
      this.hasDataLine = false;
      const evType = this.eventType;
      this.eventType = "";
      const dataBytes = Uint8Array.from(this.dataBuf);
      this.dataBuf.length = 0;

      if (shouldDispatch) {
        this.dispatchEvent(evType, dataBytes, evStart, evIdx, out);
      }
      return;
    }

    if (this.lineBuf[0] === 0x3a) {
      this.lineBuf.length = 0;
      return;
    }

    this.eventHasAnyField = true;
    const colonIdx = this.lineBuf.indexOf(0x3a);
    let fieldBytes: number[];
    let valBytes: number[];
    if (colonIdx >= 0) {
      fieldBytes = this.lineBuf.slice(0, colonIdx);
      const startVal =
        colonIdx + 1 < this.lineBuf.length && this.lineBuf[colonIdx + 1] === 0x20
          ? colonIdx + 2
          : colonIdx + 1;
      valBytes = this.lineBuf.slice(startVal);
    } else {
      fieldBytes = this.lineBuf.slice();
      valBytes = [];
    }
    this.lineBuf.length = 0;

    const fieldName = asciiOrUtf8BytesToString(fieldBytes);
    if (fieldName === "data") {
      if (this.hasDataLine) {
        this.dataBuf.push(0x0a);
      }
      this.hasDataLine = true;
      for (let i = 0; i < valBytes.length; i += 1) {
        this.dataBuf.push(valBytes[i]!);
      }
    } else if (fieldName === "event") {
      this.eventType = asciiOrUtf8BytesToString(valBytes);
    }
  }

  private dispatchEvent(
    eventType: string,
    data: Uint8Array,
    eventStartCoords: SourceCoords,
    eventIdx: number,
    out: SsePushOutput,
  ): void {
    if (this.terminal) {
      this.fuseOuterAndThrow(
        "TrailingBytes",
        eventStartCoords,
        out.batches,
        out.events.splice(0),
      );
    }

    const isDefaultMsg = eventType.length === 0 || eventType === "message";

    if (this.mode.kind === "json-per-event") {
      if (isDefaultMsg && this.mode.doneSentinel !== null) {
        const dataStr = FATAL_UTF8_DECODER.decode(data);
        if (dataStr === this.mode.doneSentinel) {
          this.terminal = true;
          return;
        }
      }

      const docIdx = this.nextDocIndex;
      this.nextDocIndex += 1;
      const innerLayer: ErrorLayer = {
        kind: "inner_json",
        outerEventIndex: eventIdx,
        outerEventOffset: eventStartCoords.byteOffset,
      };
      const priorEmitted = this.inner.cumulativeEmittedBytes();
      this.inner.resetForDocIndexInternal(docIdx, innerLayer);
      this.inner.setCumulativeEmittedBytesInternal(priorEmitted);

      try {
        const pushRes = this.inner.push(data);
        if (pushRes.patches.ops.length > 0) {
          out.batches.push(pushRes.patches);
        }
        out.events.push(...pushRes.events);

        const finRes = this.inner.finishWithEvents();
        out.batches.push(finRes.patches);
        out.events.push(...finRes.events);
        out.completedDocuments.push({
          docIndex: docIdx,
          document: finRes.document,
        });
      } catch (err) {
        if (err instanceof ParseError) {
          this.fuseInnerAndThrow(err, out.batches, out.events.splice(0));
        }
        throw err;
      }
      return;
    }

    // Mode B: EnvelopePointer
    const envCfg = this.mode.envCfg;
    if (isDefaultMsg && envCfg.doneSentinel !== null) {
      const dataStr = FATAL_UTF8_DECODER.decode(data);
      if (dataStr === envCfg.doneSentinel) {
        this.terminal = true;
        this.inner.setLayerInternal({
          kind: "inner_json",
          outerEventIndex: eventIdx,
          outerEventOffset: eventStartCoords.byteOffset,
        });
        try {
          const finRes = this.inner.finishWithEvents();
          this.finalizedAtDone = finRes;
        } catch (err) {
          if (err instanceof ParseError) {
            this.fuseInnerAndThrow(err, out.batches, out.events.splice(0));
          }
          throw err;
        }
        return;
      }
    }

    const envDoc = parseStrictEnvelopeObject(data, this.innerCfg);
    if (envDoc === null) {
      this.fuseOuterAndThrow(
        "InvalidSseEnvelope",
        eventStartCoords,
        out.batches,
        out.events.splice(0),
      );
    }

    const extracted = extractEnvelopeStringFragment(
      envDoc,
      envCfg.valueSegments,
      envCfg.enforceSingletonArraySteps,
    );
    if (!extracted.ok) {
      this.fuseOuterAndThrow(
        extracted.code,
        eventStartCoords,
        out.batches,
        out.events.splice(0),
      );
    }
    if (extracted.fragment === null) {
      return;
    }

    if (envCfg.discriminatorSegments !== null) {
      const discVal = resolveOwnPointerValue(envDoc, envCfg.discriminatorSegments);
      if (discVal === undefined) {
        this.fuseOuterAndThrow(
          "SseEnvelopeIdentityError",
          eventStartCoords,
          out.batches,
          out.events.splice(0),
        );
      }
      const scalarDisc = scalarDiscriminatorFromJson(discVal);
      if (scalarDisc === null) {
        this.fuseOuterAndThrow(
          "SseEnvelopeIdentityError",
          eventStartCoords,
          out.batches,
          out.events.splice(0),
        );
      }
      if (envCfg.discriminatorRule.kind === "bind-first-scalar") {
        if (this.boundDiscriminator === null) {
          this.boundDiscriminator = scalarDisc;
        } else if (!scalarDiscriminatorsEqual(this.boundDiscriminator, scalarDisc)) {
          this.fuseOuterAndThrow(
            "SseEnvelopeIdentityError",
            eventStartCoords,
            out.batches,
            out.events.splice(0),
          );
        }
      } else if (!scalarDiscriminatorsEqual(scalarDisc, envCfg.discriminatorRule.expected)) {
        this.fuseOuterAndThrow(
          "SseEnvelopeIdentityError",
          eventStartCoords,
          out.batches,
          out.events.splice(0),
        );
      }
    }

    this.inner.setLayerInternal({
      kind: "inner_json",
      outerEventIndex: eventIdx,
      outerEventOffset: eventStartCoords.byteOffset,
    });

    if (extracted.fragment.length === 0) {
      return;
    }

    try {
      const fragBytes = encodeValidScalarStringToUtf8(extracted.fragment);
      const pushRes = this.inner.push(fragBytes);
      if (pushRes.patches.ops.length > 0) {
        out.batches.push(pushRes.patches);
      }
      out.events.push(...pushRes.events);
    } catch (err) {
      if (err instanceof ParseError) {
        this.fuseInnerAndThrow(err, out.batches, out.events.splice(0));
      }
      throw err;
    }
  }

  private feedOuterByte(byte: number, out: SsePushOutput): void {
    if (this.outerTracker.bytesConsumed() + 1 > this.innerCfg.limits.maxTotalInputBytes) {
      this.fuseOuterAndThrow(
        "MaxInputBytesExceeded",
        this.outerTracker.current(),
        out.batches,
        out.events.splice(0),
      );
    }

    const byteCoords = this.outerTracker.advance(byte);

    if (this.bomState.kind === "at-start") {
      if (byte === 0xef) {
        this.bomState = { kind: "saw-ef", startCoords: byteCoords };
        return;
      }
      this.bomState = { kind: "done" };
      this.feedPostBomByte(byte, byteCoords, out);
      return;
    }

    if (this.bomState.kind === "saw-ef") {
      const sc = this.bomState.startCoords;
      if (byte === 0xbb) {
        this.bomState = { kind: "saw-ef-bb", startCoords: sc };
        return;
      }
      this.bomState = { kind: "done" };
      this.feedPostBomByte(0xef, sc, out);
      this.feedPostBomByte(byte, byteCoords, out);
      return;
    }

    if (this.bomState.kind === "saw-ef-bb") {
      const sc = this.bomState.startCoords;
      this.bomState = { kind: "done" };
      if (byte === 0xbf) {
        return;
      }
      const secondCoords: SourceCoords = {
        byteOffset: sc.byteOffset + 1,
        line: sc.line,
        column: sc.column + 1,
      };
      this.feedPostBomByte(0xef, sc, out);
      this.feedPostBomByte(0xbb, secondCoords, out);
      this.feedPostBomByte(byte, byteCoords, out);
      return;
    }

    this.feedPostBomByte(byte, byteCoords, out);
  }

  push(chunk: Uint8Array): SsePushOutput {
    this.ensureNotFused();
    const out: SsePushOutput = { batches: [], events: [], completedDocuments: [] };
    if (chunk.length === 0) return out;

    if (this.pendingUtf16High !== null) {
      const coords = this.pendingUtf16High.coords;
      this.pendingUtf16High = null;
      this.fuseOuterAndThrow("InvalidUtf8", coords, [], []);
    }

    for (let i = 0; i < chunk.length; i += 1) {
      this.feedOuterByte(chunk[i]! & 0xff, out);
    }
    return out;
  }

  pushText(chunk: string): SsePushOutput {
    this.ensureNotFused();
    const out: SsePushOutput = { batches: [], events: [], completedDocuments: [] };
    if (chunk.length === 0) return out;

    if (this.bomState.kind === "saw-ef" || this.bomState.kind === "saw-ef-bb") {
      this.fuseOuterAndThrow("InvalidUtf8", this.bomState.startCoords, [], []);
    }
    const pendingByte = this.sseUtf8.pendingStartCoords();
    if (pendingByte !== null) {
      this.fuseOuterAndThrow("InvalidUtf8", pendingByte, [], []);
    }

    const scratch: number[] = [];
    for (let i = 0; i < chunk.length; i += 1) {
      const unit = chunk.charCodeAt(i);
      if (this.pendingUtf16High !== null) {
        const high = this.pendingUtf16High;
        this.pendingUtf16High = null;
        if (unit >= 0xdc00 && unit <= 0xdfff) {
          const cp = 0x10000 + ((high.unit - 0xd800) << 10) + (unit - 0xdc00);
          scratch.length = 0;
          encodeCodePointToUtf8(cp, scratch);
          for (let j = 0; j < scratch.length; j += 1) {
            this.feedOuterByte(scratch[j]!, out);
          }
          continue;
        }
        this.fuseOuterAndThrow("InvalidUtf8", high.coords, out.batches, out.events.splice(0));
      }

      if (unit >= 0xd800 && unit <= 0xdbff) {
        if (this.outerTracker.bytesConsumed() + 1 > this.innerCfg.limits.maxTotalInputBytes) {
          this.fuseOuterAndThrow(
            "MaxInputBytesExceeded",
            this.outerTracker.current(),
            out.batches,
            out.events.splice(0),
          );
        }
        this.pendingUtf16High = { unit, coords: this.outerTracker.current() };
        continue;
      }
      if (unit >= 0xdc00 && unit <= 0xdfff) {
        if (this.outerTracker.bytesConsumed() + 1 > this.innerCfg.limits.maxTotalInputBytes) {
          this.fuseOuterAndThrow(
            "MaxInputBytesExceeded",
            this.outerTracker.current(),
            out.batches,
            out.events.splice(0),
          );
        }
        this.fuseOuterAndThrow(
          "InvalidUtf8",
          this.outerTracker.current(),
          out.batches,
          out.events.splice(0),
        );
      }

      scratch.length = 0;
      encodeCodePointToUtf8(unit, scratch);
      for (let j = 0; j < scratch.length; j += 1) {
        this.feedOuterByte(scratch[j]!, out);
      }
    }
    return out;
  }

  finish(): {
    readonly patches: PatchBatch;
    readonly document: VerifiedDocument | null;
  } {
    const res = this.finishWithEvents();
    return { patches: res.patches, document: res.document };
  }

  finishWithEvents(): {
    readonly patches: PatchBatch;
    readonly events: StreamEvent[];
    readonly document: VerifiedDocument | null;
  } {
    this.ensureNotFused();

    if (this.pendingUtf16High !== null) {
      const coords = this.pendingUtf16High.coords;
      this.pendingUtf16High = null;
      this.fuseOuterAndThrow("InvalidUtf8", coords, [], []);
    }
    if (this.bomState.kind === "saw-ef" || this.bomState.kind === "saw-ef-bb") {
      this.fuseOuterAndThrow("InvalidUtf8", this.bomState.startCoords, [], []);
    }
    const pendingUtf8 = this.sseUtf8.pendingStartCoords();
    if (pendingUtf8 !== null) {
      this.fuseOuterAndThrow("InvalidUtf8", pendingUtf8, [], []);
    }

    const hasUnfinishedSse = this.lineBuf.length > 0 || this.eventHasAnyField;
    const eofPolicy =
      this.mode.kind === "json-per-event" ? this.mode.eofPolicy : this.mode.envCfg.eofPolicy;

    if (hasUnfinishedSse) {
      if (eofPolicy === "strict-error") {
        this.fuseOuterAndThrow("UnexpectedEof", this.outerTracker.current(), [], []);
      }
      this.lineBuf.length = 0;
      this.sseLineBytes = 0;
      this.sseEventBytes = 0;
      this.eventHasAnyField = false;
      this.hasDataLine = false;
      this.eventType = "";
      this.dataBuf.length = 0;
    }

    if (this.mode.kind === "json-per-event") {
      this.finished = true;
      if (this.nextDocIndex === 0 && !this.terminal) {
        this.fuseOuterAndThrow("UnexpectedEof", this.outerTracker.current(), [], []);
      }
      return {
        patches: { docIndex: null, seq: null, phase: "complete", ops: [] },
        events: [],
        document: null,
      };
    }

    if (this.finalizedAtDone !== null) {
      const saved = this.finalizedAtDone;
      this.finalizedAtDone = null;
      this.finished = true;
      return saved;
    }

    try {
      const res = this.inner.finishWithEvents();
      this.finished = true;
      return res;
    } catch (err) {
      if (err instanceof ParseError) {
        this.fuseInnerAndThrow(err, [], []);
      }
      throw err;
    }
  }
}
