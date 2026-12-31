/**
 * Zero-dependency streaming partial-JSON parser (`PartialJsonPatcher`),
 * configurable output channels, syntactic prefix closure, and public exports.
 */

import {
  buildProvisionalRootWithKeys,
  isPendingSnapshot,
  type DomContainer,
  type ProvisionalRoot,
  type ProvisionalSnapshot,
} from "./closure.js";
import {
  initialCoords,
  isLimitErrorCode,
  LineTracker,
  OUTER_STREAM_LAYER,
  ParseError,
  RAW_JSON_LAYER,
  type ErrorCode,
  type ErrorLayer,
  type PartialOutput,
  type SourceCoords,
} from "./error.js";
import {
  isJsonWhitespaceByte,
  keywordTargetAscii,
  NumberLexer,
  StringLexer,
  type KeywordKind,
  type NumberMode,
  type SurrogatePolicy,
} from "./lexer.js";
import {
  ADD_WIRE_OVERHEAD_BYTES,
  applyPatchBatch,
  BatchLogReplayer,
  batchEnvelopeOverheadBytes,
   decodeRfc6901Pointer,
  DEFAULT_REPLAY_LIMITS,
  emptyProvisionalBatch,
  parentIdWireLen,
  parentSlotWireLen,
  PatchReplayError,
  patchOpWireLen,
  patchOpWireLenParts,
  REPLACE_WIRE_OVERHEAD_BYTES,
  ReplayConfigError,
  ReplayEngine,
  scalarCompleteWireLen,
  serializeParentSlot,
  serializePatchBatchNdjson,
  serializePatchOp,
  serializeStreamEvent,
  SplitBatchError,
  streamEventWireLen,
  stringAppendWireLen,
  valueEndWireLen,
  valueStartWireLen,
  writeBoundedNdjsonLines,
  type AddPatchOp,
  type BatchPhase,
  type ParentSlot,
  type PatchBatch,
  type PatchOp,
  type ReplacePatchOp,
  type ReplayConfigErrorCode,
  type ReplayErrorCode,
  type ReplayLimits,
  type ReplayOptions,
  type StreamEvent,
  type ValueKind,
} from "./patch.js";
import {
  FastStringSet,
  PointerTracker,
  createRandomHashKey4,
  type ContainerFrame,
  type HashKey4,
} from "./stack.js";
import { encodeCodePointToUtf8, Utf8Decoder, type PendingUtf16High } from "./utf8.js";
import {
  canonicalUtf8ByteLength,
  cloneJsonValue,
  compareUnicodeCodePoints,
  constructVerifiedDocument,
  containerDepth,
  createDetachedEmptyArray,
  createDetachedEmptyObject,
  defineOwnDataProperty,
  escapeJsonString,
  formatCanonicalNumber,
  getOwnDataProperty,
  hasOwnDataProperty,
  isPlainJsonObject,
  isRawNumber,
  isVerifiedDocument,
  jsonValueEquals,
  RawNumber,
  serializeCanonicalJson,
  utf8ByteLength,
  VerifiedDocument,
  type JsonArray,
  type JsonObject,
  type JsonPrimitive,
  type JsonValue,
} from "./value.js";

export type OutputMode = "patches-only" | "events-only" | "patches-and-events";

export type StringEmitMode =
  | { readonly kind: "geometric-coalesced"; readonly minDeltaBytes: number }
  | { readonly kind: "every-chunk" }
  | { readonly kind: "atomic" };

export type DuplicateKeyPolicy = "last-wins" | "reject-duplicate";

export interface ParserLimits {
  maxDepth: number;
  maxStringBytes: number;
  maxNumberBytes: number;
  maxObjectKeys: number;
  maxPointerBytes: number;
  maxTotalInputBytes: number;
  maxSseLineBytes: number;
  maxSseEventBytes: number;
  maxEmittedBytes: number;
}

export const DEFAULT_PARSER_LIMITS: Readonly<ParserLimits> = Object.freeze({
  maxDepth: 256,
  maxStringBytes: 4_194_304,
  maxNumberBytes: 4_096,
  maxObjectKeys: 65_536,
  maxPointerBytes: 65_536,
  maxTotalInputBytes: 67_108_864,
  maxSseLineBytes: 262_144,
  maxSseEventBytes: 16_777_216,
  maxEmittedBytes: 268_435_456,
});

export interface ParserConfig {
  outputMode: OutputMode;
  stringEmitMode: StringEmitMode;
  surrogatePolicy: SurrogatePolicy;
  duplicateKeyPolicy: DuplicateKeyPolicy;
  numberMode: NumberMode;
  retainDocumentTree: boolean;
  allowUtf8Bom: boolean;
  limits: ParserLimits;
}

export interface PartialParserConfig {
  outputMode?: OutputMode;
  stringEmitMode?: StringEmitMode;
  surrogatePolicy?: SurrogatePolicy;
  duplicateKeyPolicy?: DuplicateKeyPolicy;
  numberMode?: NumberMode;
  retainDocumentTree?: boolean;
  allowUtf8Bom?: boolean;
  limits?: Partial<ParserLimits>;
}

export function resolveParserConfig(partial: PartialParserConfig = {}): ParserConfig {
  return {
    outputMode: partial.outputMode ?? "patches-only",
    stringEmitMode: partial.stringEmitMode ?? {
      kind: "geometric-coalesced",
      minDeltaBytes: 64,
    },
    surrogatePolicy: partial.surrogatePolicy ?? "reject-lone-surrogates",
    duplicateKeyPolicy: partial.duplicateKeyPolicy ?? "last-wins",
    numberMode: partial.numberMode ?? "ieee754",
    retainDocumentTree: partial.retainDocumentTree ?? true,
    allowUtf8Bom: partial.allowUtf8Bom ?? false,
    limits: { ...DEFAULT_PARSER_LIMITS, ...partial.limits },
  };
}

function emitsPatches(mode: OutputMode): boolean {
  return mode === "patches-only" || mode === "patches-and-events";
}

function emitsEvents(mode: OutputMode): boolean {
  return mode === "events-only" || mode === "patches-and-events";
}

export interface PushOutput {
  readonly patches: PatchBatch;
  readonly events: StreamEvent[];
}

export interface FinishOutput {
  readonly patches: PatchBatch & { readonly seq: number; readonly phase: "complete" };
  readonly events: StreamEvent[];
  readonly document: VerifiedDocument | null;
}

type CursorState =
  | { kind: "expect-root" }
  | { kind: "container-step" }
  | { kind: "in-object-key" }
  | {
      kind: "in-value-string";
      id: number;
      isReplaceInitial: boolean;
      lEmit: number | null;
      prevEventLen: number;
      prevEventEscapedLen: number;
    }
  | {
      kind: "in-number";
      parentId: number | null;
      slot: ParentSlot;
      isReplaceInitial: boolean;
    }
  | {
      kind: "in-keyword";
      kw: KeywordKind;
      pos: number;
      parentId: number | null;
      slot: ParentSlot;
      isReplaceInitial: boolean;
    }
  | { kind: "after-root" }
  | { kind: "finished" };

interface FusedErr {
  readonly code: ErrorCode;
  readonly layer: ErrorLayer;
  readonly coords: SourceCoords;
}

export class PartialJsonPatcher {
  private readonly cfg: ParserConfig;
  private layer: ErrorLayer;
  private docIndex: number | null;

  private readonly lineTracker = new LineTracker();
  private readonly structuralUtf8 = new Utf8Decoder();
  private pendingUtf16High: PendingUtf16High | null = null;
  private cursor: CursorState = { kind: "expect-root" };
  private readonly stack: ContainerFrame[] = [];
  private readonly pointer: PointerTracker;
  private readonly keyLexer = new StringLexer();
  private readonly valStrLexer = new StringLexer();
  private readonly numLexer = new NumberLexer();
  private readonly domStack: DomContainer[] = [];
  private completedRoot: JsonValue | undefined = undefined;
  private fusedError: FusedErr | null = null;

  private nextBatchSeq = 0;
  private nextOccurrenceId = 0;
  private cumulativeEmitted = 0;

  private readonly hashKey: HashKey4 = createRandomHashKey4();

  constructor(config: PartialParserConfig = {}, layer: ErrorLayer = RAW_JSON_LAYER, docIndex: number | null = null) {
    this.cfg = resolveParserConfig(config);
    this.layer = layer;
    this.docIndex = docIndex;
    this.pointer = new PointerTracker(emitsPatches(this.cfg.outputMode));
  }

  get config(): Readonly<ParserConfig> {
    return this.cfg;
  }

  bytesConsumed(): number {
    return this.lineTracker.bytesConsumed();
  }

  cumulativeEmittedBytes(): number {
    return this.cumulativeEmitted;
  }

  /** Internal helper used by Mode A / Mode B SSE wrapper. */
  setCumulativeEmittedBytesInternal(v: number): void {
    this.cumulativeEmitted = v;
  }

  setLayerInternal(layer: ErrorLayer): void {
    this.layer = layer;
  }

  resetForDocIndexInternal(docIndex: number | null, layer: ErrorLayer): void {
    this.reset();
    this.docIndex = docIndex;
    this.layer = layer;
  }

  reset(): void {
    this.lineTracker.reset();
    this.structuralUtf8.reset();
    this.pendingUtf16High = null;
    this.cursor = { kind: "expect-root" };
    this.stack.length = 0;
    this.pointer.reset(emitsPatches(this.cfg.outputMode));
    this.domStack.length = 0;
    this.completedRoot = undefined;
    this.fusedError = null;
    this.nextBatchSeq = 0;
    this.nextOccurrenceId = 0;
    this.cumulativeEmitted = 0;
  }

  private ensureNotFused(): void {
    if (this.fusedError !== null) {
      throw new ParseError(
        "AlreadyFailed",
        this.fusedError.layer,
        this.fusedError.coords,
      );
    }
    if (this.cursor.kind === "finished") {
      throw new ParseError("AlreadyFailed", this.layer, this.lineTracker.current());
    }
  }

  private fuseAndThrow(
    code: ErrorCode,
    coords: SourceCoords,
    partialOps: PatchOp[],
    partialEvents: StreamEvent[],
  ): never {
    this.fusedError = { code, layer: this.layer, coords };
    throw new ParseError(code, this.layer, coords, { partialOps, partialEvents });
  }

  private reserveEmittedBytes(
    additional: number,
    coords: SourceCoords,
  ): { code: ErrorCode; coords: SourceCoords } | null {
    const next = this.cumulativeEmitted + additional;
    if (next > this.cfg.limits.maxEmittedBytes) {
      return { code: "MaxEmittedBytesExceeded", coords };
    }
    this.cumulativeEmitted = next;
    return null;
  }

  private markParentKeySeenIfNeeded(): void {
    if (!emitsPatches(this.cfg.outputMode)) return;
    const top = this.stack[this.stack.length - 1];
    if (top !== undefined && top.frame.kind === "object" && top.frame.activeKey !== null) {
      top.frame.seenKeys.add(top.frame.activeKey);
    }
  }

  private attachDomValue(val: JsonValue): void {
    if (!this.cfg.retainDocumentTree) return;
    const topDom = this.domStack[this.domStack.length - 1];
    if (topDom !== undefined) {
      if (topDom.kind === "object") {
        const topFrame = this.stack[this.stack.length - 1]!;
        if (topFrame.frame.kind === "object" && topFrame.frame.activeKey !== null) {
          topDom.map.set(topFrame.frame.activeKey, val);
        }
      } else {
        topDom.items.push(val);
      }
    } else {
      this.completedRoot = val;
    }
  }

  private advanceAfterCompletedValue(): void {
    const top = this.stack[this.stack.length - 1];
    if (top !== undefined) {
      if (top.frame.kind === "object") {
        top.frame.state = "after-value";
        top.frame.activeKey = null;
      } else {
        top.frame.state = "after-value";
        top.frame.nextIndex += 1;
      }
      this.cursor = { kind: "container-step" };
    } else {
      this.cursor = { kind: "after-root" };
    }
  }

  private emitAtomicScalar(
    parentId: number | null,
    slot: ParentSlot,
    isReplaceInitial: boolean,
    val: JsonValue,
    coords: SourceCoords,
    opsOut: PatchOp[],
    eventsOut: StreamEvent[],
  ): { code: ErrorCode; coords: SourceCoords } | null {
    const id = this.nextOccurrenceId;
    const wantEvents = emitsEvents(this.cfg.outputMode);
    const wantPatches = emitsPatches(this.cfg.outputMode);
    const valWireLen = wantEvents || wantPatches ? canonicalUtf8ByteLength(val) : 0;

    const evWire = wantEvents
      ? scalarCompleteWireLen(id, parentId, parentSlotWireLen(slot), valWireLen)
      : 0;
    const opWire = wantPatches
      ? patchOpWireLenParts(isReplaceInitial, this.pointer.jsonEscapedLen(), valWireLen)
      : 0;

    const capErr = this.reserveEmittedBytes(evWire + opWire, coords);
    if (capErr !== null) return capErr;
    this.nextOccurrenceId += 1;

    if (wantEvents) {
      eventsOut.push({
        kind: "scalar",
        id,
        parentId,
        slot,
        value: cloneJsonValue(val),
      });
    }

    if (wantPatches) {
      const path = this.pointer.currentPath();
      const opVal = cloneJsonValue(val);
      if (isReplaceInitial) {
        opsOut.push({ op: "replace", path, value: opVal });
      } else {
        this.markParentKeySeenIfNeeded();
        opsOut.push({ op: "add", path, value: opVal });
      }
    }

    if (this.cfg.retainDocumentTree) {
      this.attachDomValue(cloneJsonValue(val));
    }

    this.advanceAfterCompletedValue();
    return null;
  }

  private startValue(
    cp: number,
    coords: SourceCoords,
    opsOut: PatchOp[],
    eventsOut: StreamEvent[],
  ): { code: ErrorCode; coords: SourceCoords } | null {
    const isStarter =
      cp === 0x7b ||
      cp === 0x5b ||
      cp === 0x22 ||
      cp === 0x2d ||
      (cp >= 0x30 && cp <= 0x39) ||
      cp === 0x74 ||
      cp === 0x66 ||
      cp === 0x6e;
    if (!isStarter) {
      return { code: "UnexpectedByte", coords };
    }

    if ((cp === 0x7b || cp === 0x5b) && this.stack.length + 1 > this.cfg.limits.maxDepth) {
      return { code: "MaxDepthExceeded", coords };
    }

    let parentId: number | null = null;
    let slot: ParentSlot = { kind: "root" };
    let isReplaceInitial = false;

    const top = this.stack[this.stack.length - 1];
    if (top !== undefined) {
      parentId = top.id;
      if (top.frame.kind === "object") {
        const key = top.frame.activeKey!;
        isReplaceInitial = top.frame.seenKeys.has(key);
        slot = { kind: "key", key };
      } else {
        const idx = top.frame.nextIndex;
        const candLen = this.pointer.candidateIndexLen(top.baseRfc6901Len, idx);
        if (candLen > this.cfg.limits.maxPointerBytes) {
          return { code: "MaxPointerBytesExceeded", coords };
        }
        this.pointer.setIndexSegment(
          top.baseRfc6901Len,
          top.baseJsonEscapedLen,
          top.baseBufCharLen,
          idx,
        );
        slot = { kind: "index", index: idx };
      }
    }

    if (cp === 0x7b || cp === 0x5b) {
      const isObj = cp === 0x7b;
      const id = this.nextOccurrenceId;
      const vkind: ValueKind = isObj ? "object" : "array";
      const wantEvents = emitsEvents(this.cfg.outputMode);
      const wantPatches = emitsPatches(this.cfg.outputMode);

      const evWire = wantEvents
        ? valueStartWireLen(id, parentId, parentSlotWireLen(slot), vkind)
        : 0;
      const opWire = wantPatches
        ? patchOpWireLenParts(isReplaceInitial, this.pointer.jsonEscapedLen(), 2)
        : 0;

      const capErr = this.reserveEmittedBytes(evWire + opWire, coords);
      if (capErr !== null) return capErr;
      this.nextOccurrenceId += 1;

      if (wantEvents) {
        eventsOut.push({ kind: "start", id, parentId, slot, valueKind: vkind });
      }
      if (wantPatches) {
        const path = this.pointer.currentPath();
        const emptyVal: JsonValue = isObj ? createDetachedEmptyObject() : createDetachedEmptyArray();
        if (isReplaceInitial) {
          opsOut.push({ op: "replace", path, value: emptyVal });
        } else {
          this.markParentKeySeenIfNeeded();
          opsOut.push({ op: "add", path, value: emptyVal });
        }
      }

      this.stack.push({
        id,
        baseRfc6901Len: this.pointer.rfc6901Len(),
        baseJsonEscapedLen: this.pointer.jsonEscapedLen(),
        baseBufCharLen: this.pointer.bufCharLen(),
        frame: isObj
          ? {
              kind: "object",
              state: "expect-key-or-end",
              memberCount: 0,
              parsedKeys: new FastStringSet(this.hashKey),
              seenKeys: new FastStringSet(this.hashKey),
              activeKey: null,
              activeKeyOpenCoords: initialCoords(),
            }
          : {
              kind: "array",
              state: "expect-value-or-end",
              nextIndex: 0,
            },
      });

      if (this.cfg.retainDocumentTree) {
        this.domStack.push(
          isObj ? { kind: "object", map: new Map() } : { kind: "array", items: [] },
        );
      }

      this.cursor = { kind: "container-step" };
      return null;
    }

    if (cp === 0x22) {
      const id = this.nextOccurrenceId;
      const evWire = emitsEvents(this.cfg.outputMode)
        ? valueStartWireLen(id, parentId, parentSlotWireLen(slot), "string")
        : 0;
      const capErr = this.reserveEmittedBytes(evWire, coords);
      if (capErr !== null) return capErr;
      this.nextOccurrenceId += 1;

      if (emitsEvents(this.cfg.outputMode)) {
        eventsOut.push({ kind: "start", id, parentId, slot, valueKind: "string" });
      }
      this.valStrLexer.begin(
        coords,
        emitsPatches(this.cfg.outputMode) || this.cfg.retainDocumentTree,
        emitsEvents(this.cfg.outputMode),
      );
      this.cursor = {
        kind: "in-value-string",
        id,
        isReplaceInitial,
        lEmit: null,
        prevEventLen: 0,
        prevEventEscapedLen: 0,
      };
      return null;
    }

    if (cp === 0x2d || (cp >= 0x30 && cp <= 0x39)) {
      const numErr = this.numLexer.begin(cp, coords, this.cfg.limits.maxNumberBytes);
      if (numErr !== null) return numErr;
      this.cursor = { kind: "in-number", parentId, slot, isReplaceInitial };
      return null;
    }

    const kw: KeywordKind = cp === 0x74 ? "true" : cp === 0x66 ? "false" : "null";
    this.cursor = { kind: "in-keyword", kw, pos: 1, parentId, slot, isReplaceInitial };
    return null;
  }

  private closeTopContainer(
    coords: SourceCoords,
    eventsOut: StreamEvent[],
  ): { code: ErrorCode; coords: SourceCoords } | null {
    const top = this.stack[this.stack.length - 1]!;
    const evWire = emitsEvents(this.cfg.outputMode) ? valueEndWireLen(top.id) : 0;
    const capErr = this.reserveEmittedBytes(evWire, coords);
    if (capErr !== null) return capErr;

    if (emitsEvents(this.cfg.outputMode)) {
      eventsOut.push({ kind: "end", id: top.id });
    }

    const popped = this.stack.pop()!;
    this.pointer.truncateTo(
      popped.baseRfc6901Len,
      popped.baseJsonEscapedLen,
      popped.baseBufCharLen,
    );

    if (this.cfg.retainDocumentTree) {
      const dom = this.domStack.pop()!;
      if (dom.kind === "object") {
        const obj: JsonObject = {};
        for (const [k, v] of dom.map.entries()) {
          defineOwnDataProperty(obj, k, v);
        }
        this.attachDomValue(obj);
      } else {
        this.attachDomValue(dom.items);
      }
    }

    const parent = this.stack[this.stack.length - 1];
    if (parent !== undefined) {
      this.pointer.truncateTo(
        parent.baseRfc6901Len,
        parent.baseJsonEscapedLen,
        parent.baseBufCharLen,
      );
    } else {
      this.pointer.truncateTo(0, 0, 0);
    }
    this.advanceAfterCompletedValue();
    return null;
  }

  private processStructuralByte(
    byte: number,
    byteCoords: SourceCoords,
    opsOut: PatchOp[],
    eventsOut: StreamEvent[],
  ): { code: ErrorCode; coords: SourceCoords } | null {
    const step = this.structuralUtf8.pushByte(byte, byteCoords);
    if (step.kind === "incomplete") return null;
    if (step.kind === "invalid") {
      return { code: "InvalidUtf8", coords: step.startCoords };
    }
    const { codePoint: cp, startCoords } = step;

    if (
      cp === 0xfeff &&
      startCoords.byteOffset === 0 &&
      this.cfg.allowUtf8Bom &&
      this.cursor.kind === "expect-root"
    ) {
      return null;
    }

    if (cp <= 0x7f && isJsonWhitespaceByte(cp)) {
      return null;
    }

    if (this.cursor.kind === "expect-root") {
      return this.startValue(cp, startCoords, opsOut, eventsOut);
    }
    if (this.cursor.kind === "after-root") {
      return { code: "TrailingBytes", coords: startCoords };
    }

    const top = this.stack[this.stack.length - 1]!;
    if (top.frame.kind === "object") {
      const st = top.frame.state;
      if (st === "expect-key-or-end") {
        if (cp === 0x7d) return this.closeTopContainer(startCoords, eventsOut);
        if (cp === 0x22) {
          if (top.frame.memberCount + 1 > this.cfg.limits.maxObjectKeys) {
            return { code: "MaxObjectKeysExceeded", coords: startCoords };
          }
          top.frame.memberCount += 1;
          top.frame.activeKeyOpenCoords = startCoords;
          this.keyLexer.begin(startCoords);
          this.cursor = { kind: "in-object-key" };
          return null;
        }
        return { code: "UnexpectedByte", coords: startCoords };
      }
      if (st === "expect-key-after-comma") {
        if (cp === 0x7d) return { code: "TrailingComma", coords: startCoords };
        if (cp === 0x22) {
          if (top.frame.memberCount + 1 > this.cfg.limits.maxObjectKeys) {
            return { code: "MaxObjectKeysExceeded", coords: startCoords };
          }
          top.frame.memberCount += 1;
          top.frame.activeKeyOpenCoords = startCoords;
          this.keyLexer.begin(startCoords);
          this.cursor = { kind: "in-object-key" };
          return null;
        }
        return { code: "UnexpectedByte", coords: startCoords };
      }
      if (st === "expect-colon") {
        if (cp === 0x3a) {
          top.frame.state = "expect-value";
          return null;
        }
        return { code: "UnexpectedByte", coords: startCoords };
      }
      if (st === "expect-value") {
        return this.startValue(cp, startCoords, opsOut, eventsOut);
      }
      // after-value
      if (cp === 0x2c) {
        top.frame.state = "expect-key-after-comma";
        this.pointer.truncateTo(
          top.baseRfc6901Len,
          top.baseJsonEscapedLen,
          top.baseBufCharLen,
        );
        return null;
      }
      if (cp === 0x7d) {
        return this.closeTopContainer(startCoords, eventsOut);
      }
      return { code: "UnexpectedByte", coords: startCoords };
    }

    // Array frame
    const ast = top.frame.state;
    if (ast === "expect-value-or-end") {
      if (cp === 0x5d) return this.closeTopContainer(startCoords, eventsOut);
      return this.startValue(cp, startCoords, opsOut, eventsOut);
    }
    if (ast === "expect-value-after-comma") {
      if (cp === 0x5d) return { code: "TrailingComma", coords: startCoords };
      return this.startValue(cp, startCoords, opsOut, eventsOut);
    }
    if (cp === 0x2c) {
      top.frame.state = "expect-value-after-comma";
      this.pointer.truncateTo(
        top.baseRfc6901Len,
        top.baseJsonEscapedLen,
        top.baseBufCharLen,
      );
      return null;
    }
    if (cp === 0x5d) {
      return this.closeTopContainer(startCoords, eventsOut);
    }
    return { code: "UnexpectedByte", coords: startCoords };
  }

  private processByte(
    byte: number,
    byteCoords: SourceCoords,
    opsOut: PatchOp[],
    eventsOut: StreamEvent[],
  ): { code: ErrorCode; coords: SourceCoords } | null {
    const cur = this.cursor;
    if (
      cur.kind === "expect-root" ||
      cur.kind === "container-step" ||
      cur.kind === "after-root"
    ) {
      return this.processStructuralByte(byte, byteCoords, opsOut, eventsOut);
    }

    if (cur.kind === "in-object-key") {
      const step = this.keyLexer.pushByte(
        byte,
        byteCoords,
        this.cfg.surrogatePolicy,
        this.cfg.limits.maxStringBytes,
      );
      if (step.kind === "incomplete") return null;
      if (step.kind === "error") return { code: step.code, coords: step.coords };

      const keyStr = this.keyLexer.decodedStr();
      const top = this.stack[this.stack.length - 1]!;
      if (top.frame.kind !== "object") {
        throw new Error("unreachable");
      }
      const alreadyParsed = top.frame.parsedKeys.has(keyStr);
      top.frame.parsedKeys.add(keyStr);
      if (alreadyParsed && this.cfg.duplicateKeyPolicy === "reject-duplicate") {
        return { code: "DuplicateObjectKey", coords: top.frame.activeKeyOpenCoords };
      }

      const candLen = this.pointer.candidateKeyLen(top.baseRfc6901Len, keyStr);
      if (candLen > this.cfg.limits.maxPointerBytes) {
        return { code: "MaxPointerBytesExceeded", coords: byteCoords };
      }

      top.frame.activeKey = keyStr;
      top.frame.state = "expect-colon";
      this.pointer.setKeySegment(
        top.baseRfc6901Len,
        top.baseJsonEscapedLen,
        top.baseBufCharLen,
        keyStr,
      );
      this.cursor = { kind: "container-step" };
      return null;
    }

    if (cur.kind === "in-value-string") {
      const step = this.valStrLexer.pushByte(
        byte,
        byteCoords,
        this.cfg.surrogatePolicy,
        this.cfg.limits.maxStringBytes,
      );
      if (step.kind === "incomplete") return null;
      if (step.kind === "error") return { code: step.code, coords: step.coords };

      const lDec = this.valStrLexer.decodedByteLen();
      const totalEscLen = this.valStrLexer.decodedEscapedByteLen();
      const wantEvents = emitsEvents(this.cfg.outputMode);
      const wantPatches = emitsPatches(this.cfg.outputMode);

      const needAppend = wantEvents && lDec > cur.prevEventLen;
      const appendWire = needAppend
        ? stringAppendWireLen(cur.id, totalEscLen - cur.prevEventEscapedLen)
        : 0;
      const endWire = wantEvents ? valueEndWireLen(cur.id) : 0;

      let patchDecision: boolean | null = null;
      if (wantPatches) {
        if (cur.lEmit === null) {
          patchDecision = cur.isReplaceInitial;
        } else if (lDec > cur.lEmit) {
          patchDecision = true;
        }
      }
      const patchWire =
        patchDecision !== null
          ? patchOpWireLenParts(patchDecision, this.pointer.jsonEscapedLen(), 2 + totalEscLen)
          : 0;

      const capErr = this.reserveEmittedBytes(appendWire + endWire + patchWire, byteCoords);
      if (capErr !== null) return capErr;

      if (wantEvents) {
        if (needAppend) {
          const delta = this.valStrLexer.takeEventDelta();
          eventsOut.push({ kind: "append", id: cur.id, delta });
        }
        eventsOut.push({ kind: "end", id: cur.id });
      }

      if (patchDecision !== null || this.cfg.retainDocumentTree) {
        const fullStr = this.valStrLexer.decodedStr();
        if (patchDecision !== null) {
          const path = this.pointer.currentPath();
          if (patchDecision) {
            opsOut.push({ op: "replace", path, value: fullStr });
          } else {
            this.markParentKeySeenIfNeeded();
            opsOut.push({ op: "add", path, value: fullStr });
          }
        }
        if (this.cfg.retainDocumentTree) {
          this.attachDomValue(fullStr);
        }
      }

      const parent = this.stack[this.stack.length - 1];
      if (parent !== undefined) {
        this.pointer.truncateTo(
          parent.baseRfc6901Len,
          parent.baseJsonEscapedLen,
          parent.baseBufCharLen,
        );
      } else {
        this.pointer.truncateTo(0, 0, 0);
      }
      this.advanceAfterCompletedValue();
      return null;
    }

    if (cur.kind === "in-number") {
      const uStep = this.structuralUtf8.pushByte(byte, byteCoords);
      if (uStep.kind === "incomplete") return null;
      if (uStep.kind === "invalid") return { code: "InvalidUtf8", coords: uStep.startCoords };
      if (uStep.codePoint > 0x7f) {
        return { code: "InvalidNumber", coords: uStep.startCoords };
      }

      const outcome = this.numLexer.pushByte(
        uStep.codePoint,
        uStep.startCoords,
        this.cfg.limits.maxNumberBytes,
      );
      if (outcome.kind === "consumed") return null;
      if (outcome.kind === "error") return { code: outcome.code, coords: outcome.coords };

      const finalized = this.numLexer.finalize(this.cfg.numberMode);
      if (!finalized.ok) {
        return { code: finalized.code, coords: finalized.coords };
      }
      const emitErr = this.emitAtomicScalar(
        cur.parentId,
        cur.slot,
        cur.isReplaceInitial,
        finalized.value,
        uStep.startCoords,
        opsOut,
        eventsOut,
      );
      if (emitErr !== null) return emitErr;

      const parent = this.stack[this.stack.length - 1];
      if (parent !== undefined) {
        this.pointer.truncateTo(
          parent.baseRfc6901Len,
          parent.baseJsonEscapedLen,
          parent.baseBufCharLen,
        );
      } else {
        this.pointer.truncateTo(0, 0, 0);
      }
      return this.processStructuralByte(uStep.codePoint, uStep.startCoords, opsOut, eventsOut);
    }

    if (cur.kind === "in-keyword") {
      const uStep = this.structuralUtf8.pushByte(byte, byteCoords);
      if (uStep.kind === "incomplete") return null;
      if (uStep.kind === "invalid") return { code: "InvalidUtf8", coords: uStep.startCoords };
      const target = keywordTargetAscii(cur.kw);
      if (uStep.codePoint !== target[cur.pos]) {
        return { code: "InvalidLiteral", coords: uStep.startCoords };
      }
      if (cur.pos + 1 < target.length) {
        cur.pos += 1;
        return null;
      }

      const val: JsonValue = cur.kw === "true" ? true : cur.kw === "false" ? false : null;
      const emitErr = this.emitAtomicScalar(
        cur.parentId,
        cur.slot,
        cur.isReplaceInitial,
        val,
        uStep.startCoords,
        opsOut,
        eventsOut,
      );
      if (emitErr !== null) return emitErr;

      const parent = this.stack[this.stack.length - 1];
      if (parent !== undefined) {
        this.pointer.truncateTo(
          parent.baseRfc6901Len,
          parent.baseJsonEscapedLen,
          parent.baseBufCharLen,
        );
      } else {
        this.pointer.truncateTo(0, 0, 0);
      }
      return null;
    }

    throw new Error("unreachable finished state");
  }

  private flushOpenStringEndOfPush(
    forceIdleFlush: boolean,
    opsOut: PatchOp[],
    eventsOut: StreamEvent[],
  ): { code: ErrorCode; coords: SourceCoords } | null {
    if (this.cursor.kind !== "in-value-string") {
      return null;
    }
    const cur = this.cursor;
    const lDec = this.valStrLexer.decodedByteLen();
    const totalEscLen = this.valStrLexer.decodedEscapedByteLen();
    const flushCoords = this.lineTracker.current();

    const needEvent = emitsEvents(this.cfg.outputMode) && lDec > cur.prevEventLen;
    const evWire = needEvent
      ? stringAppendWireLen(cur.id, totalEscLen - cur.prevEventEscapedLen)
      : 0;

    let patchDecision: boolean | null = null;
    if (emitsPatches(this.cfg.outputMode)) {
      if (forceIdleFlush) {
        if (cur.lEmit === null) patchDecision = cur.isReplaceInitial;
        else if (lDec > cur.lEmit) patchDecision = true;
      } else if (this.cfg.stringEmitMode.kind === "every-chunk") {
        if (cur.lEmit === null) patchDecision = cur.isReplaceInitial;
        else if (lDec > cur.lEmit) patchDecision = true;
      } else if (this.cfg.stringEmitMode.kind === "geometric-coalesced") {
        const minDelta = Math.max(1, this.cfg.stringEmitMode.minDeltaBytes);
        if (cur.lEmit === null) {
          if (lDec > 0) patchDecision = cur.isReplaceInitial;
        } else {
          const ceilHalf = Math.floor((cur.lEmit + 1) / 2);
          const threshold = Math.max(minDelta, ceilHalf);
          if (lDec - cur.lEmit >= threshold) {
            patchDecision = true;
          }
        }
      }
    }

    const patchWire =
      patchDecision !== null
        ? patchOpWireLenParts(patchDecision, this.pointer.jsonEscapedLen(), 2 + totalEscLen)
        : 0;

    if (!needEvent && patchDecision === null) {
      return null;
    }

    const capErr = this.reserveEmittedBytes(evWire + patchWire, flushCoords);
    if (capErr !== null) return capErr;

    if (needEvent) {
      const delta = this.valStrLexer.takeEventDelta();
      eventsOut.push({ kind: "append", id: cur.id, delta });
      cur.prevEventLen = lDec;
      cur.prevEventEscapedLen = totalEscLen;
    }

    if (patchDecision !== null) {
      const path = this.pointer.currentPath();
      const sVal = this.valStrLexer.decodedStr();
      if (patchDecision) {
        opsOut.push({ op: "replace", path, value: sVal });
      } else {
        this.markParentKeySeenIfNeeded();
        opsOut.push({ op: "add", path, value: sVal });
      }
      cur.lEmit = lDec;
    }

    return null;
  }

  private buildProvisionalBatch(ops: PatchOp[]): PatchBatch {
    let seq: number | null = null;
    if (ops.length > 0) {
      seq = this.nextBatchSeq;
      this.nextBatchSeq += 1;
    }
    return {
      docIndex: this.docIndex,
      seq,
      phase: "provisional",
      ops,
    };
  }

  private feedByteSlice(
    bytes: ArrayLike<number>,
    opsOut: PatchOp[],
    eventsOut: StreamEvent[],
  ): void {
    for (let i = 0; i < bytes.length; i += 1) {
      if (this.lineTracker.bytesConsumed() + 1 > this.cfg.limits.maxTotalInputBytes) {
        this.fuseAndThrow(
          "MaxInputBytesExceeded",
          this.lineTracker.current(),
          opsOut,
          eventsOut,
        );
      }
      const b = bytes[i]! & 0xff;
      const byteCoords = this.lineTracker.advance(b);
      const err = this.processByte(b, byteCoords, opsOut, eventsOut);
      if (err !== null) {
        this.fuseAndThrow(err.code, err.coords, opsOut, eventsOut);
      }
    }
  }

  /** Consumes a chunk of raw UTF-8 JSON bytes incrementally. */
  push(chunk: Uint8Array): PushOutput {
    this.ensureNotFused();

    if (chunk.length === 0) {
      return {
        patches: emptyProvisionalBatch(this.docIndex),
        events: [],
      };
    }

    if (this.pendingUtf16High !== null) {
      const coords = this.pendingUtf16High.coords;
      this.pendingUtf16High = null;
      this.fuseAndThrow("InvalidUtf8", coords, [], []);
    }

    const opsOut: PatchOp[] = [];
    const eventsOut: StreamEvent[] = [];

    this.feedByteSlice(chunk, opsOut, eventsOut);

    const flushErr = this.flushOpenStringEndOfPush(false, opsOut, eventsOut);
    if (flushErr !== null) {
      this.fuseAndThrow(flushErr.code, flushErr.coords, opsOut, eventsOut);
    }

    return {
      patches: this.buildProvisionalBatch(opsOut),
      events: eventsOut,
    };
  }

  /**
   * Consumes a UTF-16 JavaScript string chunk incrementally with strict surrogate-pair
   * validation across chunks (never delegates to `TextEncoder.encode`, so unpaired
   * UTF-16 surrogates always fail closed with `InvalidUtf8`).
   */
  pushText(chunk: string): PushOutput {
    this.ensureNotFused();

    if (chunk.length === 0) {
      return {
        patches: emptyProvisionalBatch(this.docIndex),
        events: [],
      };
    }

    const pendingByteUtf8 = this.pendingByteUtf8Coords();
    if (pendingByteUtf8 !== null) {
      this.fuseAndThrow("InvalidUtf8", pendingByteUtf8, [], []);
    }

    const opsOut: PatchOp[] = [];
    const eventsOut: StreamEvent[] = [];
    const scratchBytes: number[] = [];

    for (let i = 0; i < chunk.length; i += 1) {
      const unit = chunk.charCodeAt(i);

      if (this.pendingUtf16High !== null) {
        const high = this.pendingUtf16High;
        this.pendingUtf16High = null;
        if (unit >= 0xdc00 && unit <= 0xdfff) {
          const cp = 0x10000 + ((high.unit - 0xd800) << 10) + (unit - 0xdc00);
          scratchBytes.length = 0;
          encodeCodePointToUtf8(cp, scratchBytes);
          this.feedByteSlice(scratchBytes, opsOut, eventsOut);
          continue;
        }
        this.fuseAndThrow("InvalidUtf8", high.coords, opsOut, eventsOut);
      }

      if (unit >= 0xd800 && unit <= 0xdbff) {
        if (this.lineTracker.bytesConsumed() + 1 > this.cfg.limits.maxTotalInputBytes) {
          this.fuseAndThrow(
            "MaxInputBytesExceeded",
            this.lineTracker.current(),
            opsOut,
            eventsOut,
          );
        }
        this.pendingUtf16High = { unit, coords: this.lineTracker.current() };
        continue;
      }

      if (unit >= 0xdc00 && unit <= 0xdfff) {
        if (this.lineTracker.bytesConsumed() + 1 > this.cfg.limits.maxTotalInputBytes) {
          this.fuseAndThrow(
            "MaxInputBytesExceeded",
            this.lineTracker.current(),
            opsOut,
            eventsOut,
          );
        }
        this.fuseAndThrow("InvalidUtf8", this.lineTracker.current(), opsOut, eventsOut);
      }

      scratchBytes.length = 0;
      encodeCodePointToUtf8(unit, scratchBytes);
      this.feedByteSlice(scratchBytes, opsOut, eventsOut);
    }

    const flushErr = this.flushOpenStringEndOfPush(false, opsOut, eventsOut);
    if (flushErr !== null) {
      this.fuseAndThrow(flushErr.code, flushErr.coords, opsOut, eventsOut);
    }

    return {
      patches: this.buildProvisionalBatch(opsOut),
      events: eventsOut,
    };
  }

  /** Caller-driven idle flush for open string leaves under `geometric-coalesced` / `atomic`. */
  flushPending(): PushOutput {
    this.ensureNotFused();
    const opsOut: PatchOp[] = [];
    const eventsOut: StreamEvent[] = [];
    const err = this.flushOpenStringEndOfPush(true, opsOut, eventsOut);
    if (err !== null) {
      this.fuseAndThrow(err.code, err.coords, opsOut, eventsOut);
    }
    return {
      patches: this.buildProvisionalBatch(opsOut),
      events: eventsOut,
    };
  }

  /** Computes an on-demand detached syntactic RFC 8259 prefix closure (`O(|prefix|)`). */
  snapshotProvisional(): ProvisionalSnapshot | null {
    if (!this.cfg.retainDocumentTree || this.fusedError !== null) {
      return null;
    }
    const openValStr =
      this.cursor.kind === "in-value-string" ? this.valStrLexer.decodedStr() : null;
    const frameKeys = this.stack.map((f) =>
      f.frame.kind === "object" ? f.frame.activeKey : null,
    );
    const root = buildProvisionalRootWithKeys(
      this.completedRoot,
      this.domStack,
      frameKeys,
      openValStr,
    );
    return {
      root,
      bytesConsumed: this.bytesConsumed(),
    };
  }

  /**
   * Returns the RFC 6901 pointer of an in-flight value (as soon as an object
   * property's `:` / value starts, or while any scalar/string leaf is open).
   */
  currentInFlightPointer(): string | null {
    const inScalar =
      this.cursor.kind === "in-value-string" ||
      this.cursor.kind === "in-number" ||
      this.cursor.kind === "in-keyword";
    if (this.stack.length === 0) {
      return inScalar ? "" : null;
    }
    const top = this.stack[this.stack.length - 1]!.frame;
    const topHasActive =
      top.kind === "object"
        ? top.activeKey !== null && (top.state === "expect-value" || inScalar)
        : inScalar;
    if (!topHasActive) {
      return null;
    }
    let ptr = "";
    for (let i = 0; i < this.stack.length; i += 1) {
      const f = this.stack[i]!.frame;
      if (f.kind === "object") {
        if (f.activeKey === null) return null;
        const esc =
          f.activeKey.includes("~") || f.activeKey.includes("/")
            ? f.activeKey.replace(/~/g, "~0").replace(/\//g, "~1")
            : f.activeKey;
        ptr += `/${esc}`;
      } else {
        ptr += `/${f.nextIndex}`;
      }
    }
    return ptr;
  }

  private pendingByteUtf8Coords(): SourceCoords | null {
    if (this.cursor.kind === "in-object-key") {
      return this.keyLexer.pendingUtf8Coords();
    }
    if (this.cursor.kind === "in-value-string") {
      return this.valStrLexer.pendingUtf8Coords();
    }
    return this.structuralUtf8.pendingStartCoords();
  }

  finish(): {
    readonly patches: PatchBatch & { readonly seq: number; readonly phase: "complete" };
    readonly document: VerifiedDocument | null;
  } {
    const res = this.finishWithEvents();
    return { patches: res.patches, document: res.document };
  }

  finishWithEvents(): FinishOutput {
    // 1. AlreadyFailed
    this.ensureNotFused();

    // 2. Incomplete UTF-8 byte sequence or unpaired UTF-16 high surrogate
    if (this.pendingUtf16High !== null) {
      const coords = this.pendingUtf16High.coords;
      this.pendingUtf16High = null;
      this.fuseAndThrow("InvalidUtf8", coords, [], []);
    }
    const pendingUtf8 = this.pendingByteUtf8Coords();
    if (pendingUtf8 !== null) {
      this.fuseAndThrow("InvalidUtf8", pendingUtf8, [], []);
    }

    const eofCoords = this.lineTracker.current();
    const opsOut: PatchOp[] = [];
    const eventsOut: StreamEvent[] = [];

    // 4. Accepting root number terminated by EOF
    if (
      this.stack.length === 0 &&
      this.cursor.kind === "in-number" &&
      this.numLexer.isAccepting()
    ) {
      const cur = this.cursor;
      const finalized = this.numLexer.finalize(this.cfg.numberMode);
      if (!finalized.ok) {
        this.fuseAndThrow(finalized.code, finalized.coords, opsOut, eventsOut);
      }
      const emitErr = this.emitAtomicScalar(
        cur.parentId,
        cur.slot,
        cur.isReplaceInitial,
        finalized.value,
        eofCoords,
        opsOut,
        eventsOut,
      );
      if (emitErr !== null) {
        this.fuseAndThrow(emitErr.code, emitErr.coords, opsOut, eventsOut);
      }
    }

    // 5. Unclosed construct or empty/ws-only stream
    if (this.stack.length > 0 || this.cursor.kind !== "after-root") {
      this.fuseAndThrow("UnexpectedEof", eofCoords, opsOut, eventsOut);
    }

    this.cursor = { kind: "finished" };
    const seq = this.nextBatchSeq;
    this.nextBatchSeq += 1;

    const patches: PatchBatch & { readonly seq: number; readonly phase: "complete" } = {
      docIndex: this.docIndex,
      seq,
      phase: "complete",
      ops: opsOut,
    };

    let document: VerifiedDocument | null = null;
    if (this.cfg.retainDocumentTree) {
      const rootVal = this.completedRoot!;
      this.completedRoot = undefined;
      document = constructVerifiedDocument(rootVal);
    }

    return { patches, events: eventsOut, document };
  }
}

/** Outcome of syntactic prefix closure (`closeSyntacticOutcome`). */
export interface ClosureOutcome {
  readonly snapshot: ProvisionalSnapshot;
  readonly complete: boolean;
}

/**
 * Computes syntactic prefix closure of a UTF-8 byte slice or UTF-16 string,
 * calling `finish()` so complete root values (including bare root scalars such
 * as `"42"`) return `complete: true` with the finalized root value, while
 * truncated prefixes return `complete: false` with the provisional closure and
 * syntax or resource-limit errors fail closed.
 */
export function closeSyntacticOutcome(
  input: Uint8Array | string,
  config: PartialParserConfig = {},
): ClosureOutcome {
  const patcher = new PartialJsonPatcher({
    ...config,
    outputMode: "events-only",
    retainDocumentTree: true,
    limits: {
      ...config.limits,
      maxEmittedBytes: Number.MAX_SAFE_INTEGER,
    },
  });
  if (typeof input === "string") {
    patcher.pushText(input);
  } else {
    patcher.push(input);
  }
  const snap = patcher.snapshotProvisional()!;
  const totalBytes = patcher.bytesConsumed();
  try {
    const done = patcher.finish();
    return {
      snapshot: {
        root: { kind: "value", value: done.document!.value },
        bytesConsumed: totalBytes,
      },
      complete: true,
    };
  } catch (err) {
    if (err instanceof ParseError) {
      const isTruncatedPrefix =
        err.code === "UnexpectedEof" ||
        (err.code === "InvalidUtf8" && err.byteOffset + 3 >= totalBytes);
      if (isTruncatedPrefix) {
        return { snapshot: snap, complete: false };
      }
    }
    throw err;
  }
}

/** Convenience helper computing syntactic prefix closure of a single byte/string slice. */
export function closeSyntactic(
  input: Uint8Array | string,
  config: PartialParserConfig = {},
): ProvisionalSnapshot {
  return closeSyntacticOutcome(input, config).snapshot;
}

export * from "./sse.js";
export {
  DEFAULT_DIFF_MAX_OUTPUT_BYTES,
  DEFAULT_FULL_PATCH_LIMITS,
  DEFAULT_MERGE_PATCH_LIMITS,
  FullPatchEngine,
  FullPatchError,
  applyFullPatch,
  applyMergePatch,
  canonicalDecimalFromJsonNumber,
  cmpCanonicalDecimal,
  diffRfc6902,
  diffRfc6902WithInverse,
  diffRfc6902WithInverseAndStats,
  diffRfc6902WithStats,
  formatCanonicalDecimal,
  generateMergePatch,
  isMathematicalInteger,
  jsonRfc6902Equals,
  parseCanonicalDecimalLexeme,
  parseFullPatchJson,
  serializeBidirectionalPatch,
  serializeFullPatchOp,
  serializeFullPatchOps,
  type BidirectionalPatch,
  type CanonicalDecimal,
  type DiffOptions,
  type DiffStats,
  type FullAddPatchOp,
  type FullCopyPatchOp,
  type FullMovePatchOp,
  type FullPatchErrorCode,
  type FullPatchLimits,
  type FullPatchOp,
  type FullPatchStats,
  type FullRemovePatchOp,
  type FullReplacePatchOp,
  type FullTestPatchOp,
  type MergePatchLimits,
  type MergePatchNullPolicy,
} from "./rfc_patch.js";
export {
  ANY_NODE_ID,
  DEFAULT_MAX_COMPLETED_POINTERS,
  DEFAULT_MAX_COMPLETED_POINTER_BYTES,
  DEFAULT_MAX_EMITTED_SCHEMA_EVENT_BYTES,
  DEFAULT_SCHEMA_LIMITS,
  DEFAULT_SCHEMA_TRACKER_CONFIG,
  SchemaError,
  SchemaSpec,
  SchemaStreamTracker,
  SchemaToolCallPatcher,
  completeProvisionalWithSchema,
  serializeCompletionReport,
  serializeSchemaEvent,
  type CompletionReport,
  type InFlightState,
  type LiveFrameState,
  type NodeId,
  type RetainedValueOverflowPolicy,
  type SchemaErrorCode,
  type SchemaEvent,
  type SchemaEventMode,
  type SchemaFinishOutput,
  type SchemaLimits,
  type SchemaNode,
  type SchemaPushOutput,
  type SchemaTrackerConfig,
  type SchemaValidationMode,
  type SchemaViolation,
  type SchemaViolationCode,
} from "./schema.js";
export {
  ADD_WIRE_OVERHEAD_BYTES,
  REPLACE_WIRE_OVERHEAD_BYTES,
  DEFAULT_REPLAY_LIMITS,
  OUTER_STREAM_LAYER,
  RAW_JSON_LAYER,
  BatchLogReplayer,
  LineTracker,
  ParseError,
  PatchReplayError,
  RawNumber,
  ReplayConfigError,
  ReplayEngine,
  SplitBatchError,
  VerifiedDocument,
  applyPatchBatch,
  batchEnvelopeOverheadBytes,
  canonicalUtf8ByteLength,
  cloneJsonValue,
  compareUnicodeCodePoints,
  containerDepth,
  decodeRfc6901Pointer,
  defineOwnDataProperty,
  emptyProvisionalBatch,
  escapeJsonString,
  formatCanonicalNumber,
  getOwnDataProperty,
  hasOwnDataProperty,
  isLimitErrorCode,
  isPendingSnapshot,
  isPlainJsonObject,
  isRawNumber,
  isVerifiedDocument,
  jsonValueEquals,
  parentIdWireLen,
  parentSlotWireLen,
  patchOpWireLen,
  patchOpWireLenParts,
  scalarCompleteWireLen,
  serializeCanonicalJson,
  serializeParentSlot,
  serializePatchBatchNdjson,
  serializePatchOp,
  serializeStreamEvent,
  streamEventWireLen,
  stringAppendWireLen,
  utf8ByteLength,
  valueEndWireLen,
  valueStartWireLen,
  writeBoundedNdjsonLines,
  type AddPatchOp,
  type BatchPhase,
  type ErrorCode,
  type ErrorLayer,
  type JsonArray,
  type JsonObject,
  type JsonPrimitive,
  type JsonValue,
  type NumberMode,
  type ParentSlot,
  type PartialOutput,
  type PatchBatch,
  type PatchOp,
  type ProvisionalRoot,
  type ProvisionalSnapshot,
  type ReplacePatchOp,
  type ReplayConfigErrorCode,
  type ReplayErrorCode,
  type ReplayLimits,
  type ReplayOptions,
  type SourceCoords,
  type StreamEvent,
  type SurrogatePolicy,
  type ValueKind,
};
