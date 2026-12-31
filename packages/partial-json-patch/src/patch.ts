/**
 * RFC 6901 JSON Pointer decoding, RFC 6902 PatchOp & PatchBatch wire accounting,
 * StreamEvent channel, bounded NDJSON batch splitting, own-data-property
 * RFC 6902 applier with checked array indices & document-byte bounds,
 * and multi-document `BatchLogReplayer`.
 */

import {
  asciiUintLen,
  canonicalUtf8ByteLength,
  cloneJsonValue,
  containerDepth,
  defineOwnDataProperty,
  escapeJsonString,
  getOwnDataProperty,
  hasOwnDataProperty,
  isPlainJsonObject,
  isRawNumber,
  jsonEscapedContentUtf8Len,
  serializeCanonicalJson,
  type JsonArray,
  type JsonObject,
  type JsonValue,
} from "./value.js";

/** Fixed compact UTF-8 JSON wire overhead for `{"op":"add","path":"","value":}` (including braces). */
export const ADD_WIRE_OVERHEAD_BYTES = 31;

/** Fixed compact UTF-8 JSON wire overhead for `{"op":"replace","path":"","value":}` (including braces). */
export const REPLACE_WIRE_OVERHEAD_BYTES = 35;

export interface AddPatchOp {
  readonly op: "add";
  readonly path: string;
  readonly value: JsonValue;
}

export interface ReplacePatchOp {
  readonly op: "replace";
  readonly path: string;
  readonly value: JsonValue;
}

export type PatchOp = AddPatchOp | ReplacePatchOp;

export function patchOpWireLenParts(
  isReplace: boolean,
  jsonEscapedPathLen: number,
  canonicalValueLen: number,
): number {
  const base = isReplace ? REPLACE_WIRE_OVERHEAD_BYTES : ADD_WIRE_OVERHEAD_BYTES;
  return base + jsonEscapedPathLen + canonicalValueLen;
}

export function patchOpWireLen(op: PatchOp): number {
  return patchOpWireLenParts(
    op.op === "replace",
    jsonEscapedContentUtf8Len(op.path),
    canonicalUtf8ByteLength(op.value),
  );
}

export function serializePatchOp(op: PatchOp): string {
  return `{"op":"${op.op}","path":${escapeJsonString(op.path)},"value":${serializeCanonicalJson(op.value)}}`;
}

export type BatchPhase = "provisional" | "complete";

export interface PatchBatch {
  readonly docIndex: number | null;
  readonly seq: number | null;
  readonly phase: BatchPhase;
  readonly ops: PatchOp[];
}

export function emptyProvisionalBatch(docIndex: number | null = null): PatchBatch {
  return {
    docIndex,
    seq: null,
    phase: "provisional",
    ops: [],
  };
}

export function batchEnvelopeOverheadBytes(
  docIndex: number | null,
  seq: number,
  phase: BatchPhase,
): number {
  const docPart = docIndex !== null ? 13 + asciiUintLen(docIndex) + 1 : 0;
  return 1 + docPart + 6 + asciiUintLen(seq) + 10 + phase.length + 10 + 1;
}

export function serializePatchBatchNdjson(batch: PatchBatch): string {
  const seqVal = batch.seq ?? 0;
  const docPrefix = batch.docIndex !== null ? `"doc_index":${batch.docIndex},` : "";
  const opsStr = batch.ops.map(serializePatchOp).join(",");
  return `{${docPrefix}"seq":${seqVal},"phase":"${batch.phase}","ops":[${opsStr}]}`;
}

export class SplitBatchError extends Error {
  readonly itemAndFrameBytes: number;
  readonly maxLineBytes: number;

  constructor(itemAndFrameBytes: number, maxLineBytes: number) {
    super(
      `Single patch item plus frame (${itemAndFrameBytes} B) exceeds maxLineBytes (${maxLineBytes} B)`,
    );
    this.name = "SplitBatchError";
    this.itemAndFrameBytes = itemAndFrameBytes;
    this.maxLineBytes = maxLineBytes;
  }
}

/**
 * Splits a `PatchBatch` on `PatchOp` item boundaries so every serialized NDJSON
 * line (including trailing `\n`) fits within `maxLineBytes`.
 */
export function writeBoundedNdjsonLines(
  batch: PatchBatch,
  maxLineBytes: number,
  seqState: { nextSeq: number },
): string[] {
  if (batch.ops.length === 0 && batch.phase === "provisional") {
    return [];
  }

  if (batch.ops.length === 0 && batch.phase === "complete") {
    const seq = seqState.nextSeq;
    const needed = batchEnvelopeOverheadBytes(batch.docIndex, seq, "complete") + 1;
    if (needed > maxLineBytes) {
      throw new SplitBatchError(needed, maxLineBytes);
    }
    seqState.nextSeq += 1;
    return [
      `${serializePatchBatchNdjson({
        docIndex: batch.docIndex,
        seq,
        phase: "complete",
        ops: [],
      })}\n`,
    ];
  }

  const opLens = batch.ops.map(patchOpWireLen);
  const lines: string[] = [];
  let idx = 0;

  while (idx < batch.ops.length) {
    const seq = seqState.nextSeq;
    const provEnv = batchEnvelopeOverheadBytes(batch.docIndex, seq, "provisional") + 1;
    const compEnv = batchEnvelopeOverheadBytes(batch.docIndex, seq, "complete") + 1;

    const firstLen = opLens[idx]!;
    const minForFirst =
      idx + 1 === batch.ops.length && batch.phase === "complete"
        ? compEnv + firstLen
        : provEnv + firstLen;
    if (minForFirst > maxLineBytes) {
      throw new SplitBatchError(minForFirst, maxLineBytes);
    }

    let end = idx + 1;
    let opsBytes = firstLen;
    while (end < batch.ops.length) {
      const candidateOpsBytes = opsBytes + 1 + opLens[end]!;
      const envNeeded =
        end + 1 === batch.ops.length && batch.phase === "complete" ? compEnv : provEnv;
      if (envNeeded + candidateOpsBytes <= maxLineBytes) {
        opsBytes = candidateOpsBytes;
        end += 1;
      } else {
        break;
      }
    }

    const slicePhase: BatchPhase = end === batch.ops.length ? batch.phase : "provisional";
    seqState.nextSeq += 1;
    lines.push(
      `${serializePatchBatchNdjson({
        docIndex: batch.docIndex,
        seq,
        phase: slicePhase,
        ops: batch.ops.slice(idx, end),
      })}\n`,
    );
    idx = end;
  }

  return lines;
}

export type ParentSlot =
  | { readonly kind: "root" }
  | { readonly kind: "key"; readonly key: string }
  | { readonly kind: "index"; readonly index: number };

export function parentSlotWireLen(slot: ParentSlot): number {
  switch (slot.kind) {
    case "root":
      return 15;
    case "key":
      return 23 + jsonEscapedContentUtf8Len(slot.key);
    case "index":
      return 25 + asciiUintLen(slot.index);
  }
}

export function serializeParentSlot(slot: ParentSlot): string {
  switch (slot.kind) {
    case "root":
      return '{"kind":"root"}';
    case "key":
      return `{"kind":"key","key":${escapeJsonString(slot.key)}}`;
    case "index":
      return `{"kind":"index","index":${slot.index}}`;
  }
}

export type ValueKind = "object" | "array" | "string";

export type StreamEvent =
  | {
      readonly kind: "start";
      readonly id: number;
      readonly parentId: number | null;
      readonly slot: ParentSlot;
      readonly valueKind: ValueKind;
    }
  | {
      readonly kind: "append";
      readonly id: number;
      readonly delta: string;
    }
  | {
      readonly kind: "scalar";
      readonly id: number;
      readonly parentId: number | null;
      readonly slot: ParentSlot;
      readonly value: JsonValue;
    }
  | {
      readonly kind: "end";
      readonly id: number;
    };

export function parentIdWireLen(parentId: number | null): number {
  return parentId === null ? 4 : asciiUintLen(parentId);
}

export function valueStartWireLen(
  id: number,
  parentId: number | null,
  slotWireLen: number,
  valueKind: ValueKind,
): number {
  return 59 + asciiUintLen(id) + parentIdWireLen(parentId) + slotWireLen + valueKind.length;
}

export function stringAppendWireLen(id: number, jsonEscapedDeltaLen: number): number {
  return 34 + asciiUintLen(id) + jsonEscapedDeltaLen;
}

export function scalarCompleteWireLen(
  id: number,
  parentId: number | null,
  slotWireLen: number,
  canonicalValueLen: number,
): number {
  return 53 + asciiUintLen(id) + parentIdWireLen(parentId) + slotWireLen + canonicalValueLen;
}

export function valueEndWireLen(id: number): number {
  return 20 + asciiUintLen(id);
}

export function streamEventWireLen(ev: StreamEvent): number {
  switch (ev.kind) {
    case "start":
      return valueStartWireLen(ev.id, ev.parentId, parentSlotWireLen(ev.slot), ev.valueKind);
    case "append":
      return stringAppendWireLen(ev.id, jsonEscapedContentUtf8Len(ev.delta));
    case "scalar":
      return scalarCompleteWireLen(
        ev.id,
        ev.parentId,
        parentSlotWireLen(ev.slot),
        canonicalUtf8ByteLength(ev.value),
      );
    case "end":
      return valueEndWireLen(ev.id);
  }
}

export function serializeStreamEvent(ev: StreamEvent): string {
  switch (ev.kind) {
    case "start":
      return `{"kind":"start","id":${ev.id},"parent_id":${ev.parentId === null ? "null" : ev.parentId},"slot":${serializeParentSlot(ev.slot)},"value_kind":"${ev.valueKind}"}`;
    case "append":
      return `{"kind":"append","id":${ev.id},"delta":${escapeJsonString(ev.delta)}}`;
    case "scalar":
      return `{"kind":"scalar","id":${ev.id},"parent_id":${ev.parentId === null ? "null" : ev.parentId},"slot":${serializeParentSlot(ev.slot)},"value":${serializeCanonicalJson(ev.value)}}`;
    case "end":
      return `{"kind":"end","id":${ev.id}}`;
  }
}

export type ReplayErrorCode =
  | "InvalidPointer"
  | "InvalidArrayIndex"
  | "ArrayIndexOutOfBounds"
  | "MissingParentPointer"
  | "NonContainerParent"
  | "MissingTargetKey"
  | "DisallowedOp"
  | "MaxOpsExceeded"
  | "MaxDepthExceeded"
  | "MaxDocBytesExceeded"
  | "MaxLineBytesExceeded"
  | "MaxArrayShiftsExceeded"
  | "InvalidBatchJson"
  | "InvalidBatchSequence"
  | "IncompleteStream"
  | "ReplayClosed";

export class PatchReplayError extends Error {
  readonly code: ReplayErrorCode;

  constructor(code: ReplayErrorCode, detail?: string) {
    super(detail ? `${code}: ${detail}` : code);
    this.name = "PatchReplayError";
    this.code = code;
  }

  isLimitError(): boolean {
    return (
      this.code === "MaxOpsExceeded" ||
      this.code === "MaxDepthExceeded" ||
      this.code === "MaxDocBytesExceeded" ||
      this.code === "MaxLineBytesExceeded" ||
      this.code === "MaxArrayShiftsExceeded"
    );
  }
}

export type ReplayConfigErrorCode = "InvalidArrayShiftLimit";

/**
 * Configuration error thrown before replay work begins when a replay shift limit
 * or options shape is invalid. Distinct from `PatchReplayError`.
 */
export class ReplayConfigError extends RangeError {
  readonly code: ReplayConfigErrorCode = "InvalidArrayShiftLimit";

  constructor(detail = "invalid maxArrayShifts configuration") {
    super(`InvalidArrayShiftLimit: ${detail}`);
    this.name = "ReplayConfigError";
  }
}

export function decodeRfc6901Pointer(pointer: string): string[] {
  if (pointer.length === 0) {
    return [];
  }
  if (!pointer.startsWith("/")) {
    throw new PatchReplayError("InvalidPointer", "non-empty pointer must start with '/'");
  }
  const rawSegs = pointer.slice(1).split("/");
  const out: string[] = [];
  for (let i = 0; i < rawSegs.length; i += 1) {
    const raw = rawSegs[i]!;
    if (!raw.includes("~")) {
      out.push(raw);
      continue;
    }
    let decoded = "";
    for (let j = 0; j < raw.length; j += 1) {
      const ch = raw.charAt(j);
      if (ch === "~") {
        if (j + 1 >= raw.length) {
          throw new PatchReplayError("InvalidPointer", "dangling '~' escape");
        }
        const next = raw.charAt(j + 1);
        if (next === "0") {
          decoded += "~";
        } else if (next === "1") {
          decoded += "/";
        } else {
          throw new PatchReplayError("InvalidPointer", `invalid escape ~${next}`);
        }
        j += 1;
      } else {
        decoded += ch;
      }
    }
    out.push(decoded);
  }
  return out;
}

export type CheckedArrayIndex =
  | { readonly kind: "at"; readonly index: number }
  | { readonly kind: "append" };

const STRICT_ARRAY_INDEX_RE = /^(?:0|[1-9][0-9]*)$/;

export function parseCheckedArrayIndex(seg: string, allowDashAppend: boolean): CheckedArrayIndex {
  if (seg === "-") {
    if (allowDashAppend) {
      return { kind: "append" };
    }
    throw new PatchReplayError("InvalidArrayIndex", "'-' only valid on terminal array add");
  }
  if (!STRICT_ARRAY_INDEX_RE.test(seg)) {
    throw new PatchReplayError("InvalidArrayIndex", `invalid array index ${JSON.stringify(seg)}`);
  }
  // Bound to safe JS array index (< 2^32 - 1 and <= MAX_SAFE_INTEGER)
  if (seg.length > 10) {
    throw new PatchReplayError("InvalidArrayIndex", "array index overflow");
  }
  const parsed = Number(seg);
  if (!Number.isSafeInteger(parsed) || parsed < 0 || parsed > 0xffff_fffe) {
    throw new PatchReplayError("InvalidArrayIndex", "array index overflow");
  }
  return { kind: "at", index: parsed };
}

const DEFAULT_MAX_ARRAY_SHIFTS = 8_388_608; // 2^23 logical forward shifts per session
const MAX_ARRAY_SHIFTS_LIMIT = 9_007_199_254_740_991; // 2^53 - 1 (Number.MAX_SAFE_INTEGER)

export interface ReplayLimits {
  maxReplayLineBytes: number;
  maxReplayOps: number;
  maxDepth: number;
  maxReplayDocBytes: number;
  maxArrayShifts?: number | undefined;
}

export const DEFAULT_REPLAY_LIMITS: Readonly<ReplayLimits & { maxArrayShifts: number }> =
  Object.freeze({
    maxReplayLineBytes: 33_554_432, // 32 MiB
    maxReplayOps: 1_000_000,
    maxDepth: 256,
    maxReplayDocBytes: 134_217_728, // 128 MiB
    maxArrayShifts: DEFAULT_MAX_ARRAY_SHIFTS,
  });

export interface ResolvedReplayLimits {
  maxReplayLineBytes: number;
  maxReplayOps: number;
  maxDepth: number;
  maxReplayDocBytes: number;
  maxArrayShifts: number;
}

function validateMaxArrayShifts(raw: unknown): number {
  if (raw === undefined) {
    return DEFAULT_MAX_ARRAY_SHIFTS;
  }
  if (
    typeof raw !== "number" ||
    !Number.isFinite(raw) ||
    !Number.isSafeInteger(raw) ||
    raw < 0 ||
    raw > MAX_ARRAY_SHIFTS_LIMIT
  ) {
    throw new ReplayConfigError("maxArrayShifts must be a safe integer in 0..=9007199254740991");
  }
  return raw === 0 ? 0 : raw;
}

export function resolveReplayLimits(limits: Partial<ReplayLimits> | undefined): ResolvedReplayLimits {
  if (limits === undefined) {
    return {
      maxReplayLineBytes: DEFAULT_REPLAY_LIMITS.maxReplayLineBytes,
      maxReplayOps: DEFAULT_REPLAY_LIMITS.maxReplayOps,
      maxDepth: DEFAULT_REPLAY_LIMITS.maxDepth,
      maxReplayDocBytes: DEFAULT_REPLAY_LIMITS.maxReplayDocBytes,
      maxArrayShifts: DEFAULT_REPLAY_LIMITS.maxArrayShifts,
    };
  }

  let hasOwnShift = false;
  let rawMaxArrayShifts: unknown = undefined;
  try {
    if (limits === null || typeof limits !== "object" || Array.isArray(limits)) {
      throw new ReplayConfigError("limits must be an object or undefined");
    }
    hasOwnShift = Object.prototype.hasOwnProperty.call(limits, "maxArrayShifts");
    if (hasOwnShift) {
      rawMaxArrayShifts = (limits as Record<string, unknown>)["maxArrayShifts"];
    }
  } catch (err) {
    if (err instanceof ReplayConfigError) {
      throw err;
    }
    throw new ReplayConfigError("failed to read maxArrayShifts option");
  }

  const maxArrayShifts = hasOwnShift
    ? validateMaxArrayShifts(rawMaxArrayShifts)
    : DEFAULT_MAX_ARRAY_SHIFTS;

  const rawLineBytes = limits.maxReplayLineBytes;
  const rawOps = limits.maxReplayOps;
  const rawDepth = limits.maxDepth;
  const rawDocBytes = limits.maxReplayDocBytes;

  return {
    maxReplayLineBytes:
      rawLineBytes !== undefined ? rawLineBytes : DEFAULT_REPLAY_LIMITS.maxReplayLineBytes,
    maxReplayOps: rawOps !== undefined ? rawOps : DEFAULT_REPLAY_LIMITS.maxReplayOps,
    maxDepth: rawDepth !== undefined ? rawDepth : DEFAULT_REPLAY_LIMITS.maxDepth,
    maxReplayDocBytes:
      rawDocBytes !== undefined ? rawDocBytes : DEFAULT_REPLAY_LIMITS.maxReplayDocBytes,
    maxArrayShifts,
  };
}

/**
 * Internal monotone per-session logical forward array-shift meter (not re-exported from package root).
 */
export class ShiftMeter {
  private readonly limit: number;
  private spent = 0;

  constructor(limit: number) {
    this.limit = limit;
  }

  getSpent(): number {
    return this.spent;
  }

  checkCanCharge(delta: number): void {
    if (
      !Number.isSafeInteger(this.limit) ||
      this.limit < 0 ||
      this.limit > MAX_ARRAY_SHIFTS_LIMIT ||
      !Number.isSafeInteger(this.spent) ||
      this.spent < 0 ||
      this.spent > this.limit ||
      !Number.isSafeInteger(delta) ||
      delta < 0
    ) {
      throw new PatchReplayError("MaxArrayShiftsExceeded");
    }
    const remaining = this.limit - this.spent;
    if (delta > remaining) {
      throw new PatchReplayError("MaxArrayShiftsExceeded");
    }
  }

  charge(delta: number): void {
    this.checkCanCharge(delta);
    const next = this.spent + delta;
    if (!Number.isSafeInteger(next) || next > this.limit) {
      throw new PatchReplayError("MaxArrayShiftsExceeded");
    }
    this.spent = next;
  }
}

let createChildReplayEngine!: (limits: ResolvedReplayLimits, meter: ShiftMeter) => ReplayEngine;

type UndoEntry =
  | {
      readonly kind: "restore-root";
      readonly prevDoc: JsonValue;
      readonly prevDocBytes: number;
      readonly prevHasRoot: boolean;
    }
  | {
      readonly kind: "remove-obj-key";
      readonly target: JsonObject;
      readonly key: string;
      readonly prevOwnCount: number;
      readonly prevDocBytes: number;
    }
  | {
      readonly kind: "restore-obj-key";
      readonly target: JsonObject;
      readonly key: string;
      readonly prevVal: JsonValue;
      readonly prevDocBytes: number;
    }
  | {
      readonly kind: "remove-arr-idx";
      readonly target: JsonArray;
      readonly pos: number;
      readonly prevDocBytes: number;
    }
  | {
      readonly kind: "restore-arr-idx";
      readonly target: JsonArray;
      readonly pos: number;
      readonly prevVal: JsonValue;
      readonly prevDocBytes: number;
    };

/**
 * Bounded, non-recursive, transactional RFC 6902 (`add`/`replace`) replay engine.
 *
 * Reusing a single `ReplayEngine` across streaming batches avoids a full copy of
 * the accumulated document per batch. Operations still decode paths, look up keys,
 * validate and copy values, may traverse a replaced or overwritten subtree to
 * compute canonical byte length (linear in that subtree's serialized size), and
 * shift displaced array suffix slots on non-append inserts (bounded per session
 * by `maxArrayShifts`; transactional rollback moves them back in reverse without
 * refunding spent shifts). Memory includes live documents, input, new values, and
 * the undo journal; finite caps do not provide unconditional `O(ops)`, CPU,
 * wall-time, or allocation-growth guarantees.
 *
 * Ownership precondition: caller-provided `initialRoot` and `op.value` payloads
 * are cloned/detached on acceptance, whereas `engine.document` returns a **live
 * borrowed view** (not an immutable snapshot). Callers must neither mutate
 * `engine.document` or its nested containers nor assume a saved reference remains
 * stable across later calls; copy it explicitly if an isolated snapshot is needed.
 * Untrusted input means parsed JSON, not hostile same-realm code.
 */
export class ReplayEngine {
  static #pendingInternalInit: {
    readonly limits: ResolvedReplayLimits;
    readonly meter: ShiftMeter;
  } | null = null;

  static {
    createChildReplayEngine = (limits: ResolvedReplayLimits, meter: ShiftMeter): ReplayEngine => {
      ReplayEngine.#pendingInternalInit = { limits: { ...limits }, meter };
      try {
        return new ReplayEngine();
      } finally {
        ReplayEngine.#pendingInternalInit = null;
      }
    };
  }

  private doc: JsonValue;
  private docBytes: number;
  private opsApplied = 0;
  private hasRootState: boolean;
  private limits: ResolvedReplayLimits;
  private readonly shiftMeter: ShiftMeter;
  private readonly ownKeyCounts = new WeakMap<JsonObject, number>();
  private readonly recordClonedObjCount = (obj: JsonObject, ownKeyCount: number): void => {
    this.ownKeyCounts.set(obj, ownKeyCount);
  };

  constructor(limits: Partial<ReplayLimits> = {}, initialRoot?: { value: JsonValue }) {
    const internalInit = ReplayEngine.#pendingInternalInit;
    if (internalInit !== null) {
      ReplayEngine.#pendingInternalInit = null;
      this.limits = internalInit.limits;
      this.shiftMeter = internalInit.meter;
      this.doc = null;
      this.docBytes = 0;
      this.hasRootState = false;
      return;
    }

    // Validate & resolve limits before reading/cloning `initialRoot` or checking depth/bytes.
    const resolved = resolveReplayLimits(limits);
    this.limits = resolved;
    this.shiftMeter = new ShiftMeter(resolved.maxArrayShifts);

    if (initialRoot !== undefined) {
      const cloned = cloneJsonValue(initialRoot.value, this.recordClonedObjCount);
      const initBytes = canonicalUtf8ByteLength(cloned);
      if (initBytes > this.limits.maxReplayDocBytes) {
        throw new PatchReplayError("MaxDocBytesExceeded");
      }
      if (containerDepth(cloned) > this.limits.maxDepth) {
        throw new PatchReplayError("MaxDepthExceeded");
      }
      this.doc = cloned;
      this.docBytes = initBytes;
      this.hasRootState = true;
    } else {
      this.doc = null;
      this.docBytes = 0;
      this.hasRootState = false;
    }
  }

  /**
   * Live borrowed view of the current document (not a snapshot).
   * Do not mutate this value or its nested containers, and do not rely on a saved
   * reference remaining stable across subsequent `applyOp` / `applyOps` calls.
   */
  get document(): JsonValue {
    return this.doc;
  }

  get documentBytes(): number {
    return this.docBytes;
  }

  get appliedCount(): number {
    return this.opsApplied;
  }

  hasRoot(): boolean {
    return this.hasRootState;
  }

  setMaxDocBytes(maxBytes: number): void {
    this.limits.maxReplayDocBytes = Math.max(0, maxBytes);
  }

  private getObjectOwnKeyCount(obj: JsonObject): number {
    const cached = this.ownKeyCounts.get(obj);
    if (cached !== undefined) {
      return cached;
    }
    let count = 0;
    const keys = Object.keys(obj);
    for (let i = 0; i < keys.length; i += 1) {
      if (hasOwnDataProperty(obj, keys[i]!)) {
        count += 1;
      }
    }
    this.ownKeyCounts.set(obj, count);
    return count;
  }

  /**
   * Validates path, own-data-property parents, checked array indices, depth,
   * op budget, and resulting document byte size BEFORE mutating `this.doc`.
   */
  applyOp(op: PatchOp): void {
    this.applyOpInternal(op, false);
  }

  private applyOpInternal(op: PatchOp, recordUndo: boolean): UndoEntry | null {
    if (op.op !== "add" && op.op !== "replace") {
      throw new PatchReplayError("DisallowedOp");
    }
    if (this.opsApplied + 1 > this.limits.maxReplayOps) {
      throw new PatchReplayError("MaxOpsExceeded");
    }

    const isReplace = op.op === "replace";
    const segments = decodeRfc6901Pointer(op.path);
    const valDepth = containerDepth(op.value);
    if (segments.length + valDepth > this.limits.maxDepth) {
      throw new PatchReplayError("MaxDepthExceeded");
    }
    const newValBytes = canonicalUtf8ByteLength(op.value);

    if (segments.length === 0) {
      if (isReplace && !this.hasRootState) {
        throw new PatchReplayError("MissingTargetKey", "cannot replace root before initial root add");
      }
      if (newValBytes > this.limits.maxReplayDocBytes) {
        throw new PatchReplayError("MaxDocBytesExceeded");
      }
      const prevDoc = this.doc;
      const prevDocBytes = this.docBytes;
      const prevHasRoot = this.hasRootState;
      this.doc = cloneJsonValue(op.value, this.recordClonedObjCount);
      this.docBytes = newValBytes;
      this.hasRootState = true;
      this.opsApplied += 1;
      return recordUndo
        ? { kind: "restore-root", prevDoc, prevDocBytes, prevHasRoot }
        : null;
    }

    if (!this.hasRootState) {
      throw new PatchReplayError("NonContainerParent");
    }

    // Phase 1: Read-only own-data-property & array bounds validation
    const parentSegs = segments.slice(0, -1);
    const lastSeg = segments[segments.length - 1]!;
    let curr: JsonValue = this.doc;

    for (let i = 0; i < parentSegs.length; i += 1) {
      const seg = parentSegs[i]!;
      if (Array.isArray(curr)) {
        const parsed = parseCheckedArrayIndex(seg, false);
        if (parsed.kind !== "at" || parsed.index >= curr.length) {
          throw new PatchReplayError("ArrayIndexOutOfBounds");
        }
        curr = curr[parsed.index]!;
      } else if (isPlainJsonObject(curr)) {
        const next = getOwnDataProperty(curr, seg);
        if (next === undefined) {
          throw new PatchReplayError("MissingParentPointer", `missing own property ${JSON.stringify(seg)}`);
        }
        curr = next;
      } else {
        throw new PatchReplayError("NonContainerParent");
      }
    }

    let updatedDocBytes = 0;
    let plan:
      | { readonly kind: "obj-insert"; readonly target: JsonObject; readonly prevOwnCount: number }
      | { readonly kind: "obj-overwrite"; readonly target: JsonObject; readonly prevVal: JsonValue }
      | {
          readonly kind: "arr-insert";
          readonly target: JsonArray;
          readonly pos: number;
          readonly shiftDelta: number;
        }
      | { readonly kind: "arr-replace"; readonly target: JsonArray; readonly pos: number; readonly prevVal: JsonValue };

    if (Array.isArray(curr)) {
      if (isReplace) {
        const parsed = parseCheckedArrayIndex(lastSeg, false);
        if (parsed.kind !== "at" || parsed.index >= curr.length) {
          throw new PatchReplayError("ArrayIndexOutOfBounds");
        }
        const prevVal = curr[parsed.index]!;
        const oldBytes = canonicalUtf8ByteLength(prevVal);
        updatedDocBytes = this.docBytes - oldBytes + newValBytes;
        plan = { kind: "arr-replace", target: curr, pos: parsed.index, prevVal };
      } else {
        const preLen = curr.length;
        const parsed = parseCheckedArrayIndex(lastSeg, true);
        const pos = parsed.kind === "append" ? preLen : parsed.index;
        if (pos > preLen) {
          throw new PatchReplayError("ArrayIndexOutOfBounds");
        }
        const comma = preLen === 0 ? 0 : 1;
        updatedDocBytes = this.docBytes + comma + newValBytes;
        const shiftDelta = preLen - pos;
        plan = { kind: "arr-insert", target: curr, pos, shiftDelta };
      }
    } else if (isPlainJsonObject(curr)) {
      if (hasOwnDataProperty(curr, lastSeg)) {
        const prevVal = curr[lastSeg]!;
        const oldBytes = canonicalUtf8ByteLength(prevVal);
        updatedDocBytes = this.docBytes - oldBytes + newValBytes;
        plan = { kind: "obj-overwrite", target: curr, prevVal };
      } else if (isReplace) {
        throw new PatchReplayError("MissingTargetKey");
      } else {
        const prevOwnCount = this.getObjectOwnKeyCount(curr);
        const comma = prevOwnCount === 0 ? 0 : 1;
        const memberBytes = comma + 2 + jsonEscapedContentUtf8Len(lastSeg) + 1 + newValBytes;
        updatedDocBytes = this.docBytes + memberBytes;
        plan = { kind: "obj-insert", target: curr, prevOwnCount };
      }
    } else {
      throw new PatchReplayError("NonContainerParent");
    }

    if (updatedDocBytes > this.limits.maxReplayDocBytes) {
      throw new PatchReplayError("MaxDocBytesExceeded");
    }

    if (plan.kind === "arr-insert") {
      this.shiftMeter.checkCanCharge(plan.shiftDelta);
    }

    // Phase 2: Prepare inverse entry and mutate with detached value clone
    const prevDocBytes = this.docBytes;
    const detachedVal = cloneJsonValue(op.value, this.recordClonedObjCount);
    let undo: UndoEntry | null = null;

    if (plan.kind === "obj-insert") {
      defineOwnDataProperty(plan.target, lastSeg, detachedVal);
      this.ownKeyCounts.set(plan.target, plan.prevOwnCount + 1);
      if (recordUndo) {
        undo = {
          kind: "remove-obj-key",
          target: plan.target,
          key: lastSeg,
          prevOwnCount: plan.prevOwnCount,
          prevDocBytes,
        };
      }
    } else if (plan.kind === "obj-overwrite") {
      defineOwnDataProperty(plan.target, lastSeg, detachedVal);
      if (recordUndo) {
        undo = {
          kind: "restore-obj-key",
          target: plan.target,
          key: lastSeg,
          prevVal: plan.prevVal,
          prevDocBytes,
        };
      }
    } else if (plan.kind === "arr-insert") {
      if (recordUndo) {
        undo = {
          kind: "remove-arr-idx",
          target: plan.target,
          pos: plan.pos,
          prevDocBytes,
        };
      }
      this.shiftMeter.charge(plan.shiftDelta);
      plan.target.splice(plan.pos, 0, detachedVal);
    } else {
      plan.target[plan.pos] = detachedVal;
      if (recordUndo) {
        undo = {
          kind: "restore-arr-idx",
          target: plan.target,
          pos: plan.pos,
          prevVal: plan.prevVal,
          prevDocBytes,
        };
      }
    }

    this.docBytes = updatedDocBytes;
    this.opsApplied += 1;
    return undo;
  }

  private undoEntry(entry: UndoEntry): void {
    this.opsApplied -= 1;
    if (entry.kind === "restore-root") {
      this.doc = entry.prevDoc;
      this.docBytes = entry.prevDocBytes;
      this.hasRootState = entry.prevHasRoot;
    } else if (entry.kind === "remove-obj-key") {
      Reflect.deleteProperty(entry.target, entry.key);
      this.ownKeyCounts.set(entry.target, entry.prevOwnCount);
      this.docBytes = entry.prevDocBytes;
    } else if (entry.kind === "restore-obj-key") {
      defineOwnDataProperty(entry.target, entry.key, entry.prevVal);
      this.docBytes = entry.prevDocBytes;
    } else if (entry.kind === "remove-arr-idx") {
      entry.target.splice(entry.pos, 1);
      this.docBytes = entry.prevDocBytes;
    } else {
      entry.target[entry.pos] = entry.prevVal;
      this.docBytes = entry.prevDocBytes;
    }
  }

  /**
   * Applies `ops` transactionally in place using a preallocated LIFO undo journal
   * (avoiding per-batch whole-document clones of untouched subtrees).
   *
   * Operations still decode paths, look up keys, validate and copy values, may
   * traverse a replaced or overwritten subtree for canonical byte accounting, and
   * shift displaced array suffix slots on non-append inserts. On error, executed
   * mutations are unwound in reverse while retaining spent shift charges (no
   * rollback refunds).
   */
  applyOps(ops: readonly PatchOp[]): void {
    if (ops.length === 0) return;
    if (this.opsApplied + ops.length > this.limits.maxReplayOps) {
      throw new PatchReplayError("MaxOpsExceeded");
    }
    if (ops.length === 1) {
      this.applyOp(ops[0]!);
      return;
    }

    const journal = new Array<UndoEntry>(ops.length - 1);
    let journalLen = 0;
    const lastIdx = ops.length - 1;
    try {
      for (let i = 0; i < ops.length; i += 1) {
        const entry = this.applyOpInternal(ops[i]!, i < lastIdx);
        if (entry !== null) {
          journal[journalLen] = entry;
          journalLen += 1;
        }
      }
    } catch (err) {
      for (let i = journalLen - 1; i >= 0; i -= 1) {
        this.undoEntry(journal[i]!);
      }
      throw err;
    }
  }
}

/**
 * Convenience single-shot helper returning a new owned, detached `JsonValue`
 * with `ops` applied.
 *
 * Note: To avoid mutating the caller's `doc`, this helper copies `doc` once (`O(|doc|)`).
 * Streaming consumers applying many incremental batches should reuse a single `ReplayEngine`
 * instance (`engine.applyOps(batch.ops)`) to avoid per-batch whole-document copies (each
 * operation still decodes paths, looks up keys, copies values, may traverse a replaced or
 * overwritten subtree for byte accounting, and shifts displaced array suffix slots within
 * the session's finite `maxArrayShifts` budget).
 */
export function applyPatchBatch(
  doc: JsonValue,
  ops: readonly PatchOp[],
  limits?: Partial<ReplayLimits>,
): JsonValue {
  const engine = new ReplayEngine(limits, { value: doc });
  engine.applyOps(ops);
  return engine.document;
}

export interface ReplayOptions {
  allowProvisional?: boolean;
  limits?: Partial<ReplayLimits>;
}

type FramingState =
  | { kind: "unknown" }
  | { kind: "single"; expectedSeq: number; sawAnyBatch: boolean; completed: boolean }
  | {
      kind: "multi";
      currentDocIndex: number;
      expectedSeq: number;
      currentDocCompleted: boolean;
    };

type ReplayerLifecycle =
  | { readonly kind: "open" }
  | { readonly kind: "failed"; readonly error: PatchReplayError }
  | { readonly kind: "closed" };

/**
 * Stateful, terminal validator and replayer for multi-batch / multi-document `PatchBatch` logs.
 *
 * Enforces a single monotone `maxArrayShifts` budget (configured only at
 * `options.limits.maxArrayShifts`) shared across all child document paths without
 * resetting on document, root, sequence, empty, or provisional boundaries.
 *
 * Lifecycle is a 3-state machine (`open`, `failed(firstError)`, `closed`):
 * - No live output is exposed before a successful `finish()`.
 * - On successful `finish()` (complete or allowed provisional), the replayer
 *   transitions to `closed` and relinquishes mutable ownership of returned
 *   documents; every subsequent `applyParsedBatch` or `finish` call throws
 *   `PatchReplayError` with code `"ReplayClosed"` without reading input.
 * - On any replay failure (including incomplete `finish()`), the replayer fuses
 *   permanently with its original `PatchReplayError`, returns zero documents,
 *   and rethrows that first error on every later call (`failed` takes precedence
 *   over `closed`).
 */
export class BatchLogReplayer {
  private readonly allowProvisional: boolean;
  private readonly limits: ResolvedReplayLimits;
  private readonly shiftMeter: ShiftMeter;
  private framing: FramingState = { kind: "unknown" };
  private totalOpsApplied = 0;
  private completedDocsBytes = 0;
  private activeEngine: ReplayEngine | null;
  private readonly completedDocs: JsonValue[] = [];
  private lifecycle: ReplayerLifecycle = { kind: "open" };

  constructor(options: ReplayOptions = {}) {
    let rawLimits: Partial<ReplayLimits> | undefined;
    try {
      if (options === null || typeof options !== "object" || Array.isArray(options)) {
        throw new ReplayConfigError("options must be an object or undefined");
      }
      if (Object.prototype.hasOwnProperty.call(options, "maxArrayShifts")) {
        throw new ReplayConfigError(
          "maxArrayShifts must be configured under options.limits.maxArrayShifts",
        );
      }
      rawLimits = options.limits;
    } catch (err) {
      if (err instanceof ReplayConfigError) {
        throw err;
      }
      throw new ReplayConfigError("failed to read replay options");
    }

    const resolved = resolveReplayLimits(rawLimits);
    this.allowProvisional = options.allowProvisional ?? false;
    this.limits = resolved;
    this.shiftMeter = new ShiftMeter(resolved.maxArrayShifts);
    this.activeEngine = this.createDocEngine();
  }

  private createDocEngine(): ReplayEngine {
    const remaining = Math.max(0, this.limits.maxReplayDocBytes - this.completedDocsBytes);
    const eng = createChildReplayEngine(this.limits, this.shiftMeter);
    eng.setMaxDocBytes(remaining);
    return eng;
  }

  private relinquishOwnedState(): void {
    this.completedDocs.length = 0;
    this.activeEngine = null;
  }

  private checkStateBeforeWork(): void {
    if (this.lifecycle.kind === "failed") {
      throw this.lifecycle.error;
    }
    if (this.lifecycle.kind === "closed") {
      throw new PatchReplayError("ReplayClosed", "replayer session is already closed");
    }
  }

  private fuse(err: PatchReplayError): never {
    this.lifecycle = { kind: "failed", error: err };
    this.relinquishOwnedState();
    throw err;
  }

  private static applyOpsFused(engine: ReplayEngine, ops: readonly PatchOp[]): void {
    for (let i = 0; i < ops.length; i += 1) {
      engine.applyOp(ops[i]!);
    }
  }

  applyParsedBatch(batch: PatchBatch): void {
    this.checkStateBeforeWork();
    try {
      this.applyParsedBatchInner(batch);
    } catch (err) {
      if (err instanceof PatchReplayError) {
        this.fuse(err);
      }
      const wrapped = new PatchReplayError(
        "InvalidBatchJson",
        err instanceof Error ? err.message : String(err),
      );
      this.fuse(wrapped);
    }
  }

  private applyParsedBatchInner(batch: PatchBatch): void {
    const active = this.activeEngine;
    if (active === null) {
      throw new PatchReplayError("ReplayClosed", "replayer session is already closed");
    }
    if (batch.seq === null || !Number.isSafeInteger(batch.seq) || batch.seq < 0) {
      throw new PatchReplayError("InvalidBatchSequence", "missing non-negative integer seq");
    }
    if (batch.phase === "provisional" && batch.ops.length === 0) {
      throw new PatchReplayError("InvalidBatchSequence", "provisional batch must not have empty ops");
    }
    if (this.totalOpsApplied + batch.ops.length > this.limits.maxReplayOps) {
      throw new PatchReplayError("MaxOpsExceeded");
    }

    const seq = batch.seq;
    const isComp = batch.phase === "complete";

    if (this.framing.kind === "unknown" && batch.docIndex === null) {
      if (seq !== 0) {
        throw new PatchReplayError("InvalidBatchSequence", `expected initial seq 0, got ${seq}`);
      }
      const working = this.createDocEngine();
      BatchLogReplayer.applyOpsFused(working, batch.ops);
      if (isComp && !working.hasRoot()) {
        throw new PatchReplayError(
          "InvalidBatchSequence",
          "complete batch on document with no root operation",
        );
      }
      this.activeEngine = working;
      this.totalOpsApplied += batch.ops.length;
      this.framing = { kind: "single", expectedSeq: 1, sawAnyBatch: true, completed: isComp };
      return;
    }

    if (this.framing.kind === "single" && batch.docIndex === null) {
      if (this.framing.completed) {
        throw new PatchReplayError("InvalidBatchSequence", "trailing batch after completion");
      }
      if (seq !== this.framing.expectedSeq) {
        throw new PatchReplayError(
          "InvalidBatchSequence",
          `expected seq ${this.framing.expectedSeq}, got ${seq}`,
        );
      }
      BatchLogReplayer.applyOpsFused(active, batch.ops);
      if (isComp && !active.hasRoot()) {
        throw new PatchReplayError("InvalidBatchSequence", "complete batch without root op");
      }
      this.totalOpsApplied += batch.ops.length;
      this.framing = {
        kind: "single",
        expectedSeq: this.framing.expectedSeq + 1,
        sawAnyBatch: this.framing.sawAnyBatch,
        completed: isComp,
      };
      return;
    }

    if (this.framing.kind === "single" && batch.docIndex !== null) {
      throw new PatchReplayError("InvalidBatchSequence", "cannot mix doc_index into single-doc log");
    }

    if (this.framing.kind === "unknown" && batch.docIndex !== null) {
      if (batch.docIndex !== 0 || seq !== 0) {
        throw new PatchReplayError("InvalidBatchSequence", "multi-doc log must start at doc_index 0, seq 0");
      }
      const working = this.createDocEngine();
      BatchLogReplayer.applyOpsFused(working, batch.ops);
      if (isComp && !working.hasRoot()) {
        throw new PatchReplayError("InvalidBatchSequence", "complete batch on doc_index 0 without root op");
      }
      this.totalOpsApplied += batch.ops.length;
      if (isComp) {
        const nextCum = this.completedDocsBytes + working.documentBytes;
        if (nextCum > this.limits.maxReplayDocBytes) {
          throw new PatchReplayError("MaxDocBytesExceeded");
        }
        this.completedDocsBytes = nextCum;
        this.completedDocs.push(working.document);
        this.activeEngine = this.createDocEngine();
      } else {
        this.activeEngine = working;
      }
      this.framing = {
        kind: "multi",
        currentDocIndex: 0,
        expectedSeq: 1,
        currentDocCompleted: isComp,
      };
      return;
    }

    if (this.framing.kind === "multi" && batch.docIndex === null) {
      throw new PatchReplayError("InvalidBatchSequence", "missing doc_index in multi-doc log");
    }

    if (this.framing.kind === "multi" && batch.docIndex !== null) {
      const { currentDocIndex, expectedSeq, currentDocCompleted } = this.framing;
      if (batch.docIndex === currentDocIndex) {
        if (currentDocCompleted) {
          throw new PatchReplayError("InvalidBatchSequence", "duplicate batch after doc completion");
        }
        if (seq !== expectedSeq) {
          throw new PatchReplayError("InvalidBatchSequence", `expected seq ${expectedSeq}, got ${seq}`);
        }
        BatchLogReplayer.applyOpsFused(active, batch.ops);
        if (isComp && !active.hasRoot()) {
          throw new PatchReplayError("InvalidBatchSequence", "complete batch without root op");
        }
        this.totalOpsApplied += batch.ops.length;
        if (isComp) {
          const nextCum = this.completedDocsBytes + active.documentBytes;
          if (nextCum > this.limits.maxReplayDocBytes) {
            throw new PatchReplayError("MaxDocBytesExceeded");
          }
          this.completedDocsBytes = nextCum;
          this.completedDocs.push(active.document);
          this.activeEngine = this.createDocEngine();
        }
        this.framing = {
          kind: "multi",
          currentDocIndex,
          expectedSeq: expectedSeq + 1,
          currentDocCompleted: isComp,
        };
        return;
      }

      if (batch.docIndex === currentDocIndex + 1) {
        if (!currentDocCompleted) {
          throw new PatchReplayError("InvalidBatchSequence", "next doc_index started before prior completed");
        }
        if (seq !== 0) {
          throw new PatchReplayError("InvalidBatchSequence", `expected seq 0, got ${seq}`);
        }
        const working = this.createDocEngine();
        BatchLogReplayer.applyOpsFused(working, batch.ops);
        if (isComp && !working.hasRoot()) {
          throw new PatchReplayError("InvalidBatchSequence", "complete batch without root op");
        }
        this.totalOpsApplied += batch.ops.length;
        if (isComp) {
          const nextCum = this.completedDocsBytes + working.documentBytes;
          if (nextCum > this.limits.maxReplayDocBytes) {
            throw new PatchReplayError("MaxDocBytesExceeded");
          }
          this.completedDocsBytes = nextCum;
          this.completedDocs.push(working.document);
          this.activeEngine = this.createDocEngine();
        } else {
          this.activeEngine = working;
        }
        this.framing = {
          kind: "multi",
          currentDocIndex: batch.docIndex,
          expectedSeq: 1,
          currentDocCompleted: isComp,
        };
        return;
      }

      throw new PatchReplayError(
        "InvalidBatchSequence",
        `non-monotone doc_index ${currentDocIndex} -> ${batch.docIndex}`,
      );
    }
  }

  /**
   * Finalizes the replay session, transitioning to terminal `closed` and
   * relinquishing mutable ownership before returning the delivered documents.
   * Any failure permanently fuses `failed(firstError)` with zero partial delivery.
   */
  finish(): JsonValue[] {
    this.checkStateBeforeWork();
    const active = this.activeEngine;
    if (active === null || this.framing.kind === "unknown") {
      this.fuse(new PatchReplayError("IncompleteStream"));
    }
    if (this.framing.kind === "single") {
      if (
        !this.framing.sawAnyBatch ||
        !active.hasRoot() ||
        (!this.framing.completed && !this.allowProvisional)
      ) {
        this.fuse(new PatchReplayError("IncompleteStream"));
      }
      const result: JsonValue[] = [active.document];
      this.lifecycle = { kind: "closed" };
      this.relinquishOwnedState();
      return result;
    }
    if (!this.framing.currentDocCompleted) {
      if (this.allowProvisional && active.hasRoot()) {
        const result: JsonValue[] = [...this.completedDocs, active.document];
        this.lifecycle = { kind: "closed" };
        this.relinquishOwnedState();
        return result;
      }
      this.fuse(new PatchReplayError("IncompleteStream"));
    }
    const result: JsonValue[] = [...this.completedDocs];
    this.lifecycle = { kind: "closed" };
    this.relinquishOwnedState();
    return result;
  }
}

export { isRawNumber };
