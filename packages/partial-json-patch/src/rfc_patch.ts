/**
 * Full RFC 6902 transactional patch execution (`add`, `remove`, `replace`,
 * `move`, `copy`, `test`), exact arbitrary-exponent decimal comparison
 * (`CanonicalDecimal`), linear-time two-phase bidirectional RFC 6902 diffing,
 * and RFC 7396 JSON Merge Patch.
 */

import { ParseError } from "./error.js";
import { PartialJsonPatcher } from "./index.js";
import {
  DEFAULT_REPLAY_LIMITS,
  PatchReplayError,
  ReplayConfigError,
  ShiftMeter,
  decodeRfc6901Pointer,
  parseCheckedArrayIndex,
  resolveReplayLimits,
  type ReplayLimits,
  type ResolvedReplayLimits,
} from "./patch.js";
import {
  RawNumber,
  canonicalUtf8ByteLength,
  cloneJsonValue,
  compareUnicodeCodePoints,
  containerDepth,
  defineOwnDataProperty,
  escapeJsonString,
  formatCanonicalNumber,
  getOwnDataProperty,
  hasOwnDataProperty,
  isPlainJsonObject,
  isRawNumber,
  jsonEscapedContentUtf8Len,
  jsonValueEquals,
  serializeCanonicalJson,
  sortedOwnDataKeys,
  type JsonArray,
  type JsonObject,
  type JsonValue,
} from "./value.js";

// ---------------------------------------------------------------------------
// Exact arbitrary-exponent decimal normalization (shared by RFC 6902 `test`
// and schema numeric bounds).
// ---------------------------------------------------------------------------

export type CanonicalDecimal =
  | { readonly kind: "zero" }
  | {
      readonly kind: "non-zero";
      readonly negative: boolean;
      readonly sigDigits: string;
      readonly scientificExp: bigint;
    };

const STRICT_RFC8259_NUMBER_RE =
  /^(-?)(0|[1-9][0-9]*)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]+))?$/;

/**
 * Parses a strict RFC 8259 ASCII JSON number lexeme into an overflow-free
 * normalized `CanonicalDecimal` without expanding digits.
 */
export function parseCanonicalDecimalLexeme(lexeme: string): CanonicalDecimal {
  const match = STRICT_RFC8259_NUMBER_RE.exec(lexeme);
  if (match === null) {
    throw new RangeError(`Invalid RFC 8259 number lexeme: ${JSON.stringify(lexeme)}`);
  }
  const negative = match[1] === "-";
  const intPart = match[2]!;
  const fracPart = match[3] ?? "";
  const expPart = match[4];
  const expVal = expPart !== undefined ? BigInt(expPart) : 0n;

  let firstIntNz = -1;
  for (let i = 0; i < intPart.length; i += 1) {
    if (intPart.charCodeAt(i) !== 0x30) {
      firstIntNz = i;
      break;
    }
  }
  if (firstIntNz !== -1) {
    const shift = BigInt(intPart.length - 1 - firstIntNz);
    let sig = intPart.slice(firstIntNz) + fracPart;
    let end = sig.length;
    while (end > 0 && sig.charCodeAt(end - 1) === 0x30) {
      end -= 1;
    }
    sig = sig.slice(0, end);
    return {
      kind: "non-zero",
      negative,
      sigDigits: sig,
      scientificExp: expVal + shift,
    };
  }

  let firstFracNz = -1;
  for (let i = 0; i < fracPart.length; i += 1) {
    if (fracPart.charCodeAt(i) !== 0x30) {
      firstFracNz = i;
      break;
    }
  }
  if (firstFracNz !== -1) {
    const shift = -BigInt(firstFracNz + 1);
    let sig = fracPart.slice(firstFracNz);
    let end = sig.length;
    while (end > 0 && sig.charCodeAt(end - 1) === 0x30) {
      end -= 1;
    }
    sig = sig.slice(0, end);
    return {
      kind: "non-zero",
      negative,
      sigDigits: sig,
      scientificExp: expVal + shift,
    };
  }

  return { kind: "zero" };
}

/**
 * Normalizes a JS finite `number` (via its ECMA-262 shortest round-trip decimal
 * string) or `RawNumber` into an exact `CanonicalDecimal`.
 */
export function canonicalDecimalFromJsonNumber(value: number | RawNumber): CanonicalDecimal {
  if (isRawNumber(value)) {
    return parseCanonicalDecimalLexeme(value.lexeme);
  }
  return parseCanonicalDecimalLexeme(formatCanonicalNumber(value));
}

/** Exact O(len) comparison returning `-1`, `0`, or `1`. */
export function cmpCanonicalDecimal(a: CanonicalDecimal, b: CanonicalDecimal): -1 | 0 | 1 {
  if (a.kind === "zero") {
    if (b.kind === "zero") {
      return 0;
    }
    return b.negative ? 1 : -1;
  }
  if (b.kind === "zero") {
    return a.negative ? -1 : 1;
  }
  if (a.negative !== b.negative) {
    return a.negative ? -1 : 1;
  }
  let mag: -1 | 0 | 1 = 0;
  if (a.scientificExp < b.scientificExp) {
    mag = -1;
  } else if (a.scientificExp > b.scientificExp) {
    mag = 1;
  } else if (a.sigDigits < b.sigDigits) {
    mag = -1;
  } else if (a.sigDigits > b.sigDigits) {
    mag = 1;
  }
  if (a.negative) {
    return mag === 0 ? 0 : mag === 1 ? -1 : 1;
  }
  return mag;
}

/** Returns `true` iff `d` represents an exact mathematical integer. */
export function isMathematicalInteger(d: CanonicalDecimal): boolean {
  if (d.kind === "zero") {
    return true;
  }
  return d.scientificExp >= BigInt(d.sigDigits.length - 1);
}

/**
 * Deterministic, locale-free canonical ASCII rendering matching Rust
 * `CanonicalDecimal::to_canonical_string` byte-for-byte.
 */
export function formatCanonicalDecimal(d: CanonicalDecimal): string {
  if (d.kind === "zero") {
    return "0";
  }
  const prefix = d.negative ? "-" : "";
  const sig = d.sigDigits;
  const k = sig.length;
  if (d.scientificExp >= -6n && d.scientificExp <= 20n) {
    const exp = Number(d.scientificExp);
    const n = exp + 1;
    if (k <= n && n <= 21) {
      return `${prefix}${sig}${"0".repeat(n - k)}`;
    }
    if (0 < n && n < k) {
      return `${prefix}${sig.slice(0, n)}.${sig.slice(n)}`;
    }
    if (-5 <= n && n <= 0) {
      return `${prefix}0.${"0".repeat(-n)}${sig}`;
    }
  }
  const mantissa = k > 1 ? `${sig.charAt(0)}.${sig.slice(1)}` : sig;
  const expSign = d.scientificExp >= 0n ? "+" : "";
  return `${prefix}${mantissa}e${expSign}${d.scientificExp.toString()}`;
}

/** Iterative RFC 6902 §4.6 equality using exact `CanonicalDecimal` numeric comparison. */
export function jsonRfc6902Equals(a: JsonValue, b: JsonValue): boolean {
  const stack: Array<[JsonValue, JsonValue]> = [[a, b]];
  while (stack.length > 0) {
    const [lhs, rhs] = stack.pop()!;
    if (lhs === null || rhs === null) {
      if (lhs !== rhs) return false;
      continue;
    }
    if (typeof lhs === "boolean" || typeof rhs === "boolean") {
      if (lhs !== rhs) return false;
      continue;
    }
    if (typeof lhs === "string" || typeof rhs === "string") {
      if (lhs !== rhs) return false;
      continue;
    }
    const lhsNum = typeof lhs === "number" || isRawNumber(lhs);
    const rhsNum = typeof rhs === "number" || isRawNumber(rhs);
    if (lhsNum || rhsNum) {
      if (!lhsNum || !rhsNum) return false;
      const da = canonicalDecimalFromJsonNumber(lhs as number | RawNumber);
      const db = canonicalDecimalFromJsonNumber(rhs as number | RawNumber);
      if (cmpCanonicalDecimal(da, db) !== 0) return false;
      continue;
    }
    if (Array.isArray(lhs) || Array.isArray(rhs)) {
      if (!Array.isArray(lhs) || !Array.isArray(rhs) || lhs.length !== rhs.length) {
        return false;
      }
      for (let i = 0; i < lhs.length; i += 1) {
        stack.push([lhs[i]!, rhs[i]!]);
      }
      continue;
    }
    if (!isPlainJsonObject(lhs) || !isPlainJsonObject(rhs)) {
      return false;
    }
    const keysA = sortedOwnDataKeys(lhs);
    const keysB = sortedOwnDataKeys(rhs);
    if (keysA.length !== keysB.length) {
      return false;
    }
    for (let i = 0; i < keysA.length; i += 1) {
      const k = keysA[i]!;
      if (k !== keysB[i]!) return false;
      stack.push([lhs[k]!, rhs[k]!]);
    }
  }
  return true;
}

function jsonRfc6902EqualsBudgeted(
  a: JsonValue,
  b: JsonValue,
  txStats: MutableFullPatchStats,
  maxTraversalNodes: number,
): boolean {
  const stack: Array<[JsonValue, JsonValue]> = [[a, b]];
  while (stack.length > 0) {
    chargeTraversalNode(txStats, maxTraversalNodes);
    const [lhs, rhs] = stack.pop()!;
    if (lhs === null || rhs === null) {
      if (lhs !== rhs) return false;
      continue;
    }
    if (typeof lhs === "boolean" || typeof rhs === "boolean") {
      if (lhs !== rhs) return false;
      continue;
    }
    if (typeof lhs === "string" || typeof rhs === "string") {
      if (lhs !== rhs) return false;
      continue;
    }
    const lhsNum = typeof lhs === "number" || isRawNumber(lhs);
    const rhsNum = typeof rhs === "number" || isRawNumber(rhs);
    if (lhsNum || rhsNum) {
      if (!lhsNum || !rhsNum) return false;
      const da = canonicalDecimalFromJsonNumber(lhs as number | RawNumber);
      const db = canonicalDecimalFromJsonNumber(rhs as number | RawNumber);
      if (cmpCanonicalDecimal(da, db) !== 0) return false;
      continue;
    }
    if (Array.isArray(lhs) || Array.isArray(rhs)) {
      if (!Array.isArray(lhs) || !Array.isArray(rhs) || lhs.length !== rhs.length) {
        return false;
      }
      for (let i = 0; i < lhs.length; i += 1) {
        stack.push([lhs[i]!, rhs[i]!]);
      }
      continue;
    }
    if (!isPlainJsonObject(lhs) || !isPlainJsonObject(rhs)) {
      return false;
    }
    const keysA = sortedOwnDataKeys(lhs);
    const keysB = sortedOwnDataKeys(rhs);
    if (keysA.length !== keysB.length) {
      return false;
    }
    for (let i = 0; i < keysA.length; i += 1) {
      const k = keysA[i]!;
      if (k !== keysB[i]!) return false;
      stack.push([lhs[k]!, rhs[k]!]);
    }
  }
  return true;
}

// ---------------------------------------------------------------------------
// Full RFC 6902 types, limits, stats, error codes, and parsing.
// ---------------------------------------------------------------------------

export interface FullAddPatchOp {
  readonly op: "add";
  readonly path: string;
  readonly value: JsonValue;
}

export interface FullRemovePatchOp {
  readonly op: "remove";
  readonly path: string;
}

export interface FullReplacePatchOp {
  readonly op: "replace";
  readonly path: string;
  readonly value: JsonValue;
}

export interface FullMovePatchOp {
  readonly op: "move";
  readonly from: string;
  readonly path: string;
}

export interface FullCopyPatchOp {
  readonly op: "copy";
  readonly from: string;
  readonly path: string;
}

export interface FullTestPatchOp {
  readonly op: "test";
  readonly path: string;
  readonly value: JsonValue;
}

export type FullPatchOp =
  | FullAddPatchOp
  | FullRemovePatchOp
  | FullReplacePatchOp
  | FullMovePatchOp
  | FullCopyPatchOp
  | FullTestPatchOp;

/** Default serialized output-byte cap for RFC 6902 diffing and serialization (256 MiB). */
export const DEFAULT_DIFF_MAX_OUTPUT_BYTES = 268_435_456;

function estimateFullPatchOpWireBytes(op: FullPatchOp): number {
  const valid = validateFullPatchOpShape(op, 0);
  switch (valid.op) {
    case "add":
      return 31 + jsonEscapedContentUtf8Len(valid.path) + canonicalUtf8ByteLength(valid.value);
    case "remove":
      return 25 + jsonEscapedContentUtf8Len(valid.path);
    case "replace":
      return 35 + jsonEscapedContentUtf8Len(valid.path) + canonicalUtf8ByteLength(valid.value);
    case "move":
      return (
        33 + jsonEscapedContentUtf8Len(valid.from) + jsonEscapedContentUtf8Len(valid.path)
      );
    case "copy":
      return (
        33 + jsonEscapedContentUtf8Len(valid.from) + jsonEscapedContentUtf8Len(valid.path)
      );
    case "test":
      return 32 + jsonEscapedContentUtf8Len(valid.path) + canonicalUtf8ByteLength(valid.value);
    default:
      throw new FullPatchError("InvalidPatchJson", "unsupported patch op");
  }
}

export function serializeFullPatchOp(op: FullPatchOp): string {
  const valid = validateFullPatchOpShape(op, 0);
  switch (valid.op) {
    case "add":
      return `{"op":"add","path":${escapeJsonString(valid.path)},"value":${serializeCanonicalJson(valid.value)}}`;
    case "remove":
      return `{"op":"remove","path":${escapeJsonString(valid.path)}}`;
    case "replace":
      return `{"op":"replace","path":${escapeJsonString(valid.path)},"value":${serializeCanonicalJson(valid.value)}}`;
    case "move":
      return `{"op":"move","from":${escapeJsonString(valid.from)},"path":${escapeJsonString(valid.path)}}`;
    case "copy":
      return `{"op":"copy","from":${escapeJsonString(valid.from)},"path":${escapeJsonString(valid.path)}}`;
    case "test":
      return `{"op":"test","path":${escapeJsonString(valid.path)},"value":${serializeCanonicalJson(valid.value)}}`;
    default:
      throw new FullPatchError("InvalidPatchJson", "unsupported patch op");
  }
}

export function serializeFullPatchOps(
  ops: readonly FullPatchOp[],
  maxOutputBytes: number = DEFAULT_DIFF_MAX_OUTPUT_BYTES,
): string {
  const cap = validateNonNegSafeInt(
    maxOutputBytes,
    "maxOutputBytes",
    DEFAULT_DIFF_MAX_OUTPUT_BYTES,
  );
  let totalBytes = 2; // "[]"
  if (totalBytes > cap) {
    throw new FullPatchError("MaxOutputBytesExceeded");
  }
  for (let i = 0; i < ops.length; i += 1) {
    const opBytes = estimateFullPatchOpWireBytes(ops[i]!);
    totalBytes += (i > 0 ? 1 : 0) + opBytes;
    if (totalBytes > cap) {
      throw new FullPatchError("MaxOutputBytesExceeded");
    }
  }
  try {
    const parts: string[] = new Array<string>(ops.length);
    for (let i = 0; i < ops.length; i += 1) {
      parts[i] = serializeFullPatchOp(ops[i]!);
    }
    return `[${parts.join(",")}]`;
  } catch (err) {
    if (err instanceof RangeError) {
      throw new FullPatchError("MaxOutputBytesExceeded", err.message);
    }
    throw err;
  }
}

export interface FullPatchLimits extends ReplayLimits {
  maxTxClonedBytes?: number | undefined;
  maxTxClonedNodes?: number | undefined;
  maxTxTraversalNodes?: number | undefined;
}

export const DEFAULT_FULL_PATCH_LIMITS: Readonly<
  Required<Omit<FullPatchLimits, "maxArrayShifts">> & { maxArrayShifts: number }
> = Object.freeze({
  maxReplayLineBytes: DEFAULT_REPLAY_LIMITS.maxReplayLineBytes,
  maxReplayOps: DEFAULT_REPLAY_LIMITS.maxReplayOps,
  maxDepth: DEFAULT_REPLAY_LIMITS.maxDepth,
  maxReplayDocBytes: DEFAULT_REPLAY_LIMITS.maxReplayDocBytes,
  maxArrayShifts: DEFAULT_REPLAY_LIMITS.maxArrayShifts,
  maxTxClonedBytes: DEFAULT_REPLAY_LIMITS.maxReplayDocBytes,
  maxTxClonedNodes: 1_000_000,
  maxTxTraversalNodes: 4_000_000,
});

interface ResolvedFullPatchLimits extends ResolvedReplayLimits {
  maxTxClonedBytes: number;
  maxTxClonedNodes: number;
  maxTxTraversalNodes: number;
}

function validateNonNegSafeInt(raw: unknown, fieldName: string, fallback: number): number {
  if (raw === undefined) {
    return fallback;
  }
  if (
    typeof raw !== "number" ||
    !Number.isFinite(raw) ||
    !Number.isSafeInteger(raw) ||
    raw < 0
  ) {
    throw new ReplayConfigError(`${fieldName} must be a non-negative safe integer`);
  }
  return raw === 0 ? 0 : raw;
}

function resolveFullPatchLimits(
  limits: Partial<FullPatchLimits> | undefined,
): ResolvedFullPatchLimits {
  const base = resolveReplayLimits(limits);
  if (limits === undefined) {
    return {
      ...base,
      maxTxClonedBytes: base.maxReplayDocBytes,
      maxTxClonedNodes: DEFAULT_FULL_PATCH_LIMITS.maxTxClonedNodes,
      maxTxTraversalNodes: DEFAULT_FULL_PATCH_LIMITS.maxTxTraversalNodes,
    };
  }
  const rec = limits as Record<string, unknown>;
  const maxTxClonedBytes = Object.prototype.hasOwnProperty.call(limits, "maxTxClonedBytes")
    ? validateNonNegSafeInt(rec["maxTxClonedBytes"], "maxTxClonedBytes", base.maxReplayDocBytes)
    : base.maxReplayDocBytes;
  const maxTxClonedNodes = Object.prototype.hasOwnProperty.call(limits, "maxTxClonedNodes")
    ? validateNonNegSafeInt(
        rec["maxTxClonedNodes"],
        "maxTxClonedNodes",
        DEFAULT_FULL_PATCH_LIMITS.maxTxClonedNodes,
      )
    : DEFAULT_FULL_PATCH_LIMITS.maxTxClonedNodes;
  const maxTxTraversalNodes = Object.prototype.hasOwnProperty.call(limits, "maxTxTraversalNodes")
    ? validateNonNegSafeInt(
        rec["maxTxTraversalNodes"],
        "maxTxTraversalNodes",
        DEFAULT_FULL_PATCH_LIMITS.maxTxTraversalNodes,
      )
    : DEFAULT_FULL_PATCH_LIMITS.maxTxTraversalNodes;
  return {
    ...base,
    maxTxClonedBytes,
    maxTxClonedNodes,
    maxTxTraversalNodes,
  };
}

export interface FullPatchStats {
  readonly clonedBytes: number;
  readonly clonedNodes: number;
  readonly traversalNodes: number;
  readonly arrayShifts: number;
}

interface MutableFullPatchStats {
  clonedBytes: number;
  clonedNodes: number;
  traversalNodes: number;
  arrayShifts: number;
}

export type FullPatchErrorCode =
  | "InvalidPointer"
  | "InvalidArrayIndex"
  | "ArrayIndexOutOfBounds"
  | "MissingParentPointer"
  | "NonContainerParent"
  | "MissingTargetKey"
  | "SourceNotFound"
  | "CannotRemoveRoot"
  | "MoveIntoDescendant"
  | "TestFailed"
  | "MaxOpsExceeded"
  | "MaxDepthExceeded"
  | "MaxDocBytesExceeded"
  | "MaxArrayShiftsExceeded"
  | "MaxTxClonedBytesExceeded"
  | "MaxTxClonedNodesExceeded"
  | "MaxTxTraversalNodesExceeded"
  | "MaxOutputBytesExceeded"
  | "MergePatchNullValueAmbiguity"
  | "InvalidPatchJson";

export class FullPatchError extends Error {
  readonly code: FullPatchErrorCode;
  readonly opIndex: number | undefined;
  readonly path: string | undefined;
  readonly from: string | undefined;

  constructor(
    code: FullPatchErrorCode,
    detail?: string,
    extra?: { opIndex?: number; path?: string; from?: string },
  ) {
    super(detail ? `${code}: ${detail}` : code);
    this.name = "FullPatchError";
    this.code = code;
    this.opIndex = extra?.opIndex;
    this.path = extra?.path;
    this.from = extra?.from;
  }

  isLimitError(): boolean {
    return (
      this.code === "MaxOpsExceeded" ||
      this.code === "MaxDepthExceeded" ||
      this.code === "MaxDocBytesExceeded" ||
      this.code === "MaxArrayShiftsExceeded" ||
      this.code === "MaxTxClonedBytesExceeded" ||
      this.code === "MaxTxClonedNodesExceeded" ||
      this.code === "MaxTxTraversalNodesExceeded" ||
      this.code === "MaxOutputBytesExceeded"
    );
  }
}

function validateFullPatchOpShape(raw: unknown, opIndex: number): FullPatchOp {
  if (!isPlainJsonObject(raw)) {
    throw new FullPatchError("InvalidPatchJson", `op ${opIndex} must be a JSON object`, {
      opIndex,
    });
  }
  const opVal = getOwnDataProperty(raw, "op");
  if (typeof opVal !== "string") {
    throw new FullPatchError("InvalidPatchJson", `op ${opIndex} requires string 'op' member`, {
      opIndex,
    });
  }
  const rawPath = getOwnDataProperty(raw, "path");
  const pathExtra = typeof rawPath === "string" ? { opIndex, path: rawPath } : { opIndex };
  if (
    opVal !== "add" &&
    opVal !== "remove" &&
    opVal !== "replace" &&
    opVal !== "move" &&
    opVal !== "copy" &&
    opVal !== "test"
  ) {
    throw new FullPatchError(
      "InvalidPatchJson",
      `op ${opIndex} has unsupported op ${JSON.stringify(opVal)}`,
      pathExtra,
    );
  }
  if (typeof rawPath !== "string") {
    throw new FullPatchError("InvalidPatchJson", `op ${opIndex} requires string 'path' member`, {
      opIndex,
    });
  }
  switch (opVal) {
    case "add":
    case "replace":
    case "test":
      if (!hasOwnDataProperty(raw, "value") || raw["value"] === undefined) {
        throw new FullPatchError(
          "InvalidPatchJson",
          `op ${opIndex} ('${opVal}') requires 'value' member`,
          { opIndex, path: rawPath },
        );
      }
      return raw as unknown as FullPatchOp;
    case "remove":
      return raw as unknown as FullPatchOp;
    case "move":
    case "copy": {
      const fromVal = getOwnDataProperty(raw, "from");
      if (typeof fromVal !== "string") {
        throw new FullPatchError(
          "InvalidPatchJson",
          `op ${opIndex} ('${opVal}') requires string 'from' member`,
          { opIndex, path: rawPath },
        );
      }
      return raw as unknown as FullPatchOp;
    }
  }
}

function mapReplayErrorToFull(err: unknown): FullPatchError {
  if (err instanceof FullPatchError) {
    return err;
  }
  if (err instanceof PatchReplayError) {
    switch (err.code) {
      case "InvalidPointer":
        return new FullPatchError("InvalidPointer", err.message);
      case "InvalidArrayIndex":
        return new FullPatchError("InvalidArrayIndex", err.message);
      case "ArrayIndexOutOfBounds":
        return new FullPatchError("ArrayIndexOutOfBounds", err.message);
      case "MissingParentPointer":
        return new FullPatchError("MissingParentPointer", err.message);
      case "NonContainerParent":
        return new FullPatchError("NonContainerParent", err.message);
      case "MissingTargetKey":
        return new FullPatchError("MissingTargetKey", err.message);
      case "MaxOpsExceeded":
        return new FullPatchError("MaxOpsExceeded", err.message);
      case "MaxDepthExceeded":
        return new FullPatchError("MaxDepthExceeded", err.message);
      case "MaxDocBytesExceeded":
        return new FullPatchError("MaxDocBytesExceeded", err.message);
      case "MaxArrayShiftsExceeded":
        return new FullPatchError("MaxArrayShiftsExceeded", err.message);
      default:
        return new FullPatchError("InvalidPatchJson", err.message);
    }
  }
  return new FullPatchError("InvalidPatchJson", String(err));
}

function decodePointerOrThrow(pointer: string): string[] {
  try {
    return decodeRfc6901Pointer(pointer);
  } catch (err) {
    throw mapReplayErrorToFull(err);
  }
}

function parseArrayIndexOrThrow(seg: string, allowDashAppend: boolean) {
  try {
    return parseCheckedArrayIndex(seg, allowDashAppend);
  } catch (err) {
    throw mapReplayErrorToFull(err);
  }
}

/**
 * Parses an RFC 6902 JSON Patch document via the internal `PartialJsonPatcher`
 * (`raw-lexeme` + `reject-duplicate`), following RFC 6902 §4 / Appendix A.11.
 */
export function parseFullPatchJson(
  input: Uint8Array | string,
  limits?: Partial<FullPatchLimits>,
): FullPatchOp[] {
  const resolved = resolveFullPatchLimits(limits);
  const maxInput = Math.max(1, resolved.maxReplayLineBytes);
  const patcher = new PartialJsonPatcher({
    outputMode: "events-only",
    stringEmitMode: { kind: "atomic" },
    duplicateKeyPolicy: "reject-duplicate",
    numberMode: "raw-lexeme",
    retainDocumentTree: true,
    allowUtf8Bom: false,
    limits: {
      maxDepth: resolved.maxDepth + 4,
      maxStringBytes: maxInput,
      maxNumberBytes: 4096,
      maxObjectKeys: 65_536,
      maxPointerBytes: 65_536,
      maxTotalInputBytes: maxInput,
      maxSseLineBytes: 262_144,
      maxSseEventBytes: 16_777_216,
      maxEmittedBytes: Number.MAX_SAFE_INTEGER,
    },
  });

  let root: JsonValue;
  try {
    if (typeof input === "string") {
      patcher.pushText(input);
    } else {
      patcher.push(input);
    }
    const done = patcher.finish();
    root = done.document!.value;
  } catch (err) {
    if (err instanceof ParseError) {
      if (err.code === "MaxDepthExceeded") {
        throw new FullPatchError("MaxDepthExceeded", err.message);
      }
      if (err.code === "MaxInputBytesExceeded") {
        throw new FullPatchError("MaxDocBytesExceeded", err.message);
      }
      throw new FullPatchError("InvalidPatchJson", err.message);
    }
    throw new FullPatchError("InvalidPatchJson", String(err));
  }

  if (!Array.isArray(root)) {
    throw new FullPatchError("InvalidPatchJson", "patch document must be a JSON array");
  }
  if (root.length > resolved.maxReplayOps) {
    throw new FullPatchError("MaxOpsExceeded");
  }

  const ops: FullPatchOp[] = [];
  for (let idx = 0; idx < root.length; idx += 1) {
    const item = root[idx]!;
    if (!isPlainJsonObject(item)) {
      throw new FullPatchError("InvalidPatchJson", `op ${idx} must be a JSON object`);
    }
    const opVal = getOwnDataProperty(item, "op");
    if (typeof opVal !== "string") {
      throw new FullPatchError("InvalidPatchJson", `op ${idx} requires string 'op' member`);
    }
    const pathVal = getOwnDataProperty(item, "path");
    if (typeof pathVal !== "string") {
      throw new FullPatchError("InvalidPatchJson", `op ${idx} requires string 'path' member`);
    }

    switch (opVal) {
      case "add": {
        if (!hasOwnDataProperty(item, "value")) {
          throw new FullPatchError("InvalidPatchJson", `op ${idx} ('add') requires 'value' member`);
        }
        ops.push({ op: "add", path: pathVal, value: item["value"]! });
        break;
      }
      case "remove": {
        ops.push({ op: "remove", path: pathVal });
        break;
      }
      case "replace": {
        if (!hasOwnDataProperty(item, "value")) {
          throw new FullPatchError(
            "InvalidPatchJson",
            `op ${idx} ('replace') requires 'value' member`,
          );
        }
        ops.push({ op: "replace", path: pathVal, value: item["value"]! });
        break;
      }
      case "move": {
        const fromVal = getOwnDataProperty(item, "from");
        if (typeof fromVal !== "string") {
          throw new FullPatchError(
            "InvalidPatchJson",
            `op ${idx} ('move') requires string 'from' member`,
          );
        }
        ops.push({ op: "move", from: fromVal, path: pathVal });
        break;
      }
      case "copy": {
        const fromVal = getOwnDataProperty(item, "from");
        if (typeof fromVal !== "string") {
          throw new FullPatchError(
            "InvalidPatchJson",
            `op ${idx} ('copy') requires string 'from' member`,
          );
        }
        ops.push({ op: "copy", from: fromVal, path: pathVal });
        break;
      }
      case "test": {
        if (!hasOwnDataProperty(item, "value")) {
          throw new FullPatchError(
            "InvalidPatchJson",
            `op ${idx} ('test') requires 'value' member`,
          );
        }
        ops.push({ op: "test", path: pathVal, value: item["value"]! });
        break;
      }
      default:
        throw new FullPatchError(
          "InvalidPatchJson",
          `op ${idx} has unsupported op ${JSON.stringify(opVal)}`,
        );
    }
  }
  return ops;
}

// ---------------------------------------------------------------------------
// Bounded subtree measurement helpers.
// ---------------------------------------------------------------------------

function chargeTraversalNode(
  txStats: MutableFullPatchStats,
  maxTraversalNodes: number,
): void {
  const next = txStats.traversalNodes + 1;
  if (next > maxTraversalNodes) {
    throw new FullPatchError("MaxTxTraversalNodesExceeded");
  }
  txStats.traversalNodes = next;
}

interface SubtreeMetrics {
  readonly canonicalBytes: number;
  readonly nodes: number;
  readonly containerDepth: number;
}

function measureSubtreeBudgeted(
  root: JsonValue,
  txStats: MutableFullPatchStats,
  maxTraversalNodes: number,
): SubtreeMetrics {
  let canonicalBytes = 0;
  let nodes = 0;
  let maxDepth = 0;
  const stack: Array<{ node: JsonValue; depthAbove: number }> = [{ node: root, depthAbove: 0 }];

  while (stack.length > 0) {
    chargeTraversalNode(txStats, maxTraversalNodes);
    const { node, depthAbove } = stack.pop()!;
    nodes += 1;
    if (node === null) {
      canonicalBytes += 4;
    } else if (node === true) {
      canonicalBytes += 4;
    } else if (node === false) {
      canonicalBytes += 5;
    } else if (typeof node === "number" || isRawNumber(node)) {
      canonicalBytes += formatCanonicalNumber(node).length;
    } else if (typeof node === "string") {
      canonicalBytes += 2 + jsonEscapedContentUtf8Len(node);
    } else if (Array.isArray(node)) {
      const d = depthAbove + 1;
      if (d > maxDepth) maxDepth = d;
      canonicalBytes += 2;
      if (node.length > 1) canonicalBytes += node.length - 1;
      for (let i = 0; i < node.length; i += 1) {
        stack.push({ node: node[i]!, depthAbove: d });
      }
    } else if (isPlainJsonObject(node)) {
      const d = depthAbove + 1;
      if (d > maxDepth) maxDepth = d;
      canonicalBytes += 2;
      const keys = Object.keys(node);
      let ownCount = 0;
      for (let i = 0; i < keys.length; i += 1) {
        const k = keys[i]!;
        if (!hasOwnDataProperty(node, k)) continue;
        ownCount += 1;
        canonicalBytes += 2 + jsonEscapedContentUtf8Len(k) + 1;
        stack.push({ node: node[k]!, depthAbove: d });
      }
      if (ownCount > 1) canonicalBytes += ownCount - 1;
    } else {
      throw new TypeError("Unsupported non-JSON value in measureSubtreeBudgeted");
    }
  }

  return { canonicalBytes, nodes, containerDepth: maxDepth };
}

function measureContainerDepthBudgeted(
  root: JsonValue,
  txStats: MutableFullPatchStats,
  maxTraversalNodes: number,
): number {
  let maxDepth = 0;
  const stack: Array<{ node: JsonValue; depthAbove: number }> = [{ node: root, depthAbove: 0 }];
  while (stack.length > 0) {
    chargeTraversalNode(txStats, maxTraversalNodes);
    const { node, depthAbove } = stack.pop()!;
    if (Array.isArray(node)) {
      const d = depthAbove + 1;
      if (d > maxDepth) maxDepth = d;
      for (let i = 0; i < node.length; i += 1) {
        const child = node[i]!;
        if (typeof child === "object" && child !== null && !isRawNumber(child)) {
          stack.push({ node: child, depthAbove: d });
        } else {
          chargeTraversalNode(txStats, maxTraversalNodes);
        }
      }
    } else if (isPlainJsonObject(node)) {
      const d = depthAbove + 1;
      if (d > maxDepth) maxDepth = d;
      const keys = Object.keys(node);
      for (let i = 0; i < keys.length; i += 1) {
        const k = keys[i]!;
        if (!hasOwnDataProperty(node, k)) continue;
        const child = node[k]!;
        if (typeof child === "object" && child !== null && !isRawNumber(child)) {
          stack.push({ node: child, depthAbove: d });
        } else {
          chargeTraversalNode(txStats, maxTraversalNodes);
        }
      }
    }
  }
  return maxDepth;
}

// ---------------------------------------------------------------------------
// Transactional full 6-op RFC 6902 engine.
// ---------------------------------------------------------------------------

type SlotTarget =
  | { readonly kind: "obj"; readonly parent: JsonObject; readonly key: string }
  | { readonly kind: "arr"; readonly parent: JsonArray; readonly pos: number };

type FullUndoEntry =
  | { readonly kind: "noop" }
  | {
      readonly kind: "restore-root";
      readonly prevDoc: JsonValue;
      readonly prevDocBytes: number;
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
      readonly prevOwnCount: number;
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
    }
  | {
      readonly kind: "insert-arr-idx";
      readonly target: JsonArray;
      readonly pos: number;
      readonly prevVal: JsonValue;
      readonly prevDocBytes: number;
    }
  | {
      readonly kind: "move-back";
      readonly fromSlot: SlotTarget;
      readonly fromPrevOwnCount: number;
      readonly toSlot: SlotTarget;
      readonly toPrevOwnCount: number;
      readonly hadOverwritten: boolean;
      readonly overwritten: JsonValue | undefined;
      readonly prevDocBytes: number;
    }
  | {
      readonly kind: "move-to-root-back";
      readonly priorRootWithoutV: JsonValue;
      readonly fromSlot: SlotTarget;
      readonly fromPrevOwnCount: number;
      readonly prevDocBytes: number;
    };

/**
 * Bounded, non-recursive, transactional full RFC 6902 patch executor supporting
 * `add`, `remove`, `replace`, `move`, `copy`, and `test`.
 */
export class FullPatchEngine {
  private doc: JsonValue;
  private docBytes: number;
  private opsApplied = 0;
  private readonly limits: ResolvedFullPatchLimits;
  private readonly shiftMeter: ShiftMeter;
  private readonly ownKeyCounts = new WeakMap<JsonObject, number>();
  private readonly recordClonedObjCount = (obj: JsonObject, ownKeyCount: number): void => {
    this.ownKeyCounts.set(obj, ownKeyCount);
  };
  private lastStats: FullPatchStats = {
    clonedBytes: 0,
    clonedNodes: 0,
    traversalNodes: 0,
    arrayShifts: 0,
  };

  constructor(initialDoc: JsonValue, limits?: Partial<FullPatchLimits>) {
    const resolved = resolveFullPatchLimits(limits);
    this.limits = resolved;
    this.shiftMeter = new ShiftMeter(resolved.maxArrayShifts);

    const cloned = cloneJsonValue(initialDoc, this.recordClonedObjCount);
    if (containerDepth(cloned) > this.limits.maxDepth) {
      throw new FullPatchError("MaxDepthExceeded");
    }
    const initBytes = canonicalUtf8ByteLength(cloned);
    if (initBytes > this.limits.maxReplayDocBytes) {
      throw new FullPatchError("MaxDocBytesExceeded");
    }
    this.doc = cloned;
    this.docBytes = initBytes;
  }

  get document(): JsonValue {
    return this.doc;
  }

  get documentBytes(): number {
    return this.docBytes;
  }

  get appliedCount(): number {
    return this.opsApplied;
  }

  lastTxStats(): FullPatchStats {
    return { ...this.lastStats };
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

  applyOp(op: FullPatchOp): void {
    const txStats: MutableFullPatchStats = {
      clonedBytes: 0,
      clonedNodes: 0,
      traversalNodes: 0,
      arrayShifts: 0,
    };
    try {
      this.applyOpInner(op, 0, false, txStats);
    } finally {
      this.lastStats = { ...txStats };
    }
  }

  applyOps(ops: readonly FullPatchOp[]): void {
    const txStats: MutableFullPatchStats = {
      clonedBytes: 0,
      clonedNodes: 0,
      traversalNodes: 0,
      arrayShifts: 0,
    };
    if (!Array.isArray(ops)) {
      this.lastStats = { ...txStats };
      throw new FullPatchError("InvalidPatchJson", "ops must be an array");
    }
    if (ops.length === 0) {
      this.lastStats = { ...txStats };
      return;
    }
    if (this.opsApplied + ops.length > this.limits.maxReplayOps) {
      this.lastStats = { ...txStats };
      throw new FullPatchError("MaxOpsExceeded");
    }
    for (let idx = 0; idx < ops.length; idx += 1) {
      validateFullPatchOpShape(ops[idx], idx);
    }
    if (ops.length === 1) {
      try {
        this.applyOpInner(ops[0]!, 0, false, txStats);
      } finally {
        this.lastStats = { ...txStats };
      }
      return;
    }

    const journal: FullUndoEntry[] = [];
    const lastIdx = ops.length - 1;
    try {
      for (let idx = 0; idx < ops.length; idx += 1) {
        const entry = this.applyOpInner(ops[idx]!, idx, idx < lastIdx, txStats);
        if (entry !== null) {
          journal.push(entry);
        }
      }
    } catch (err) {
      for (let j = journal.length - 1; j >= 0; j -= 1) {
        this.undoEntry(journal[j]!);
      }
      throw err;
    } finally {
      this.lastStats = { ...txStats };
    }
  }

  private applyOpInner(
    op: FullPatchOp,
    opIndex: number,
    recordUndo: boolean,
    txStats: MutableFullPatchStats,
  ): FullUndoEntry | null {
    const validOp = validateFullPatchOpShape(op, opIndex);
    if (this.opsApplied + 1 > this.limits.maxReplayOps) {
      throw new FullPatchError("MaxOpsExceeded");
    }
    switch (validOp.op) {
      case "add":
        return this.applyAddOrReplace(false, validOp.path, validOp.value, recordUndo, txStats);
      case "replace":
        return this.applyAddOrReplace(true, validOp.path, validOp.value, recordUndo, txStats);
      case "remove":
        return this.applyRemove(validOp.path, recordUndo, txStats);
      case "copy":
        return this.applyCopy(validOp.from, validOp.path, recordUndo, txStats);
      case "move":
        return this.applyMove(validOp.from, validOp.path, recordUndo, txStats);
      case "test":
        return this.applyTest(validOp.path, validOp.value, opIndex, recordUndo, txStats);
      default:
        throw new FullPatchError("InvalidPatchJson", `op ${opIndex} has unsupported op`, {
          opIndex,
        });
    }
  }

  private navigateParent(parentSegs: readonly string[]): JsonValue {
    let curr: JsonValue = this.doc;
    for (let i = 0; i < parentSegs.length; i += 1) {
      const seg = parentSegs[i]!;
      if (Array.isArray(curr)) {
        const parsed = parseArrayIndexOrThrow(seg, false);
        if (parsed.kind !== "at") {
          throw new FullPatchError("InvalidArrayIndex");
        }
        if (parsed.index >= curr.length) {
          throw new FullPatchError("ArrayIndexOutOfBounds");
        }
        curr = curr[parsed.index]!;
      } else if (isPlainJsonObject(curr)) {
        const next = getOwnDataProperty(curr, seg);
        if (next === undefined) {
          throw new FullPatchError("MissingParentPointer");
        }
        curr = next;
      } else {
        throw new FullPatchError("NonContainerParent");
      }
    }
    return curr;
  }

  private lookupSource(segments: readonly string[], rawFrom: string): JsonValue {
    let curr: JsonValue = this.doc;
    for (let i = 0; i < segments.length; i += 1) {
      const seg = segments[i]!;
      if (Array.isArray(curr)) {
        const parsed = parseArrayIndexOrThrow(seg, false);
        if (parsed.kind !== "at") {
          throw new FullPatchError("InvalidArrayIndex");
        }
        if (parsed.index >= curr.length) {
          throw new FullPatchError("SourceNotFound", `source not found: ${rawFrom}`, {
            from: rawFrom,
          });
        }
        curr = curr[parsed.index]!;
      } else if (isPlainJsonObject(curr)) {
        const next = getOwnDataProperty(curr, seg);
        if (next === undefined) {
          throw new FullPatchError("SourceNotFound", `source not found: ${rawFrom}`, {
            from: rawFrom,
          });
        }
        curr = next;
      } else {
        throw new FullPatchError("SourceNotFound", `source not found: ${rawFrom}`, {
          from: rawFrom,
        });
      }
    }
    return curr;
  }

  private lookupTestTarget(segments: readonly string[]): { found: boolean; value: JsonValue } {
    let curr: JsonValue = this.doc;
    for (let i = 0; i < segments.length; i += 1) {
      const seg = segments[i]!;
      if (Array.isArray(curr)) {
        const parsed = parseArrayIndexOrThrow(seg, false);
        if (parsed.kind !== "at") {
          throw new FullPatchError("InvalidArrayIndex");
        }
        if (parsed.index >= curr.length) {
          return { found: false, value: null };
        }
        curr = curr[parsed.index]!;
      } else if (isPlainJsonObject(curr)) {
        if (!hasOwnDataProperty(curr, seg)) {
          return { found: false, value: null };
        }
        curr = curr[seg]!;
      } else {
        return { found: false, value: null };
      }
    }
    return { found: true, value: curr };
  }

  private checkShift(delta: number): void {
    try {
      this.shiftMeter.checkCanCharge(delta);
    } catch (err) {
      throw mapReplayErrorToFull(err);
    }
  }

  private chargeShift(delta: number, txStats: MutableFullPatchStats): void {
    try {
      this.shiftMeter.charge(delta);
    } catch (err) {
      throw mapReplayErrorToFull(err);
    }
    txStats.arrayShifts += delta;
  }

  private applyAddOrReplace(
    isReplace: boolean,
    path: string,
    newVal: JsonValue,
    recordUndo: boolean,
    txStats: MutableFullPatchStats,
  ): FullUndoEntry | null {
    const segments = decodePointerOrThrow(path);
    const metrics = measureSubtreeBudgeted(newVal, txStats, this.limits.maxTxTraversalNodes);
    if (segments.length + metrics.containerDepth > this.limits.maxDepth) {
      throw new FullPatchError("MaxDepthExceeded");
    }

    if (segments.length === 0) {
      if (metrics.canonicalBytes > this.limits.maxReplayDocBytes) {
        throw new FullPatchError("MaxDocBytesExceeded");
      }
      const prevDoc = this.doc;
      const prevDocBytes = this.docBytes;
      this.doc = cloneJsonValue(newVal, this.recordClonedObjCount);
      this.docBytes = metrics.canonicalBytes;
      this.opsApplied += 1;
      return recordUndo ? { kind: "restore-root", prevDoc, prevDocBytes } : null;
    }

    const parentSegs = segments.slice(0, segments.length - 1);
    const lastSeg = segments[segments.length - 1]!;
    const parent = this.navigateParent(parentSegs);

    if (isPlainJsonObject(parent)) {
      const prevOwnCount = this.getObjectOwnKeyCount(parent);
      const exists = hasOwnDataProperty(parent, lastSeg);
      if (exists) {
        const oldMetrics = measureSubtreeBudgeted(
          parent[lastSeg]!,
          txStats,
          this.limits.maxTxTraversalNodes,
        );
        const newDocBytes = this.docBytes - oldMetrics.canonicalBytes + metrics.canonicalBytes;
        if (newDocBytes > this.limits.maxReplayDocBytes) {
          throw new FullPatchError("MaxDocBytesExceeded");
        }
        const prevVal = parent[lastSeg]!;
        const prevDocBytes = this.docBytes;
        defineOwnDataProperty(parent, lastSeg, cloneJsonValue(newVal, this.recordClonedObjCount));
        this.docBytes = newDocBytes;
        this.opsApplied += 1;
        return recordUndo
          ? {
              kind: "restore-obj-key",
              target: parent,
              key: lastSeg,
              prevVal,
              prevOwnCount,
              prevDocBytes,
            }
          : null;
      }
      if (isReplace) {
        throw new FullPatchError("MissingTargetKey");
      }
      const comma = prevOwnCount === 0 ? 0 : 1;
      const memberBytes =
        comma + 2 + jsonEscapedContentUtf8Len(lastSeg) + 1 + metrics.canonicalBytes;
      const newDocBytes = this.docBytes + memberBytes;
      if (newDocBytes > this.limits.maxReplayDocBytes) {
        throw new FullPatchError("MaxDocBytesExceeded");
      }
      const prevDocBytes = this.docBytes;
      defineOwnDataProperty(parent, lastSeg, cloneJsonValue(newVal, this.recordClonedObjCount));
      this.ownKeyCounts.set(parent, prevOwnCount + 1);
      this.docBytes = newDocBytes;
      this.opsApplied += 1;
      return recordUndo
        ? {
            kind: "remove-obj-key",
            target: parent,
            key: lastSeg,
            prevOwnCount,
            prevDocBytes,
          }
        : null;
    }

    if (Array.isArray(parent)) {
      if (isReplace) {
        const parsed = parseArrayIndexOrThrow(lastSeg, false);
        if (parsed.kind !== "at") {
          throw new FullPatchError("InvalidArrayIndex");
        }
        if (parsed.index >= parent.length) {
          throw new FullPatchError("ArrayIndexOutOfBounds");
        }
        const oldMetrics = measureSubtreeBudgeted(
          parent[parsed.index]!,
          txStats,
          this.limits.maxTxTraversalNodes,
        );
        const newDocBytes = this.docBytes - oldMetrics.canonicalBytes + metrics.canonicalBytes;
        if (newDocBytes > this.limits.maxReplayDocBytes) {
          throw new FullPatchError("MaxDocBytesExceeded");
        }
        const prevVal = parent[parsed.index]!;
        const prevDocBytes = this.docBytes;
        parent[parsed.index] = cloneJsonValue(newVal, this.recordClonedObjCount);
        this.docBytes = newDocBytes;
        this.opsApplied += 1;
        return recordUndo
          ? {
              kind: "restore-arr-idx",
              target: parent,
              pos: parsed.index,
              prevVal,
              prevDocBytes,
            }
          : null;
      }

      const preLen = parent.length;
      const parsed = parseArrayIndexOrThrow(lastSeg, true);
      const pos = parsed.kind === "append" ? preLen : parsed.index;
      if (pos > preLen) {
        throw new FullPatchError("ArrayIndexOutOfBounds");
      }
      const comma = preLen === 0 ? 0 : 1;
      const newDocBytes = this.docBytes + comma + metrics.canonicalBytes;
      if (newDocBytes > this.limits.maxReplayDocBytes) {
        throw new FullPatchError("MaxDocBytesExceeded");
      }
      const shiftDelta = preLen - pos;
      this.checkShift(shiftDelta);
      const cloned = cloneJsonValue(newVal, this.recordClonedObjCount);
      this.chargeShift(shiftDelta, txStats);
      const prevDocBytes = this.docBytes;
      parent.splice(pos, 0, cloned);
      this.docBytes = newDocBytes;
      this.opsApplied += 1;
      return recordUndo
        ? { kind: "remove-arr-idx", target: parent, pos, prevDocBytes }
        : null;
    }

    throw new FullPatchError("NonContainerParent");
  }

  private applyRemove(
    path: string,
    recordUndo: boolean,
    txStats: MutableFullPatchStats,
  ): FullUndoEntry | null {
    const segments = decodePointerOrThrow(path);
    if (segments.length === 0) {
      throw new FullPatchError("CannotRemoveRoot");
    }
    const parentSegs = segments.slice(0, segments.length - 1);
    const lastSeg = segments[segments.length - 1]!;
    const parent = this.navigateParent(parentSegs);

    if (isPlainJsonObject(parent)) {
      if (!hasOwnDataProperty(parent, lastSeg)) {
        throw new FullPatchError("MissingTargetKey");
      }
      const prevOwnCount = this.getObjectOwnKeyCount(parent);
      const oldMetrics = measureSubtreeBudgeted(
        parent[lastSeg]!,
        txStats,
        this.limits.maxTxTraversalNodes,
      );
      const comma = prevOwnCount > 1 ? 1 : 0;
      const removed =
        comma + 2 + jsonEscapedContentUtf8Len(lastSeg) + 1 + oldMetrics.canonicalBytes;
      const prevVal = parent[lastSeg]!;
      const prevDocBytes = this.docBytes;
      delete parent[lastSeg];
      this.ownKeyCounts.set(parent, prevOwnCount - 1);
      this.docBytes = prevDocBytes - removed;
      this.opsApplied += 1;
      return recordUndo
        ? {
            kind: "restore-obj-key",
            target: parent,
            key: lastSeg,
            prevVal,
            prevOwnCount,
            prevDocBytes,
          }
        : null;
    }

    if (Array.isArray(parent)) {
      const parsed = parseArrayIndexOrThrow(lastSeg, false);
      if (parsed.kind !== "at") {
        throw new FullPatchError("InvalidArrayIndex");
      }
      if (parsed.index >= parent.length) {
        throw new FullPatchError("ArrayIndexOutOfBounds");
      }
      const shiftDelta = parent.length - 1 - parsed.index;
      this.checkShift(shiftDelta);
      const oldMetrics = measureSubtreeBudgeted(
        parent[parsed.index]!,
        txStats,
        this.limits.maxTxTraversalNodes,
      );
      const comma = parent.length > 1 ? 1 : 0;
      const removed = comma + oldMetrics.canonicalBytes;
      this.chargeShift(shiftDelta, txStats);
      const prevDocBytes = this.docBytes;
      const prevVal = parent.splice(parsed.index, 1)[0]!;
      this.docBytes = prevDocBytes - removed;
      this.opsApplied += 1;
      return recordUndo
        ? {
            kind: "insert-arr-idx",
            target: parent,
            pos: parsed.index,
            prevVal,
            prevDocBytes,
          }
        : null;
    }

    throw new FullPatchError("NonContainerParent");
  }

  private applyCopy(
    from: string,
    path: string,
    recordUndo: boolean,
    txStats: MutableFullPatchStats,
  ): FullUndoEntry | null {
    const fromSegs = decodePointerOrThrow(from);
    const pathSegs = decodePointerOrThrow(path);
    const srcVal = this.lookupSource(fromSegs, from);
    const srcMetrics = measureSubtreeBudgeted(srcVal, txStats, this.limits.maxTxTraversalNodes);

    if (pathSegs.length + srcMetrics.containerDepth > this.limits.maxDepth) {
      throw new FullPatchError("MaxDepthExceeded");
    }

    if (pathSegs.length === 0) {
      if (srcMetrics.canonicalBytes > this.limits.maxReplayDocBytes) {
        throw new FullPatchError("MaxDocBytesExceeded");
      }
      const nextClonedBytes = txStats.clonedBytes + srcMetrics.canonicalBytes;
      if (nextClonedBytes > this.limits.maxTxClonedBytes) {
        throw new FullPatchError("MaxTxClonedBytesExceeded");
      }
      const nextClonedNodes = txStats.clonedNodes + srcMetrics.nodes;
      if (nextClonedNodes > this.limits.maxTxClonedNodes) {
        throw new FullPatchError("MaxTxClonedNodesExceeded");
      }
      txStats.clonedBytes = nextClonedBytes;
      txStats.clonedNodes = nextClonedNodes;

      const prevDoc = this.doc;
      const prevDocBytes = this.docBytes;
      this.doc = cloneJsonValue(srcVal, this.recordClonedObjCount);
      this.docBytes = srcMetrics.canonicalBytes;
      this.opsApplied += 1;
      return recordUndo ? { kind: "restore-root", prevDoc, prevDocBytes } : null;
    }

    const parentSegs = pathSegs.slice(0, pathSegs.length - 1);
    const lastSeg = pathSegs[pathSegs.length - 1]!;
    const parent = this.navigateParent(parentSegs);

    if (isPlainJsonObject(parent)) {
      const prevOwnCount = this.getObjectOwnKeyCount(parent);
      const exists = hasOwnDataProperty(parent, lastSeg);
      let newDocBytes: number;
      if (exists) {
        const oldMetrics = measureSubtreeBudgeted(
          parent[lastSeg]!,
          txStats,
          this.limits.maxTxTraversalNodes,
        );
        newDocBytes = this.docBytes - oldMetrics.canonicalBytes + srcMetrics.canonicalBytes;
      } else {
        const comma = prevOwnCount === 0 ? 0 : 1;
        newDocBytes =
          this.docBytes +
          comma +
          2 +
          jsonEscapedContentUtf8Len(lastSeg) +
          1 +
          srcMetrics.canonicalBytes;
      }
      if (newDocBytes > this.limits.maxReplayDocBytes) {
        throw new FullPatchError("MaxDocBytesExceeded");
      }
      const nextClonedBytes = txStats.clonedBytes + srcMetrics.canonicalBytes;
      if (nextClonedBytes > this.limits.maxTxClonedBytes) {
        throw new FullPatchError("MaxTxClonedBytesExceeded");
      }
      const nextClonedNodes = txStats.clonedNodes + srcMetrics.nodes;
      if (nextClonedNodes > this.limits.maxTxClonedNodes) {
        throw new FullPatchError("MaxTxClonedNodesExceeded");
      }
      txStats.clonedBytes = nextClonedBytes;
      txStats.clonedNodes = nextClonedNodes;

      const cloned = cloneJsonValue(srcVal, this.recordClonedObjCount);
      const prevDocBytes = this.docBytes;
      if (exists) {
        const prevVal = parent[lastSeg]!;
        defineOwnDataProperty(parent, lastSeg, cloned);
        this.docBytes = newDocBytes;
        this.opsApplied += 1;
        return recordUndo
          ? {
              kind: "restore-obj-key",
              target: parent,
              key: lastSeg,
              prevVal,
              prevOwnCount,
              prevDocBytes,
            }
          : null;
      }
      defineOwnDataProperty(parent, lastSeg, cloned);
      this.ownKeyCounts.set(parent, prevOwnCount + 1);
      this.docBytes = newDocBytes;
      this.opsApplied += 1;
      return recordUndo
        ? {
            kind: "remove-obj-key",
            target: parent,
            key: lastSeg,
            prevOwnCount,
            prevDocBytes,
          }
        : null;
    }

    if (Array.isArray(parent)) {
      const preLen = parent.length;
      const parsed = parseArrayIndexOrThrow(lastSeg, true);
      const pos = parsed.kind === "append" ? preLen : parsed.index;
      if (pos > preLen) {
        throw new FullPatchError("ArrayIndexOutOfBounds");
      }
      const comma = preLen === 0 ? 0 : 1;
      const newDocBytes = this.docBytes + comma + srcMetrics.canonicalBytes;
      if (newDocBytes > this.limits.maxReplayDocBytes) {
        throw new FullPatchError("MaxDocBytesExceeded");
      }
      const shiftDelta = preLen - pos;
      this.checkShift(shiftDelta);

      const nextClonedBytes = txStats.clonedBytes + srcMetrics.canonicalBytes;
      if (nextClonedBytes > this.limits.maxTxClonedBytes) {
        throw new FullPatchError("MaxTxClonedBytesExceeded");
      }
      const nextClonedNodes = txStats.clonedNodes + srcMetrics.nodes;
      if (nextClonedNodes > this.limits.maxTxClonedNodes) {
        throw new FullPatchError("MaxTxClonedNodesExceeded");
      }
      txStats.clonedBytes = nextClonedBytes;
      txStats.clonedNodes = nextClonedNodes;

      const cloned = cloneJsonValue(srcVal, this.recordClonedObjCount);
      this.chargeShift(shiftDelta, txStats);
      const prevDocBytes = this.docBytes;
      parent.splice(pos, 0, cloned);
      this.docBytes = newDocBytes;
      this.opsApplied += 1;
      return recordUndo
        ? { kind: "remove-arr-idx", target: parent, pos, prevDocBytes }
        : null;
    }

    throw new FullPatchError("NonContainerParent");
  }

  private applyMove(
    from: string,
    path: string,
    recordUndo: boolean,
    txStats: MutableFullPatchStats,
  ): FullUndoEntry | null {
    const fromSegs = decodePointerOrThrow(from);
    const pathSegs = decodePointerOrThrow(path);

    // Segment-wise MoveIntoDescendant check.
    if (fromSegs.length < pathSegs.length) {
      let isPrefix = true;
      for (let i = 0; i < fromSegs.length; i += 1) {
        if (pathSegs[i] !== fromSegs[i]) {
          isPrefix = false;
          break;
        }
      }
      if (isPrefix) {
        throw new FullPatchError("MoveIntoDescendant", `cannot move ${from} into ${path}`, {
          from,
          path,
        });
      }
    }

    // Self-move: 0-shift, 0-clone, 0-traversal validated no-op.
    if (fromSegs.length === pathSegs.length) {
      let same = true;
      for (let i = 0; i < fromSegs.length; i += 1) {
        if (fromSegs[i] !== pathSegs[i]) {
          same = false;
          break;
        }
      }
      if (same) {
        this.lookupSource(fromSegs, from);
        this.opsApplied += 1;
        return recordUndo ? { kind: "noop" } : null;
      }
    }

    // Resolve source parent without traversing V.
    const fromParentSegs = fromSegs.slice(0, fromSegs.length - 1);
    const fromLast = fromSegs[fromSegs.length - 1]!;
    const fromParent = this.lookupSource(fromParentSegs, from);

    let fromSlot: SlotTarget;
    let fromPrevOwnCount = 0;
    let fromOverhead = 0;
    let removeShiftDelta = 0;
    let srcVal: JsonValue;

    if (isPlainJsonObject(fromParent)) {
      if (!hasOwnDataProperty(fromParent, fromLast)) {
        throw new FullPatchError("SourceNotFound", `source not found: ${from}`, { from });
      }
      fromPrevOwnCount = this.getObjectOwnKeyCount(fromParent);
      const comma = fromPrevOwnCount > 1 ? 1 : 0;
      fromOverhead = comma + 2 + jsonEscapedContentUtf8Len(fromLast) + 1;
      fromSlot = { kind: "obj", parent: fromParent, key: fromLast };
      srcVal = fromParent[fromLast]!;
    } else if (Array.isArray(fromParent)) {
      const parsed = parseArrayIndexOrThrow(fromLast, false);
      if (parsed.kind !== "at") {
        throw new FullPatchError("InvalidArrayIndex");
      }
      if (parsed.index >= fromParent.length) {
        throw new FullPatchError("SourceNotFound", `source not found: ${from}`, { from });
      }
      fromOverhead = fromParent.length > 1 ? 1 : 0;
      removeShiftDelta = fromParent.length - 1 - parsed.index;
      fromSlot = { kind: "arr", parent: fromParent, pos: parsed.index };
      srcVal = fromParent[parsed.index]!;
    } else {
      throw new FullPatchError("SourceNotFound", `source not found: ${from}`, { from });
    }

    this.checkShift(removeShiftDelta);

    // Root-target move: measures V under traversal budget (no O(1) byte shortcut).
    if (pathSegs.length === 0) {
      const vMetrics = measureSubtreeBudgeted(srcVal, txStats, this.limits.maxTxTraversalNodes);
      if (vMetrics.canonicalBytes > this.limits.maxReplayDocBytes) {
        throw new FullPatchError("MaxDocBytesExceeded");
      }
      this.chargeShift(removeShiftDelta, txStats);
      const v = this.detachSlot(fromSlot, fromPrevOwnCount);
      const priorRootWithoutV = this.doc;
      const prevDocBytes = this.docBytes;
      this.doc = v;
      this.docBytes = vMetrics.canonicalBytes;
      this.opsApplied += 1;
      return recordUndo
        ? {
            kind: "move-to-root-back",
            priorRootWithoutV,
            fromSlot,
            fromPrevOwnCount,
            prevDocBytes,
          }
        : null;
    }

    // Non-root disjoint move: detach V by reference (0 clones), preflight destination,
    // and re-attach V at `from` if any check fails.
    const v = this.detachSlot(fromSlot, fromPrevOwnCount);
    const destParentSegs = pathSegs.slice(0, pathSegs.length - 1);
    const destLast = pathSegs[pathSegs.length - 1]!;

    let toSlot: SlotTarget;
    let toPrevOwnCount = 0;
    let toOverhead = 0;
    let overwrittenBytes = 0;
    let insertShiftDelta = 0;
    let totalShift = 0;
    let newDocBytes = 0;

    try {
      const destParent = this.navigateParent(destParentSegs);
      if (isPlainJsonObject(destParent)) {
        toPrevOwnCount = this.getObjectOwnKeyCount(destParent);
        if (hasOwnDataProperty(destParent, destLast)) {
          const wMetrics = measureSubtreeBudgeted(
            destParent[destLast]!,
            txStats,
            this.limits.maxTxTraversalNodes,
          );
          overwrittenBytes = wMetrics.canonicalBytes;
          toOverhead = 0;
        } else {
          const comma = toPrevOwnCount === 0 ? 0 : 1;
          toOverhead = comma + 2 + jsonEscapedContentUtf8Len(destLast) + 1;
        }
        toSlot = { kind: "obj", parent: destParent, key: destLast };
      } else if (Array.isArray(destParent)) {
        const postLen = destParent.length;
        const parsed = parseArrayIndexOrThrow(destLast, true);
        const pos = parsed.kind === "append" ? postLen : parsed.index;
        if (pos > postLen) {
          throw new FullPatchError("ArrayIndexOutOfBounds");
        }
        toOverhead = postLen === 0 ? 0 : 1;
        insertShiftDelta = postLen - pos;
        toSlot = { kind: "arr", parent: destParent, pos };
      } else {
        throw new FullPatchError("NonContainerParent");
      }

      totalShift = removeShiftDelta + insertShiftDelta;
      this.checkShift(totalShift);

      // Conditional depth check: O(1) when moving to same or shallower depth.
      if (pathSegs.length > fromSegs.length) {
        const vDepth = measureContainerDepthBudgeted(v, txStats, this.limits.maxTxTraversalNodes);
        if (pathSegs.length + vDepth > this.limits.maxDepth) {
          throw new FullPatchError("MaxDepthExceeded");
        }
      }

      newDocBytes = this.docBytes - fromOverhead - overwrittenBytes + toOverhead;
      if (newDocBytes > this.limits.maxReplayDocBytes) {
        throw new FullPatchError("MaxDocBytesExceeded");
      }
    } catch (err) {
      this.reattachSlot(fromSlot, fromPrevOwnCount, v);
      throw err;
    }

    this.chargeShift(totalShift, txStats);
    const { hadOverwritten, overwritten } = this.attachSlot(toSlot, toPrevOwnCount, v);
    const prevDocBytes = this.docBytes;
    this.docBytes = newDocBytes;
    this.opsApplied += 1;

    return recordUndo
      ? {
          kind: "move-back",
          fromSlot,
          fromPrevOwnCount,
          toSlot,
          toPrevOwnCount,
          hadOverwritten,
          overwritten,
          prevDocBytes,
        }
      : null;
  }

  private applyTest(
    path: string,
    expected: JsonValue,
    opIndex: number,
    recordUndo: boolean,
    txStats: MutableFullPatchStats,
  ): FullUndoEntry | null {
    const segments = decodePointerOrThrow(path);
    const target = this.lookupTestTarget(segments);
    if (!target.found) {
      throw new FullPatchError("TestFailed", `test operation ${opIndex} failed at ${path}`, {
        opIndex,
        path,
      });
    }
    const eq = jsonRfc6902EqualsBudgeted(
      target.value,
      expected,
      txStats,
      this.limits.maxTxTraversalNodes,
    );
    if (!eq) {
      throw new FullPatchError("TestFailed", `test operation ${opIndex} failed at ${path}`, {
        opIndex,
        path,
      });
    }
    this.opsApplied += 1;
    return recordUndo ? { kind: "noop" } : null;
  }

  private detachSlot(slot: SlotTarget, prevOwnCount: number): JsonValue {
    if (slot.kind === "obj") {
      const v = slot.parent[slot.key]!;
      delete slot.parent[slot.key];
      this.ownKeyCounts.set(slot.parent, prevOwnCount - 1);
      return v;
    }
    return slot.parent.splice(slot.pos, 1)[0]!;
  }

  private attachSlot(
    slot: SlotTarget,
    prevOwnCount: number,
    value: JsonValue,
  ): { hadOverwritten: boolean; overwritten: JsonValue | undefined } {
    if (slot.kind === "obj") {
      const had = hasOwnDataProperty(slot.parent, slot.key);
      const overwritten = had ? slot.parent[slot.key] : undefined;
      defineOwnDataProperty(slot.parent, slot.key, value);
      if (!had) {
        this.ownKeyCounts.set(slot.parent, prevOwnCount + 1);
      }
      return { hadOverwritten: had, overwritten };
    }
    slot.parent.splice(slot.pos, 0, value);
    return { hadOverwritten: false, overwritten: undefined };
  }

  private reattachSlot(slot: SlotTarget, prevOwnCount: number, value: JsonValue): void {
    if (slot.kind === "obj") {
      defineOwnDataProperty(slot.parent, slot.key, value);
      this.ownKeyCounts.set(slot.parent, prevOwnCount);
    } else {
      slot.parent.splice(slot.pos, 0, value);
    }
  }

  private undoEntry(entry: FullUndoEntry): void {
    this.opsApplied -= 1;
    switch (entry.kind) {
      case "noop":
        break;
      case "restore-root":
        this.doc = entry.prevDoc;
        this.docBytes = entry.prevDocBytes;
        break;
      case "remove-obj-key":
        delete entry.target[entry.key];
        this.ownKeyCounts.set(entry.target, entry.prevOwnCount);
        this.docBytes = entry.prevDocBytes;
        break;
      case "restore-obj-key":
        defineOwnDataProperty(entry.target, entry.key, entry.prevVal);
        this.ownKeyCounts.set(entry.target, entry.prevOwnCount);
        this.docBytes = entry.prevDocBytes;
        break;
      case "remove-arr-idx":
        entry.target.splice(entry.pos, 1);
        this.docBytes = entry.prevDocBytes;
        break;
      case "restore-arr-idx":
        entry.target[entry.pos] = entry.prevVal;
        this.docBytes = entry.prevDocBytes;
        break;
      case "insert-arr-idx":
        entry.target.splice(entry.pos, 0, entry.prevVal);
        this.docBytes = entry.prevDocBytes;
        break;
      case "move-back": {
        let v: JsonValue;
        if (entry.toSlot.kind === "obj") {
          v = entry.toSlot.parent[entry.toSlot.key]!;
          if (entry.hadOverwritten) {
            defineOwnDataProperty(entry.toSlot.parent, entry.toSlot.key, entry.overwritten!);
          } else {
            delete entry.toSlot.parent[entry.toSlot.key];
          }
          this.ownKeyCounts.set(entry.toSlot.parent, entry.toPrevOwnCount);
        } else {
          v = entry.toSlot.parent.splice(entry.toSlot.pos, 1)[0]!;
        }
        this.reattachSlot(entry.fromSlot, entry.fromPrevOwnCount, v);
        this.docBytes = entry.prevDocBytes;
        break;
      }
      case "move-to-root-back": {
        const v = this.doc;
        this.doc = entry.priorRootWithoutV;
        this.reattachSlot(entry.fromSlot, entry.fromPrevOwnCount, v);
        this.docBytes = entry.prevDocBytes;
        break;
      }
    }
  }
}

/** Convenience single-shot helper applying full RFC 6902 `ops` to a detached clone of `doc`. */
export function applyFullPatch(
  doc: JsonValue,
  ops: readonly FullPatchOp[],
  limits?: Partial<FullPatchLimits>,
): JsonValue {
  const engine = new FullPatchEngine(doc, limits);
  engine.applyOps(ops);
  return engine.document;
}

// ---------------------------------------------------------------------------
// Two-phase O(N) randomly keyed 128-bit structural digest + pair memoization.
// ---------------------------------------------------------------------------

const MASK_64 = 0xffff_ffff_ffff_ffffn;
const MIX_A = 0xbf58_476d_1ce4_e5b9n;
const MIX_B = 0x94d0_49bb_1331_11ebn;
const GOLDEN = 0x9e37_79b9_7f4a_7c15n;

function mix64(state: bigint, input: bigint): bigint {
  let z = (state ^ (input + GOLDEN)) & MASK_64;
  z = ((z ^ (z >> 30n)) * MIX_A) & MASK_64;
  z = ((z ^ (z >> 27n)) * MIX_B) & MASK_64;
  return (z ^ (z >> 31n)) & MASK_64;
}

function hashString64(seed: bigint, s: string): bigint {
  let h = mix64(seed, BigInt(s.length));
  for (let i = 0; i < s.length; i += 1) {
    h = mix64(h, BigInt(s.charCodeAt(i)));
  }
  return h;
}

interface KeyedDigestKeys {
  readonly k1: bigint;
  readonly k2: bigint;
  readonly forceZero: boolean;
}

function createRandomDigestKeys(): KeyedDigestKeys {
  const buf = new Uint32Array(4);
  globalThis.crypto.getRandomValues(buf);
  const k1 = (BigInt(buf[0]!) << 32n) | BigInt(buf[1]!);
  const k2 = (BigInt(buf[2]!) << 32n) | BigInt(buf[3]!);
  return { k1, k2, forceZero: false };
}

type DigestChildren =
  | { readonly kind: "leaf" }
  | { readonly kind: "array"; readonly items: number[] }
  | { readonly kind: "object"; readonly entries: Array<{ readonly key: string; readonly id: number }> };

interface DigestNode {
  readonly value: JsonValue;
  h1: bigint;
  h2: bigint;
  subtreeNodes: number;
  canonicalBytes: number;
  children: DigestChildren;
}

function buildDigestTable(
  root: JsonValue,
  maxDepth: number,
  keys: KeyedDigestKeys,
): { nodes: DigestNode[]; rootId: number } {
  type Step =
    | { readonly kind: "enter"; readonly val: JsonValue; readonly depthAbove: number }
    | { readonly kind: "finish-array"; readonly id: number; readonly len: number }
    | { readonly kind: "finish-object"; readonly id: number; readonly keys: string[] };

  const nodes: DigestNode[] = [];
  const stack: Step[] = [{ kind: "enter", val: root, depthAbove: 0 }];
  const childIds: number[] = [];

  while (stack.length > 0) {
    const step = stack.pop()!;
    if (step.kind === "enter") {
      const val = step.val;
      if (val === null) {
        const id = nodes.length;
        nodes.push({
          value: val,
          h1: keys.forceZero ? 0n : mix64(keys.k1, 0n),
          h2: keys.forceZero ? 0n : mix64(keys.k2, 0n),
          subtreeNodes: 1,
          canonicalBytes: 4,
          children: { kind: "leaf" },
        });
        childIds.push(id);
      } else if (typeof val === "boolean") {
        const tag = val ? 11n : 10n;
        const id = nodes.length;
        nodes.push({
          value: val,
          h1: keys.forceZero ? 0n : mix64(keys.k1, tag),
          h2: keys.forceZero ? 0n : mix64(keys.k2, tag),
          subtreeNodes: 1,
          canonicalBytes: val ? 4 : 5,
          children: { kind: "leaf" },
        });
        childIds.push(id);
      } else if (isRawNumber(val)) {
        const id = nodes.length;
        nodes.push({
          value: val,
          h1: keys.forceZero ? 0n : hashString64(mix64(keys.k1, 20n), val.lexeme),
          h2: keys.forceZero ? 0n : hashString64(mix64(keys.k2, 20n), val.lexeme),
          subtreeNodes: 1,
          canonicalBytes: val.lexeme.length,
          children: { kind: "leaf" },
        });
        childIds.push(id);
      } else if (typeof val === "number") {
        const canon = formatCanonicalNumber(val);
        const id = nodes.length;
        nodes.push({
          value: val,
          h1: keys.forceZero ? 0n : hashString64(mix64(keys.k1, 21n), canon),
          h2: keys.forceZero ? 0n : hashString64(mix64(keys.k2, 21n), canon),
          subtreeNodes: 1,
          canonicalBytes: canon.length,
          children: { kind: "leaf" },
        });
        childIds.push(id);
      } else if (typeof val === "string") {
        const id = nodes.length;
        nodes.push({
          value: val,
          h1: keys.forceZero ? 0n : hashString64(mix64(keys.k1, 3n), val),
          h2: keys.forceZero ? 0n : hashString64(mix64(keys.k2, 3n), val),
          subtreeNodes: 1,
          canonicalBytes: 2 + jsonEscapedContentUtf8Len(val),
          children: { kind: "leaf" },
        });
        childIds.push(id);
      } else if (Array.isArray(val)) {
        const d = step.depthAbove + 1;
        if (d > maxDepth) {
          throw new FullPatchError("MaxDepthExceeded");
        }
        const id = nodes.length;
        nodes.push({
          value: val,
          h1: 0n,
          h2: 0n,
          subtreeNodes: 1,
          canonicalBytes: 2,
          children: { kind: "array", items: [] },
        });
        stack.push({ kind: "finish-array", id, len: val.length });
        for (let i = val.length - 1; i >= 0; i -= 1) {
          stack.push({ kind: "enter", val: val[i]!, depthAbove: d });
        }
      } else if (isPlainJsonObject(val)) {
        const d = step.depthAbove + 1;
        if (d > maxDepth) {
          throw new FullPatchError("MaxDepthExceeded");
        }
        const sortedKeys = sortedOwnDataKeys(val);
        const id = nodes.length;
        nodes.push({
          value: val,
          h1: 0n,
          h2: 0n,
          subtreeNodes: 1,
          canonicalBytes: 2,
          children: { kind: "object", entries: [] },
        });
        stack.push({ kind: "finish-object", id, keys: sortedKeys });
        for (let i = sortedKeys.length - 1; i >= 0; i -= 1) {
          stack.push({ kind: "enter", val: val[sortedKeys[i]!]!, depthAbove: d });
        }
      } else {
        throw new TypeError("Unsupported non-JSON value in buildDigestTable");
      }
    } else if (step.kind === "finish-array") {
      const start = childIds.length - step.len;
      const items = childIds.splice(start, step.len);
      let totalNodes = 1;
      let canonicalBytes = 2 + (items.length > 1 ? items.length - 1 : 0);
      let h1 = keys.forceZero ? 0n : mix64(mix64(keys.k1, 4n), BigInt(items.length));
      let h2 = keys.forceZero ? 0n : mix64(mix64(keys.k2, 4n), BigInt(items.length));
      for (let i = 0; i < items.length; i += 1) {
        const cn = nodes[items[i]!]!;
        totalNodes += cn.subtreeNodes;
        canonicalBytes += cn.canonicalBytes;
        if (!keys.forceZero) {
          h1 = mix64(mix64(h1, cn.h1), BigInt(cn.subtreeNodes));
          h2 = mix64(mix64(h2, cn.h2), BigInt(cn.subtreeNodes));
        }
      }
      const node = nodes[step.id]!;
      node.h1 = h1;
      node.h2 = h2;
      node.subtreeNodes = totalNodes;
      node.canonicalBytes = canonicalBytes;
      node.children = { kind: "array", items };
      childIds.push(step.id);
    } else {
      const start = childIds.length - step.keys.length;
      const ids = childIds.splice(start, step.keys.length);
      const entries: Array<{ readonly key: string; readonly id: number }> = [];
      let totalNodes = 1;
      let canonicalBytes = 2 + (step.keys.length > 1 ? step.keys.length - 1 : 0);
      let h1 = keys.forceZero ? 0n : mix64(mix64(keys.k1, 5n), BigInt(step.keys.length));
      let h2 = keys.forceZero ? 0n : mix64(mix64(keys.k2, 5n), BigInt(step.keys.length));
      for (let i = 0; i < step.keys.length; i += 1) {
        const k = step.keys[i]!;
        const cid = ids[i]!;
        const cn = nodes[cid]!;
        totalNodes += cn.subtreeNodes;
        canonicalBytes += 3 + jsonEscapedContentUtf8Len(k) + cn.canonicalBytes;
        entries.push({ key: k, id: cid });
        if (!keys.forceZero) {
          h1 = mix64(mix64(hashString64(h1, k), cn.h1), BigInt(cn.subtreeNodes));
          h2 = mix64(mix64(hashString64(h2, k), cn.h2), BigInt(cn.subtreeNodes));
        }
      }
      const node = nodes[step.id]!;
      node.h1 = h1;
      node.h2 = h2;
      node.subtreeNodes = totalNodes;
      node.canonicalBytes = canonicalBytes;
      node.children = { kind: "object", entries };
      childIds.push(step.id);
    }
  }

  return { nodes, rootId: childIds.pop()! };
}

class PairVerifier {
  private readonly fromNodes: readonly DigestNode[];
  private readonly toNodes: readonly DigestNode[];
  private readonly memo = new Map<string, boolean>();

  constructor(fromNodes: readonly DigestNode[], toNodes: readonly DigestNode[]) {
    this.fromNodes = fromNodes;
    this.toNodes = toNodes;
  }

  subtreesEqual(rootU: number, rootV: number, visitsRef: { count: number }): boolean {
    const a = this.fromNodes[rootU]!;
    const b = this.toNodes[rootV]!;
    if (a.h1 !== b.h1 || a.h2 !== b.h2 || a.subtreeNodes !== b.subtreeNodes) {
      return false;
    }
    if (this.memo.size > 0) {
      const cached = this.memo.get(`${rootU}:${rootV}`);
      if (cached !== undefined) {
        return cached;
      }
    }

    type Step =
      | { readonly kind: "enter"; readonly u: number; readonly v: number }
      | { readonly kind: "finish"; readonly u: number; readonly v: number };

    const stack: Step[] = [{ kind: "enter", u: rootU, v: rootV }];
    const verifiedTrue: Array<[number, number]> = [];
    let equal = true;

    while (stack.length > 0) {
      const step = stack.pop()!;
      if (step.kind === "finish") {
        verifiedTrue.push([step.u, step.v]);
        continue;
      }
      visitsRef.count += 1;
      const nu = this.fromNodes[step.u]!;
      const nv = this.toNodes[step.v]!;
      if (nu.h1 !== nv.h1 || nu.h2 !== nv.h2 || nu.subtreeNodes !== nv.subtreeNodes) {
        equal = false;
        break;
      }
      if (this.memo.size > 0) {
        const cached = this.memo.get(`${step.u}:${step.v}`);
        if (cached !== undefined) {
          if (!cached) {
            equal = false;
            break;
          }
          continue;
        }
      }
      if (nu.children.kind === "leaf" && nv.children.kind === "leaf") {
        if (!jsonValueEquals(nu.value, nv.value)) {
          equal = false;
          break;
        }
      } else if (nu.children.kind === "array" && nv.children.kind === "array") {
        const cu = nu.children.items;
        const cv = nv.children.items;
        if (cu.length !== cv.length) {
          equal = false;
          break;
        }
        stack.push({ kind: "finish", u: step.u, v: step.v });
        for (let i = cu.length - 1; i >= 0; i -= 1) {
          stack.push({ kind: "enter", u: cu[i]!, v: cv[i]! });
        }
      } else if (nu.children.kind === "object" && nv.children.kind === "object") {
        const cu = nu.children.entries;
        const cv = nv.children.entries;
        if (cu.length !== cv.length) {
          equal = false;
          break;
        }
        let keysOk = true;
        for (let i = 0; i < cu.length; i += 1) {
          if (cu[i]!.key !== cv[i]!.key) {
            keysOk = false;
            break;
          }
        }
        if (!keysOk) {
          equal = false;
          break;
        }
        stack.push({ kind: "finish", u: step.u, v: step.v });
        for (let i = cu.length - 1; i >= 0; i -= 1) {
          stack.push({ kind: "enter", u: cu[i]!.id, v: cv[i]!.id });
        }
      } else {
        equal = false;
        break;
      }
    }

    if (!equal) {
      for (let i = 0; i < verifiedTrue.length; i += 1) {
        const [u, v] = verifiedTrue[i]!;
        this.memo.set(`${u}:${v}`, true);
      }
      this.memo.set(`${rootU}:${rootV}`, false);
      for (let i = 0; i < stack.length; i += 1) {
        const s = stack[i]!;
        if (s.kind === "finish") {
          this.memo.set(`${s.u}:${s.v}`, false);
        }
      }
    }

    return equal;
  }
}

// ---------------------------------------------------------------------------
// Bidirectional RFC 6902 diffing.
// ---------------------------------------------------------------------------

export interface DiffOptions {
  maxDepth?: number | undefined;
  maxOps?: number | undefined;
  emitTestGuards?: boolean | undefined;
  /** Cumulative canonical JSON output-byte cap across emitted ops (default 256 MiB). */
  maxOutputBytes?: number | undefined;
}

export interface DiffStats {
  readonly fromNodes: number;
  readonly toNodes: number;
  readonly nodeVisits: number;
}

export interface BidirectionalPatch {
  readonly forward: FullPatchOp[];
  readonly inverse: FullPatchOp[];
}

export function serializeBidirectionalPatch(
  patch: BidirectionalPatch,
  maxOutputBytes: number = DEFAULT_DIFF_MAX_OUTPUT_BYTES,
): string {
  const cap = validateNonNegSafeInt(
    maxOutputBytes,
    "maxOutputBytes",
    DEFAULT_DIFF_MAX_OUTPUT_BYTES,
  );
  let totalBytes = 27; // {"forward":[],"inverse":[]}
  if (totalBytes > cap) {
    throw new FullPatchError("MaxOutputBytesExceeded");
  }
  for (let i = 0; i < patch.forward.length; i += 1) {
    totalBytes += (i > 0 ? 1 : 0) + estimateFullPatchOpWireBytes(patch.forward[i]!);
    if (totalBytes > cap) {
      throw new FullPatchError("MaxOutputBytesExceeded");
    }
  }
  for (let i = 0; i < patch.inverse.length; i += 1) {
    totalBytes += (i > 0 ? 1 : 0) + estimateFullPatchOpWireBytes(patch.inverse[i]!);
    if (totalBytes > cap) {
      throw new FullPatchError("MaxOutputBytesExceeded");
    }
  }
  try {
    const fwd = serializeFullPatchOps(patch.forward, cap);
    const inv = serializeFullPatchOps(patch.inverse, cap);
    return `{"forward":${fwd},"inverse":${inv}}`;
  } catch (err) {
    if (err instanceof RangeError) {
      throw new FullPatchError("MaxOutputBytesExceeded", err.message);
    }
    throw err;
  }
}

function escapeRfc6901Segment(key: string): string {
  if (!key.includes("~") && !key.includes("/")) {
    return key;
  }
  return key.replace(/~/g, "~0").replace(/\//g, "~1");
}

function rfc6901AndJsonEscapedKeySegUtf8Len(key: string): number {
  let len = 1; // leading '/'
  for (let i = 0; i < key.length; ) {
    const cp = key.codePointAt(i)!;
    if (cp === 0x7e || cp === 0x2f) {
      len += 2;
    } else if (
      cp === 0x22 ||
      cp === 0x5c ||
      cp === 0x08 ||
      cp === 0x0c ||
      cp === 0x0a ||
      cp === 0x0d ||
      cp === 0x09
    ) {
      len += 2;
    } else if (cp <= 0x1f) {
      len += 6;
    } else if (cp <= 0x7f) {
      len += 1;
    } else if (cp <= 0x7ff) {
      len += 2;
    } else if (cp <= 0xffff) {
      len += 3;
    } else {
      len += 4;
    }
    i += cp > 0xffff ? 2 : 1;
  }
  return len;
}

function asciiIndexSegLen(idx: number): number {
  if (idx < 10) return 2;
  if (idx < 100) return 3;
  if (idx < 1000) return 4;
  return 1 + String(idx).length;
}

function childKeyPointer(parent: string, key: string): string {
  return `${parent}/${escapeRfc6901Segment(key)}`;
}

function childIndexPointer(parent: string, idx: number): string {
  return `${parent}/${idx}`;
}

export function diffRfc6902(
  from: JsonValue,
  to: JsonValue,
  opts?: DiffOptions,
): FullPatchOp[] {
  return diffRfc6902WithStats(from, to, opts).ops;
}

export function diffRfc6902WithStats(
  from: JsonValue,
  to: JsonValue,
  opts?: DiffOptions,
): { readonly ops: FullPatchOp[]; readonly stats: DiffStats } {
  const keys = createRandomDigestKeys();
  const res = diffCore(from, to, opts, false, keys);
  return { ops: res.patch.forward, stats: res.stats };
}

export function diffRfc6902WithInverse(
  from: JsonValue,
  to: JsonValue,
  opts?: DiffOptions,
): BidirectionalPatch {
  return diffRfc6902WithInverseAndStats(from, to, opts).patch;
}

export function diffRfc6902WithInverseAndStats(
  from: JsonValue,
  to: JsonValue,
  opts?: DiffOptions,
): { readonly patch: BidirectionalPatch; readonly stats: DiffStats } {
  const keys = createRandomDigestKeys();
  return diffCore(from, to, opts, true, keys);
}

/** Package-internal forced-collision test helper (not exported from package index). */
export function diffRfc6902ForcedCollisionForTest(
  from: JsonValue,
  to: JsonValue,
  opts?: DiffOptions,
): { readonly patch: BidirectionalPatch; readonly stats: DiffStats } {
  return diffCore(from, to, opts, true, { k1: 0n, k2: 0n, forceZero: true });
}

function diffCore(
  from: JsonValue,
  to: JsonValue,
  opts: DiffOptions | undefined,
  buildInverse: boolean,
  keys: KeyedDigestKeys,
): { readonly patch: BidirectionalPatch; readonly stats: DiffStats } {
  const maxDepth = validateNonNegSafeInt(opts?.maxDepth, "maxDepth", 256);
  const maxOps = validateNonNegSafeInt(opts?.maxOps, "maxOps", 1_000_000);
  const maxOutputBytes = validateNonNegSafeInt(
    opts?.maxOutputBytes,
    "maxOutputBytes",
    DEFAULT_DIFF_MAX_OUTPUT_BYTES,
  );
  const emitTestGuards = opts?.emitTestGuards ?? false;

  const fromTbl = buildDigestTable(from, maxDepth, keys);
  const toTbl = buildDigestTable(to, maxDepth, keys);
  const fromNodes = fromTbl.nodes;
  const toNodes = toTbl.nodes;

  const visitsRef = { count: fromNodes.length + toNodes.length };
  const verifier = new PairVerifier(fromNodes, toNodes);

  let outputBytes = buildInverse ? 27 : 2;
  if (outputBytes > maxOutputBytes) {
    throw new FullPatchError("MaxOutputBytesExceeded");
  }

  const forward: FullPatchOp[] = [];
  const inverseGroups: FullPatchOp[][] = [];
  let inverseOpCount = 0;

  type PathSeg =
    | { readonly kind: "root" }
    | { readonly kind: "key"; readonly key: string }
    | { readonly kind: "index"; readonly index: number };

  type DiffTask =
    | { readonly kind: "pop-seg" }
    | { readonly kind: "compare"; readonly seg: PathSeg; readonly u: number; readonly v: number }
    | { readonly kind: "add"; readonly seg: PathSeg; readonly toId: number }
    | { readonly kind: "remove"; readonly seg: PathSeg; readonly fromId: number }
    | {
        readonly kind: "replace";
        readonly seg: PathSeg;
        readonly fromId: number;
        readonly toId: number;
      };

  const ptrStack: string[] = [""];
  const escLenStack: number[] = [0];

  const segEscLen = (seg: PathSeg): number => {
    if (seg.kind === "root") return 0;
    if (seg.kind === "key") return rfc6901AndJsonEscapedKeySegUtf8Len(seg.key);
    return asciiIndexSegLen(seg.index);
  };

  const materializePtr = (seg: PathSeg): string => {
    const base = ptrStack[ptrStack.length - 1]!;
    if (seg.kind === "root") return base;
    if (seg.kind === "key") return childKeyPointer(base, seg.key);
    return childIndexPointer(base, seg.index);
  };

  const chargeOutput = (delta: number): void => {
    const next = outputBytes + delta;
    if (next > maxOutputBytes || !Number.isSafeInteger(next)) {
      throw new FullPatchError("MaxOutputBytesExceeded");
    }
    outputBytes = next;
  };

  const worklist: DiffTask[] = [
    { kind: "compare", seg: { kind: "root" }, u: fromTbl.rootId, v: toTbl.rootId },
  ];

  while (worklist.length > 0) {
    const task = worklist.pop()!;
    if (task.kind === "pop-seg") {
      ptrStack.pop();
      escLenStack.pop();
      continue;
    }
    const baseEscLen = escLenStack[escLenStack.length - 1]!;
    if (task.kind === "add") {
      const invDeltaOps = buildInverse ? (emitTestGuards ? 2 : 1) : 0;
      if (buildInverse && inverseOpCount + invDeltaOps > maxOps) {
        throw new FullPatchError("MaxOpsExceeded");
      }
      if (forward.length >= maxOps) {
        throw new FullPatchError("MaxOpsExceeded");
      }
      const escPath = baseEscLen + segEscLen(task.seg);
      const newNode = toNodes[task.toId]!;
      const newBytes = newNode.canonicalBytes;
      let totalDelta = (forward.length > 0 ? 1 : 0) + 31 + escPath + newBytes;
      if (buildInverse) {
        const invRm = 25 + escPath;
        const leadComma = inverseOpCount > 0 ? 1 : 0;
        totalDelta += emitTestGuards
          ? leadComma + (32 + escPath + newBytes) + 1 + invRm
          : leadComma + invRm;
      }
      chargeOutput(totalDelta);

      const ptr = materializePtr(task.seg);
      if (buildInverse) {
        const inv: FullPatchOp[] = [];
        if (emitTestGuards) {
          inv.push({ op: "test", path: ptr, value: cloneJsonValue(newNode.value) });
        }
        inv.push({ op: "remove", path: ptr });
        inverseOpCount += inv.length;
        inverseGroups.push(inv);
      }
      forward.push({ op: "add", path: ptr, value: cloneJsonValue(newNode.value) });
    } else if (task.kind === "remove") {
      const fwdDeltaOps = emitTestGuards ? 2 : 1;
      if (forward.length + fwdDeltaOps > maxOps) {
        throw new FullPatchError("MaxOpsExceeded");
      }
      if (buildInverse && inverseOpCount >= maxOps) {
        throw new FullPatchError("MaxOpsExceeded");
      }
      const escPath = baseEscLen + segEscLen(task.seg);
      const oldNode = fromNodes[task.fromId]!;
      const oldBytes = oldNode.canonicalBytes;
      const fwdRm = 25 + escPath;
      const fwdLead = forward.length > 0 ? 1 : 0;
      let totalDelta = emitTestGuards
        ? fwdLead + (32 + escPath + oldBytes) + 1 + fwdRm
        : fwdLead + fwdRm;
      if (buildInverse) {
        totalDelta += (inverseOpCount > 0 ? 1 : 0) + 31 + escPath + oldBytes;
      }
      chargeOutput(totalDelta);

      const ptr = materializePtr(task.seg);
      if (emitTestGuards) {
        forward.push({ op: "test", path: ptr, value: cloneJsonValue(oldNode.value) });
      }
      forward.push({ op: "remove", path: ptr });
      if (buildInverse) {
        inverseOpCount += 1;
        inverseGroups.push([{ op: "add", path: ptr, value: cloneJsonValue(oldNode.value) }]);
      }
    } else if (task.kind === "replace") {
      const deltaOps = emitTestGuards ? 2 : 1;
      if (forward.length + deltaOps > maxOps) {
        throw new FullPatchError("MaxOpsExceeded");
      }
      if (buildInverse && inverseOpCount + deltaOps > maxOps) {
        throw new FullPatchError("MaxOpsExceeded");
      }
      const escPath = baseEscLen + segEscLen(task.seg);
      const oldNode = fromNodes[task.fromId]!;
      const newNode = toNodes[task.toId]!;
      const oldBytes = oldNode.canonicalBytes;
      const newBytes = newNode.canonicalBytes;
      const fwdRep = 35 + escPath + newBytes;
      const fwdLead = forward.length > 0 ? 1 : 0;
      let totalDelta = emitTestGuards
        ? fwdLead + (32 + escPath + oldBytes) + 1 + fwdRep
        : fwdLead + fwdRep;
      if (buildInverse) {
        const invRep = 35 + escPath + oldBytes;
        const invLead = inverseOpCount > 0 ? 1 : 0;
        totalDelta += emitTestGuards
          ? invLead + (32 + escPath + newBytes) + 1 + invRep
          : invLead + invRep;
      }
      chargeOutput(totalDelta);

      const ptr = materializePtr(task.seg);
      if (emitTestGuards) {
        forward.push({ op: "test", path: ptr, value: cloneJsonValue(oldNode.value) });
      }
      forward.push({ op: "replace", path: ptr, value: cloneJsonValue(newNode.value) });
      if (buildInverse) {
        const inv: FullPatchOp[] = [];
        if (emitTestGuards) {
          inv.push({ op: "test", path: ptr, value: cloneJsonValue(newNode.value) });
        }
        inv.push({ op: "replace", path: ptr, value: cloneJsonValue(oldNode.value) });
        inverseOpCount += inv.length;
        inverseGroups.push(inv);
      }
    } else {
      visitsRef.count += 1;
      if (verifier.subtreesEqual(task.u, task.v, visitsRef)) {
        continue;
      }
      const nu = fromNodes[task.u]!;
      const nv = toNodes[task.v]!;
      if (nu.children.kind === "object" && nv.children.kind === "object") {
        if (task.seg.kind !== "root") {
          worklist.push({ kind: "pop-seg" });
          ptrStack.push(materializePtr(task.seg));
          escLenStack.push(baseEscLen + segEscLen(task.seg));
        }
        const cu = nu.children.entries;
        const cv = nv.children.entries;
        const subTasks: DiffTask[] = [];
        let iu = 0;
        let iv = 0;
        while (iu < cu.length || iv < cv.length) {
          if (iu < cu.length && iv < cv.length) {
            const eu = cu[iu]!;
            const ev = cv[iv]!;
            const cmp = compareUnicodeCodePoints(eu.key, ev.key);
            if (cmp < 0) {
              subTasks.push({
                kind: "remove",
                seg: { kind: "key", key: eu.key },
                fromId: eu.id,
              });
              iu += 1;
            } else if (cmp > 0) {
              subTasks.push({
                kind: "add",
                seg: { kind: "key", key: ev.key },
                toId: ev.id,
              });
              iv += 1;
            } else {
              subTasks.push({
                kind: "compare",
                seg: { kind: "key", key: eu.key },
                u: eu.id,
                v: ev.id,
              });
              iu += 1;
              iv += 1;
            }
          } else if (iu < cu.length) {
            const eu = cu[iu]!;
            subTasks.push({
              kind: "remove",
              seg: { kind: "key", key: eu.key },
              fromId: eu.id,
            });
            iu += 1;
          } else {
            const ev = cv[iv]!;
            subTasks.push({
              kind: "add",
              seg: { kind: "key", key: ev.key },
              toId: ev.id,
            });
            iv += 1;
          }
        }
        for (let i = subTasks.length - 1; i >= 0; i -= 1) {
          worklist.push(subTasks[i]!);
        }
      } else if (nu.children.kind === "array" && nv.children.kind === "array") {
        if (task.seg.kind !== "root") {
          worklist.push({ kind: "pop-seg" });
          ptrStack.push(materializePtr(task.seg));
          escLenStack.push(baseEscLen + segEscLen(task.seg));
        }
        const cu = nu.children.items;
        const cv = nv.children.items;
        const n = cu.length;
        const m = cv.length;
        let prefix = 0;
        while (prefix < n && prefix < m) {
          visitsRef.count += 1;
          if (verifier.subtreesEqual(cu[prefix]!, cv[prefix]!, visitsRef)) {
            prefix += 1;
          } else {
            break;
          }
        }
        let suffix = 0;
        while (suffix < n - prefix && suffix < m - prefix) {
          visitsRef.count += 1;
          if (verifier.subtreesEqual(cu[n - 1 - suffix]!, cv[m - 1 - suffix]!, visitsRef)) {
            suffix += 1;
          } else {
            break;
          }
        }
        const fromMid = n - suffix - prefix;
        const toMid = m - suffix - prefix;
        const overlap = Math.min(fromMid, toMid);
        const subTasks: DiffTask[] = [];
        for (let off = 0; off < overlap; off += 1) {
          const idx = prefix + off;
          subTasks.push({
            kind: "compare",
            seg: { kind: "index", index: idx },
            u: cu[idx]!,
            v: cv[idx]!,
          });
        }
        for (let off = fromMid - 1; off >= overlap; off -= 1) {
          const idx = prefix + off;
          subTasks.push({
            kind: "remove",
            seg: { kind: "index", index: idx },
            fromId: cu[idx]!,
          });
        }
        for (let off = overlap; off < toMid; off += 1) {
          const idx = prefix + off;
          subTasks.push({
            kind: "add",
            seg: { kind: "index", index: idx },
            toId: cv[idx]!,
          });
        }
        for (let i = subTasks.length - 1; i >= 0; i -= 1) {
          worklist.push(subTasks[i]!);
        }
      } else {
        worklist.push({
          kind: "replace",
          seg: task.seg,
          fromId: task.u,
          toId: task.v,
        });
      }
    }
  }

  const inverse: FullPatchOp[] = [];
  if (buildInverse) {
    for (let i = inverseGroups.length - 1; i >= 0; i -= 1) {
      const grp = inverseGroups[i]!;
      for (let j = 0; j < grp.length; j += 1) {
        inverse.push(grp[j]!);
      }
    }
  }

  return {
    patch: { forward, inverse },
    stats: {
      fromNodes: fromNodes.length,
      toNodes: toNodes.length,
      nodeVisits: visitsRef.count,
    },
  };
}

// ---------------------------------------------------------------------------
// RFC 7396 JSON Merge Patch.
// ---------------------------------------------------------------------------

export interface MergePatchLimits {
  maxDepth?: number | undefined;
  maxDocBytes?: number | undefined;
}

export const DEFAULT_MERGE_PATCH_LIMITS: Readonly<{
  maxDepth: number;
  maxDocBytes: number;
}> = Object.freeze({
  maxDepth: 256,
  maxDocBytes: 134_217_728,
});

export type MergePatchNullPolicy = "reject-explicit-null" | "drop-explicit-null";

/** Iterative RFC 7396 §2 JSON Merge Patch application with depth and output byte bounds. */
export function applyMergePatch(
  target: JsonValue,
  patch: JsonValue,
  limits?: MergePatchLimits,
): JsonValue {
  const maxDepth = limits?.maxDepth ?? DEFAULT_MERGE_PATCH_LIMITS.maxDepth;
  const maxDocBytes = limits?.maxDocBytes ?? DEFAULT_MERGE_PATCH_LIMITS.maxDocBytes;

  type Step =
    | {
        readonly kind: "enter";
        readonly target: JsonValue | undefined;
        readonly patch: JsonValue;
        readonly depthAbove: number;
      }
    | { readonly kind: "clone-existing"; readonly val: JsonValue; readonly depthAbove: number }
    | { readonly kind: "finish-object"; readonly keys: string[] };

  const stack: Step[] = [{ kind: "enter", target, patch, depthAbove: 0 }];
  const results: JsonValue[] = [];
  let runningBytes = 0;

  const addBytes = (delta: number): void => {
    const next = runningBytes + delta;
    if (next > maxDocBytes) {
      throw new FullPatchError("MaxDocBytesExceeded");
    }
    runningBytes = next;
  };

  while (stack.length > 0) {
    const step = stack.pop()!;
    if (step.kind === "clone-existing") {
      if (step.depthAbove + containerDepth(step.val) > maxDepth) {
        throw new FullPatchError("MaxDepthExceeded");
      }
      addBytes(canonicalUtf8ByteLength(step.val));
      results.push(cloneJsonValue(step.val));
    } else if (step.kind === "enter") {
      if (isPlainJsonObject(step.patch)) {
        const nextDepth = step.depthAbove + 1;
        if (nextDepth > maxDepth) {
          throw new FullPatchError("MaxDepthExceeded");
        }
        const tgtObj =
          step.target !== undefined && isPlainJsonObject(step.target) ? step.target : null;
        const tgtKeys = tgtObj !== null ? sortedOwnDataKeys(tgtObj) : [];
        const pchKeys = sortedOwnDataKeys(step.patch);

        const outKeys: string[] = [];
        const childSteps: Step[] = [];
        let it = 0;
        let ip = 0;
        while (it < tgtKeys.length || ip < pchKeys.length) {
          if (it < tgtKeys.length && ip < pchKeys.length) {
            const kt = tgtKeys[it]!;
            const kp = pchKeys[ip]!;
            const cmp = compareUnicodeCodePoints(kt, kp);
            if (cmp < 0) {
              outKeys.push(kt);
              childSteps.push({
                kind: "clone-existing",
                val: tgtObj![kt]!,
                depthAbove: nextDepth,
              });
              it += 1;
            } else if (cmp > 0) {
              const vp = step.patch[kp]!;
              if (vp !== null) {
                outKeys.push(kp);
                childSteps.push({
                  kind: "enter",
                  target: undefined,
                  patch: vp,
                  depthAbove: nextDepth,
                });
              }
              ip += 1;
            } else {
              const vp = step.patch[kp]!;
              if (vp !== null) {
                outKeys.push(kp);
                childSteps.push({
                  kind: "enter",
                  target: tgtObj![kt]!,
                  patch: vp,
                  depthAbove: nextDepth,
                });
              }
              it += 1;
              ip += 1;
            }
          } else if (it < tgtKeys.length) {
            const kt = tgtKeys[it]!;
            outKeys.push(kt);
            childSteps.push({
              kind: "clone-existing",
              val: tgtObj![kt]!,
              depthAbove: nextDepth,
            });
            it += 1;
          } else {
            const kp = pchKeys[ip]!;
            const vp = step.patch[kp]!;
            if (vp !== null) {
              outKeys.push(kp);
              childSteps.push({
                kind: "enter",
                target: undefined,
                patch: vp,
                depthAbove: nextDepth,
              });
            }
            ip += 1;
          }
        }

        let overhead = 2;
        if (outKeys.length > 1) overhead += outKeys.length - 1;
        for (let i = 0; i < outKeys.length; i += 1) {
          overhead += 2 + jsonEscapedContentUtf8Len(outKeys[i]!) + 1;
        }
        addBytes(overhead);

        stack.push({ kind: "finish-object", keys: outKeys });
        for (let i = childSteps.length - 1; i >= 0; i -= 1) {
          stack.push(childSteps[i]!);
        }
      } else {
        if (step.depthAbove + containerDepth(step.patch) > maxDepth) {
          throw new FullPatchError("MaxDepthExceeded");
        }
        addBytes(canonicalUtf8ByteLength(step.patch));
        results.push(cloneJsonValue(step.patch));
      }
    } else {
      const start = results.length - step.keys.length;
      const vals = results.splice(start, step.keys.length);
      const obj: JsonObject = {};
      for (let i = 0; i < step.keys.length; i += 1) {
        defineOwnDataProperty(obj, step.keys[i]!, vals[i]!);
      }
      results.push(obj);
    }
  }

  return results.pop()!;
}

/**
 * Iterative linear-time RFC 7396 JSON Merge Patch generator backed by randomly
 * keyed 128-bit structural digests and pair-memoized equality verification.
 */
export function generateMergePatch(
  from: JsonValue,
  to: JsonValue,
  limits?: MergePatchLimits,
  nullPolicy: MergePatchNullPolicy = "reject-explicit-null",
): JsonValue {
  const keys = createRandomDigestKeys();
  return generateMergePatchCore(from, to, limits, nullPolicy, keys).patch;
}

/** Package-internal forced-collision test helper (not exported from package index). */
export function generateMergePatchForcedCollisionForTest(
  from: JsonValue,
  to: JsonValue,
  limits?: MergePatchLimits,
  nullPolicy: MergePatchNullPolicy = "reject-explicit-null",
): { readonly patch: JsonValue; readonly stats: DiffStats } {
  return generateMergePatchCore(from, to, limits, nullPolicy, {
    k1: 0n,
    k2: 0n,
    forceZero: true,
  });
}

function generateMergePatchCore(
  from: JsonValue,
  to: JsonValue,
  limits: MergePatchLimits | undefined,
  nullPolicy: MergePatchNullPolicy,
  keys: KeyedDigestKeys,
): { readonly patch: JsonValue; readonly stats: DiffStats } {
  const maxDepth = limits?.maxDepth ?? DEFAULT_MERGE_PATCH_LIMITS.maxDepth;
  const maxDocBytes = limits?.maxDocBytes ?? DEFAULT_MERGE_PATCH_LIMITS.maxDocBytes;

  const fromTbl = buildDigestTable(from, maxDepth, keys);
  const toTbl = buildDigestTable(to, maxDepth, keys);
  const fromNodes = fromTbl.nodes;
  const toNodes = toTbl.nodes;
  const visitsRef = { count: fromNodes.length + toNodes.length };
  const verifier = new PairVerifier(fromNodes, toNodes);

  type Step =
    | {
        readonly kind: "enter";
        readonly fromId: number | null;
        readonly toId: number;
        readonly ptr: string;
        readonly depthAbove: number;
      }
    | { readonly kind: "literal"; readonly val: JsonValue }
    | { readonly kind: "finish-object"; readonly keys: string[] };

  const stack: Step[] = [
    { kind: "enter", fromId: fromTbl.rootId, toId: toTbl.rootId, ptr: "", depthAbove: 0 },
  ];
  const results: JsonValue[] = [];
  let runningBytes = 0;

  const addBytes = (delta: number): void => {
    const next = runningBytes + delta;
    if (next > maxDocBytes) {
      throw new FullPatchError("MaxDocBytesExceeded");
    }
    runningBytes = next;
  };

  while (stack.length > 0) {
    const step = stack.pop()!;
    if (step.kind === "literal") {
      addBytes(canonicalUtf8ByteLength(step.val));
      results.push(step.val);
    } else if (step.kind === "enter") {
      visitsRef.count += 1;
      const toNode = toNodes[step.toId]!;
      if (toNode.children.kind === "object") {
        const nextDepth = step.depthAbove + 1;
        if (nextDepth > maxDepth) {
          throw new FullPatchError("MaxDepthExceeded");
        }
        const fromChildren =
          step.fromId !== null ? fromNodes[step.fromId]!.children : { kind: "leaf" as const };
        const fromEntries = fromChildren.kind === "object" ? fromChildren.entries : [];
        const toEntries = toNode.children.entries;

        const patchKeys: string[] = [];
        const childSteps: Step[] = [];
        let iu = 0;
        let iv = 0;

        while (iu < fromEntries.length || iv < toEntries.length) {
          if (iu < fromEntries.length && iv < toEntries.length) {
            const eu = fromEntries[iu]!;
            const ev = toEntries[iv]!;
            const cmp = compareUnicodeCodePoints(eu.key, ev.key);
            if (cmp < 0) {
              patchKeys.push(eu.key);
              childSteps.push({ kind: "literal", val: null });
              iu += 1;
            } else if (cmp > 0) {
              const childPtr = childKeyPointer(step.ptr, ev.key);
              if (toNodes[ev.id]!.value === null) {
                if (nullPolicy === "reject-explicit-null") {
                  throw new FullPatchError(
                    "MergePatchNullValueAmbiguity",
                    `explicit null object member at ${childPtr}`,
                    { path: childPtr },
                  );
                }
              } else {
                patchKeys.push(ev.key);
                childSteps.push({
                  kind: "enter",
                  fromId: null,
                  toId: ev.id,
                  ptr: childPtr,
                  depthAbove: nextDepth,
                });
              }
              iv += 1;
            } else {
              if (!verifier.subtreesEqual(eu.id, ev.id, visitsRef)) {
                const childPtr = childKeyPointer(step.ptr, ev.key);
                if (toNodes[ev.id]!.value === null) {
                  if (nullPolicy === "reject-explicit-null") {
                    throw new FullPatchError(
                      "MergePatchNullValueAmbiguity",
                      `explicit null object member at ${childPtr}`,
                      { path: childPtr },
                    );
                  }
                } else {
                  patchKeys.push(ev.key);
                  childSteps.push({
                    kind: "enter",
                    fromId: eu.id,
                    toId: ev.id,
                    ptr: childPtr,
                    depthAbove: nextDepth,
                  });
                }
              }
              iu += 1;
              iv += 1;
            }
          } else if (iu < fromEntries.length) {
            const eu = fromEntries[iu]!;
            patchKeys.push(eu.key);
            childSteps.push({ kind: "literal", val: null });
            iu += 1;
          } else {
            const ev = toEntries[iv]!;
            const childPtr = childKeyPointer(step.ptr, ev.key);
            if (toNodes[ev.id]!.value === null) {
              if (nullPolicy === "reject-explicit-null") {
                throw new FullPatchError(
                  "MergePatchNullValueAmbiguity",
                  `explicit null object member at ${childPtr}`,
                  { path: childPtr },
                );
              }
            } else {
              patchKeys.push(ev.key);
              childSteps.push({
                kind: "enter",
                fromId: null,
                toId: ev.id,
                ptr: childPtr,
                depthAbove: nextDepth,
              });
            }
            iv += 1;
          }
        }

        let overhead = 2;
        if (patchKeys.length > 1) overhead += patchKeys.length - 1;
        for (let i = 0; i < patchKeys.length; i += 1) {
          overhead += 2 + jsonEscapedContentUtf8Len(patchKeys[i]!) + 1;
        }
        addBytes(overhead);

        stack.push({ kind: "finish-object", keys: patchKeys });
        for (let i = childSteps.length - 1; i >= 0; i -= 1) {
          stack.push(childSteps[i]!);
        }
      } else {
        const val = toNode.value;
        addBytes(canonicalUtf8ByteLength(val));
        results.push(cloneJsonValue(val));
      }
    } else {
      const start = results.length - step.keys.length;
      const vals = results.splice(start, step.keys.length);
      const obj: JsonObject = {};
      for (let i = 0; i < step.keys.length; i += 1) {
        defineOwnDataProperty(obj, step.keys[i]!, vals[i]!);
      }
      results.push(obj);
    }
  }

  return {
    patch: results.pop()!,
    stats: {
      fromNodes: fromNodes.length,
      toNodes: toNodes.length,
      nodeVisits: visitsRef.count,
    },
  };
}
