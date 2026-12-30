/**
 * JSON value model, non-colliding private-field runtime brands (`RawNumber`,
 * `VerifiedDocument`), own-data-property container helpers, iterative clone /
 * equality / depth / byte-length walks, and ECMA-canonical UTF-8 serialization.
 */

const RAW_NUMBER_RE = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$/;

export class RawNumber {
  readonly #lexeme: string;

  constructor(lexeme: string) {
    if (!RAW_NUMBER_RE.test(lexeme)) {
      throw new RangeError(`Invalid RFC 8259 raw number lexeme: ${JSON.stringify(lexeme)}`);
    }
    this.#lexeme = lexeme;
    Object.freeze(this);
  }

  get lexeme(): string {
    return this.#lexeme;
  }

  toString(): string {
    return this.#lexeme;
  }

  static isRawNumber(value: unknown): value is RawNumber {
    return typeof value === "object" && value !== null && #lexeme in value;
  }
}

export function isRawNumber(value: unknown): value is RawNumber {
  return RawNumber.isRawNumber(value);
}

export type JsonPrimitive = null | boolean | number | RawNumber | string;
export type JsonArray = JsonValue[];
export interface JsonObject {
  [key: string]: JsonValue;
}
export type JsonValue = JsonPrimitive | JsonArray | JsonObject;

const VERIFIED_CONSTRUCTOR_CAPABILITY = Symbol("VerifiedDocumentCapability");

export class VerifiedDocument<T extends JsonValue = JsonValue> {
  readonly #verifiedBrand = true as const;
  readonly #value: T;

  constructor(capability: symbol, value: T) {
    if (capability !== VERIFIED_CONSTRUCTOR_CAPABILITY) {
      throw new TypeError("VerifiedDocument can only be constructed by finish()");
    }
    this.#value = value;
    Object.freeze(this);
  }

  get value(): T {
    // Keep #verifiedBrand live and read-checked
    if (!this.#verifiedBrand) {
      throw new Error("unreachable");
    }
    return this.#value;
  }

  toCanonicalJson(): string {
    return serializeCanonicalJson(this.#value);
  }

  static isVerifiedDocument(value: unknown): value is VerifiedDocument {
    return typeof value === "object" && value !== null && #verifiedBrand in value;
  }
}

export function isVerifiedDocument(value: unknown): value is VerifiedDocument {
  return VerifiedDocument.isVerifiedDocument(value);
}

/** Internal package helper invoked exclusively by `finish()`. */
export function constructVerifiedDocument<T extends JsonValue>(value: T): VerifiedDocument<T> {
  return new VerifiedDocument(VERIFIED_CONSTRUCTOR_CAPABILITY, value);
}

export function isPlainJsonObject(value: unknown): value is JsonObject {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  if (isRawNumber(value) || isVerifiedDocument(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export interface InternalWorkStats {
  clonedNodes: number;
  clonedStringBytes: number;
  ownKeyChecks: number;
}

let internalWorkCounting = false;
let statClonedNodes = 0;
let statClonedStringBytes = 0;
let statOwnKeyChecks = 0;

/** Test-only synthetic work counter toggle (not exported from public package index). */
export function setInternalWorkCounting(enabled: boolean): void {
  internalWorkCounting = enabled;
  statClonedNodes = 0;
  statClonedStringBytes = 0;
  statOwnKeyChecks = 0;
}

/** Reads and resets test-only synthetic work counters. */
export function readAndResetInternalWorkStats(): InternalWorkStats {
  const snap: InternalWorkStats = {
    clonedNodes: statClonedNodes,
    clonedStringBytes: statClonedStringBytes,
    ownKeyChecks: statOwnKeyChecks,
  };
  statClonedNodes = 0;
  statClonedStringBytes = 0;
  statOwnKeyChecks = 0;
  return snap;
}

export function hasOwnDataProperty(obj: JsonObject, key: string): boolean {
  if (internalWorkCounting) {
    statOwnKeyChecks += 1;
  }
  if (!Object.prototype.hasOwnProperty.call(obj, key)) {
    return false;
  }
  const desc = Object.getOwnPropertyDescriptor(obj, key);
  return desc !== undefined && Object.prototype.hasOwnProperty.call(desc, "value");
}

export function getOwnDataProperty(obj: JsonObject, key: string): JsonValue | undefined {
  if (!hasOwnDataProperty(obj, key)) {
    return undefined;
  }
  return obj[key];
}

export function defineOwnDataProperty(obj: JsonObject, key: string, value: JsonValue): void {
  Object.defineProperty(obj, key, {
    value,
    writable: true,
    enumerable: true,
    configurable: true,
  });
}

export function createDetachedEmptyObject(): JsonObject {
  return {};
}

export function createDetachedEmptyArray(): JsonArray {
  return [];
}

/**
 * Lexicographical Unicode scalar (code-point / UTF-8) order, matching Rust's
 * `BTreeMap<String, JsonValue>` key ordering even when keys mix `U+E000..U+FFFF`
 * (e.g. `U+FFFD`) and supplementary scalars (`U+10000..U+10FFFF`, e.g. `😀`).
 */
export function compareUnicodeCodePoints(a: string, b: string): number {
  if (a === b) return 0;
  let ia = 0;
  let ib = 0;
  while (ia < a.length && ib < b.length) {
    const cpa = a.codePointAt(ia)!;
    const cpb = b.codePointAt(ib)!;
    if (cpa !== cpb) {
      return cpa - cpb;
    }
    ia += cpa > 0xffff ? 2 : 1;
    ib += cpb > 0xffff ? 2 : 1;
  }
  return a.length - b.length;
}

export function sortedOwnDataKeys(obj: JsonObject): string[] {
  const keys = Object.keys(obj).filter((k) => hasOwnDataProperty(obj, k));
  keys.sort(compareUnicodeCodePoints);
  return keys;
}

export function asciiUintLen(v: number): number {
  let n = Math.trunc(v);
  if (n < 10) return 1;
  let digits = 1;
  while (n >= 10) {
    n = Math.floor(n / 10);
    digits += 1;
  }
  return digits;
}

export function jsonEscapedCodePointBytes(cp: number): number {
  if (
    cp === 0x22 ||
    cp === 0x5c ||
    cp === 0x08 ||
    cp === 0x0c ||
    cp === 0x0a ||
    cp === 0x0d ||
    cp === 0x09
  ) {
    return 2;
  }
  if (cp <= 0x1f) {
    return 6;
  }
  if (cp <= 0x7f) return 1;
  if (cp <= 0x7ff) return 2;
  if (cp <= 0xffff) return 3;
  return 4;
}

export function utf8ByteLength(str: string): number {
  let bytes = 0;
  for (let i = 0; i < str.length; ) {
    const cp = str.codePointAt(i)!;
    if (cp <= 0x7f) {
      bytes += 1;
      i += 1;
    } else if (cp <= 0x7ff) {
      bytes += 2;
      i += 1;
    } else if (cp <= 0xffff) {
      bytes += 3;
      i += 1;
    } else {
      bytes += 4;
      i += 2;
    }
  }
  return bytes;
}

export function jsonEscapedContentUtf8Len(str: string): number {
  let len = 0;
  for (let i = 0; i < str.length; ) {
    const cp = str.codePointAt(i)!;
    len += jsonEscapedCodePointBytes(cp);
    i += cp > 0xffff ? 2 : 1;
  }
  return len;
}

const HEX_LOWER = "0123456789abcdef";

export function escapeJsonContent(str: string): string {
  let out = "";
  let last = 0;
  for (let i = 0; i < str.length; i += 1) {
    const u = str.charCodeAt(i);
    let rep: string | null = null;
    if (u === 0x22) rep = '\\"';
    else if (u === 0x5c) rep = "\\\\";
    else if (u === 0x08) rep = "\\b";
    else if (u === 0x0c) rep = "\\f";
    else if (u === 0x0a) rep = "\\n";
    else if (u === 0x0d) rep = "\\r";
    else if (u === 0x09) rep = "\\t";
    else if (u <= 0x1f) {
      rep = `\\u00${HEX_LOWER.charAt(u >> 4)}${HEX_LOWER.charAt(u & 0x0f)}`;
    }
    if (rep !== null) {
      if (i > last) {
        out += str.slice(last, i);
      }
      out += rep;
      last = i + 1;
    }
  }
  if (last === 0) return str;
  if (last < str.length) out += str.slice(last);
  return out;
}

export function escapeJsonString(str: string): string {
  return `"${escapeJsonContent(str)}"`;
}

export function formatCanonicalNumber(n: number | RawNumber): string {
  if (isRawNumber(n)) {
    return n.lexeme;
  }
  if (!Number.isFinite(n)) {
    throw new RangeError(`Cannot serialize non-finite number: ${String(n)}`);
  }
  if (Object.is(n, -0)) {
    return "-0";
  }
  if (n === 0) {
    return "0";
  }
  return String(n);
}

/** Iterative container nesting depth (`0` for scalars, `1` for `{}`/`[]`, etc.). */
export function containerDepth(root: JsonValue): number {
  let maxDepth = 0;
  const stack: Array<{ node: JsonValue; depthAbove: number }> = [{ node: root, depthAbove: 0 }];
  while (stack.length > 0) {
    const top = stack.pop()!;
    const { node, depthAbove } = top;
    if (Array.isArray(node)) {
      const d = depthAbove + 1;
      if (d > maxDepth) maxDepth = d;
      for (let i = 0; i < node.length; i += 1) {
        const child = node[i]!;
        if (typeof child === "object" && child !== null && !isRawNumber(child)) {
          stack.push({ node: child, depthAbove: d });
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
        }
      }
    }
  }
  return maxDepth;
}

/** Exact UTF-8 byte length of `serializeCanonicalJson(root)`, computed iteratively. */
export function canonicalUtf8ByteLength(root: JsonValue): number {
  let total = 0;
  const stack: JsonValue[] = [root];
  while (stack.length > 0) {
    const node = stack.pop()!;
    if (node === null) {
      total += 4;
    } else if (node === true) {
      total += 4;
    } else if (node === false) {
      total += 5;
    } else if (typeof node === "number" || isRawNumber(node)) {
      total += formatCanonicalNumber(node).length;
    } else if (typeof node === "string") {
      total += 2 + jsonEscapedContentUtf8Len(node);
    } else if (Array.isArray(node)) {
      total += 2;
      if (node.length > 1) {
        total += node.length - 1;
      }
      for (let i = 0; i < node.length; i += 1) {
        stack.push(node[i]!);
      }
    } else if (isPlainJsonObject(node)) {
      total += 2;
      const keys = sortedOwnDataKeys(node);
      if (keys.length > 1) {
        total += keys.length - 1;
      }
      for (let i = 0; i < keys.length; i += 1) {
        const k = keys[i]!;
        total += 2 + jsonEscapedContentUtf8Len(k) + 1;
        stack.push(node[k]!);
      }
    } else {
      throw new TypeError("Unsupported non-JSON value in canonicalUtf8ByteLength");
    }
  }
  return total;
}

type EmitStep =
  | { readonly kind: "value"; readonly val: JsonValue }
  | { readonly kind: "raw"; readonly text: string }
  | { readonly kind: "kv"; readonly key: string; readonly val: JsonValue };

/** Writes compact canonical JSON without call-stack recursion. */
export function serializeCanonicalJson(root: JsonValue): string {
  const chunks: string[] = [];
  const stack: EmitStep[] = [{ kind: "value", val: root }];
  while (stack.length > 0) {
    const task = stack.pop()!;
    if (task.kind === "raw") {
      chunks.push(task.text);
    } else if (task.kind === "kv") {
      chunks.push(escapeJsonString(task.key), ":");
      stack.push({ kind: "value", val: task.val });
    } else {
      const val = task.val;
      if (val === null) {
        chunks.push("null");
      } else if (val === true) {
        chunks.push("true");
      } else if (val === false) {
        chunks.push("false");
      } else if (typeof val === "number" || isRawNumber(val)) {
        chunks.push(formatCanonicalNumber(val));
      } else if (typeof val === "string") {
        chunks.push(escapeJsonString(val));
      } else if (Array.isArray(val)) {
        chunks.push("[");
        stack.push({ kind: "raw", text: "]" });
        for (let i = val.length - 1; i >= 0; i -= 1) {
          stack.push({ kind: "value", val: val[i]! });
          if (i > 0) {
            stack.push({ kind: "raw", text: "," });
          }
        }
      } else if (isPlainJsonObject(val)) {
        chunks.push("{");
        stack.push({ kind: "raw", text: "}" });
        const keys = sortedOwnDataKeys(val);
        for (let i = keys.length - 1; i >= 0; i -= 1) {
          const k = keys[i]!;
          stack.push({ kind: "kv", key: k, val: val[k]! });
          if (i > 0) {
            stack.push({ kind: "raw", text: "," });
          }
        }
      } else {
        throw new TypeError("Unsupported non-JSON value in serializeCanonicalJson");
      }
    }
  }
  return chunks.join("");
}

type CloneTask =
  | { readonly kind: "enter"; readonly val: JsonValue }
  | { readonly kind: "finish-array"; readonly len: number }
  | { readonly kind: "finish-object"; readonly keys: string[] };

/** Iterative deep clone producing detached plain containers via `Object.defineProperty`. */
export function cloneJsonValue<T extends JsonValue>(
  root: T,
  onObjectCloned?: (obj: JsonObject, ownKeyCount: number) => void,
): T {
  if (
    root === null ||
    typeof root === "boolean" ||
    typeof root === "number" ||
    typeof root === "string" ||
    isRawNumber(root)
  ) {
    if (internalWorkCounting) {
      statClonedNodes += 1;
      if (typeof root === "string") {
        statClonedStringBytes += root.length;
      }
    }
    return root;
  }

  const tasks: CloneTask[] = [{ kind: "enter", val: root }];
  const results: JsonValue[] = [];

  while (tasks.length > 0) {
    const step = tasks.pop()!;
    if (step.kind === "enter") {
      const val = step.val;
      if (internalWorkCounting) {
        statClonedNodes += 1;
        if (typeof val === "string") {
          statClonedStringBytes += val.length;
        }
      }
      if (
        val === null ||
        typeof val === "boolean" ||
        typeof val === "number" ||
        typeof val === "string" ||
        isRawNumber(val)
      ) {
        results.push(val);
      } else if (Array.isArray(val)) {
        tasks.push({ kind: "finish-array", len: val.length });
        for (let i = val.length - 1; i >= 0; i -= 1) {
          tasks.push({ kind: "enter", val: val[i]! });
        }
      } else if (isPlainJsonObject(val)) {
        const keys = Object.keys(val).filter((k) => hasOwnDataProperty(val, k));
        tasks.push({ kind: "finish-object", keys });
        for (let i = keys.length - 1; i >= 0; i -= 1) {
          tasks.push({ kind: "enter", val: val[keys[i]!]! });
        }
      } else {
        throw new TypeError("Unsupported non-JSON value in cloneJsonValue");
      }
    } else if (step.kind === "finish-array") {
      const start = results.length - step.len;
      const arr = results.splice(start, step.len);
      results.push(arr);
    } else {
      const start = results.length - step.keys.length;
      const vals = results.splice(start, step.keys.length);
      const obj: JsonObject = {};
      for (let i = 0; i < step.keys.length; i += 1) {
        defineOwnDataProperty(obj, step.keys[i]!, vals[i]!);
      }
      if (onObjectCloned !== undefined) {
        onObjectCloned(obj, step.keys.length);
      }
      results.push(obj);
    }
  }

  return results.pop() as T;
}

/** Iterative structural equality preserving `-0` (`Object.is`) and `RawNumber` lexemes. */
export function jsonValueEquals(a: JsonValue, b: JsonValue): boolean {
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
    if (typeof lhs === "number" || typeof rhs === "number") {
      if (typeof lhs !== "number" || typeof rhs !== "number" || !Object.is(lhs, rhs)) {
        return false;
      }
      continue;
    }
    if (isRawNumber(lhs) || isRawNumber(rhs)) {
      if (!isRawNumber(lhs) || !isRawNumber(rhs) || lhs.lexeme !== rhs.lexeme) {
        return false;
      }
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
