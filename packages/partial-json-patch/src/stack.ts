/**
 * Iterative container stack and mode-independent RFC 6901 pointer length tracker.
 * Uses ECMAScript `Set<string>` for object key sets so `"__proto__"`, `"constructor"`,
 * and `"hasOwnProperty"` never collide with `Object.prototype`.
 */

import type { SourceCoords } from "./error.js";
import { utf8ByteLengthOfCodePoint } from "./utf8.js";
import { asciiUintLen, jsonEscapedCodePointBytes } from "./value.js";

const LONG_STRING_HASH_THRESHOLD = 4_096;

export interface HashKey4 {
  readonly k0: number;
  readonly k1: number;
  readonly k2: number;
  readonly k3: number;
}

export function createRandomHashKey4(): HashKey4 {
  const arr = new Uint32Array(4);
  if (
    typeof globalThis.crypto !== "undefined" &&
    typeof globalThis.crypto.getRandomValues === "function"
  ) {
    globalThis.crypto.getRandomValues(arr);
  } else {
    arr[0] = (Date.now() ^ 0x9e3779b9) >>> 0;
    arr[1] = (Math.floor(Math.random() * 0xffffffff) ^ 0x85ebca6b) >>> 0;
    arr[2] = (Math.floor(Math.random() * 0xffffffff) ^ 0xc2b2ae35) >>> 0;
    arr[3] = (Math.floor(Math.random() * 0xffffffff) ^ 0x27d4eb2d) >>> 0;
  }
  return { k0: arr[0]! | 0, k1: arr[1]! | 0, k2: arr[2]! | 0, k3: arr[3]! | 0 };
}

function hashLongKey128(s: string, key: HashKey4): string {
  let a = (key.k0 ^ s.length) | 0;
  let b = (key.k1 ^ Math.imul(s.length, 0x9e3779b1)) | 0;
  let c = (key.k2 ^ Math.imul(s.length, 0x85ebca77)) | 0;
  let d = (key.k3 ^ Math.imul(s.length, 0xc2b2ae3d)) | 0;
  for (let i = 0; i < s.length; i += 1) {
    const u = s.charCodeAt(i);
    a = Math.imul(a ^ u, 0x85ebca6b);
    a ^= a >>> 13;
    b = Math.imul(b ^ (u + i), 0xc2b2ae35);
    b ^= b >>> 16;
    c = Math.imul(c ^ (u ^ 0x5bd1e995), 0x27d4eb2d);
    c ^= c >>> 15;
    d = Math.imul(d ^ ((u << 5) - u + i), 0x165667b1);
    d ^= d >>> 13;
  }
  return `${a >>> 0}:${b >>> 0}:${c >>> 0}:${d >>> 0}`;
}

/**
 * String set that avoids keying V8's `Set<string>` on strings exceeding the
 * unhashed-string threshold by bucketing long strings under a fixed-size
 * per-instance keyed 128-bit digest.
 */
export class FastStringSet {
  private readonly shortSet = new Set<string>();
  private longBuckets: Map<string, string[]> | null = null;
  private count = 0;

  constructor(private readonly key: HashKey4) {}

  get size(): number {
    return this.count;
  }

  has(s: string): boolean {
    if (s.length <= LONG_STRING_HASH_THRESHOLD) {
      return this.shortSet.has(s);
    }
    if (this.longBuckets === null) return false;
    const bucket = this.longBuckets.get(hashLongKey128(s, this.key));
    if (bucket === undefined) return false;
    for (let i = 0; i < bucket.length; i += 1) {
      if (bucket[i] === s) return true;
    }
    return false;
  }

  add(s: string): boolean {
    if (s.length <= LONG_STRING_HASH_THRESHOLD) {
      if (this.shortSet.has(s)) return false;
      this.shortSet.add(s);
      this.count += 1;
      return true;
    }
    if (this.longBuckets === null) {
      this.longBuckets = new Map();
    }
    const dk = hashLongKey128(s, this.key);
    const bucket = this.longBuckets.get(dk);
    if (bucket === undefined) {
      this.longBuckets.set(dk, [s]);
      this.count += 1;
      return true;
    }
    for (let i = 0; i < bucket.length; i += 1) {
      if (bucket[i] === s) return false;
    }
    bucket.push(s);
    this.count += 1;
    return true;
  }
}

export type ObjState =
  | "expect-key-or-end"
  | "expect-key-after-comma"
  | "expect-colon"
  | "expect-value"
  | "after-value";

export type ArrState = "expect-value-or-end" | "expect-value-after-comma" | "after-value";

export type FrameKind =
  | {
      kind: "object";
      state: ObjState;
      memberCount: number;
      parsedKeys: FastStringSet;
      seenKeys: FastStringSet;
      activeKey: string | null;
      activeKeyOpenCoords: SourceCoords;
    }
  | {
      kind: "array";
      state: ArrState;
      nextIndex: number;
    };

export interface ContainerFrame {
  readonly id: number;
  readonly baseRfc6901Len: number;
  readonly baseJsonEscapedLen: number;
  readonly baseBufCharLen: number;
  readonly frame: FrameKind;
}

export function rfc6901KeySegmentUtf8Len(key: string): number {
  let len = 1; // leading '/'
  for (let i = 0; i < key.length; ) {
    const cp = key.codePointAt(i)!;
    if (cp === 0x7e || cp === 0x2f) {
      len += 2;
    } else {
      len += utf8ByteLengthOfCodePoint(cp);
    }
    i += cp > 0xffff ? 2 : 1;
  }
  return len;
}

export function jsonEscapedRfc6901KeySegmentUtf8Len(key: string): number {
  let len = 1; // leading '/'
  for (let i = 0; i < key.length; ) {
    const cp = key.codePointAt(i)!;
    if (cp === 0x7e || cp === 0x2f) {
      len += 2; // "~0" or "~1"
    } else {
      len += jsonEscapedCodePointBytes(cp);
    }
    i += cp > 0xffff ? 2 : 1;
  }
  return len;
}

export function encodeRfc6901KeySegment(key: string): string {
  let out = "/";
  for (let i = 0; i < key.length; i += 1) {
    const ch = key.charAt(i);
    if (ch === "~") out += "~0";
    else if (ch === "/") out += "~1";
    else out += ch;
  }
  return out;
}

export class PointerTracker {
  private rfc6901Bytes = 0;
  private jsonEscapedBytes = 0;
  private materializeBuf: boolean;
  private buf = "";

  constructor(materializeBuf: boolean) {
    this.materializeBuf = materializeBuf;
  }

  reset(materializeBuf: boolean): void {
    this.rfc6901Bytes = 0;
    this.jsonEscapedBytes = 0;
    this.materializeBuf = materializeBuf;
    this.buf = "";
  }

  rfc6901Len(): number {
    return this.rfc6901Bytes;
  }

  jsonEscapedLen(): number {
    return this.jsonEscapedBytes;
  }

  bufCharLen(): number {
    return this.buf.length;
  }

  currentPath(): string {
    return this.buf;
  }

  truncateTo(baseRfc6901: number, baseJsonEsc: number, baseBufCharLen: number): void {
    this.rfc6901Bytes = baseRfc6901;
    this.jsonEscapedBytes = baseJsonEsc;
    if (this.materializeBuf && this.buf.length > baseBufCharLen) {
      this.buf = this.buf.slice(0, baseBufCharLen);
    }
  }

  candidateKeyLen(baseRfc6901: number, key: string): number {
    return baseRfc6901 + rfc6901KeySegmentUtf8Len(key);
  }

  candidateIndexLen(baseRfc6901: number, index: number): number {
    return baseRfc6901 + 1 + asciiUintLen(index);
  }

  setKeySegment(
    baseRfc6901: number,
    baseJsonEsc: number,
    baseBufCharLen: number,
    key: string,
  ): void {
    this.truncateTo(baseRfc6901, baseJsonEsc, baseBufCharLen);
    this.rfc6901Bytes += rfc6901KeySegmentUtf8Len(key);
    this.jsonEscapedBytes += jsonEscapedRfc6901KeySegmentUtf8Len(key);
    if (this.materializeBuf) {
      this.buf += encodeRfc6901KeySegment(key);
    }
  }

  setIndexSegment(
    baseRfc6901: number,
    baseJsonEsc: number,
    baseBufCharLen: number,
    index: number,
  ): void {
    this.truncateTo(baseRfc6901, baseJsonEsc, baseBufCharLen);
    const segBytes = 1 + asciiUintLen(index);
    this.rfc6901Bytes += segBytes;
    this.jsonEscapedBytes += segBytes;
    if (this.materializeBuf) {
      this.buf += `/${index}`;
    }
  }
}
