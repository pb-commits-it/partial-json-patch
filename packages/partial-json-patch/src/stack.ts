/**
 * Iterative container stack and mode-independent RFC 6901 pointer length tracker.
 * Uses ECMAScript `Set<string>` for object key sets so `"__proto__"`, `"constructor"`,
 * and `"hasOwnProperty"` never collide with `Object.prototype`.
 */

import type { SourceCoords } from "./error.js";
import { utf8ByteLengthOfCodePoint } from "./utf8.js";
import { asciiUintLen, jsonEscapedCodePointBytes } from "./value.js";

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
      parsedKeys: Set<string>;
      seenKeys: Set<string>;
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
