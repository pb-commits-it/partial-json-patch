/**
 * Exact RFC 3629 4-byte UTF-8 DFA and strict UTF-16 code-unit pair validator
 * for `pushText(chunk: string)` (never calls `TextEncoder.encode`).
 */

import { initialCoords, type SourceCoords } from "./error.js";

export type Utf8Step =
  | { readonly kind: "incomplete" }
  | { readonly kind: "scalar"; readonly codePoint: number; readonly startCoords: SourceCoords }
  | { readonly kind: "invalid"; readonly startCoords: SourceCoords };

const INCOMPLETE_STEP: Utf8Step = Object.freeze({ kind: "incomplete" });

export class Utf8Decoder {
  private b0 = 0;
  private b1 = 0;
  private b2 = 0;
  private len = 0;
  private expected = 0;
  private startCoords: SourceCoords = initialCoords();

  reset(): void {
    this.b0 = 0;
    this.b1 = 0;
    this.b2 = 0;
    this.len = 0;
    this.expected = 0;
    this.startCoords = initialCoords();
  }

  pendingLen(): number {
    return this.len;
  }

  pendingStartCoords(): SourceCoords | null {
    return this.len > 0 ? this.startCoords : null;
  }

  pushByte(byte: number, byteCoords: SourceCoords): Utf8Step {
    const u = byte & 0xff;
    if (this.len === 0) {
      if (u <= 0x7f) {
        return { kind: "scalar", codePoint: u, startCoords: byteCoords };
      }
      if (u >= 0xc2 && u <= 0xdf) {
        this.b0 = u;
        this.len = 1;
        this.expected = 2;
        this.startCoords = byteCoords;
        return INCOMPLETE_STEP;
      }
      if (u >= 0xe0 && u <= 0xef) {
        this.b0 = u;
        this.len = 1;
        this.expected = 3;
        this.startCoords = byteCoords;
        return INCOMPLETE_STEP;
      }
      if (u >= 0xf0 && u <= 0xf4) {
        this.b0 = u;
        this.len = 1;
        this.expected = 4;
        this.startCoords = byteCoords;
        return INCOMPLETE_STEP;
      }
      return { kind: "invalid", startCoords: byteCoords };
    }

    let validCont = false;
    if (this.len === 1) {
      if (this.b0 === 0xe0) {
        validCont = u >= 0xa0 && u <= 0xbf;
      } else if (this.b0 === 0xed) {
        validCont = u >= 0x80 && u <= 0x9f;
      } else if (this.b0 === 0xf0) {
        validCont = u >= 0x90 && u <= 0xbf;
      } else if (this.b0 === 0xf4) {
        validCont = u >= 0x80 && u <= 0x8f;
      } else {
        validCont = u >= 0x80 && u <= 0xbf;
      }
    } else {
      validCont = u >= 0x80 && u <= 0xbf;
    }

    if (!validCont) {
      const errCoords = this.startCoords;
      this.len = 0;
      this.expected = 0;
      return { kind: "invalid", startCoords: errCoords };
    }

    if (this.len === 1) {
      this.b1 = u;
    } else if (this.len === 2) {
      this.b2 = u;
    }
    this.len += 1;

    if (this.len === this.expected) {
      const start = this.startCoords;
      let cp = 0;
      if (this.expected === 2) {
        cp = ((this.b0 & 0x1f) << 6) | (this.b1 & 0x3f);
      } else if (this.expected === 3) {
        cp = ((this.b0 & 0x0f) << 12) | ((this.b1 & 0x3f) << 6) | (u & 0x3f);
      } else {
        cp =
          ((this.b0 & 0x07) << 18) |
          ((this.b1 & 0x3f) << 12) |
          ((this.b2 & 0x3f) << 6) |
          (u & 0x3f);
      }
      this.len = 0;
      this.expected = 0;
      if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
        return { kind: "invalid", startCoords: start };
      }
      return { kind: "scalar", codePoint: cp, startCoords: start };
    }

    return INCOMPLETE_STEP;
  }
}

export function utf8ByteLengthOfCodePoint(cp: number): number {
  if (cp <= 0x7f) return 1;
  if (cp <= 0x7ff) return 2;
  if (cp <= 0xffff) return 3;
  return 4;
}

export function encodeCodePointToUtf8(cp: number, out: number[]): void {
  if (cp <= 0x7f) {
    out.push(cp);
  } else if (cp <= 0x7ff) {
    out.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
  } else if (cp <= 0xffff) {
    out.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
  } else {
    out.push(
      0xf0 | (cp >> 18),
      0x80 | ((cp >> 12) & 0x3f),
      0x80 | ((cp >> 6) & 0x3f),
      0x80 | (cp & 0x3f),
    );
  }
}

export interface PendingUtf16High {
  readonly unit: number;
  readonly coords: SourceCoords;
}
