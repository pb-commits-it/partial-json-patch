/**
 * Lexical-first string/escape/surrogate DFA, RFC 8259 number DFA, and keyword states.
 */

import { initialCoords, type ErrorCode, type SourceCoords } from "./error.js";
import { Utf8Decoder, utf8ByteLengthOfCodePoint } from "./utf8.js";
import { jsonEscapedCodePointBytes, RawNumber } from "./value.js";

export type SurrogatePolicy = "reject-lone-surrogates" | "replace-with-fffd";
export type NumberMode = "ieee754" | "i-json-safe" | "raw-lexeme";

type EscapeState =
  | { readonly kind: "normal" }
  | { readonly kind: "escape-start"; readonly backslashCoords: SourceCoords }
  | {
      readonly kind: "hex-escape";
      readonly digits: number;
      readonly acc: number;
      readonly backslashCoords: SourceCoords;
    };

const NORMAL_ESC: EscapeState = Object.freeze({ kind: "normal" });

export type StringStep =
  | { readonly kind: "incomplete" }
  | { readonly kind: "closed" }
  | { readonly kind: "error"; readonly code: ErrorCode; readonly coords: SourceCoords };

const STR_INCOMPLETE: StringStep = Object.freeze({ kind: "incomplete" });
const STR_CLOSED: StringStep = Object.freeze({ kind: "closed" });

export class StringLexer {
  private readonly utf8 = new Utf8Decoder();
  private escState: EscapeState = NORMAL_ESC;
  private highSurrogate: { unit: number; coords: SourceCoords } | null = null;
  private fullBuilt = "";
  private readonly pendingFullChunks: string[] = [];
  private readonly pendingEventChunks: string[] = [];
  private trackFull = true;
  private trackEvents = false;
  private decodedUtf8Len = 0;
  private decodedEscapedLen = 0;
  openQuoteCoords: SourceCoords = initialCoords();

  begin(openQuoteCoords: SourceCoords, trackFull = true, trackEvents = false): void {
    this.utf8.reset();
    this.escState = NORMAL_ESC;
    this.highSurrogate = null;
    this.fullBuilt = "";
    this.pendingFullChunks.length = 0;
    this.pendingEventChunks.length = 0;
    this.trackFull = trackFull;
    this.trackEvents = trackEvents;
    this.decodedUtf8Len = 0;
    this.decodedEscapedLen = 0;
    this.openQuoteCoords = openQuoteCoords;
  }

  decodedStr(): string {
    if (this.pendingFullChunks.length > 0) {
      this.fullBuilt += this.pendingFullChunks.join("");
      this.pendingFullChunks.length = 0;
    }
    return this.fullBuilt;
  }

  decodedByteLen(): number {
    return this.decodedUtf8Len;
  }

  decodedEscapedByteLen(): number {
    return this.decodedEscapedLen;
  }

  takeEventDelta(): string {
    if (this.pendingEventChunks.length === 0) {
      return "";
    }
    const delta =
      this.pendingEventChunks.length === 1
        ? this.pendingEventChunks[0]!
        : this.pendingEventChunks.join("");
    this.pendingEventChunks.length = 0;
    return delta;
  }

  pendingUtf8Coords(): SourceCoords | null {
    return this.utf8.pendingStartCoords();
  }

  private appendScalar(
    cp: number,
    completionCoords: SourceCoords,
    maxStringBytes: number,
  ): { code: ErrorCode; coords: SourceCoords } | null {
    const chUtf8Len = utf8ByteLengthOfCodePoint(cp);
    if (this.decodedUtf8Len + chUtf8Len > maxStringBytes) {
      return { code: "MaxStringBytesExceeded", coords: completionCoords };
    }
    this.decodedUtf8Len += chUtf8Len;
    this.decodedEscapedLen += jsonEscapedCodePointBytes(cp);
    if (this.trackFull || this.trackEvents) {
      const chStr = String.fromCodePoint(cp);
      if (this.trackFull) {
        this.pendingFullChunks.push(chStr);
      }
      if (this.trackEvents) {
        this.pendingEventChunks.push(chStr);
      }
    }
    return null;
  }

  private flushLoneHighSurrogate(
    triggerCoords: SourceCoords,
    surrogatePolicy: SurrogatePolicy,
    maxStringBytes: number,
  ): { code: ErrorCode; coords: SourceCoords } | null {
    if (this.highSurrogate !== null) {
      const h = this.highSurrogate;
      this.highSurrogate = null;
      if (surrogatePolicy === "reject-lone-surrogates") {
        return { code: "LoneSurrogate", coords: h.coords };
      }
      return this.appendScalar(0xfffd, triggerCoords, maxStringBytes);
    }
    return null;
  }

  pushByte(
    byte: number,
    byteCoords: SourceCoords,
    surrogatePolicy: SurrogatePolicy,
    maxStringBytes: number,
  ): StringStep {
    const u = byte & 0xff;
    if (this.escState.kind === "normal") {
      if (this.utf8.pendingLen() === 0) {
        if (u <= 0x1f) {
          return { kind: "error", code: "UnescapedControlChar", coords: byteCoords };
        }
        if (u === 0x5c) {
          this.escState = { kind: "escape-start", backslashCoords: byteCoords };
          return STR_INCOMPLETE;
        }
        if (u === 0x22) {
          const flushErr = this.flushLoneHighSurrogate(byteCoords, surrogatePolicy, maxStringBytes);
          if (flushErr !== null) {
            return { kind: "error", code: flushErr.code, coords: flushErr.coords };
          }
          return STR_CLOSED;
        }
      }

      const step = this.utf8.pushByte(u, byteCoords);
      if (step.kind === "incomplete") {
        return STR_INCOMPLETE;
      }
      if (step.kind === "invalid") {
        return { kind: "error", code: "InvalidUtf8", coords: step.startCoords };
      }
      const flushErr = this.flushLoneHighSurrogate(byteCoords, surrogatePolicy, maxStringBytes);
      if (flushErr !== null) {
        return { kind: "error", code: flushErr.code, coords: flushErr.coords };
      }
      const appErr = this.appendScalar(step.codePoint, byteCoords, maxStringBytes);
      if (appErr !== null) {
        return { kind: "error", code: appErr.code, coords: appErr.coords };
      }
      return STR_INCOMPLETE;
    }

    if (this.escState.kind === "escape-start") {
      const backslashCoords = this.escState.backslashCoords;
      if (u === 0x75) {
        this.escState = {
          kind: "hex-escape",
          digits: 0,
          acc: 0,
          backslashCoords,
        };
        return STR_INCOMPLETE;
      }
      let escapedCp = -1;
      if (u === 0x22) escapedCp = 0x22;
      else if (u === 0x5c) escapedCp = 0x5c;
      else if (u === 0x2f) escapedCp = 0x2f;
      else if (u === 0x62) escapedCp = 0x08;
      else if (u === 0x66) escapedCp = 0x0c;
      else if (u === 0x6e) escapedCp = 0x0a;
      else if (u === 0x72) escapedCp = 0x0d;
      else if (u === 0x74) escapedCp = 0x09;
      else {
        return { kind: "error", code: "InvalidEscape", coords: backslashCoords };
      }

      this.escState = NORMAL_ESC;
      const flushErr = this.flushLoneHighSurrogate(byteCoords, surrogatePolicy, maxStringBytes);
      if (flushErr !== null) {
        return { kind: "error", code: flushErr.code, coords: flushErr.coords };
      }
      const appErr = this.appendScalar(escapedCp, byteCoords, maxStringBytes);
      if (appErr !== null) {
        return { kind: "error", code: appErr.code, coords: appErr.coords };
      }
      return STR_INCOMPLETE;
    }

    // HexEscape
    const { digits, acc, backslashCoords } = this.escState;
    let nibble = -1;
    if (u >= 0x30 && u <= 0x39) nibble = u - 0x30;
    else if (u >= 0x61 && u <= 0x66) nibble = u - 0x61 + 10;
    else if (u >= 0x41 && u <= 0x46) nibble = u - 0x41 + 10;
    else {
      return { kind: "error", code: "InvalidUnicodeEscape", coords: byteCoords };
    }

    const nextAcc = ((acc << 4) | nibble) & 0xffff;
    const nextDigits = digits + 1;
    if (nextDigits < 4) {
      this.escState = {
        kind: "hex-escape",
        digits: nextDigits,
        acc: nextAcc,
        backslashCoords,
      };
      return STR_INCOMPLETE;
    }

    this.escState = NORMAL_ESC;
    const codeUnit = nextAcc;

    if (this.highSurrogate !== null) {
      const h = this.highSurrogate;
      this.highSurrogate = null;
      if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
        const combined = 0x10000 + ((h.unit - 0xd800) << 10) + (codeUnit - 0xdc00);
        const appErr = this.appendScalar(combined, byteCoords, maxStringBytes);
        if (appErr !== null) {
          return { kind: "error", code: appErr.code, coords: appErr.coords };
        }
        return STR_INCOMPLETE;
      }

      if (surrogatePolicy === "reject-lone-surrogates") {
        return { kind: "error", code: "LoneSurrogate", coords: h.coords };
      }
      const repErr = this.appendScalar(0xfffd, byteCoords, maxStringBytes);
      if (repErr !== null) {
        return { kind: "error", code: repErr.code, coords: repErr.coords };
      }
    }

    if (codeUnit >= 0xd800 && codeUnit <= 0xdbff) {
      this.highSurrogate = { unit: codeUnit, coords: backslashCoords };
      return STR_INCOMPLETE;
    }
    if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
      if (surrogatePolicy === "reject-lone-surrogates") {
        return { kind: "error", code: "LoneSurrogate", coords: backslashCoords };
      }
      const repErr = this.appendScalar(0xfffd, byteCoords, maxStringBytes);
      if (repErr !== null) {
        return { kind: "error", code: repErr.code, coords: repErr.coords };
      }
      return STR_INCOMPLETE;
    }

    const appErr = this.appendScalar(codeUnit, byteCoords, maxStringBytes);
    if (appErr !== null) {
      return { kind: "error", code: appErr.code, coords: appErr.coords };
    }
    return STR_INCOMPLETE;
  }
}

type NumDfaState =
  | "minus"
  | "int-zero"
  | "int-digits"
  | "frac-start"
  | "frac-digits"
  | "exp-start"
  | "exp-sign"
  | "exp-digits";

export type NumberByteOutcome =
  | { readonly kind: "consumed" }
  | { readonly kind: "terminated" }
  | { readonly kind: "error"; readonly code: ErrorCode; readonly coords: SourceCoords };

const NUM_CONSUMED: NumberByteOutcome = Object.freeze({ kind: "consumed" });
const NUM_TERMINATED: NumberByteOutcome = Object.freeze({ kind: "terminated" });

export function isJsonWhitespaceByte(b: number): boolean {
  return b === 0x20 || b === 0x09 || b === 0x0a || b === 0x0d;
}

export class NumberLexer {
  private state: NumDfaState = "int-zero";
  private lexeme = "";
  startCoords: SourceCoords = initialCoords();

  begin(
    firstByte: number,
    coords: SourceCoords,
    maxNumberBytes: number,
  ): { code: ErrorCode; coords: SourceCoords } | null {
    if (maxNumberBytes === 0) {
      return { code: "MaxNumberBytesExceeded", coords };
    }
    if (firstByte === 0x2d) {
      this.state = "minus";
    } else if (firstByte === 0x30) {
      this.state = "int-zero";
    } else {
      this.state = "int-digits";
    }
    this.lexeme = String.fromCharCode(firstByte);
    this.startCoords = coords;
    return null;
  }

  isAccepting(): boolean {
    return (
      this.state === "int-zero" ||
      this.state === "int-digits" ||
      this.state === "frac-digits" ||
      this.state === "exp-digits"
    );
  }

  pushByte(byte: number, coords: SourceCoords, maxNumberBytes: number): NumberByteOutcome {
    const isDelim =
      isJsonWhitespaceByte(byte) || byte === 0x2c || byte === 0x5d || byte === 0x7d;
    const isDigit = byte >= 0x30 && byte <= 0x39;
    let nextState: NumDfaState | null = null;

    switch (this.state) {
      case "minus":
        if (byte === 0x30) nextState = "int-zero";
        else if (byte >= 0x31 && byte <= 0x39) nextState = "int-digits";
        break;
      case "int-zero":
        if (byte === 0x2e) nextState = "frac-start";
        else if (byte === 0x65 || byte === 0x45) nextState = "exp-start";
        else if (isDelim) return NUM_TERMINATED;
        break;
      case "int-digits":
        if (isDigit) nextState = "int-digits";
        else if (byte === 0x2e) nextState = "frac-start";
        else if (byte === 0x65 || byte === 0x45) nextState = "exp-start";
        else if (isDelim) return NUM_TERMINATED;
        break;
      case "frac-start":
        if (isDigit) nextState = "frac-digits";
        break;
      case "frac-digits":
        if (isDigit) nextState = "frac-digits";
        else if (byte === 0x65 || byte === 0x45) nextState = "exp-start";
        else if (isDelim) return NUM_TERMINATED;
        break;
      case "exp-start":
        if (byte === 0x2b || byte === 0x2d) nextState = "exp-sign";
        else if (isDigit) nextState = "exp-digits";
        break;
      case "exp-sign":
        if (isDigit) nextState = "exp-digits";
        break;
      case "exp-digits":
        if (isDigit) nextState = "exp-digits";
        else if (isDelim) return NUM_TERMINATED;
        break;
    }

    // Step 3: Lexical check BEFORE Step 4 MaxNumberBytesExceeded
    if (nextState === null) {
      return { kind: "error", code: "InvalidNumber", coords };
    }

    if (this.lexeme.length + 1 > maxNumberBytes) {
      return { kind: "error", code: "MaxNumberBytesExceeded", coords };
    }

    this.state = nextState;
    this.lexeme += String.fromCharCode(byte);
    return NUM_CONSUMED;
  }

  finalize(
    mode: NumberMode,
  ):
    | { readonly ok: true; readonly value: number | RawNumber }
    | { readonly ok: false; readonly code: ErrorCode; readonly coords: SourceCoords } {
    const lex = this.lexeme;
    if (mode === "raw-lexeme") {
      return { ok: true, value: new RawNumber(lex) };
    }

    if (mode === "i-json-safe") {
      const isIntLexeme =
        lex !== "-0" && !lex.includes(".") && !lex.includes("e") && !lex.includes("E");
      if (isIntLexeme) {
        let big: bigint;
        try {
          big = BigInt(lex);
        } catch {
          return { ok: false, code: "NumberOutOfRange", coords: this.startCoords };
        }
        const MAX_SAFE = 9007199254740991n;
        const MIN_SAFE = -9007199254740991n;
        if (big < MIN_SAFE || big > MAX_SAFE) {
          return { ok: false, code: "NumberOutOfRange", coords: this.startCoords };
        }
        return { ok: true, value: Number(big) };
      }
    }

    const parsed = Number(lex);
    if (!Number.isFinite(parsed)) {
      return { ok: false, code: "NumberOutOfRange", coords: this.startCoords };
    }
    return { ok: true, value: parsed };
  }
}

export type KeywordKind = "true" | "false" | "null";

export function keywordTargetAscii(kind: KeywordKind): readonly number[] {
  switch (kind) {
    case "true":
      return [0x74, 0x72, 0x75, 0x65];
    case "false":
      return [0x66, 0x61, 0x6c, 0x73, 0x65];
    case "null":
      return [0x6e, 0x75, 0x6c, 0x6c];
  }
}
