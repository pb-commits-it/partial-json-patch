/**
 * Error codes, 0-based UTF-8 byte / 1-based line & column coordinates, layer
 * attribution, pre-error partial output, and canonical JSON diagnostics.
 */

import type { PatchOp, StreamEvent } from "./patch.js";
import { escapeJsonString } from "./value.js";

export interface SourceCoords {
  readonly byteOffset: number;
  readonly line: number;
  readonly column: number;
}

export function initialCoords(): SourceCoords {
  return { byteOffset: 0, line: 1, column: 1 };
}

export class LineTracker {
  private byteOffset = 0;
  private line = 1;
  private column = 1;
  private sawCr = false;

  reset(): void {
    this.byteOffset = 0;
    this.line = 1;
    this.column = 1;
    this.sawCr = false;
  }

  current(): SourceCoords {
    return {
      byteOffset: this.byteOffset,
      line: this.line,
      column: this.column,
    };
  }

  bytesConsumed(): number {
    return this.byteOffset;
  }

  /**
   * Returns the coordinates of `byte` BEFORE updating line/column state,
   * then advances past `byte` (handling LF, bare CR, and split CRLF).
   */
  advance(byte: number): SourceCoords {
    const at: SourceCoords = {
      byteOffset: this.byteOffset,
      line: this.line,
      column: this.column,
    };
    this.byteOffset += 1;
    if (byte === 0x0d) {
      this.line += 1;
      this.column = 1;
      this.sawCr = true;
    } else if (byte === 0x0a) {
      if (this.sawCr) {
        this.sawCr = false;
        this.column = 1;
      } else {
        this.line += 1;
        this.column = 1;
      }
    } else {
      this.sawCr = false;
      this.column += 1;
    }
    return at;
  }
}

export type ErrorCode =
  | "AlreadyFailed"
  | "MaxInputBytesExceeded"
  | "MaxSseLineBytesExceeded"
  | "MaxSseEventBytesExceeded"
  | "InvalidUtf8"
  | "UnescapedControlChar"
  | "InvalidEscape"
  | "InvalidUnicodeEscape"
  | "LoneSurrogate"
  | "InvalidLiteral"
  | "InvalidNumber"
  | "TrailingComma"
  | "TrailingBytes"
  | "UnexpectedByte"
  | "UnexpectedEof"
  | "InvalidSseEnvelope"
  | "SsePointerTypeMismatch"
  | "SseEnvelopeIdentityError"
  | "MaxDepthExceeded"
  | "MaxObjectKeysExceeded"
  | "DuplicateObjectKey"
  | "MaxPointerBytesExceeded"
  | "MaxStringBytesExceeded"
  | "MaxNumberBytesExceeded"
  | "NumberOutOfRange"
  | "MaxEmittedBytesExceeded";

export function isLimitErrorCode(code: ErrorCode): boolean {
  switch (code) {
    case "MaxInputBytesExceeded":
    case "MaxSseLineBytesExceeded":
    case "MaxSseEventBytesExceeded":
    case "MaxDepthExceeded":
    case "MaxObjectKeysExceeded":
    case "MaxPointerBytesExceeded":
    case "MaxStringBytesExceeded":
    case "MaxNumberBytesExceeded":
    case "MaxEmittedBytesExceeded":
      return true;
    default:
      return false;
  }
}

export type ErrorLayer =
  | { readonly kind: "raw_json" }
  | { readonly kind: "outer_stream" }
  | {
      readonly kind: "inner_json";
      readonly outerEventIndex: number;
      readonly outerEventOffset: number;
    };

export const RAW_JSON_LAYER: ErrorLayer = Object.freeze({ kind: "raw_json" });
export const OUTER_STREAM_LAYER: ErrorLayer = Object.freeze({ kind: "outer_stream" });

export interface PartialOutput {
  readonly partialOps: PatchOp[];
  readonly partialEvents: StreamEvent[];
}

export class ParseError extends Error {
  readonly code: ErrorCode;
  readonly layer: ErrorLayer;
  readonly byteOffset: number;
  readonly line: number;
  readonly column: number;
  readonly partialOutput: PartialOutput;

  constructor(
    code: ErrorCode,
    layer: ErrorLayer,
    coords: SourceCoords,
    partialOutput: PartialOutput = { partialOps: [], partialEvents: [] },
  ) {
    super(
      `${code} (${layer.kind}) at byte ${coords.byteOffset}, line ${coords.line}, column ${coords.column}`,
    );
    this.name = "ParseError";
    this.code = code;
    this.layer = layer;
    this.byteOffset = coords.byteOffset;
    this.line = coords.line;
    this.column = coords.column;
    this.partialOutput = partialOutput;
  }

  toDiagnosticJson(): string {
    let out = `{"error_code":${escapeJsonString(this.code)},"layer":${escapeJsonString(this.layer.kind)}`;
    if (this.layer.kind === "inner_json") {
      out += `,"outer_event_index":${this.layer.outerEventIndex},"outer_event_offset":${this.layer.outerEventOffset}`;
    }
    out += `,"byte_offset":${this.byteOffset},"line":${this.line},"column":${this.column}}`;
    return out;
  }
}
