/**
 * Independent full-slice `L(cfg)` classifier/parser, own-data-property RFC 6902
 * replayer, and deep own-enumerable/prototype/`Object.is`/`RawNumber` comparator
 * for differential oracle verification.
 */

import {
  isRawNumber,
  RawNumber,
  resolveParserConfig,
  utf8ByteLength,
  type JsonArray,
  type JsonObject,
  type JsonValue,
  type PartialParserConfig,
  type PatchOp,
} from "../../src/index.js";

function ownSet(obj: JsonObject, key: string, val: JsonValue): void {
  Object.defineProperty(obj, key, {
    value: val,
    writable: true,
    enumerable: true,
    configurable: true,
  });
}

function ownHas(obj: JsonObject, key: string): boolean {
  if (!Object.prototype.hasOwnProperty.call(obj, key)) return false;
  const d = Object.getOwnPropertyDescriptor(obj, key);
  return d !== undefined && Object.prototype.hasOwnProperty.call(d, "value");
}

function ownClone(v: JsonValue): JsonValue {
  if (
    v === null ||
    typeof v === "boolean" ||
    typeof v === "number" ||
    typeof v === "string" ||
    isRawNumber(v)
  ) {
    return v;
  }
  if (Array.isArray(v)) {
    return v.map(ownClone);
  }
  const out: JsonObject = {};
  for (const k of Object.keys(v)) {
    if (ownHas(v, k)) {
      ownSet(out, k, ownClone(v[k]!));
    }
  }
  return out;
}

/**
 * Independent reference full-slice `L(cfg)` classifier & parser.
 * Preserves `RawNumber` lexemes without IEEE 754 round-tripping.
 */
export function referenceClassifyTs(
  bytes: Uint8Array,
  partialCfg: PartialParserConfig = {},
): { ok: true; value: JsonValue } | { ok: false } {
  const cfg = resolveParserConfig(partialCfg);
  if (bytes.length > cfg.limits.maxTotalInputBytes) {
    return { ok: false };
  }

  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return { ok: false };
  }

  let pos = 0;
  if (text.startsWith("\uFEFF")) {
    if (!cfg.allowUtf8Bom) return { ok: false };
    pos = 1;
  }

  const isWs = (ch: number): boolean =>
    ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d;

  const skipWs = (): void => {
    while (pos < text.length && isWs(text.charCodeAt(pos))) {
      pos += 1;
    }
  };

  const parseString = (): string | null => {
    if (pos >= text.length || text.charCodeAt(pos) !== 0x22) return null;
    pos += 1;
    let out = "";
    let outUtf8Bytes = 0;
    let highSur: number | null = null;

    const pushCp = (cp: number): boolean => {
      const bLen = cp <= 0x7f ? 1 : cp <= 0x7ff ? 2 : cp <= 0xffff ? 3 : 4;
      if (outUtf8Bytes + bLen > cfg.limits.maxStringBytes) return false;
      outUtf8Bytes += bLen;
      out += String.fromCodePoint(cp);
      return true;
    };

    while (pos < text.length) {
      const codeUnit = text.charCodeAt(pos);
      if (codeUnit <= 0x1f) return null;
      if (codeUnit === 0x22) {
        pos += 1;
        if (highSur !== null) {
          highSur = null;
          if (cfg.surrogatePolicy === "reject-lone-surrogates") return null;
          if (!pushCp(0xfffd)) return null;
        }
        return out;
      }
      if (codeUnit === 0x5c) {
        pos += 1;
        if (pos >= text.length) return null;
        const esc = text.charCodeAt(pos);
        pos += 1;
        if (esc === 0x75) {
          if (pos + 4 > text.length) return null;
          const hex = text.slice(pos, pos + 4);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) return null;
          const u16 = parseInt(hex, 16);
          pos += 4;
          if (highSur !== null) {
            const h = highSur;
            highSur = null;
            if (u16 >= 0xdc00 && u16 <= 0xdfff) {
              const cp = 0x10000 + ((h - 0xd800) << 10) + (u16 - 0xdc00);
              if (!pushCp(cp)) return null;
              continue;
            }
            if (cfg.surrogatePolicy === "reject-lone-surrogates") return null;
            if (!pushCp(0xfffd)) return null;
          }
          if (u16 >= 0xd800 && u16 <= 0xdbff) {
            highSur = u16;
          } else if (u16 >= 0xdc00 && u16 <= 0xdfff) {
            if (cfg.surrogatePolicy === "reject-lone-surrogates") return null;
            if (!pushCp(0xfffd)) return null;
          } else if (!pushCp(u16)) {
            return null;
          }
        } else {
          let mapped = -1;
          if (esc === 0x22) mapped = 0x22;
          else if (esc === 0x5c) mapped = 0x5c;
          else if (esc === 0x2f) mapped = 0x2f;
          else if (esc === 0x62) mapped = 0x08;
          else if (esc === 0x66) mapped = 0x0c;
          else if (esc === 0x6e) mapped = 0x0a;
          else if (esc === 0x72) mapped = 0x0d;
          else if (esc === 0x74) mapped = 0x09;
          else return null;

          if (highSur !== null) {
            highSur = null;
            if (cfg.surrogatePolicy === "reject-lone-surrogates") return null;
            if (!pushCp(0xfffd)) return null;
          }
          if (!pushCp(mapped)) return null;
        }
      } else {
        const cp = text.codePointAt(pos)!;
        pos += cp > 0xffff ? 2 : 1;
        if (highSur !== null) {
          highSur = null;
          if (cfg.surrogatePolicy === "reject-lone-surrogates") return null;
          if (!pushCp(0xfffd)) return null;
        }
        if (!pushCp(cp)) return null;
      }
    }
    return null;
  };

  const parseNumber = (): number | RawNumber | null => {
    const start = pos;
    if (text.charCodeAt(pos) === 0x2d) pos += 1;
    if (pos >= text.length) return null;
    const first = text.charCodeAt(pos);
    if (first === 0x30) {
      pos += 1;
    } else if (first >= 0x31 && first <= 0x39) {
      pos += 1;
      while (pos < text.length && text.charCodeAt(pos) >= 0x30 && text.charCodeAt(pos) <= 0x39) {
        pos += 1;
      }
    } else {
      return null;
    }

    if (pos < text.length && text.charCodeAt(pos) === 0x2e) {
      pos += 1;
      if (pos >= text.length || text.charCodeAt(pos) < 0x30 || text.charCodeAt(pos) > 0x39) {
        return null;
      }
      while (pos < text.length && text.charCodeAt(pos) >= 0x30 && text.charCodeAt(pos) <= 0x39) {
        pos += 1;
      }
    }

    if (pos < text.length && (text.charCodeAt(pos) === 0x65 || text.charCodeAt(pos) === 0x45)) {
      pos += 1;
      if (pos < text.length && (text.charCodeAt(pos) === 0x2b || text.charCodeAt(pos) === 0x2d)) {
        pos += 1;
      }
      if (pos >= text.length || text.charCodeAt(pos) < 0x30 || text.charCodeAt(pos) > 0x39) {
        return null;
      }
      while (pos < text.length && text.charCodeAt(pos) >= 0x30 && text.charCodeAt(pos) <= 0x39) {
        pos += 1;
      }
    }

    if (pos < text.length) {
      const next = text.charCodeAt(pos);
      if (!isWs(next) && next !== 0x2c && next !== 0x5d && next !== 0x7d) {
        return null;
      }
    }

    const lexeme = text.slice(start, pos);
    if (lexeme.length > cfg.limits.maxNumberBytes) return null;

    if (cfg.numberMode === "raw-lexeme") {
      return new RawNumber(lexeme);
    }
    if (cfg.numberMode === "i-json-safe") {
      const isInt =
        lexeme !== "-0" && !lexeme.includes(".") && !lexeme.includes("e") && !lexeme.includes("E");
      if (isInt) {
        const big = BigInt(lexeme);
        if (big < -9007199254740991n || big > 9007199254740991n) return null;
        return Number(big);
      }
    }
    const num = Number(lexeme);
    return Number.isFinite(num) ? num : null;
  };

  const encodePtrKey = (k: string): string => `/${k.replace(/~/g, "~0").replace(/\//g, "~1")}`;

  const parseValue = (depth: number, ptrBytes: number): { ok: true; val: JsonValue } | { ok: false } => {
    if (pos >= text.length) return { ok: false };
    const ch = text.charCodeAt(pos);
    if (ch === 0x7b) {
      if (depth + 1 > cfg.limits.maxDepth) return { ok: false };
      pos += 1;
      skipWs();
      const obj: JsonObject = {};
      const seen = new Set<string>();
      let count = 0;
      if (pos < text.length && text.charCodeAt(pos) === 0x7d) {
        pos += 1;
        return { ok: true, val: obj };
      }
      while (true) {
        if (count + 1 > cfg.limits.maxObjectKeys) return { ok: false };
        count += 1;
        const k = parseString();
        if (k === null) return { ok: false };
        if (seen.has(k) && cfg.duplicateKeyPolicy === "reject-duplicate") {
          return { ok: false };
        }
        seen.add(k);
        const childPtrBytes = ptrBytes + utf8ByteLength(encodePtrKey(k));
        if (childPtrBytes > cfg.limits.maxPointerBytes) return { ok: false };
        skipWs();
        if (pos >= text.length || text.charCodeAt(pos) !== 0x3a) return { ok: false };
        pos += 1;
        skipWs();
        const child = parseValue(depth + 1, childPtrBytes);
        if (!child.ok) return { ok: false };
        ownSet(obj, k, child.val);
        skipWs();
        if (pos >= text.length) return { ok: false };
        const sep = text.charCodeAt(pos);
        if (sep === 0x2c) {
          pos += 1;
          skipWs();
          if (pos < text.length && text.charCodeAt(pos) === 0x7d) return { ok: false };
        } else if (sep === 0x7d) {
          pos += 1;
          return { ok: true, val: obj };
        } else {
          return { ok: false };
        }
      }
    }

    if (ch === 0x5b) {
      if (depth + 1 > cfg.limits.maxDepth) return { ok: false };
      pos += 1;
      skipWs();
      const arr: JsonArray = [];
      if (pos < text.length && text.charCodeAt(pos) === 0x5d) {
        pos += 1;
        return { ok: true, val: arr };
      }
      let idx = 0;
      while (true) {
        const childPtrBytes = ptrBytes + 1 + String(idx).length;
        if (childPtrBytes > cfg.limits.maxPointerBytes) return { ok: false };
        const child = parseValue(depth + 1, childPtrBytes);
        if (!child.ok) return { ok: false };
        arr.push(child.val);
        idx += 1;
        skipWs();
        if (pos >= text.length) return { ok: false };
        const sep = text.charCodeAt(pos);
        if (sep === 0x2c) {
          pos += 1;
          skipWs();
          if (pos < text.length && text.charCodeAt(pos) === 0x5d) return { ok: false };
        } else if (sep === 0x5d) {
          pos += 1;
          return { ok: true, val: arr };
        } else {
          return { ok: false };
        }
      }
    }

    if (ch === 0x22) {
      const s = parseString();
      return s !== null ? { ok: true, val: s } : { ok: false };
    }
    if (ch === 0x2d || (ch >= 0x30 && ch <= 0x39)) {
      const n = parseNumber();
      return n !== null ? { ok: true, val: n } : { ok: false };
    }
    if (text.startsWith("true", pos)) {
      pos += 4;
      return { ok: true, val: true };
    }
    if (text.startsWith("false", pos)) {
      pos += 5;
      return { ok: true, val: false };
    }
    if (text.startsWith("null", pos)) {
      pos += 4;
      return { ok: true, val: null };
    }
    return { ok: false };
  };

  skipWs();
  const root = parseValue(0, 0);
  if (!root.ok) return { ok: false };
  skipWs();
  if (pos !== text.length) return { ok: false };
  return { ok: true, value: root.val };
}

/**
 * Independent own-data-property RFC 6902 replayer starting from `null`.
 */
export function oracleReplayFromNull(ops: readonly PatchOp[]): JsonValue {
  let doc: JsonValue = null;
  let hasRoot = false;

  for (let i = 0; i < ops.length; i += 1) {
    const op = ops[i]!;
    if (op.path === "") {
      if (op.op === "replace" && !hasRoot) {
        throw new Error("oracle: replace root before add");
      }
      doc = ownClone(op.value);
      hasRoot = true;
      continue;
    }
    if (!hasRoot || !op.path.startsWith("/")) {
      throw new Error("oracle: invalid root/pointer state");
    }
    const segs = op.path
      .slice(1)
      .split("/")
      .map((s) => s.replace(/~1/g, "/").replace(/~0/g, "~"));

    let curr: JsonValue = doc;
    for (let j = 0; j < segs.length - 1; j += 1) {
      const s = segs[j]!;
      if (Array.isArray(curr)) {
        if (!/^(?:0|[1-9][0-9]*)$/.test(s)) throw new Error("oracle: bad array seg");
        const idx = Number(s);
        if (idx >= curr.length) throw new Error("oracle: array seg oob");
        curr = curr[idx]!;
      } else if (typeof curr === "object" && curr !== null && !isRawNumber(curr)) {
        if (!ownHas(curr, s)) throw new Error(`oracle: missing own parent ${s}`);
        curr = curr[s]!;
      } else {
        throw new Error("oracle: scalar parent");
      }
    }

    const last = segs[segs.length - 1]!;
    const val = ownClone(op.value);
    if (Array.isArray(curr)) {
      if (op.op === "add") {
        if (last === "-") {
          curr.push(val);
        } else {
          if (!/^(?:0|[1-9][0-9]*)$/.test(last)) throw new Error("oracle: bad add index");
          const idx = Number(last);
          if (idx > curr.length) throw new Error("oracle: add index oob");
          curr.splice(idx, 0, val);
        }
      } else {
        if (!/^(?:0|[1-9][0-9]*)$/.test(last)) throw new Error("oracle: bad replace index");
        const idx = Number(last);
        if (idx >= curr.length) throw new Error("oracle: replace index oob");
        curr[idx] = val;
      }
    } else if (typeof curr === "object" && curr !== null && !isRawNumber(curr)) {
      if (op.op === "replace" && !ownHas(curr, last)) {
        throw new Error("oracle: replace missing own key");
      }
      ownSet(curr, last, val);
    } else {
      throw new Error("oracle: scalar target");
    }
  }

  return doc;
}

/**
 * Strict deep comparator checking `Object.getPrototypeOf`, own enumerable data
 * descriptors, `Object.is` (preserving `-0`), and `RawNumber` lexeme equality.
 */
export function oracleDeepEqual(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) return true;
  if (isRawNumber(a) || isRawNumber(b)) {
    return isRawNumber(a) && isRawNumber(b) && a.lexeme === b.lexeme;
  }
  if (typeof a !== "object" || a === null || typeof b !== "object" || b === null) {
    return false;
  }
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i += 1) {
      if (!oracleDeepEqual(a[i], b[i])) return false;
    }
    return true;
  }
  const protoA = Object.getPrototypeOf(a);
  const protoB = Object.getPrototypeOf(b);
  if (
    (protoA !== Object.prototype && protoA !== null) ||
    (protoB !== Object.prototype && protoB !== null)
  ) {
    return false;
  }
  const objA = a as JsonObject;
  const objB = b as JsonObject;
  const keysA = Object.keys(objA).filter((k) => ownHas(objA, k)).sort();
  const keysB = Object.keys(objB).filter((k) => ownHas(objB, k)).sort();
  if (keysA.length !== keysB.length) return false;
  for (let i = 0; i < keysA.length; i += 1) {
    const k = keysA[i]!;
    if (k !== keysB[i]!) return false;
    if (!oracleDeepEqual(objA[k], objB[k])) return false;
  }
  return true;
}
