/**
 * Zero-dependency, iterative JSON Schema subset compiler, streaming
 * tool-call field-completion tracker (`SchemaStreamTracker`,
 * `SchemaToolCallPatcher`), and in-flight-aware provisional default
 * completion (`completeProvisionalWithSchema`).
 */

import type { ProvisionalRoot, ProvisionalSnapshot } from "./closure.js";
import { ParseError } from "./error.js";
import {
  PartialJsonPatcher,
  resolveParserConfig,
  type PartialParserConfig,
} from "./index.js";
import {
  decodeRfc6901Pointer,
  type ParentSlot,
  type PatchBatch,
  type StreamEvent,
  type ValueKind,
} from "./patch.js";
import {
  canonicalDecimalFromJsonNumber,
  cmpCanonicalDecimal,
  formatCanonicalDecimal,
  isMathematicalInteger,
  jsonRfc6902Equals,
  type CanonicalDecimal,
} from "./rfc_patch.js";
import { FastStringSet, createRandomHashKey4, type HashKey4 } from "./stack.js";
import {
  RawNumber,
  canonicalUtf8ByteLength,
  cloneJsonValue,
  compareUnicodeCodePoints,
  defineOwnDataProperty,
  escapeJsonString,
  getOwnDataProperty,
  hasOwnDataProperty,
  isPlainJsonObject,
  isRawNumber,
  jsonEscapedContentUtf8Len,
  serializeCanonicalJson,
  sortedOwnDataKeys,
  type JsonObject,
  type JsonValue,
  type VerifiedDocument,
} from "./value.js";

// ---------------------------------------------------------------------------
// Schema model, limits, arena compiler, and strict keyword policy.
// ---------------------------------------------------------------------------

export type NodeId = number;

/** Canonical `Any` node always stored at index `0` in every `SchemaSpec`. */
export const ANY_NODE_ID: NodeId = 0;

export interface SchemaLimits {
  maxSchemaDepth?: number | undefined;
  maxSchemaNodes?: number | undefined;
  maxAnyOfBranches?: number | undefined;
}

export const DEFAULT_SCHEMA_LIMITS: Readonly<{
  maxSchemaDepth: number;
  maxSchemaNodes: number;
  maxAnyOfBranches: number;
}> = Object.freeze({
  maxSchemaDepth: 64,
  maxSchemaNodes: 4_096,
  maxAnyOfBranches: 16,
});

export type SchemaNode =
  | { readonly kind: "any"; readonly defaultValue: JsonValue | undefined }
  | { readonly kind: "null"; readonly defaultValue: JsonValue | undefined }
  | { readonly kind: "boolean"; readonly defaultValue: JsonValue | undefined }
  | {
      readonly kind: "integer";
      readonly minimum: CanonicalDecimal | undefined;
      readonly maximum: CanonicalDecimal | undefined;
      readonly enumValues: readonly JsonValue[] | undefined;
      readonly defaultValue: JsonValue | undefined;
    }
  | {
      readonly kind: "number";
      readonly minimum: CanonicalDecimal | undefined;
      readonly maximum: CanonicalDecimal | undefined;
      readonly enumValues: readonly JsonValue[] | undefined;
      readonly defaultValue: JsonValue | undefined;
    }
  | {
      readonly kind: "string";
      readonly minLength: number | undefined;
      readonly maxLength: number | undefined;
      readonly enumValues: readonly JsonValue[] | undefined;
      readonly defaultValue: JsonValue | undefined;
    }
  | {
      readonly kind: "array";
      items: NodeId | undefined;
      readonly minItems: number | undefined;
      readonly maxItems: number | undefined;
      readonly defaultValue: JsonValue | undefined;
    }
  | {
      readonly kind: "object";
      readonly properties: Map<string, NodeId>;
      readonly required: Set<string>;
      readonly additionalProperties: boolean;
      readonly defaultValue: JsonValue | undefined;
    }
  | {
      readonly kind: "const";
      readonly value: JsonValue;
      readonly defaultValue: JsonValue | undefined;
    }
  | {
      readonly kind: "enum";
      readonly values: readonly JsonValue[];
      readonly defaultValue: JsonValue | undefined;
    }
  | {
      readonly kind: "any-of";
      branches: NodeId[];
      readonly defaultValue: JsonValue | undefined;
    };

export type SchemaViolationCode =
  | "TypeMismatch"
  | "UnknownProperty"
  | "MissingRequiredField"
  | "EnumMismatch"
  | "ConstMismatch"
  | "StringTooShort"
  | "StringTooLong"
  | "NumberBelowMinimum"
  | "NumberAboveMaximum"
  | "ArrayTooShort"
  | "ArrayTooLong"
  | "AnyOfNoMatch"
  | "DuplicateKey"
  | "RetainedValueBudgetExceeded"
  | "InvalidSchema";

export interface SchemaViolation {
  readonly pointer: string;
  readonly code: SchemaViolationCode;
  readonly detail: string;
}

export type SchemaErrorCode =
  | "InvalidSchema"
  | "SchemaDepthExceeded"
  | "SchemaNodeLimitExceeded"
  | "AnyOfBranchLimitExceeded"
  | "DuplicateKeysMustBeRejected"
  | "MaxDocBytesExceeded"
  | "MaxEmittedEventBytesExceeded"
  | "AlreadyFailed"
  | SchemaViolationCode;

export class SchemaError extends Error {
  readonly code: SchemaErrorCode;
  readonly violation: SchemaViolation | undefined;
  readonly partialEvents: SchemaEvent[] | undefined;

  constructor(
    code: SchemaErrorCode,
    detail: string,
    extra?: { violation?: SchemaViolation; partialEvents?: SchemaEvent[] },
  ) {
    super(detail);
    this.name = "SchemaError";
    this.code = code;
    this.violation = extra?.violation;
    this.partialEvents = extra?.partialEvents;
  }

  isLimitError(): boolean {
    return (
      this.code === "SchemaDepthExceeded" ||
      this.code === "SchemaNodeLimitExceeded" ||
      this.code === "AnyOfBranchLimitExceeded" ||
      this.code === "MaxDocBytesExceeded" ||
      this.code === "MaxEmittedEventBytesExceeded" ||
      this.code === "RetainedValueBudgetExceeded"
    );
  }
}

const PURE_METADATA_KEYWORDS = new Set<string>([
  "$schema",
  "$id",
  "title",
  "description",
  "examples",
  "$comment",
  "readOnly",
  "writeOnly",
  "deprecated",
]);

const SUPPORTED_VALIDATION_KEYWORDS = new Set<string>([
  "type",
  "default",
  "const",
  "enum",
  "anyOf",
  "minimum",
  "maximum",
  "minLength",
  "maxLength",
  "items",
  "minItems",
  "maxItems",
  "properties",
  "required",
  "additionalProperties",
]);

const VALID_TYPE_NAMES = new Set<string>([
  "null",
  "boolean",
  "integer",
  "number",
  "string",
  "array",
  "object",
]);

function unicodeScalarCount(s: string): number {
  let count = 0;
  for (let i = 0; i < s.length; ) {
    const cp = s.codePointAt(i)!;
    count += 1;
    i += cp > 0xffff ? 2 : 1;
  }
  return count;
}

function parseNonNegSafeIntValue(val: JsonValue, kw: string): number {
  if (typeof val !== "number" && !isRawNumber(val)) {
    throw new SchemaError(
      "InvalidSchema",
      `unsupported or invalid schema construct: '${kw}' must be a non-negative integer`,
    );
  }
  const dec = canonicalDecimalFromJsonNumber(val);
  if (!isMathematicalInteger(dec)) {
    throw new SchemaError(
      "InvalidSchema",
      `unsupported or invalid schema construct: '${kw}' must be a non-negative integer`,
    );
  }
  const canon = formatCanonicalDecimal(dec);
  if (canon.startsWith("-") || canon.includes("e") || canon.includes(".")) {
    throw new SchemaError(
      "InvalidSchema",
      `unsupported or invalid schema construct: '${kw}' integer out of range`,
    );
  }
  const parsed = Number(canon);
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    throw new SchemaError(
      "InvalidSchema",
      `unsupported or invalid schema construct: '${kw}' integer out of range`,
    );
  }
  return parsed;
}

function valueMatchesPrimitiveType(val: JsonValue, ty: string): boolean {
  switch (ty) {
    case "null":
      return val === null;
    case "boolean":
      return typeof val === "boolean";
    case "integer":
      return (
        (typeof val === "number" || isRawNumber(val)) &&
        isMathematicalInteger(canonicalDecimalFromJsonNumber(val))
      );
    case "number":
      return typeof val === "number" || isRawNumber(val);
    case "string":
      return typeof val === "string";
    case "array":
      return Array.isArray(val);
    case "object":
      return isPlainJsonObject(val);
    default:
      return false;
  }
}

function expectedTypeName(node: SchemaNode): string {
  switch (node.kind) {
    case "any":
    case "any-of":
    case "const":
    case "enum":
      return "any";
    default:
      return node.kind;
  }
}

type ExactId = number;

type ExactNode =
  | { readonly kind: "null" }
  | { readonly kind: "boolean"; readonly value: boolean }
  | { readonly kind: "number"; readonly value: number | RawNumber }
  | { readonly kind: "string"; readonly value: string }
  | { readonly kind: "array"; readonly items: readonly ExactId[] }
  | { readonly kind: "object"; readonly entries: ReadonlyMap<string, ExactId> };

function internExactValueIter(root: JsonValue, pool: ExactNode[]): ExactId {
  type Step =
    | { readonly kind: "enter"; readonly val: JsonValue }
    | { readonly kind: "finish-array"; readonly len: number }
    | { readonly kind: "finish-object"; readonly keys: string[] };

  const stack: Step[] = [{ kind: "enter", val: root }];
  const built: ExactId[] = [];

  while (stack.length > 0) {
    const step = stack.pop()!;
    if (step.kind === "enter") {
      const v = step.val;
      if (v === null) {
        built.push(pool.length);
        pool.push({ kind: "null" });
      } else if (typeof v === "boolean") {
        built.push(pool.length);
        pool.push({ kind: "boolean", value: v });
      } else if (typeof v === "number" || isRawNumber(v)) {
        built.push(pool.length);
        pool.push({ kind: "number", value: v as number | RawNumber });
      } else if (typeof v === "string") {
        built.push(pool.length);
        pool.push({ kind: "string", value: v });
      } else if (Array.isArray(v)) {
        stack.push({ kind: "finish-array", len: v.length });
        for (let i = v.length - 1; i >= 0; i -= 1) {
          stack.push({ kind: "enter", val: v[i]! });
        }
      } else if (isPlainJsonObject(v)) {
        const keys = sortedOwnDataKeys(v);
        stack.push({ kind: "finish-object", keys });
        for (let i = keys.length - 1; i >= 0; i -= 1) {
          stack.push({ kind: "enter", val: v[keys[i]!]! });
        }
      }
    } else if (step.kind === "finish-array") {
      const start = built.length - step.len;
      const items = built.splice(start, step.len);
      built.push(pool.length);
      pool.push({ kind: "array", items });
    } else {
      const start = built.length - step.keys.length;
      const childIds = built.splice(start, step.keys.length);
      const entries = new Map<string, ExactId>();
      for (let i = 0; i < step.keys.length; i += 1) {
        entries.set(step.keys[i]!, childIds[i]!);
      }
      built.push(pool.length);
      pool.push({ kind: "object", entries });
    }
  }

  return built.pop()!;
}

export class SchemaSpec {
  private readonly nodes: SchemaNode[];
  private readonly root: NodeId;
  private readonly expandedTable: NodeId[][];
  private readonly maxNodes: number;
  private readonly exactNodes: ExactNode[];
  private readonly nodeExactRootsTable: ExactId[][];

  private constructor(
    nodes: SchemaNode[],
    root: NodeId,
    expandedTable: NodeId[][],
    maxNodes: number,
    exactNodes: ExactNode[],
    nodeExactRootsTable: ExactId[][],
  ) {
    this.nodes = nodes;
    this.root = root;
    this.expandedTable = expandedTable;
    this.maxNodes = maxNodes;
    this.exactNodes = exactNodes;
    this.nodeExactRootsTable = nodeExactRootsTable;
  }

  /**
   * Parses UTF-8 JSON bytes or string (`raw-lexeme`, `reject-duplicate`) and
   * compiles them iteratively into a `SchemaSpec`.
   */
  static fromJsonBytes(input: Uint8Array | string, limits?: SchemaLimits): SchemaSpec {
    const maxDepth = limits?.maxSchemaDepth ?? DEFAULT_SCHEMA_LIMITS.maxSchemaDepth;
    const patcher = new PartialJsonPatcher({
      outputMode: "events-only",
      stringEmitMode: { kind: "atomic" },
      duplicateKeyPolicy: "reject-duplicate",
      numberMode: "raw-lexeme",
      retainDocumentTree: true,
      allowUtf8Bom: false,
      limits: {
        maxDepth: maxDepth * 2 + 16,
        maxEmittedBytes: Number.MAX_SAFE_INTEGER,
      },
    });
    let rootVal: JsonValue;
    try {
      if (typeof input === "string") {
        patcher.pushText(input);
      } else {
        patcher.push(input);
      }
      rootVal = patcher.finish().document!.value;
    } catch (err) {
      throw new SchemaError(
        "InvalidSchema",
        `unsupported or invalid schema construct: schema JSON parse error: ${String(err)}`,
      );
    }
    return SchemaSpec.fromJsonValue(rootVal, limits);
  }

  /** Compiles a `JsonValue` schema iteratively without call-stack recursion. */
  static fromJsonValue(rootVal: JsonValue, limits?: SchemaLimits): SchemaSpec {
    const maxDepth = limits?.maxSchemaDepth ?? DEFAULT_SCHEMA_LIMITS.maxSchemaDepth;
    const maxNodes = limits?.maxSchemaNodes ?? DEFAULT_SCHEMA_LIMITS.maxSchemaNodes;
    const maxBranches = limits?.maxAnyOfBranches ?? DEFAULT_SCHEMA_LIMITS.maxAnyOfBranches;

    if (maxNodes < 2) {
      throw new SchemaError("SchemaNodeLimitExceeded", "max_schema_nodes exceeded");
    }

    const nodes: SchemaNode[] = [{ kind: "any", defaultValue: undefined }];

    type CompileTask =
      | { readonly kind: "enter"; readonly val: JsonValue; readonly depth: number }
      | { readonly kind: "finish-array"; readonly nodeId: NodeId; readonly hasItems: boolean }
      | { readonly kind: "finish-object"; readonly nodeId: NodeId; readonly propKeys: string[] }
      | { readonly kind: "finish-any-of"; readonly nodeId: NodeId; readonly branchCount: number };

    const stack: CompileTask[] = [{ kind: "enter", val: rootVal, depth: 0 }];
    const builtIds: NodeId[] = [];

    const allocId = (): NodeId => {
      if (nodes.length >= maxNodes) {
        throw new SchemaError("SchemaNodeLimitExceeded", "max_schema_nodes exceeded");
      }
      return nodes.length;
    };

    while (stack.length > 0) {
      const task = stack.pop()!;
      if (task.kind === "enter") {
        if (task.depth > maxDepth) {
          throw new SchemaError("SchemaDepthExceeded", "max_schema_depth exceeded");
        }
        if (!isPlainJsonObject(task.val)) {
          throw new SchemaError(
            "InvalidSchema",
            "unsupported or invalid schema construct: schema node must be a JSON object",
          );
        }
        const obj = task.val;
        const ownKeys = sortedOwnDataKeys(obj);
        for (let i = 0; i < ownKeys.length; i += 1) {
          const k = ownKeys[i]!;
          if (PURE_METADATA_KEYWORDS.has(k)) continue;
          if (!SUPPORTED_VALIDATION_KEYWORDS.has(k)) {
            throw new SchemaError(
              "InvalidSchema",
              `unsupported or invalid schema construct: unsupported keyword '${k}'`,
            );
          }
        }

        const defaultValue = hasOwnDataProperty(obj, "default")
          ? cloneJsonValue(obj["default"]!)
          : undefined;
        const hasAnyOf = hasOwnDataProperty(obj, "anyOf");
        const hasConst = hasOwnDataProperty(obj, "const");
        const hasType = hasOwnDataProperty(obj, "type");
        const hasEnum = hasOwnDataProperty(obj, "enum");
        const hasNumKw =
          hasOwnDataProperty(obj, "minimum") || hasOwnDataProperty(obj, "maximum");
        const hasStrKw =
          hasOwnDataProperty(obj, "minLength") || hasOwnDataProperty(obj, "maxLength");
        const hasArrKw =
          hasOwnDataProperty(obj, "items") ||
          hasOwnDataProperty(obj, "minItems") ||
          hasOwnDataProperty(obj, "maxItems");
        const hasObjKw =
          hasOwnDataProperty(obj, "properties") ||
          hasOwnDataProperty(obj, "required") ||
          hasOwnDataProperty(obj, "additionalProperties");

        if (hasAnyOf) {
          if (hasType || hasConst || hasEnum || hasNumKw || hasStrKw || hasArrKw || hasObjKw) {
            throw new SchemaError(
              "InvalidSchema",
              "unsupported or invalid schema construct: 'anyOf' cannot be combined with sibling validation keywords",
            );
          }
          const branches = obj["anyOf"]!;
          if (!Array.isArray(branches) || branches.length === 0) {
            throw new SchemaError(
              "InvalidSchema",
              "unsupported or invalid schema construct: 'anyOf' must be a non-empty array",
            );
          }
          if (branches.length > maxBranches) {
            throw new SchemaError("AnyOfBranchLimitExceeded", "max_any_of_branches exceeded");
          }
          const nodeId = allocId();
          nodes.push({ kind: "any-of", branches: [], defaultValue });
          stack.push({ kind: "finish-any-of", nodeId, branchCount: branches.length });
          for (let i = branches.length - 1; i >= 0; i -= 1) {
            stack.push({ kind: "enter", val: branches[i]!, depth: task.depth + 1 });
          }
          continue;
        }

        if (hasConst) {
          if (hasEnum || hasNumKw || hasStrKw || hasArrKw || hasObjKw) {
            throw new SchemaError(
              "InvalidSchema",
              "unsupported or invalid schema construct: 'const' cannot be combined with container/range/enum keywords",
            );
          }
          const constVal = cloneJsonValue(obj["const"]!);
          if (hasType) {
            const tyVal = obj["type"]!;
            if (typeof tyVal !== "string" || !VALID_TYPE_NAMES.has(tyVal)) {
              throw new SchemaError(
                "InvalidSchema",
                "unsupported or invalid schema construct: 'type' must be a single supported string",
              );
            }
            if (!valueMatchesPrimitiveType(constVal, tyVal)) {
              throw new SchemaError(
                "InvalidSchema",
                `unsupported or invalid schema construct: 'const' value does not match declared type '${tyVal}'`,
              );
            }
          }
          const nodeId = allocId();
          nodes.push({ kind: "const", value: constVal, defaultValue });
          builtIds.push(nodeId);
          continue;
        }

        let inferredType: string | null = null;
        if (hasType) {
          const tyVal = obj["type"]!;
          if (typeof tyVal !== "string") {
            throw new SchemaError(
              "InvalidSchema",
              "unsupported or invalid schema construct: 'type' must be a single string (union types unsupported)",
            );
          }
          if (!VALID_TYPE_NAMES.has(tyVal)) {
            throw new SchemaError(
              "InvalidSchema",
              `unsupported or invalid schema construct: unsupported type '${tyVal}'`,
            );
          }
          inferredType = tyVal;
        } else if (hasObjKw && !hasArrKw && !hasStrKw && !hasNumKw && !hasEnum) {
          inferredType = "object";
        } else if (hasArrKw && !hasObjKw && !hasStrKw && !hasNumKw && !hasEnum) {
          inferredType = "array";
        } else if (hasStrKw && !hasObjKw && !hasArrKw && !hasNumKw) {
          inferredType = "string";
        } else if (hasNumKw && !hasObjKw && !hasArrKw && !hasStrKw) {
          inferredType = "number";
        } else if (hasObjKw || hasArrKw || hasStrKw || hasNumKw) {
          throw new SchemaError(
            "InvalidSchema",
            "unsupported or invalid schema construct: conflicting type-specific keywords without explicit 'type'",
          );
        }

        let parsedEnum: JsonValue[] | undefined = undefined;
        if (hasEnum) {
          const ev = obj["enum"]!;
          if (!Array.isArray(ev) || ev.length === 0) {
            throw new SchemaError(
              "InvalidSchema",
              "unsupported or invalid schema construct: 'enum' must be a non-empty array",
            );
          }
          parsedEnum = ev.map((x) => cloneJsonValue(x));
        }

        if (inferredType === null) {
          if (parsedEnum !== undefined) {
            const nodeId = allocId();
            nodes.push({ kind: "enum", values: parsedEnum, defaultValue });
            builtIds.push(nodeId);
          } else if (defaultValue === undefined) {
            builtIds.push(ANY_NODE_ID);
          } else {
            const nodeId = allocId();
            nodes.push({ kind: "any", defaultValue });
            builtIds.push(nodeId);
          }
        } else if (inferredType === "null" || inferredType === "boolean") {
          if (hasNumKw || hasStrKw || hasArrKw || hasObjKw || hasEnum) {
            throw new SchemaError(
              "InvalidSchema",
              `unsupported or invalid schema construct: unexpected keyword on '${inferredType}' schema`,
            );
          }
          const nodeId = allocId();
          nodes.push({ kind: inferredType, defaultValue });
          builtIds.push(nodeId);
        } else if (inferredType === "integer" || inferredType === "number") {
          if (hasStrKw || hasArrKw || hasObjKw) {
            throw new SchemaError(
              "InvalidSchema",
              "unsupported or invalid schema construct: unexpected non-numeric keyword on numeric schema",
            );
          }
          let minimum: CanonicalDecimal | undefined = undefined;
          if (hasOwnDataProperty(obj, "minimum")) {
            const mv = obj["minimum"]!;
            if (typeof mv !== "number" && !isRawNumber(mv)) {
              throw new SchemaError(
                "InvalidSchema",
                "unsupported or invalid schema construct: 'minimum' must be a number",
              );
            }
            minimum = canonicalDecimalFromJsonNumber(mv);
          }
          let maximum: CanonicalDecimal | undefined = undefined;
          if (hasOwnDataProperty(obj, "maximum")) {
            const mv = obj["maximum"]!;
            if (typeof mv !== "number" && !isRawNumber(mv)) {
              throw new SchemaError(
                "InvalidSchema",
                "unsupported or invalid schema construct: 'maximum' must be a number",
              );
            }
            maximum = canonicalDecimalFromJsonNumber(mv);
          }
          const nodeId = allocId();
          nodes.push({
            kind: inferredType,
            minimum,
            maximum,
            enumValues: parsedEnum,
            defaultValue,
          });
          builtIds.push(nodeId);
        } else if (inferredType === "string") {
          if (hasNumKw || hasArrKw || hasObjKw) {
            throw new SchemaError(
              "InvalidSchema",
              "unsupported or invalid schema construct: unexpected non-string keyword on 'string' schema",
            );
          }
          const minLength = hasOwnDataProperty(obj, "minLength")
            ? parseNonNegSafeIntValue(obj["minLength"]!, "minLength")
            : undefined;
          const maxLength = hasOwnDataProperty(obj, "maxLength")
            ? parseNonNegSafeIntValue(obj["maxLength"]!, "maxLength")
            : undefined;
          const nodeId = allocId();
          nodes.push({
            kind: "string",
            minLength,
            maxLength,
            enumValues: parsedEnum,
            defaultValue,
          });
          builtIds.push(nodeId);
        } else if (inferredType === "array") {
          if (hasNumKw || hasStrKw || hasObjKw || hasEnum) {
            throw new SchemaError(
              "InvalidSchema",
              "unsupported or invalid schema construct: unexpected non-array keyword on 'array' schema",
            );
          }
          const minItems = hasOwnDataProperty(obj, "minItems")
            ? parseNonNegSafeIntValue(obj["minItems"]!, "minItems")
            : undefined;
          const maxItems = hasOwnDataProperty(obj, "maxItems")
            ? parseNonNegSafeIntValue(obj["maxItems"]!, "maxItems")
            : undefined;
          const nodeId = allocId();
          nodes.push({
            kind: "array",
            items: undefined,
            minItems,
            maxItems,
            defaultValue,
          });
          if (hasOwnDataProperty(obj, "items")) {
            stack.push({ kind: "finish-array", nodeId, hasItems: true });
            stack.push({ kind: "enter", val: obj["items"]!, depth: task.depth + 1 });
          } else {
            builtIds.push(nodeId);
          }
        } else if (inferredType === "object") {
          if (hasNumKw || hasStrKw || hasArrKw || hasEnum) {
            throw new SchemaError(
              "InvalidSchema",
              "unsupported or invalid schema construct: unexpected non-object keyword on 'object' schema",
            );
          }
          let additionalProperties = true;
          if (hasOwnDataProperty(obj, "additionalProperties")) {
            const ap = obj["additionalProperties"]!;
            if (typeof ap !== "boolean") {
              throw new SchemaError(
                "InvalidSchema",
                "unsupported or invalid schema construct: 'additionalProperties' must be a boolean",
              );
            }
            additionalProperties = ap;
          }
          const required = new Set<string>();
          if (hasOwnDataProperty(obj, "required")) {
            const rv = obj["required"]!;
            if (!Array.isArray(rv)) {
              throw new SchemaError(
                "InvalidSchema",
                "unsupported or invalid schema construct: 'required' must be an array of strings",
              );
            }
            for (let i = 0; i < rv.length; i += 1) {
              const item = rv[i]!;
              if (typeof item !== "string") {
                throw new SchemaError(
                  "InvalidSchema",
                  "unsupported or invalid schema construct: 'required' entries must be strings",
                );
              }
              required.add(item);
            }
          }
          let propsObj: JsonObject | null = null;
          if (hasOwnDataProperty(obj, "properties")) {
            const pv = obj["properties"]!;
            if (!isPlainJsonObject(pv)) {
              throw new SchemaError(
                "InvalidSchema",
                "unsupported or invalid schema construct: 'properties' must be an object",
              );
            }
            propsObj = pv;
          }
          const nodeId = allocId();
          nodes.push({
            kind: "object",
            properties: new Map<string, NodeId>(),
            required,
            additionalProperties,
            defaultValue,
          });
          if (propsObj !== null) {
            const propKeys = sortedOwnDataKeys(propsObj);
            if (propKeys.length > 0) {
              stack.push({ kind: "finish-object", nodeId, propKeys });
              for (let i = propKeys.length - 1; i >= 0; i -= 1) {
                stack.push({
                  kind: "enter",
                  val: propsObj[propKeys[i]!]!,
                  depth: task.depth + 1,
                });
              }
              continue;
            }
          }
          builtIds.push(nodeId);
        }
      } else if (task.kind === "finish-array") {
        if (task.hasItems) {
          const itemId = builtIds.pop()!;
          const node = nodes[task.nodeId]!;
          if (node.kind === "array") {
            node.items = itemId;
          }
        }
        builtIds.push(task.nodeId);
      } else if (task.kind === "finish-object") {
        const start = builtIds.length - task.propKeys.length;
        const childIds = builtIds.splice(start, task.propKeys.length);
        const node = nodes[task.nodeId]!;
        if (node.kind === "object") {
          for (let i = 0; i < task.propKeys.length; i += 1) {
            node.properties.set(task.propKeys[i]!, childIds[i]!);
          }
        }
        builtIds.push(task.nodeId);
      } else {
        const start = builtIds.length - task.branchCount;
        const branchIds = builtIds.splice(start, task.branchCount);
        const node = nodes[task.nodeId]!;
        if (node.kind === "any-of") {
          node.branches = branchIds;
        }
        builtIds.push(task.nodeId);
      }
    }

    const root = builtIds.pop()!;

    // Precompute transitive de-duplicated AnyOf expansion for every node iteratively.
    const expandedTable: NodeId[][] = [];
    const visited = new Uint8Array(nodes.length);
    for (let startIdx = 0; startIdx < nodes.length; startIdx += 1) {
      visited.fill(0);
      const work: NodeId[] = [startIdx];
      const leaves: NodeId[] = [];
      while (work.length > 0) {
        const nid = work.pop()!;
        if (visited[nid] === 1) continue;
        visited[nid] = 1;
        const n = nodes[nid]!;
        if (n.kind === "any-of") {
          for (let i = n.branches.length - 1; i >= 0; i -= 1) {
            work.push(n.branches[i]!);
          }
        } else {
          leaves.push(nid);
        }
      }
      leaves.sort((a, b) => a - b);
      const deduped: NodeId[] = [];
      for (let i = 0; i < leaves.length; i += 1) {
        const v = leaves[i]!;
        if (deduped.length === 0 || deduped[deduped.length - 1] !== v) {
          deduped.push(v);
        }
      }
      expandedTable.push(deduped);
    }

    const exactNodes: ExactNode[] = [];
    const nodeExactRootsTable: ExactId[][] = [];
    for (let i = 0; i < nodes.length; i += 1) {
      const n = nodes[i]!;
      if (n.kind === "const") {
        nodeExactRootsTable.push([internExactValueIter(n.value, exactNodes)]);
      } else if (n.kind === "enum") {
        const ids: ExactId[] = [];
        for (let j = 0; j < n.values.length; j += 1) {
          ids.push(internExactValueIter(n.values[j]!, exactNodes));
        }
        nodeExactRootsTable.push(ids);
      } else if (n.kind === "string" && n.enumValues !== undefined) {
        const ids: ExactId[] = [];
        for (let j = 0; j < n.enumValues.length; j += 1) {
          ids.push(internExactValueIter(n.enumValues[j]!, exactNodes));
        }
        nodeExactRootsTable.push(ids);
      } else {
        nodeExactRootsTable.push([]);
      }
    }

    return new SchemaSpec(nodes, root, expandedTable, maxNodes, exactNodes, nodeExactRootsTable);
  }

  get rootId(): NodeId {
    return this.root;
  }

  get nodeCount(): number {
    return this.nodes.length;
  }

  get maxSchemaNodes(): number {
    return this.maxNodes;
  }

  node(id: NodeId): SchemaNode {
    return this.nodes[id]!;
  }

  expanded(id: NodeId): readonly NodeId[] {
    return this.expandedTable[id]!;
  }

  isAnyOf(id: NodeId): boolean {
    return this.nodes[id]!.kind === "any-of";
  }

  /** @internal */
  exactNode(id: ExactId): ExactNode {
    return this.exactNodes[id]!;
  }

  /** @internal */
  nodeExactRoots(id: NodeId): readonly ExactId[] {
    return this.nodeExactRootsTable[id]!;
  }
}

// ---------------------------------------------------------------------------
// Schema events, configuration, and in-flight state.
// ---------------------------------------------------------------------------

export type SchemaValidationMode = "strict-fail-closed" | "diagnostic-collect";
export type SchemaEventMode = "all-events" | "violations-only";
export type RetainedValueOverflowPolicy = "omit-value" | "fail-closed";

export const DEFAULT_MAX_EMITTED_SCHEMA_EVENT_BYTES = 268_435_456;
export const DEFAULT_MAX_COMPLETED_POINTERS = 1_024;
export const DEFAULT_MAX_COMPLETED_POINTER_BYTES = 65_536;

export interface SchemaTrackerConfig {
  validationMode?: SchemaValidationMode | undefined;
  /** Whether to emit all per-field schema events or only violations (default `"all-events"`). */
  eventMode?: SchemaEventMode | undefined;
  retainCompletedValues?: boolean | undefined;
  maxTrackedValueBytes?: number | undefined;
  maxTotalRetainedValueBytes?: number | undefined;
  maxInFlightValueBytes?: number | undefined;
  retainedValueOverflow?: RetainedValueOverflowPolicy | undefined;
  /** Cumulative canonical JSON wire-byte cap across all emitted schema events (default 256 MiB). */
  maxEmittedEventBytes?: number | undefined;
  /** Maximum completed JSON Pointers retained in `InFlightState` (default 1,024). */
  maxCompletedPointers?: number | undefined;
  /** Maximum cumulative UTF-8 bytes of completed pointers retained in `InFlightState` (default 64 KiB). */
  maxCompletedPointerBytes?: number | undefined;
}

interface ResolvedSchemaTrackerConfig {
  readonly validationMode: SchemaValidationMode;
  readonly eventMode: SchemaEventMode;
  readonly retainCompletedValues: boolean;
  readonly maxTrackedValueBytes: number;
  readonly maxTotalRetainedValueBytes: number;
  readonly maxInFlightValueBytes: number;
  readonly retainedValueOverflow: RetainedValueOverflowPolicy;
  readonly maxEmittedEventBytes: number;
  readonly maxCompletedPointers: number;
  readonly maxCompletedPointerBytes: number;
}

export const DEFAULT_SCHEMA_TRACKER_CONFIG: Readonly<ResolvedSchemaTrackerConfig> = Object.freeze({
  validationMode: "strict-fail-closed",
  eventMode: "all-events",
  retainCompletedValues: true,
  maxTrackedValueBytes: 1_048_576,
  maxTotalRetainedValueBytes: 16_777_216,
  maxInFlightValueBytes: 16_777_216,
  retainedValueOverflow: "omit-value",
  maxEmittedEventBytes: DEFAULT_MAX_EMITTED_SCHEMA_EVENT_BYTES,
  maxCompletedPointers: DEFAULT_MAX_COMPLETED_POINTERS,
  maxCompletedPointerBytes: DEFAULT_MAX_COMPLETED_POINTER_BYTES,
});

function resolveTrackerConfig(cfg?: SchemaTrackerConfig): ResolvedSchemaTrackerConfig {
  return {
    validationMode: cfg?.validationMode ?? DEFAULT_SCHEMA_TRACKER_CONFIG.validationMode,
    eventMode: cfg?.eventMode ?? DEFAULT_SCHEMA_TRACKER_CONFIG.eventMode,
    retainCompletedValues:
      cfg?.retainCompletedValues ?? DEFAULT_SCHEMA_TRACKER_CONFIG.retainCompletedValues,
    maxTrackedValueBytes:
      cfg?.maxTrackedValueBytes ?? DEFAULT_SCHEMA_TRACKER_CONFIG.maxTrackedValueBytes,
    maxTotalRetainedValueBytes:
      cfg?.maxTotalRetainedValueBytes ?? DEFAULT_SCHEMA_TRACKER_CONFIG.maxTotalRetainedValueBytes,
    maxInFlightValueBytes:
      cfg?.maxInFlightValueBytes ?? DEFAULT_SCHEMA_TRACKER_CONFIG.maxInFlightValueBytes,
    retainedValueOverflow:
      cfg?.retainedValueOverflow ?? DEFAULT_SCHEMA_TRACKER_CONFIG.retainedValueOverflow,
    maxEmittedEventBytes:
      cfg?.maxEmittedEventBytes ?? DEFAULT_SCHEMA_TRACKER_CONFIG.maxEmittedEventBytes,
    maxCompletedPointers:
      cfg?.maxCompletedPointers ?? DEFAULT_SCHEMA_TRACKER_CONFIG.maxCompletedPointers,
    maxCompletedPointerBytes:
      cfg?.maxCompletedPointerBytes ?? DEFAULT_SCHEMA_TRACKER_CONFIG.maxCompletedPointerBytes,
  };
}

export type SchemaEvent =
  | { readonly kind: "field_started"; readonly pointer: string; readonly valueKind: ValueKind }
  | { readonly kind: "field_string_delta"; readonly pointer: string; readonly delta: string }
  | {
      readonly kind: "field_completed";
      readonly pointer: string;
      readonly value: JsonValue | undefined;
      readonly hasValue: boolean;
    }
  | {
      readonly kind: "required_fields_ready";
      readonly pointer: string;
      readonly satisfied: string[];
    }
  | {
      readonly kind: "violation";
      readonly pointer: string;
      readonly code: SchemaViolationCode;
      readonly detail: string;
    };

export function serializeSchemaEvent(ev: SchemaEvent): string {
  switch (ev.kind) {
    case "field_started":
      return `{"kind":"field_started","pointer":${escapeJsonString(ev.pointer)},"value_kind":${escapeJsonString(ev.valueKind)}}`;
    case "field_string_delta":
      return `{"kind":"field_string_delta","pointer":${escapeJsonString(ev.pointer)},"delta":${escapeJsonString(ev.delta)}}`;
    case "field_completed":
      if (ev.hasValue) {
        return `{"kind":"field_completed","pointer":${escapeJsonString(ev.pointer)},"value":${serializeCanonicalJson(ev.value!)}}`;
      }
      return `{"kind":"field_completed","pointer":${escapeJsonString(ev.pointer)},"value_omitted":true}`;
    case "required_fields_ready": {
      const sat = ev.satisfied.map(escapeJsonString).join(",");
      return `{"kind":"required_fields_ready","pointer":${escapeJsonString(ev.pointer)},"satisfied":[${sat}]}`;
    }
    case "violation":
      return `{"kind":"violation","pointer":${escapeJsonString(ev.pointer)},"code":${escapeJsonString(ev.code)},"detail":${escapeJsonString(ev.detail)}}`;
  }
}

export interface LiveFrameState {
  readonly slot: ParentSlot;
  readonly kind: ValueKind;
  readonly activeNodes: readonly NodeId[];
  readonly failed: boolean;
}

export interface InFlightState {
  readonly activePointer: string | null;
  readonly partialStringPointer: string | null;
  readonly completedPointers: readonly string[];
  readonly completedCount: number;
  readonly completedPointersTruncated: boolean;
  readonly liveFrames: readonly LiveFrameState[];
  readonly rootCompleted: boolean;
  readonly rootFailed: boolean;
  readonly rootActiveNodes: readonly NodeId[];
}

export interface CompletionReport {
  readonly root: ProvisionalRoot;
  readonly filledDefaults: string[];
  readonly missingRequired: string[];
  readonly completedPointers: string[];
}

export function serializeCompletionReport(report: CompletionReport): string {
  const rootPart =
    report.root.kind === "pending"
      ? '"state":"pending"'
      : `"state":"provisional","value":${serializeCanonicalJson(report.root.value)}`;
  const fd = report.filledDefaults.map(escapeJsonString).join(",");
  const mr = report.missingRequired.map(escapeJsonString).join(",");
  const cp = report.completedPointers.map(escapeJsonString).join(",");
  return `{${rootPart},"filled_defaults":[${fd}],"missing_required":[${mr}],"completed_pointers":[${cp}]}`;
}

// ---------------------------------------------------------------------------
// SchemaStreamTracker — bounded de-duplicated active-set + provenance pruning.
// ---------------------------------------------------------------------------

type ValueBuilder =
  | { kind: "string"; buf: string; trackedBytes: number }
  | { kind: "array"; items: JsonValue[]; trackedBytes: number }
  | { kind: "object"; obj: JsonObject; keyCount: number; trackedBytes: number };

class StringExactMatcher {
  private buf = "";
  private exceeded = false;

  constructor(private readonly maxLen: number) {}

  pushStr(delta: string): void {
    if (this.exceeded || delta.length === 0) return;
    if (this.buf.length + delta.length <= this.maxLen) {
      this.buf += delta;
    } else {
      this.exceeded = true;
      this.buf = "";
    }
  }

  matches(target: string): boolean {
    return !this.exceeded && this.buf === target;
  }
}

function exactNodeAcceptsKind(node: ExactNode, kind: ValueKind): boolean {
  return (
    (kind === "string" && node.kind === "string") ||
    (kind === "array" && node.kind === "array") ||
    (kind === "object" && node.kind === "object")
  );
}

function exactNodeMatchesScalar(node: ExactNode, val: JsonValue): boolean {
  if (node.kind === "null") return val === null;
  if (node.kind === "boolean") return typeof val === "boolean" && node.value === val;
  if (node.kind === "number") {
    return (typeof val === "number" || isRawNumber(val)) && jsonRfc6902Equals(node.value, val);
  }
  return false;
}

function utf8ByteLength(str: string): number {
  let bytes = 0;
  for (let i = 0; i < str.length; ) {
    const cp = str.codePointAt(i)!;
    if (cp <= 0x7f) bytes += 1;
    else if (cp <= 0x7ff) bytes += 2;
    else if (cp <= 0xffff) bytes += 3;
    else bytes += 4;
    i += cp > 0xffff ? 2 : 1;
  }
  return bytes;
}

function slotRawPointerUtf8Len(slot: ParentSlot): number {
  switch (slot.kind) {
    case "root":
      return 0;
    case "index": {
      const idx = slot.index;
      if (idx < 10) return 2;
      if (idx < 100) return 3;
      if (idx < 1000) return 4;
      return 1 + String(idx).length;
    }
    case "key": {
      const k = slot.key;
      let len = 1; // leading '/'
      for (let i = 0; i < k.length; ) {
        const cp = k.codePointAt(i)!;
        if (cp === 0x7e || cp === 0x2f) {
          len += 2;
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
  }
}

function slotEscapedPointerUtf8Len(slot: ParentSlot): number {
  switch (slot.kind) {
    case "root":
      return 0;
    case "index": {
      const idx = slot.index;
      if (idx < 10) return 2;
      if (idx < 100) return 3;
      if (idx < 1000) return 4;
      return 1 + String(idx).length;
    }
    case "key": {
      const k = slot.key;
      let len = 1; // leading '/'
      for (let i = 0; i < k.length; ) {
        const cp = k.codePointAt(i)!;
        if (
          cp === 0x7e ||
          cp === 0x2f ||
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
  }
}

interface TrackerFrame {
  readonly id: number;
  readonly pointer: string | null;
  readonly pointerRawLen: number;
  readonly pointerEscapedLen: number;
  readonly slot: ParentSlot;
  readonly kind: ValueKind;
  activeNodes: Set<NodeId>;
  readonly fromAnyOf: boolean;
  readonly parentChildMap: Map<NodeId, NodeId>;
  failed: boolean;
  anyOfEmitted: boolean;
  readonly seenKeys: FastStringSet;
  duplicateKeySeen: boolean;
  readonly completedRequired: Set<string>;
  requiredReadyEmitted: boolean;
  itemCount: number;
  arrayTooLongEmitted: boolean;
  charLen: number;
  stringTooLongEmitted: boolean;
  exactActive: Set<ExactId>;
  readonly parentExactMap: Map<ExactId, ExactId>;
  readonly exactStringMatcher: StringExactMatcher | null;
  builder: ValueBuilder | null;
}

function escapeRfc6901Seg(key: string): string {
  if (!key.includes("~") && !key.includes("/")) return key;
  return key.replace(/~/g, "~0").replace(/\//g, "~1");
}

function childPointerFromSlot(parentPtr: string, slot: ParentSlot): string {
  switch (slot.kind) {
    case "root":
      return "";
    case "key":
      return `${parentPtr}/${escapeRfc6901Seg(slot.key)}`;
    case "index":
      return `${parentPtr}/${slot.index}`;
  }
}

function materializeFramePointer(frames: readonly TrackerFrame[], idx: number): string {
  const existing = frames[idx]!.pointer;
  if (existing !== null) return existing;
  let ptr = "";
  for (let i = 0; i <= idx; i += 1) {
    ptr = childPointerFromSlot(ptr, frames[i]!.slot);
  }
  return ptr;
}

function materializeChildPointer(frames: readonly TrackerFrame[], slot: ParentSlot): string {
  if (frames.length === 0) return childPointerFromSlot("", slot);
  const top = frames[frames.length - 1]!;
  if (top.pointer !== null) return childPointerFromSlot(top.pointer, slot);
  return childPointerFromSlot(materializeFramePointer(frames, frames.length - 1), slot);
}

function actualValueType(val: JsonValue): string {
  if (val === null) return "null";
  if (typeof val === "boolean") return "boolean";
  if (typeof val === "number" || isRawNumber(val)) return "number";
  if (typeof val === "string") return "string";
  if (Array.isArray(val)) return "array";
  return "object";
}

function nodeAcceptsValueKind(node: SchemaNode, kind: ValueKind): boolean {
  if (node.kind === "any") return true;
  if (kind === "object" && node.kind === "object") return true;
  if (kind === "array" && node.kind === "array") return true;
  if (kind === "string" && node.kind === "string") return true;
  if (node.kind === "const") {
    if (kind === "object") return isPlainJsonObject(node.value);
    if (kind === "array") return Array.isArray(node.value);
    return typeof node.value === "string";
  }
  if (node.kind === "enum") {
    if (kind === "object") return node.values.some((v) => isPlainJsonObject(v));
    if (kind === "array") return node.values.some((v) => Array.isArray(v));
    return node.values.some((v) => typeof v === "string");
  }
  return false;
}

function evaluateScalarAgainstNode(
  val: JsonValue,
  node: SchemaNode,
): { code: SchemaViolationCode; detail: string } | null {
  switch (node.kind) {
    case "any":
      return null;
    case "null":
      return val === null
        ? null
        : { code: "TypeMismatch", detail: `expected null, got ${actualValueType(val)}` };
    case "boolean":
      return typeof val === "boolean"
        ? null
        : { code: "TypeMismatch", detail: `expected boolean, got ${actualValueType(val)}` };
    case "integer": {
      if (typeof val !== "number" && !isRawNumber(val)) {
        return { code: "TypeMismatch", detail: `expected integer, got ${actualValueType(val)}` };
      }
      const dec = canonicalDecimalFromJsonNumber(val as number | RawNumber);
      if (!isMathematicalInteger(dec)) {
        return { code: "TypeMismatch", detail: "expected integer, got number" };
      }
      if (node.minimum !== undefined && cmpCanonicalDecimal(dec, node.minimum) < 0) {
        return {
          code: "NumberBelowMinimum",
          detail: `number < minimum ${formatCanonicalDecimal(node.minimum)}`,
        };
      }
      if (node.maximum !== undefined && cmpCanonicalDecimal(dec, node.maximum) > 0) {
        return {
          code: "NumberAboveMaximum",
          detail: `number > maximum ${formatCanonicalDecimal(node.maximum)}`,
        };
      }
      if (node.enumValues !== undefined && !node.enumValues.some((e) => jsonRfc6902Equals(val, e))) {
        return { code: "EnumMismatch", detail: "value not in enum" };
      }
      return null;
    }
    case "number": {
      if (typeof val !== "number" && !isRawNumber(val)) {
        return { code: "TypeMismatch", detail: `expected number, got ${actualValueType(val)}` };
      }
      const dec = canonicalDecimalFromJsonNumber(val as number | RawNumber);
      if (node.minimum !== undefined && cmpCanonicalDecimal(dec, node.minimum) < 0) {
        return {
          code: "NumberBelowMinimum",
          detail: `number < minimum ${formatCanonicalDecimal(node.minimum)}`,
        };
      }
      if (node.maximum !== undefined && cmpCanonicalDecimal(dec, node.maximum) > 0) {
        return {
          code: "NumberAboveMaximum",
          detail: `number > maximum ${formatCanonicalDecimal(node.maximum)}`,
        };
      }
      if (node.enumValues !== undefined && !node.enumValues.some((e) => jsonRfc6902Equals(val, e))) {
        return { code: "EnumMismatch", detail: "value not in enum" };
      }
      return null;
    }
    case "string":
      return { code: "TypeMismatch", detail: `expected string, got ${actualValueType(val)}` };
    case "array":
      return { code: "TypeMismatch", detail: `expected array, got ${actualValueType(val)}` };
    case "object":
      return { code: "TypeMismatch", detail: `expected object, got ${actualValueType(val)}` };
    case "const":
      return jsonRfc6902Equals(val, node.value)
        ? null
        : { code: "ConstMismatch", detail: "value does not match const" };
    case "enum":
      return node.values.some((e) => jsonRfc6902Equals(val, e))
        ? null
        : { code: "EnumMismatch", detail: "value not in enum" };
    case "any-of":
      throw new Error("unreachable: expanded sets contain no any-of");
  }
}

interface ChildEntry {
  readonly active: Set<NodeId>;
  readonly fromAnyOf: boolean;
  readonly parentChildMap: Map<NodeId, NodeId>;
  readonly parentAlreadyFailed: boolean;
}

export class SchemaStreamTracker {
  private readonly spec: SchemaSpec;
  private readonly cfg: ResolvedSchemaTrackerConfig;
  private readonly hashKey: HashKey4 = createRandomHashKey4();
  private readonly frames: TrackerFrame[] = [];
  private inFlightBytesVal = 0;
  private totalRetainedBytesVal = 0;
  private emittedEventBytesVal = 0;
  private readonly completedPointersList: string[] = [];
  private completedPointersBytes = 0;
  private completedCountVal = 0;
  private completedPointersTruncated = false;
  private rootCompleted = false;
  private rootFailed = false;
  private rootActiveNodes: NodeId[] = [];
  private fused = false;

  constructor(schema: SchemaSpec, cfg?: SchemaTrackerConfig) {
    this.spec = schema;
    this.cfg = resolveTrackerConfig(cfg);
  }

  get schema(): SchemaSpec {
    return this.spec;
  }

  get totalRetainedBytes(): number {
    return this.totalRetainedBytesVal;
  }

  get inFlightBytes(): number {
    return this.inFlightBytesVal;
  }

  get emittedEventBytes(): number {
    return this.emittedEventBytesVal;
  }

  get completedCount(): number {
    return this.completedCountVal;
  }

  inFlightState(activePointer: string | null): InFlightState {
    const top = this.frames.length > 0 ? this.frames[this.frames.length - 1]! : undefined;
    const partialStringPointer =
      top !== undefined && top.kind === "string"
        ? materializeFramePointer(this.frames, this.frames.length - 1)
        : null;
    const sorted = this.completedPointersList.slice().sort(compareUnicodeCodePoints);
    const deduped: string[] = [];
    for (let i = 0; i < sorted.length; i += 1) {
      const s = sorted[i]!;
      if (deduped.length === 0 || deduped[deduped.length - 1] !== s) {
        deduped.push(s);
      }
    }
    const liveFrames: LiveFrameState[] = this.frames.map((f) => ({
      slot: f.slot,
      kind: f.kind,
      activeNodes: Array.from(f.activeNodes),
      failed: f.failed,
    }));
    return {
      activePointer,
      partialStringPointer,
      completedPointers: deduped,
      completedCount: this.completedCountVal,
      completedPointersTruncated: this.completedPointersTruncated,
      liveFrames,
      rootCompleted: this.rootCompleted,
      rootFailed: this.rootFailed,
      rootActiveNodes: this.rootActiveNodes.slice(),
    };
  }

  maxActiveCandidates(): number {
    let best = 0;
    for (let i = 0; i < this.frames.length; i += 1) {
      const f = this.frames[i]!;
      const sz = Math.max(f.activeNodes.size, f.parentChildMap.size);
      if (sz > best) best = sz;
    }
    return best;
  }

  reset(): void {
    this.frames.length = 0;
    this.inFlightBytesVal = 0;
    this.totalRetainedBytesVal = 0;
    this.emittedEventBytesVal = 0;
    this.completedPointersList.length = 0;
    this.completedPointersBytes = 0;
    this.completedCountVal = 0;
    this.completedPointersTruncated = false;
    this.rootCompleted = false;
    this.rootFailed = false;
    this.rootActiveNodes = [];
    this.fused = false;
  }

  private framePointer(idx: number): string {
    return materializeFramePointer(this.frames, idx);
  }

  private childPointerAtTop(slot: ParentSlot): string {
    return materializeChildPointer(this.frames, slot);
  }

  private childPointerAtFrame(frameIdx: number, slot: ParentSlot): string {
    return childPointerFromSlot(materializeFramePointer(this.frames, frameIdx), slot);
  }

  private chargeEventBytes(delta: number): void {
    const next = this.emittedEventBytesVal + delta;
    if (next > this.cfg.maxEmittedEventBytes || !Number.isSafeInteger(next)) {
      this.fused = true;
      throw new SchemaError("MaxEmittedEventBytesExceeded", "max_emitted_event_bytes exceeded");
    }
    this.emittedEventBytesVal = next;
  }

  private recordCompletedPointer(pointer: string): void {
    this.completedCountVal += 1;
    if (this.completedPointersTruncated) {
      return;
    }
    const ptrBytes = utf8ByteLength(pointer);
    if (
      this.completedPointersList.length >= this.cfg.maxCompletedPointers ||
      this.completedPointersBytes + ptrBytes > this.cfg.maxCompletedPointerBytes
    ) {
      this.completedPointersTruncated = true;
      return;
    }
    this.completedPointersBytes += ptrBytes;
    this.completedPointersList.push(pointer);
  }

  private recordCompletedChildPointerLazy(slot: ParentSlot, rawLen: number): void {
    this.completedCountVal += 1;
    if (this.completedPointersTruncated) {
      return;
    }
    if (
      this.completedPointersList.length >= this.cfg.maxCompletedPointers ||
      this.completedPointersBytes + rawLen > this.cfg.maxCompletedPointerBytes
    ) {
      this.completedPointersTruncated = true;
      return;
    }
    const pointer = materializeChildPointer(this.frames, slot);
    this.completedPointersBytes += rawLen;
    this.completedPointersList.push(pointer);
  }

  private outermostAnyOfIdx(): number {
    for (let i = 0; i < this.frames.length; i += 1) {
      if (this.frames[i]!.fromAnyOf) return i;
    }
    return -1;
  }

  private hasAnyOfAtOrAbove(idx: number): boolean {
    for (let i = 0; i <= idx; i += 1) {
      if (this.frames[i]!.fromAnyOf) return true;
    }
    return false;
  }

  private emitViolation(
    pointer: string,
    code: SchemaViolationCode,
    detail: string,
    out: SchemaEvent[],
  ): void {
    const wireBytes =
      55 + jsonEscapedContentUtf8Len(pointer) + code.length + jsonEscapedContentUtf8Len(detail);
    this.chargeEventBytes(wireBytes);
    out.push({ kind: "violation", pointer, code, detail });
    if (this.cfg.validationMode === "strict-fail-closed") {
      this.fused = true;
      const violation: SchemaViolation = { pointer, code, detail };
      throw new SchemaError(code, `${code} at ${pointer}: ${detail}`, {
        violation,
        partialEvents: out.slice(),
      });
    }
  }

  private reportAnyOfEmptied(fallbackPtr: string, out: SchemaEvent[]): void {
    const outerIdx = this.outermostAnyOfIdx();
    if (outerIdx !== -1) {
      const outer = this.frames[outerIdx]!;
      if (!outer.anyOfEmitted) {
        outer.anyOfEmitted = true;
        outer.failed = true;
        this.emitViolation(
          this.framePointer(outerIdx),
          "AnyOfNoMatch",
          "value matched 0 anyOf branches",
          out,
        );
      }
      for (let i = outerIdx; i < this.frames.length; i += 1) {
        const f = this.frames[i]!;
        f.failed = true;
        if (f.fromAnyOf) f.anyOfEmitted = true;
      }
      return;
    }
    this.emitViolation(fallbackPtr, "AnyOfNoMatch", "value matched 0 anyOf branches", out);
  }

  private propagateChildSurvival(
    parentIdx: number,
    parentChildMap: Map<NodeId, NodeId>,
    childSurviving: Set<NodeId>,
    childSlot: ParentSlot,
    out: SchemaEvent[],
  ): void {
    let currParentIdx = parentIdx;
    let currMap = parentChildMap;
    let currSurviving = childSurviving;
    let isFirstStep = true;

    while (true) {
      const parent = this.frames[currParentIdx]!;
      const enclosingAnyOf = this.hasAnyOfAtOrAbove(currParentIdx);
      const nextParentActive = new Set<NodeId>();

      for (const p of parent.activeNodes) {
        const assignedRoot = currMap.get(p);
        if (assignedRoot === undefined) continue;
        const exp = this.spec.expanded(assignedRoot);
        for (let i = 0; i < exp.length; i += 1) {
          if (currSurviving.has(exp[i]!)) {
            nextParentActive.add(p);
            break;
          }
        }
      }

      if (isFirstStep && currSurviving.size > 0 && childSlot.kind === "key") {
        // Only track keys that are actually required by at least one active object candidate.
        for (const p of nextParentActive) {
          const pn = this.spec.node(p);
          if (pn.kind === "object" && pn.required.has(childSlot.key)) {
            parent.completedRequired.add(childSlot.key);
            break;
          }
        }
      }

      if (nextParentActive.size === 0) {
        if (enclosingAnyOf) {
          parent.activeNodes.clear();
          parent.failed = true;
          if (currParentIdx === 0 || !this.hasAnyOfAtOrAbove(currParentIdx - 1)) {
            this.reportAnyOfEmptied(this.framePointer(currParentIdx), out);
            if (currParentIdx > 0) {
              this.frames[currParentIdx - 1]!.failed = true;
            }
            return;
          }
          currMap = parent.parentChildMap;
          currSurviving = new Set<NodeId>();
          currParentIdx -= 1;
          isFirstStep = false;
          continue;
        }
        // Outside any enclosing anyOf: retain candidate(s) so DiagnosticCollect
        // continues validating later fields while keeping frame marked failed.
        parent.failed = true;
        return;
      }

      parent.activeNodes = nextParentActive;
      if (currParentIdx > 0 && this.hasAnyOfAtOrAbove(currParentIdx - 1)) {
        currMap = parent.parentChildMap;
        currSurviving = parent.activeNodes;
        currParentIdx -= 1;
        isFirstStep = false;
        continue;
      }
      return;
    }
  }

  private maybeEmitRequiredFieldsReady(frameIdx: number, out: SchemaEvent[]): void {
    if (this.cfg.eventMode === "violations-only") {
      return;
    }
    const frame = this.frames[frameIdx]!;
    if (frame.kind !== "object" || frame.failed || frame.requiredReadyEmitted) {
      return;
    }
    if (frame.activeNodes.size !== 1) {
      return;
    }
    const onlyId = frame.activeNodes.values().next().value as NodeId;
    const node = this.spec.node(onlyId);
    if (node.kind !== "object" || node.required.size === 0) {
      return;
    }
    for (const req of node.required) {
      if (!frame.completedRequired.has(req)) {
        return;
      }
    }
    const satisfied = Array.from(node.required).sort(compareUnicodeCodePoints);
    let satBytes = 0;
    for (let i = 0; i < satisfied.length; i += 1) {
      if (i > 0) satBytes += 1;
      satBytes += 2 + jsonEscapedContentUtf8Len(satisfied[i]!);
    }
    this.chargeEventBytes(60 + frame.pointerEscapedLen + satBytes);
    frame.requiredReadyEmitted = true;
    out.push({
      kind: "required_fields_ready",
      pointer: this.framePointer(frameIdx),
      satisfied,
    });
  }

  private dropBuilderAndAncestors(fromIdx: number): void {
    for (let idx = fromIdx; idx >= 0; idx -= 1) {
      const f = this.frames[idx]!;
      if (f.builder !== null) {
        this.inFlightBytesVal = Math.max(0, this.inFlightBytesVal - f.builder.trackedBytes);
        f.builder = null;
      }
    }
  }

  private enterChildFromParent(slot: ParentSlot, out: SchemaEvent[]): ChildEntry {
    if (this.frames.length === 0) {
      const rootId = this.spec.rootId;
      const active = new Set<NodeId>(this.spec.expanded(rootId));
      const fromAnyOf = this.spec.isAnyOf(rootId) || active.size > 1;
      return {
        active,
        fromAnyOf,
        parentChildMap: new Map(),
        parentAlreadyFailed: false,
      };
    }

    const parentIdx = this.frames.length - 1;
    const parent = this.frames[parentIdx]!;
    const enclosingAnyOf = this.hasAnyOfAtOrAbove(parentIdx);

    if (slot.kind === "key") {
      if (!parent.seenKeys.add(slot.key)) {
        parent.failed = true;
        parent.duplicateKeySeen = true;
        const childPtr = this.childPointerAtFrame(parentIdx, slot);
        this.emitViolation(childPtr, "DuplicateKey", "duplicate object key", out);
      }
    } else if (slot.kind === "index") {
      parent.itemCount += 1;
    }

    if (parent.activeNodes.size === 0) {
      return {
        active: new Set(),
        fromAnyOf: false,
        parentChildMap: new Map(),
        parentAlreadyFailed: true,
      };
    }

    const parentChildMap = new Map<NodeId, NodeId>();
    const survivingParents = new Set<NodeId>();
    let unknownPropHit = false;
    let arrayTooLongHit: { actual: number; max: number } | null = null;

    for (const p of parent.activeNodes) {
      const pnode = this.spec.node(p);
      if (slot.kind === "key" && pnode.kind === "object") {
        const propNode = pnode.properties.get(slot.key);
        if (propNode !== undefined) {
          parentChildMap.set(p, propNode);
          survivingParents.add(p);
        } else if (pnode.additionalProperties) {
          parentChildMap.set(p, ANY_NODE_ID);
          survivingParents.add(p);
        } else {
          unknownPropHit = true;
        }
      } else if (slot.kind === "key" && pnode.kind === "any") {
        parentChildMap.set(p, ANY_NODE_ID);
        survivingParents.add(p);
      } else if (slot.kind === "index" && pnode.kind === "array") {
        if (pnode.maxItems !== undefined && parent.itemCount > pnode.maxItems) {
          arrayTooLongHit = { actual: parent.itemCount, max: pnode.maxItems };
          continue;
        }
        parentChildMap.set(p, pnode.items ?? ANY_NODE_ID);
        survivingParents.add(p);
      } else if (slot.kind === "index" && pnode.kind === "any") {
        parentChildMap.set(p, ANY_NODE_ID);
        survivingParents.add(p);
      } else if (pnode.kind === "const" || pnode.kind === "enum") {
        parentChildMap.set(p, ANY_NODE_ID);
        survivingParents.add(p);
      }
    }

    if (survivingParents.size === 0) {
      if (enclosingAnyOf) {
        parent.activeNodes.clear();
        parent.failed = true;
        if (parentIdx > 0 && this.hasAnyOfAtOrAbove(parentIdx - 1)) {
          this.propagateChildSurvival(
            parentIdx - 1,
            parent.parentChildMap,
            new Set(),
            parent.slot,
            out,
          );
        } else {
          this.reportAnyOfEmptied(this.framePointer(parentIdx), out);
          if (parentIdx > 0) {
            this.frames[parentIdx - 1]!.failed = true;
          }
        }
        return {
          active: new Set(),
          fromAnyOf: false,
          parentChildMap: new Map(),
          parentAlreadyFailed: true,
        };
      }

      parent.failed = true;
      if (unknownPropHit) {
        const childPtr = this.childPointerAtFrame(parentIdx, slot);
        this.emitViolation(childPtr, "UnknownProperty", "additional property not allowed", out);
      } else if (arrayTooLongHit !== null && !parent.arrayTooLongEmitted) {
        parent.arrayTooLongEmitted = true;
        this.emitViolation(
          this.framePointer(parentIdx),
          "ArrayTooLong",
          `array length ${arrayTooLongHit.actual} > maxItems ${arrayTooLongHit.max}`,
          out,
        );
      }
      if (slot.kind === "index" && parent.activeNodes.size > 0) {
        const onlyP = parent.activeNodes.values().next().value as NodeId;
        const pnode = this.spec.node(onlyP);
        if (pnode.kind === "array") {
          const cr = pnode.items ?? ANY_NODE_ID;
          const childActive = new Set<NodeId>(this.spec.expanded(cr));
          const childFromAnyOf = this.spec.isAnyOf(cr) || childActive.size > 1;
          const pmap = new Map<NodeId, NodeId>([[onlyP, cr]]);
          return {
            active: childActive,
            fromAnyOf: childFromAnyOf,
            parentChildMap: pmap,
            parentAlreadyFailed: false,
          };
        }
      }
      return {
        active: new Set(),
        fromAnyOf: false,
        parentChildMap: new Map(),
        parentAlreadyFailed: true,
      };
    }

    if (survivingParents.size < parent.activeNodes.size) {
      parent.activeNodes = survivingParents;
      if (parentIdx > 0 && this.hasAnyOfAtOrAbove(parentIdx - 1)) {
        this.propagateChildSurvival(
          parentIdx - 1,
          parent.parentChildMap,
          parent.activeNodes,
          parent.slot,
          out,
        );
      }
    }

    const distinctRoots = new Set<NodeId>();
    const childActive = new Set<NodeId>();
    for (const childRoot of parentChildMap.values()) {
      distinctRoots.add(childRoot);
      const exp = this.spec.expanded(childRoot);
      for (let i = 0; i < exp.length; i += 1) {
        childActive.add(exp[i]!);
      }
    }
    let anyRootIsAnyOf = false;
    for (const r of distinctRoots) {
      if (this.spec.isAnyOf(r)) {
        anyRootIsAnyOf = true;
        break;
      }
    }
    const childFromAnyOf = distinctRoots.size > 1 || anyRootIsAnyOf || childActive.size > 1;
    return {
      active: childActive,
      fromAnyOf: childFromAnyOf,
      parentChildMap,
      parentAlreadyFailed: false,
    };
  }

  ingestEvents(events: readonly StreamEvent[]): SchemaEvent[] {
    if (this.fused) {
      throw new SchemaError("AlreadyFailed", "schema tracker is permanently fused after error");
    }
    const out: SchemaEvent[] = [];
    for (let i = 0; i < events.length; i += 1) {
      const ev = events[i]!;
      switch (ev.kind) {
        case "start":
          this.handleValueStart(ev.id, ev.slot, ev.valueKind, out);
          break;
        case "append":
          this.handleStringAppend(ev.id, ev.delta, out);
          break;
        case "scalar":
          this.handleScalarComplete(ev.slot, ev.value, out);
          break;
        case "end":
          this.handleValueEnd(ev.id, out);
          break;
      }
    }
    return out;
  }

  private handleValueStart(
    id: number,
    slot: ParentSlot,
    kind: ValueKind,
    out: SchemaEvent[],
  ): void {
    const parentFrame = this.frames.length > 0 ? this.frames[this.frames.length - 1]! : undefined;
    const parentRawLen = parentFrame !== undefined ? parentFrame.pointerRawLen : 0;
    const parentEscLen = parentFrame !== undefined ? parentFrame.pointerEscapedLen : 0;
    const pointerRawLen = parentRawLen + slotRawPointerUtf8Len(slot);
    const pointerEscapedLen = parentEscLen + slotEscapedPointerUtf8Len(slot);

    const emitAll = this.cfg.eventMode === "all-events";
    let pointer: string | null = null;
    if (emitAll) {
      this.chargeEventBytes(53 + pointerEscapedLen + kind.length);
      pointer = this.childPointerAtTop(slot);
      out.push({ kind: "field_started", pointer, valueKind: kind });
    }

    const { active: initialActive, fromAnyOf, parentChildMap, parentAlreadyFailed } =
      this.enterChildFromParent(slot, out);

    const surviving = new Set<NodeId>();
    for (const nid of initialActive) {
      if (nodeAcceptsValueKind(this.spec.node(nid), kind)) {
        surviving.add(nid);
      }
    }

    let failed = parentAlreadyFailed;
    let anyOfEmitted = false;

    if (!parentAlreadyFailed && surviving.size === 0 && initialActive.size > 0) {
      failed = true;
      const hasOuterAnyOf =
        this.frames.length > 0 && this.hasAnyOfAtOrAbove(this.frames.length - 1);
      if (hasOuterAnyOf) {
        this.propagateChildSurvival(
          this.frames.length - 1,
          parentChildMap,
          surviving,
          slot,
          out,
        );
        anyOfEmitted = true;
      } else if (fromAnyOf) {
        anyOfEmitted = true;
        const ptr = pointer ?? this.childPointerAtTop(slot);
        this.emitViolation(ptr, "AnyOfNoMatch", "value matched 0 anyOf branches", out);
        if (this.frames.length > 0) {
          this.frames[this.frames.length - 1]!.failed = true;
        }
      } else {
        const onlyId = initialActive.values().next().value as NodeId;
        const node = this.spec.node(onlyId);
        const ptr = pointer ?? this.childPointerAtTop(slot);
        if (node.kind === "const") {
          this.emitViolation(ptr, "ConstMismatch", "value does not match const", out);
        } else if (node.kind === "enum") {
          this.emitViolation(ptr, "EnumMismatch", "value not in enum", out);
        } else {
          this.emitViolation(
            ptr,
            "TypeMismatch",
            `expected ${expectedTypeName(node)}, got ${kind}`,
            out,
          );
        }
        if (this.frames.length > 0) {
          this.frames[this.frames.length - 1]!.failed = true;
        }
      }
    } else if (
      !parentAlreadyFailed &&
      surviving.size < initialActive.size &&
      this.frames.length > 0 &&
      this.hasAnyOfAtOrAbove(this.frames.length - 1)
    ) {
      this.propagateChildSurvival(
        this.frames.length - 1,
        parentChildMap,
        surviving,
        slot,
        out,
      );
    }

    // Advance retention-independent incremental `const`/`enum` exact-value state.
    const exactActive = new Set<ExactId>();
    const parentExactMap = new Map<ExactId, ExactId>();
    if (this.frames.length > 0) {
      const parent = this.frames[this.frames.length - 1]!;
      if (parent.exactActive.size > 0) {
        const nextParentExact = new Set<ExactId>();
        for (const peid of parent.exactActive) {
          const pex = this.spec.exactNode(peid);
          let ceid: ExactId | undefined;
          if (slot.kind === "key" && pex.kind === "object") {
            ceid = pex.entries.get(slot.key);
          } else if (slot.kind === "index" && pex.kind === "array") {
            ceid = pex.items[slot.index];
          }
          if (ceid !== undefined && exactNodeAcceptsKind(this.spec.exactNode(ceid), kind)) {
            nextParentExact.add(peid);
            parentExactMap.set(peid, ceid);
            exactActive.add(ceid);
          }
        }
        parent.exactActive = nextParentExact;
      }
    }
    for (const nid of surviving) {
      const roots = this.spec.nodeExactRoots(nid);
      for (let i = 0; i < roots.length; i += 1) {
        const eid = roots[i]!;
        if (exactNodeAcceptsKind(this.spec.exactNode(eid), kind)) {
          exactActive.add(eid);
        }
      }
    }
    let exactStringMatcher: StringExactMatcher | null = null;
    if (kind === "string" && exactActive.size > 0) {
      let maxLen = 0;
      for (const eid of exactActive) {
        const ex = this.spec.exactNode(eid);
        if (ex.kind === "string" && ex.value.length > maxLen) {
          maxLen = ex.value.length;
        }
      }
      exactStringMatcher = new StringExactMatcher(maxLen);
    }

    let builder: ValueBuilder | null = null;
    if (this.cfg.retainCompletedValues) {
      if (
        2 <= this.cfg.maxTrackedValueBytes &&
        this.inFlightBytesVal + 2 <= this.cfg.maxInFlightValueBytes
      ) {
        this.inFlightBytesVal += 2;
        if (kind === "string") {
          builder = { kind: "string", buf: "", trackedBytes: 2 };
        } else if (kind === "array") {
          builder = { kind: "array", items: [], trackedBytes: 2 };
        } else {
          builder = { kind: "object", obj: {}, keyCount: 0, trackedBytes: 2 };
        }
      } else {
        if (this.frames.length > 0) {
          this.dropBuilderAndAncestors(this.frames.length - 1);
        }
        if (this.cfg.retainedValueOverflow === "fail-closed") {
          const ptr = pointer ?? this.childPointerAtTop(slot);
          this.emitViolation(
            ptr,
            "RetainedValueBudgetExceeded",
            "aggregate retained value budget exceeded",
            out,
          );
        }
      }
    }

    this.frames.push({
      id,
      pointer,
      pointerRawLen,
      pointerEscapedLen,
      slot,
      kind,
      activeNodes: surviving,
      fromAnyOf,
      parentChildMap,
      failed,
      anyOfEmitted,
      seenKeys: new FastStringSet(this.hashKey),
      duplicateKeySeen: false,
      completedRequired: new Set(),
      requiredReadyEmitted: false,
      itemCount: 0,
      arrayTooLongEmitted: false,
      charLen: 0,
      stringTooLongEmitted: false,
      exactActive,
      parentExactMap,
      exactStringMatcher,
      builder,
    });
  }

  private handleStringAppend(_id: number, delta: string, out: SchemaEvent[]): void {
    if (this.frames.length === 0) return;
    const frameIdx = this.frames.length - 1;
    const frame = this.frames[frameIdx]!;

    const emitAll = this.cfg.eventMode === "all-events";
    const deltaEsc = emitAll || frame.builder !== null ? jsonEscapedContentUtf8Len(delta) : 0;
    if (emitAll) {
      this.chargeEventBytes(53 + frame.pointerEscapedLen + deltaEsc);
      out.push({ kind: "field_string_delta", pointer: this.framePointer(frameIdx), delta });
    }

    if (frame.exactStringMatcher !== null) {
      frame.exactStringMatcher.pushStr(delta);
    }

    if (frame.builder !== null && frame.builder.kind === "string") {
      if (
        frame.builder.trackedBytes + deltaEsc <= this.cfg.maxTrackedValueBytes &&
        this.inFlightBytesVal + deltaEsc <= this.cfg.maxInFlightValueBytes
      ) {
        frame.builder.buf += delta;
        frame.builder.trackedBytes += deltaEsc;
        this.inFlightBytesVal += deltaEsc;
      } else {
        this.dropBuilderAndAncestors(frameIdx);
        if (this.cfg.retainedValueOverflow === "fail-closed") {
          this.emitViolation(
            this.framePointer(frameIdx),
            "RetainedValueBudgetExceeded",
            "aggregate retained value budget exceeded",
            out,
          );
        }
      }
    }

    frame.charLen += unicodeScalarCount(delta);
    const curChars = frame.charLen;
    if (frame.activeNodes.size === 0) return;

    const surviving = new Set<NodeId>();
    let maxLenBreached: number | null = null;
    for (const nid of frame.activeNodes) {
      const n = this.spec.node(nid);
      if (n.kind === "string" && n.maxLength !== undefined && curChars > n.maxLength) {
        maxLenBreached = n.maxLength;
        continue;
      }
      surviving.add(nid);
    }

    if (surviving.size === frame.activeNodes.size) return;

    const hasAnyOf = this.hasAnyOfAtOrAbove(frameIdx);
    if (surviving.size === 0) {
      frame.failed = true;
      if (hasAnyOf) {
        frame.activeNodes.clear();
        if (frameIdx > 0 && this.hasAnyOfAtOrAbove(frameIdx - 1)) {
          this.propagateChildSurvival(
            frameIdx - 1,
            frame.parentChildMap,
            surviving,
            frame.slot,
            out,
          );
        } else {
          this.reportAnyOfEmptied(this.framePointer(frameIdx), out);
          if (frameIdx > 0) {
            this.frames[frameIdx - 1]!.failed = true;
          }
        }
      } else {
        if (!frame.stringTooLongEmitted) {
          frame.stringTooLongEmitted = true;
          this.emitViolation(
            this.framePointer(frameIdx),
            "StringTooLong",
            `string length ${curChars} > maxLength ${maxLenBreached ?? 0}`,
            out,
          );
        }
        if (frameIdx > 0) {
          this.frames[frameIdx - 1]!.failed = true;
        }
      }
    } else {
      frame.activeNodes = surviving;
      if (frameIdx > 0 && this.hasAnyOfAtOrAbove(frameIdx - 1)) {
        this.propagateChildSurvival(
          frameIdx - 1,
          frame.parentChildMap,
          frame.activeNodes,
          frame.slot,
          out,
        );
      }
    }
  }

  private handleScalarComplete(slot: ParentSlot, value: JsonValue, out: SchemaEvent[]): void {
    const emitAll = this.cfg.eventMode === "all-events";

    if (
      !emitAll &&
      !this.cfg.retainCompletedValues &&
      slot.kind === "index" &&
      this.frames.length > 0
    ) {
      const parentIdx = this.frames.length - 1;
      const parent = this.frames[parentIdx]!;
      if (
        parent.activeNodes.size === 1 &&
        parent.exactActive.size === 0 &&
        !this.hasAnyOfAtOrAbove(parentIdx)
      ) {
        const parentNid = parent.activeNodes.values().next().value as NodeId;
        const pnode = this.spec.node(parentNid);
        let childRoot: NodeId | null = null;
        if (pnode.kind === "any") {
          childRoot = ANY_NODE_ID;
        } else if (
          pnode.kind === "array" &&
          (pnode.maxItems === undefined || parent.itemCount + 1 <= pnode.maxItems)
        ) {
          childRoot = pnode.items ?? ANY_NODE_ID;
        }
        if (childRoot !== null) {
          const exp = this.spec.expanded(childRoot);
          if (exp.length === 1 && !this.spec.isAnyOf(childRoot)) {
            const childNid = exp[0]!;
            parent.itemCount += 1;
            const ptrRawLen = parent.pointerRawLen + slotRawPointerUtf8Len(slot);
            this.recordCompletedChildPointerLazy(slot, ptrRawLen);
            const err = evaluateScalarAgainstNode(value, this.spec.node(childNid));
            if (err !== null) {
              this.emitViolation(this.childPointerAtTop(slot), err.code, err.detail, out);
              parent.failed = true;
            }
            return;
          }
        }
      }
    }

    const parentFrame = this.frames.length > 0 ? this.frames[this.frames.length - 1]! : undefined;
    const parentRawLen = parentFrame !== undefined ? parentFrame.pointerRawLen : 0;
    const parentEscLen = parentFrame !== undefined ? parentFrame.pointerEscapedLen : 0;
    const ptrRawLen = parentRawLen + slotRawPointerUtf8Len(slot);
    const ptrEscLen = parentEscLen + slotEscapedPointerUtf8Len(slot);

    const { active: initialActive, fromAnyOf, parentChildMap, parentAlreadyFailed } =
      this.enterChildFromParent(slot, out);

    // Update parent's retention-independent exact-value candidates.
    if (this.frames.length > 0) {
      const parent = this.frames[this.frames.length - 1]!;
      if (parent.exactActive.size > 0) {
        const nextParentExact = new Set<ExactId>();
        for (const peid of parent.exactActive) {
          const pex = this.spec.exactNode(peid);
          let ceid: ExactId | undefined;
          if (slot.kind === "key" && pex.kind === "object") {
            ceid = pex.entries.get(slot.key);
          } else if (slot.kind === "index" && pex.kind === "array") {
            ceid = pex.items[slot.index];
          }
          if (ceid !== undefined && exactNodeMatchesScalar(this.spec.exactNode(ceid), value)) {
            nextParentExact.add(peid);
          }
        }
        parent.exactActive = nextParentExact;
      }
    }

    const valBytes = this.cfg.retainCompletedValues ? canonicalUtf8ByteLength(value) : 0;
    let pointer: string | null = null;

    if (emitAll) {
      const willRetainEmitted =
        this.cfg.retainCompletedValues &&
        valBytes <= this.cfg.maxTrackedValueBytes &&
        this.totalRetainedBytesVal + valBytes <= this.cfg.maxTotalRetainedValueBytes;
      const completedWire = willRetainEmitted ? 48 + ptrEscLen + valBytes : 60 + ptrEscLen;
      this.chargeEventBytes(completedWire);

      pointer = this.childPointerAtTop(slot);
      if (this.cfg.retainCompletedValues && this.frames.length > 0) {
        this.attachCompletedToParent(
          this.frames.length - 1,
          slot,
          value,
          valBytes,
          pointer,
          out,
        );
      }
      const emitted = this.cfg.retainCompletedValues
        ? this.emitCompletedValue(cloneJsonValue(value), valBytes, pointer, out)
        : { hasValue: false, value: undefined };
      out.push({
        kind: "field_completed",
        pointer,
        value: emitted.value,
        hasValue: emitted.hasValue,
      });
      this.recordCompletedPointer(pointer);
    } else if (this.cfg.retainCompletedValues) {
      pointer = this.childPointerAtTop(slot);
      if (this.frames.length > 0) {
        this.attachCompletedToParent(
          this.frames.length - 1,
          slot,
          value,
          valBytes,
          pointer,
          out,
        );
      }
      this.emitCompletedValue(cloneJsonValue(value), valBytes, pointer, out);
      this.recordCompletedPointer(pointer);
    } else {
      this.recordCompletedChildPointerLazy(slot, ptrRawLen);
    }

    if (parentAlreadyFailed || initialActive.size === 0) {
      if (this.frames.length === 0) {
        this.rootCompleted = true;
        this.rootFailed = parentAlreadyFailed;
        this.rootActiveNodes = [];
      }
      return;
    }

    const surviving = new Set<NodeId>();
    let firstErr: { code: SchemaViolationCode; detail: string } | null = null;
    for (const nid of initialActive) {
      const err = evaluateScalarAgainstNode(value, this.spec.node(nid));
      if (err === null) {
        surviving.add(nid);
      } else if (firstErr === null) {
        firstErr = err;
      }
    }

    if (this.frames.length === 0) {
      this.rootCompleted = true;
      this.rootFailed = surviving.size === 0;
      this.rootActiveNodes = Array.from(surviving);
    }

    const hasOuterAnyOf =
      this.frames.length > 0 && this.hasAnyOfAtOrAbove(this.frames.length - 1);

    if (surviving.size === 0) {
      if (hasOuterAnyOf) {
        this.propagateChildSurvival(
          this.frames.length - 1,
          parentChildMap,
          surviving,
          slot,
          out,
        );
      } else if (fromAnyOf) {
        const ptr = pointer ?? this.childPointerAtTop(slot);
        this.emitViolation(ptr, "AnyOfNoMatch", "value matched 0 anyOf branches", out);
        if (this.frames.length > 0) {
          this.frames[this.frames.length - 1]!.failed = true;
        }
      } else if (firstErr !== null) {
        const ptr = pointer ?? this.childPointerAtTop(slot);
        this.emitViolation(ptr, firstErr.code, firstErr.detail, out);
        if (this.frames.length > 0) {
          this.frames[this.frames.length - 1]!.failed = true;
        }
      }
    } else if (this.frames.length > 0) {
      const parentIdx = this.frames.length - 1;
      this.propagateChildSurvival(parentIdx, parentChildMap, surviving, slot, out);
      this.maybeEmitRequiredFieldsReady(parentIdx, out);
    }
  }

  private handleValueEnd(_id: number, out: SchemaEvent[]): void {
    const frame = this.frames.pop();
    if (frame === undefined) return;

    const emitAll = this.cfg.eventMode === "all-events";
    let cachedFramePtr = frame.pointer;
    const getFramePtr = (): string => {
      if (cachedFramePtr === null) {
        cachedFramePtr = materializeChildPointer(this.frames, frame.slot);
      }
      return cachedFramePtr;
    };

    let builtVal: { val: JsonValue; bytes: number } | null = null;
    if (frame.builder !== null) {
      const bytes = frame.builder.trackedBytes;
      this.inFlightBytesVal = Math.max(0, this.inFlightBytesVal - bytes);
      if (frame.builder.kind === "string") {
        builtVal = { val: frame.builder.buf, bytes };
      } else if (frame.builder.kind === "array") {
        builtVal = { val: frame.builder.items, bytes };
      } else {
        builtVal = { val: frame.builder.obj, bytes };
      }
    }

    if (this.frames.length > 0) {
      const parentIdx = this.frames.length - 1;
      if (builtVal !== null) {
        this.attachCompletedToParent(
          parentIdx,
          frame.slot,
          builtVal.val,
          builtVal.bytes,
          getFramePtr(),
          out,
        );
      } else if (this.cfg.retainCompletedValues) {
        this.dropBuilderAndAncestors(parentIdx);
      }
    }

    const emitted =
      builtVal !== null
        ? this.emitCompletedValue(builtVal.val, builtVal.bytes, getFramePtr(), out)
        : { hasValue: false, value: undefined };

    if (emitAll) {
      const completedWire = emitted.hasValue
        ? 48 + frame.pointerEscapedLen + canonicalUtf8ByteLength(emitted.value!)
        : 60 + frame.pointerEscapedLen;
      this.chargeEventBytes(completedWire);

      const fptr = getFramePtr();
      out.push({
        kind: "field_completed",
        pointer: fptr,
        value: emitted.value,
        hasValue: emitted.hasValue,
      });
      this.recordCompletedPointer(fptr);
    } else if (cachedFramePtr !== null) {
      this.recordCompletedPointer(cachedFramePtr);
    } else {
      this.recordCompletedChildPointerLazy(frame.slot, frame.pointerRawLen);
    }

    // Finalize retention-independent exact-value matches and propagate to parent.
    const survivingExact = new Set<ExactId>();
    for (const eid of frame.exactActive) {
      const ex = this.spec.exactNode(eid);
      let matched = false;
      if (frame.kind === "string" && ex.kind === "string") {
        matched = frame.exactStringMatcher !== null && frame.exactStringMatcher.matches(ex.value);
      } else if (frame.kind === "array" && ex.kind === "array") {
        matched = frame.itemCount === ex.items.length;
      } else if (frame.kind === "object" && ex.kind === "object") {
        if (!frame.duplicateKeySeen && frame.seenKeys.size === ex.entries.size) {
          matched = true;
          for (const k of ex.entries.keys()) {
            if (!frame.seenKeys.has(k)) {
              matched = false;
              break;
            }
          }
        }
      }
      if (matched) {
        survivingExact.add(eid);
      }
    }
    if (this.frames.length > 0) {
      const parent = this.frames[this.frames.length - 1]!;
      if (parent.exactActive.size > 0) {
        const nextParentExact = new Set<ExactId>();
        for (const peid of parent.exactActive) {
          const ceid = frame.parentExactMap.get(peid);
          if (ceid !== undefined && survivingExact.has(ceid)) {
            nextParentExact.add(peid);
          }
        }
        parent.exactActive = nextParentExact;
      }
    }

    const hasOuterAnyOf =
      this.frames.length > 0 && this.hasAnyOfAtOrAbove(this.frames.length - 1);
    const inAnyOf = hasOuterAnyOf || frame.fromAnyOf;

    const surviving = new Set<NodeId>();
    const leafViolations: Array<{ ptr: string; code: SchemaViolationCode; detail: string }> = [];

    const hasExactMatch = (nid: NodeId): boolean => {
      const roots = this.spec.nodeExactRoots(nid);
      for (let i = 0; i < roots.length; i += 1) {
        if (survivingExact.has(roots[i]!)) return true;
      }
      return false;
    };

    if (frame.activeNodes.size > 0) {
      for (const nid of frame.activeNodes) {
        const node = this.spec.node(nid);
        let ok = true;
        if (frame.kind === "string" && node.kind === "string") {
          if (node.minLength !== undefined && frame.charLen < node.minLength) {
            ok = false;
            if (!inAnyOf) {
              leafViolations.push({
                ptr: getFramePtr(),
                code: "StringTooShort",
                detail: `string length ${frame.charLen} < minLength ${node.minLength}`,
              });
            }
          }
          if (node.maxLength !== undefined && frame.charLen > node.maxLength) {
            ok = false;
          }
          if (frame.failed && !inAnyOf) {
            ok = false;
          }
          if (ok && node.enumValues !== undefined && !hasExactMatch(nid)) {
            ok = false;
            if (!inAnyOf) {
              leafViolations.push({
                ptr: getFramePtr(),
                code: "EnumMismatch",
                detail: "value not in enum",
              });
            }
          }
        } else if (frame.kind === "array" && node.kind === "array") {
          if (node.minItems !== undefined && frame.itemCount < node.minItems) {
            ok = false;
            if (!inAnyOf) {
              leafViolations.push({
                ptr: getFramePtr(),
                code: "ArrayTooShort",
                detail: `array length ${frame.itemCount} < minItems ${node.minItems}`,
              });
            }
          }
          if (node.maxItems !== undefined && frame.itemCount > node.maxItems) {
            ok = false;
          }
          if (frame.failed && !inAnyOf) {
            ok = false;
          }
        } else if (frame.kind === "object" && node.kind === "object") {
          const sortedReqs = Array.from(node.required).sort(compareUnicodeCodePoints);
          for (let i = 0; i < sortedReqs.length; i += 1) {
            const rk = sortedReqs[i]!;
            if (!frame.seenKeys.has(rk)) {
              ok = false;
              if (!inAnyOf) {
                leafViolations.push({
                  ptr: childPointerFromSlot(getFramePtr(), { kind: "key", key: rk }),
                  code: "MissingRequiredField",
                  detail: "missing required property",
                });
              }
            }
          }
          if (frame.failed && !inAnyOf) {
            ok = false;
          }
        } else if (node.kind === "const") {
          if (!hasExactMatch(nid)) {
            ok = false;
            if (!inAnyOf) {
              leafViolations.push({
                ptr: getFramePtr(),
                code: "ConstMismatch",
                detail: "value does not match const",
              });
            }
          }
          if (frame.failed && !inAnyOf) {
            ok = false;
          }
        } else if (node.kind === "enum") {
          if (!hasExactMatch(nid)) {
            ok = false;
            if (!inAnyOf) {
              leafViolations.push({
                ptr: getFramePtr(),
                code: "EnumMismatch",
                detail: "value not in enum",
              });
            }
          }
          if (frame.failed && !inAnyOf) {
            ok = false;
          }
        } else if (node.kind === "any") {
          ok = true;
        } else {
          ok = false;
        }
        if (ok) {
          surviving.add(nid);
        }
      }
    }

    if (this.frames.length === 0) {
      this.rootCompleted = true;
      this.rootFailed = frame.failed || surviving.size === 0;
      this.rootActiveNodes = this.rootFailed ? [] : Array.from(surviving);
    }

    if (surviving.size === 0) {
      if (hasOuterAnyOf) {
        this.propagateChildSurvival(
          this.frames.length - 1,
          frame.parentChildMap,
          surviving,
          frame.slot,
          out,
        );
      } else if (frame.fromAnyOf) {
        if (!frame.anyOfEmitted) {
          this.emitViolation(getFramePtr(), "AnyOfNoMatch", "value matched 0 anyOf branches", out);
        }
        if (this.frames.length > 0) {
          this.frames[this.frames.length - 1]!.failed = true;
        }
      } else {
        for (let i = 0; i < leafViolations.length; i += 1) {
          const lv = leafViolations[i]!;
          this.emitViolation(lv.ptr, lv.code, lv.detail, out);
        }
        if (this.frames.length > 0) {
          this.frames[this.frames.length - 1]!.failed = true;
        }
      }
    } else if (this.frames.length > 0) {
      const parentIdx = this.frames.length - 1;
      this.propagateChildSurvival(parentIdx, frame.parentChildMap, surviving, frame.slot, out);
      this.maybeEmitRequiredFieldsReady(parentIdx, out);
    }
  }

  private attachCompletedToParent(
    parentIdx: number,
    slot: ParentSlot,
    val: JsonValue,
    valBytes: number,
    childPtr: string,
    out: SchemaEvent[],
  ): void {
    const parent = this.frames[parentIdx]!;
    if (parent.builder === null) return;
    let overflow = false;
    if (parent.builder.kind === "array" && slot.kind === "index") {
      const comma = parent.builder.items.length === 0 ? 0 : 1;
      const delta = comma + valBytes;
      if (
        parent.builder.trackedBytes + delta <= this.cfg.maxTrackedValueBytes &&
        this.inFlightBytesVal + delta <= this.cfg.maxInFlightValueBytes
      ) {
        parent.builder.items.push(cloneJsonValue(val));
        parent.builder.trackedBytes += delta;
        this.inFlightBytesVal += delta;
      } else {
        overflow = true;
      }
    } else if (parent.builder.kind === "object" && slot.kind === "key") {
      const comma = parent.builder.keyCount === 0 ? 0 : 1;
      const keyOverhead = 2 + jsonEscapedContentUtf8Len(slot.key) + 1;
      const delta = comma + keyOverhead + valBytes;
      if (
        parent.builder.trackedBytes + delta <= this.cfg.maxTrackedValueBytes &&
        this.inFlightBytesVal + delta <= this.cfg.maxInFlightValueBytes
      ) {
        defineOwnDataProperty(parent.builder.obj, slot.key, cloneJsonValue(val));
        parent.builder.keyCount += 1;
        parent.builder.trackedBytes += delta;
        this.inFlightBytesVal += delta;
      } else {
        overflow = true;
      }
    }
    if (overflow) {
      this.dropBuilderAndAncestors(parentIdx);
      if (this.cfg.retainedValueOverflow === "fail-closed") {
        this.emitViolation(
          childPtr,
          "RetainedValueBudgetExceeded",
          "aggregate retained value budget exceeded",
          out,
        );
      }
    }
  }

  private emitCompletedValue(
    val: JsonValue,
    valBytes: number,
    pointer: string,
    out: SchemaEvent[],
  ): { hasValue: boolean; value: JsonValue | undefined } {
    if (!this.cfg.retainCompletedValues) {
      return { hasValue: false, value: undefined };
    }
    if (
      valBytes <= this.cfg.maxTrackedValueBytes &&
      this.totalRetainedBytesVal + valBytes <= this.cfg.maxTotalRetainedValueBytes
    ) {
      this.totalRetainedBytesVal += valBytes;
      return { hasValue: true, value: val };
    }
    if (this.cfg.retainedValueOverflow === "fail-closed") {
      this.emitViolation(
        pointer,
        "RetainedValueBudgetExceeded",
        "aggregate retained value budget exceeded",
        out,
      );
    }
    return { hasValue: false, value: undefined };
  }
}

// ---------------------------------------------------------------------------
// Iterative full-value schema match helper + in-flight-aware completion.
// ---------------------------------------------------------------------------

function valueMatchesSchemaIter(val: JsonValue, schemaRoot: NodeId, schema: SchemaSpec): boolean {
  type Step =
    | { readonly kind: "eval"; readonly val: JsonValue; readonly nid: NodeId }
    | { readonly kind: "reduce-any"; readonly count: number }
    | { readonly kind: "reduce-all"; readonly count: number };

  const stack: Step[] = [{ kind: "eval", val, nid: schemaRoot }];
  const results: boolean[] = [];

  while (stack.length > 0) {
    const step = stack.pop()!;
    if (step.kind === "reduce-any") {
      const start = results.length - step.count;
      const chunk = results.splice(start, step.count);
      results.push(chunk.some((b) => b));
    } else if (step.kind === "reduce-all") {
      const start = results.length - step.count;
      const chunk = results.splice(start, step.count);
      results.push(chunk.every((b) => b));
    } else {
      const exp = schema.expanded(step.nid);
      if (exp.length > 1) {
        stack.push({ kind: "reduce-any", count: exp.length });
        for (let i = exp.length - 1; i >= 0; i -= 1) {
          stack.push({ kind: "eval", val: step.val, nid: exp[i]! });
        }
        continue;
      }
      const node = schema.node(exp[0]!);
      const v = step.val;
      if (node.kind === "any") {
        results.push(true);
      } else if (node.kind === "const") {
        results.push(jsonRfc6902Equals(v, node.value));
      } else if (node.kind === "enum") {
        results.push(node.values.some((ev) => jsonRfc6902Equals(v, ev)));
      } else if (node.kind === "string" && typeof v === "string") {
        const clen = unicodeScalarCount(v);
        const ok =
          (node.minLength === undefined || clen >= node.minLength) &&
          (node.maxLength === undefined || clen <= node.maxLength) &&
          (node.enumValues === undefined || node.enumValues.some((ev) => jsonRfc6902Equals(v, ev)));
        results.push(ok);
      } else if (node.kind === "array" && Array.isArray(v)) {
        if (
          (node.minItems !== undefined && v.length < node.minItems) ||
          (node.maxItems !== undefined && v.length > node.maxItems)
        ) {
          results.push(false);
        } else if (node.items !== undefined && v.length > 0) {
          stack.push({ kind: "reduce-all", count: v.length });
          for (let i = v.length - 1; i >= 0; i -= 1) {
            stack.push({ kind: "eval", val: v[i]!, nid: node.items });
          }
        } else {
          results.push(true);
        }
      } else if (node.kind === "object" && isPlainJsonObject(v)) {
        let reqOk = true;
        for (const rk of node.required) {
          if (!hasOwnDataProperty(v, rk)) {
            reqOk = false;
            break;
          }
        }
        if (!reqOk) {
          results.push(false);
          continue;
        }
        const keys = sortedOwnDataKeys(v);
        let forbidden = false;
        const checks: Array<[JsonValue, NodeId]> = [];
        for (let i = 0; i < keys.length; i += 1) {
          const k = keys[i]!;
          const pid = node.properties.get(k);
          if (pid !== undefined) {
            checks.push([v[k]!, pid]);
          } else if (!node.additionalProperties) {
            forbidden = true;
            break;
          }
        }
        if (forbidden) {
          results.push(false);
        } else if (checks.length === 0) {
          results.push(true);
        } else {
          stack.push({ kind: "reduce-all", count: checks.length });
          for (let i = checks.length - 1; i >= 0; i -= 1) {
            const [cv, cid] = checks[i]!;
            stack.push({ kind: "eval", val: cv, nid: cid });
          }
        }
      } else {
        results.push(evaluateScalarAgainstNode(v, node) === null);
      }
    }
  }

  return results.pop() ?? false;
}

function activeDirectChildKey(parentPtr: string, activePtr: string): string | null {
  let rest: string;
  if (parentPtr === "") {
    if (!activePtr.startsWith("/")) return null;
    rest = activePtr.slice(1);
  } else {
    if (!activePtr.startsWith(`${parentPtr}/`)) return null;
    rest = activePtr.slice(parentPtr.length + 1);
  }
  const slash = rest.indexOf("/");
  const firstSeg = slash === -1 ? rest : rest.slice(0, slash);
  try {
    const decoded = decodeRfc6901Pointer(`/${firstSeg}`);
    return decoded[0] ?? null;
  } catch {
    return null;
  }
}

export function completeProvisionalWithSchema(
  snapshot: ProvisionalSnapshot,
  schema: SchemaSpec,
  inFlight: InFlightState,
  maxDocBytes = 134_217_728,
): CompletionReport {
  const completedPointers = inFlight.completedPointers.slice();
  if (snapshot.root.kind === "pending") {
    return {
      root: { kind: "pending" },
      filledDefaults: [],
      missingRequired: [],
      completedPointers,
    };
  }

  const hasLiveTrackerState = inFlight.liveFrames.length > 0 || inFlight.rootCompleted;
  const completedLookup = hasLiveTrackerState ? null : new FastStringSet(createRandomHashKey4());
  if (completedLookup !== null) {
    for (let i = 0; i < completedPointers.length; i += 1) {
      completedLookup.add(completedPointers[i]!);
    }
  }

  type Step =
    | {
        readonly kind: "enter";
        readonly val: JsonValue;
        readonly ptr: string;
        readonly candidates: Set<NodeId>;
        readonly liveDepth: number | null;
        readonly ancestorFailed: boolean;
      }
    | { readonly kind: "finish-array"; readonly len: number }
    | { readonly kind: "finish-object"; readonly keys: string[] };

  let rootCands: Set<NodeId>;
  let rootLiveDepth: number | null;
  let rootFailed: boolean;
  if (inFlight.liveFrames.length > 0) {
    const lf = inFlight.liveFrames[0]!;
    rootLiveDepth = 0;
    rootFailed = lf.failed;
    rootCands = lf.failed ? new Set() : new Set<NodeId>(lf.activeNodes);
  } else if (inFlight.rootCompleted) {
    rootLiveDepth = null;
    rootFailed = inFlight.rootFailed;
    rootCands = inFlight.rootFailed ? new Set() : new Set<NodeId>(inFlight.rootActiveNodes);
  } else {
    rootLiveDepth = null;
    rootFailed = false;
    rootCands = new Set<NodeId>(schema.expanded(schema.rootId));
  }

  const stack: Step[] = [
    {
      kind: "enter",
      val: snapshot.root.value,
      ptr: "",
      candidates: rootCands,
      liveDepth: rootLiveDepth,
      ancestorFailed: rootFailed,
    },
  ];
  const results: JsonValue[] = [];
  const filledDefaults: string[] = [];
  const missingRequired: string[] = [];
  let runningBytes = 0;

  const addBytes = (delta: number): void => {
    const next = runningBytes + delta;
    if (next > maxDocBytes) {
      throw new SchemaError("MaxDocBytesExceeded", "max_doc_bytes exceeded during completion");
    }
    runningBytes = next;
  };

  while (stack.length > 0) {
    const step = stack.pop()!;
    if (step.kind === "finish-array") {
      const start = results.length - step.len;
      results.push(results.splice(start, step.len));
    } else if (step.kind === "finish-object") {
      const start = results.length - step.keys.length;
      const vals = results.splice(start, step.keys.length);
      const obj: JsonObject = {};
      for (let i = 0; i < step.keys.length; i += 1) {
        defineOwnDataProperty(obj, step.keys[i]!, vals[i]!);
      }
      results.push(obj);
    } else {
      const val = step.val;
      const liveFrame =
        step.liveDepth !== null && step.liveDepth < inFlight.liveFrames.length
          ? inFlight.liveFrames[step.liveDepth]!
          : null;
      const nextLiveIdx =
        step.liveDepth !== null && step.liveDepth + 1 < inFlight.liveFrames.length
          ? step.liveDepth + 1
          : null;
      const nodeFailed = step.ancestorFailed || (liveFrame !== null && liveFrame.failed);

      if (Array.isArray(val)) {
        addBytes(2 + (val.length > 1 ? val.length - 1 : 0));
        const surviving = new Set<NodeId>();
        if (!nodeFailed) {
          if (liveFrame !== null) {
            for (let i = 0; i < liveFrame.activeNodes.length; i += 1) {
              surviving.add(liveFrame.activeNodes[i]!);
            }
          } else {
            for (const cid of step.candidates) {
              const n = schema.node(cid);
              if (n.kind === "any") {
                surviving.add(cid);
              } else if (n.kind === "array") {
                let ok = n.maxItems === undefined || val.length <= n.maxItems;
                if (ok && n.items !== undefined) {
                  for (let i = 0; i < val.length; i += 1) {
                    const isDone =
                      completedLookup === null
                        ? true
                        : completedLookup.has(
                            childPointerFromSlot(step.ptr, { kind: "index", index: i }),
                          );
                    if (isDone && !valueMatchesSchemaIter(val[i]!, n.items, schema)) {
                      ok = false;
                      break;
                    }
                  }
                }
                if (ok) surviving.add(cid);
              }
            }
          }
        }
        const childCands = new Set<NodeId>();
        for (const cid of surviving) {
          const n = schema.node(cid);
          const croot = n.kind === "array" && n.items !== undefined ? n.items : ANY_NODE_ID;
          for (const eid of schema.expanded(croot)) {
            childCands.add(eid);
          }
        }
        stack.push({ kind: "finish-array", len: val.length });
        for (let i = val.length - 1; i >= 0; i -= 1) {
          let childLive: number | null = null;
          if (nextLiveIdx !== null) {
            const nf = inFlight.liveFrames[nextLiveIdx]!;
            if (nf.slot.kind === "index" && nf.slot.index === i) {
              childLive = nextLiveIdx;
            }
          }
          let cCands: Set<NodeId>;
          let cFailed: boolean;
          if (childLive !== null) {
            const clf = inFlight.liveFrames[childLive]!;
            cFailed = nodeFailed || clf.failed;
            cCands = cFailed ? new Set() : new Set<NodeId>(clf.activeNodes);
          } else {
            cFailed = nodeFailed;
            cCands = new Set(childCands);
          }
          stack.push({
            kind: "enter",
            val: val[i]!,
            ptr: childPointerFromSlot(step.ptr, { kind: "index", index: i }),
            candidates: cCands,
            liveDepth: childLive,
            ancestorFailed: cFailed,
          });
        }
      } else if (isPlainJsonObject(val)) {
        const presentKeys = sortedOwnDataKeys(val);
        const activeKeyHere =
          inFlight.activePointer !== null
            ? activeDirectChildKey(step.ptr, inFlight.activePointer)
            : null;
        const openChildKey =
          nextLiveIdx !== null && inFlight.liveFrames[nextLiveIdx]!.slot.kind === "key"
            ? (inFlight.liveFrames[nextLiveIdx]!.slot as { kind: "key"; key: string }).key
            : null;

        const surviving = new Set<NodeId>();
        if (!nodeFailed) {
          if (liveFrame !== null) {
            for (let i = 0; i < liveFrame.activeNodes.length; i += 1) {
              const cid = liveFrame.activeNodes[i]!;
              const n = schema.node(cid);
              if (n.kind === "any") {
                surviving.add(cid);
              } else if (n.kind === "object") {
                if (
                  activeKeyHere === null ||
                  n.additionalProperties ||
                  n.properties.has(activeKeyHere)
                ) {
                  surviving.add(cid);
                }
              }
            }
          } else {
            for (const cid of step.candidates) {
              const n = schema.node(cid);
              if (n.kind === "any") {
                surviving.add(cid);
              } else if (n.kind === "object") {
                let ok = true;
                if (
                  activeKeyHere !== null &&
                  !n.additionalProperties &&
                  !n.properties.has(activeKeyHere)
                ) {
                  ok = false;
                }
                if (ok) {
                  for (let i = 0; i < presentKeys.length; i += 1) {
                    const k = presentKeys[i]!;
                    const pid = n.properties.get(k);
                    if (pid !== undefined) {
                      const isDone =
                        completedLookup === null
                          ? true
                          : completedLookup.has(
                              childPointerFromSlot(step.ptr, { kind: "key", key: k }),
                            );
                      if (isDone && !valueMatchesSchemaIter(val[k]!, pid, schema)) {
                        ok = false;
                        break;
                      }
                    } else if (!n.additionalProperties) {
                      ok = false;
                      break;
                    }
                  }
                }
                if (ok) surviving.add(cid);
              }
            }
          }
        }

        let resolvedObjId: NodeId | null = null;
        if (!nodeFailed && surviving.size === 1) {
          const onlyId = surviving.values().next().value as NodeId;
          if (schema.node(onlyId).kind === "object") {
            resolvedObjId = onlyId;
          }
        }

        const injected = new Map<string, JsonValue>();
        if (resolvedObjId !== null) {
          const objNode = schema.node(resolvedObjId);
          if (objNode.kind === "object") {
            const propKeys = Array.from(objNode.properties.keys()).sort(compareUnicodeCodePoints);
            for (let i = 0; i < propKeys.length; i += 1) {
              const pk = propKeys[i]!;
              if (hasOwnDataProperty(val, pk)) continue;
              if (activeKeyHere === pk || openChildKey === pk) continue;
              const cptr = childPointerFromSlot(step.ptr, { kind: "key", key: pk });
              if (inFlight.activePointer === cptr || inFlight.partialStringPointer === cptr) {
                continue;
              }
              const defVal = schema.node(objNode.properties.get(pk)!).defaultValue;
              if (defVal !== undefined) {
                injected.set(pk, defVal);
                filledDefaults.push(cptr);
              }
            }
            for (const rk of objNode.required) {
              const cptr = childPointerFromSlot(step.ptr, { kind: "key", key: rk });
              let isComplete: boolean;
              if (injected.has(rk)) {
                isComplete = true;
              } else if (hasLiveTrackerState) {
                isComplete =
                  hasOwnDataProperty(val, rk) && openChildKey !== rk && activeKeyHere !== rk;
              } else {
                isComplete = completedLookup !== null && completedLookup.has(cptr);
              }
              if (!isComplete) {
                missingRequired.push(cptr);
              }
            }
          }
        }

        const allKeys: string[] = presentKeys.slice();
        for (const ik of injected.keys()) {
          allKeys.push(ik);
        }
        allKeys.sort(compareUnicodeCodePoints);

        let overhead = 2 + (allKeys.length > 1 ? allKeys.length - 1 : 0);
        for (let i = 0; i < allKeys.length; i += 1) {
          overhead += 2 + jsonEscapedContentUtf8Len(allKeys[i]!) + 1;
        }
        addBytes(overhead);

        const childSteps: Step[] = [];
        for (let i = 0; i < allKeys.length; i += 1) {
          const k = allKeys[i]!;
          const cptr = childPointerFromSlot(step.ptr, { kind: "key", key: k });
          if (hasOwnDataProperty(val, k)) {
            let childLive: number | null = null;
            if (nextLiveIdx !== null) {
              const nf = inFlight.liveFrames[nextLiveIdx]!;
              if (nf.slot.kind === "key" && nf.slot.key === k) {
                childLive = nextLiveIdx;
              }
            }
            let childCands: Set<NodeId>;
            let cFailed: boolean;
            if (childLive !== null) {
              const clf = inFlight.liveFrames[childLive]!;
              cFailed = nodeFailed || clf.failed;
              childCands = cFailed ? new Set() : new Set<NodeId>(clf.activeNodes);
            } else {
              cFailed = nodeFailed;
              childCands = new Set<NodeId>();
              for (const cid of surviving) {
                const n = schema.node(cid);
                const croot =
                  n.kind === "object" ? (n.properties.get(k) ?? ANY_NODE_ID) : ANY_NODE_ID;
                for (const eid of schema.expanded(croot)) {
                  childCands.add(eid);
                }
              }
            }
            childSteps.push({
              kind: "enter",
              val: val[k]!,
              ptr: cptr,
              candidates: childCands,
              liveDepth: childLive,
              ancestorFailed: cFailed,
            });
          } else {
            childSteps.push({
              kind: "enter",
              val: injected.get(k)!,
              ptr: cptr,
              candidates: new Set(),
              liveDepth: null,
              ancestorFailed: false,
            });
          }
        }

        stack.push({ kind: "finish-object", keys: allKeys });
        for (let i = childSteps.length - 1; i >= 0; i -= 1) {
          stack.push(childSteps[i]!);
        }
      } else {
        addBytes(canonicalUtf8ByteLength(val));
        results.push(cloneJsonValue(val));
      }
    }
  }

  return {
    root: { kind: "value", value: results.pop()! },
    filledDefaults: filledDefaults.sort(compareUnicodeCodePoints),
    missingRequired: missingRequired.sort(compareUnicodeCodePoints),
    completedPointers,
  };
}

// ---------------------------------------------------------------------------
// SchemaToolCallPatcher — end-to-end streaming parser + schema tracker.
// ---------------------------------------------------------------------------

export interface SchemaPushOutput {
  readonly patches: PatchBatch;
  readonly streamEvents: StreamEvent[];
  readonly schemaEvents: SchemaEvent[];
}

export interface SchemaFinishOutput {
  readonly patches: PatchBatch;
  readonly streamEvents: StreamEvent[];
  readonly schemaEvents: SchemaEvent[];
  readonly document: VerifiedDocument | null;
}

export class SchemaToolCallPatcher {
  private readonly patcher: PartialJsonPatcher;
  private readonly trackerInst: SchemaStreamTracker;
  private maxCompletionDocBytes = 134_217_728;
  private fused = false;

  constructor(
    schema: SchemaSpec,
    parserCfg?: PartialParserConfig,
    trackerCfg?: SchemaTrackerConfig,
  ) {
    const resolved = resolveParserConfig(
      parserCfg ?? {
        outputMode: "events-only",
        stringEmitMode: { kind: "every-chunk" },
        duplicateKeyPolicy: "reject-duplicate",
        numberMode: "raw-lexeme",
        retainDocumentTree: true,
        limits: { maxEmittedBytes: Number.MAX_SAFE_INTEGER },
      },
    );
    if (resolved.duplicateKeyPolicy !== "reject-duplicate") {
      throw new SchemaError(
        "DuplicateKeysMustBeRejected",
        "SchemaToolCallPatcher requires duplicateKeyPolicy: 'reject-duplicate'",
      );
    }
    const effectiveOutputMode =
      resolved.outputMode === "patches-only" ? "patches-and-events" : resolved.outputMode;
    this.patcher = new PartialJsonPatcher({
      ...resolved,
      outputMode: effectiveOutputMode,
    });
    this.trackerInst = new SchemaStreamTracker(schema, trackerCfg);
  }

  get tracker(): SchemaStreamTracker {
    return this.trackerInst;
  }

  setMaxCompletionDocBytes(maxBytes: number): void {
    this.maxCompletionDocBytes = maxBytes;
  }

  inFlightState(): InFlightState {
    return this.trackerInst.inFlightState(this.patcher.currentInFlightPointer());
  }

  push(chunk: Uint8Array): SchemaPushOutput {
    if (this.fused) {
      throw new SchemaError("AlreadyFailed", "schema tool-call patcher is fused after error");
    }
    let out;
    try {
      out = this.patcher.push(chunk);
    } catch (err) {
      this.fused = true;
      throw err;
    }
    try {
      const schemaEvents = this.trackerInst.ingestEvents(out.events);
      return {
        patches: out.patches,
        streamEvents: out.events,
        schemaEvents,
      };
    } catch (err) {
      this.fused = true;
      throw err;
    }
  }

  pushText(text: string): SchemaPushOutput {
    if (this.fused) {
      throw new SchemaError("AlreadyFailed", "schema tool-call patcher is fused after error");
    }
    let out;
    try {
      out = this.patcher.pushText(text);
    } catch (err) {
      this.fused = true;
      throw err;
    }
    try {
      const schemaEvents = this.trackerInst.ingestEvents(out.events);
      return {
        patches: out.patches,
        streamEvents: out.events,
        schemaEvents,
      };
    } catch (err) {
      this.fused = true;
      throw err;
    }
  }

  flushPending(): SchemaPushOutput {
    if (this.fused) {
      throw new SchemaError("AlreadyFailed", "schema tool-call patcher is fused after error");
    }
    let out;
    try {
      out = this.patcher.flushPending();
    } catch (err) {
      this.fused = true;
      throw err;
    }
    try {
      const schemaEvents = this.trackerInst.ingestEvents(out.events);
      return {
        patches: out.patches,
        streamEvents: out.events,
        schemaEvents,
      };
    } catch (err) {
      this.fused = true;
      throw err;
    }
  }

  snapshotCompleted(): CompletionReport | null {
    if (this.fused) {
      return null;
    }
    const snap = this.patcher.snapshotProvisional();
    if (snap === null) {
      return null;
    }
    return completeProvisionalWithSchema(
      snap,
      this.trackerInst.schema,
      this.inFlightState(),
      this.maxCompletionDocBytes,
    );
  }

  finish(): SchemaFinishOutput {
    if (this.fused) {
      throw new SchemaError("AlreadyFailed", "schema tool-call patcher is fused after error");
    }
    let done;
    try {
      done = this.patcher.finishWithEvents();
    } catch (err) {
      this.fused = true;
      if (err instanceof ParseError) {
        throw err;
      }
      throw err;
    }
    try {
      const schemaEvents = this.trackerInst.ingestEvents(done.events);
      return {
        patches: done.patches,
        streamEvents: done.events,
        schemaEvents,
        document: done.document,
      };
    } catch (err) {
      this.fused = true;
      throw err;
    }
  }
}
