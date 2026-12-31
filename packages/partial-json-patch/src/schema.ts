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

export class SchemaSpec {
  private readonly nodes: SchemaNode[];
  private readonly root: NodeId;
  private readonly expandedTable: NodeId[][];
  private readonly maxNodes: number;

  private constructor(
    nodes: SchemaNode[],
    root: NodeId,
    expandedTable: NodeId[][],
    maxNodes: number,
  ) {
    this.nodes = nodes;
    this.root = root;
    this.expandedTable = expandedTable;
    this.maxNodes = maxNodes;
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

    return new SchemaSpec(nodes, root, expandedTable, maxNodes);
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
}

// ---------------------------------------------------------------------------
// Schema events, configuration, and in-flight state.
// ---------------------------------------------------------------------------

export type SchemaValidationMode = "strict-fail-closed" | "diagnostic-collect";
export type RetainedValueOverflowPolicy = "omit-value" | "fail-closed";

export interface SchemaTrackerConfig {
  validationMode?: SchemaValidationMode | undefined;
  retainCompletedValues?: boolean | undefined;
  maxTrackedValueBytes?: number | undefined;
  maxTotalRetainedValueBytes?: number | undefined;
  maxInFlightValueBytes?: number | undefined;
  retainedValueOverflow?: RetainedValueOverflowPolicy | undefined;
}

interface ResolvedSchemaTrackerConfig {
  readonly validationMode: SchemaValidationMode;
  readonly retainCompletedValues: boolean;
  readonly maxTrackedValueBytes: number;
  readonly maxTotalRetainedValueBytes: number;
  readonly maxInFlightValueBytes: number;
  readonly retainedValueOverflow: RetainedValueOverflowPolicy;
}

export const DEFAULT_SCHEMA_TRACKER_CONFIG: Readonly<ResolvedSchemaTrackerConfig> = Object.freeze({
  validationMode: "strict-fail-closed",
  retainCompletedValues: true,
  maxTrackedValueBytes: 1_048_576,
  maxTotalRetainedValueBytes: 16_777_216,
  maxInFlightValueBytes: 16_777_216,
  retainedValueOverflow: "omit-value",
});

function resolveTrackerConfig(cfg?: SchemaTrackerConfig): ResolvedSchemaTrackerConfig {
  return {
    validationMode: cfg?.validationMode ?? DEFAULT_SCHEMA_TRACKER_CONFIG.validationMode,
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

export interface InFlightState {
  readonly activePointer: string | null;
  readonly partialStringPointers: Set<string>;
  readonly completedPointers: Set<string>;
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

interface TrackerFrame {
  readonly id: number;
  readonly pointer: string;
  readonly slot: ParentSlot;
  readonly kind: ValueKind;
  activeNodes: Set<NodeId>;
  readonly fromAnyOf: boolean;
  readonly parentChildMap: Map<NodeId, NodeId>;
  failed: boolean;
  anyOfEmitted: boolean;
  readonly seenKeys: Set<string>;
  readonly completedRequired: Set<string>;
  requiredReadyEmitted: boolean;
  itemCount: number;
  arrayTooLongEmitted: boolean;
  charLen: number;
  stringTooLongEmitted: boolean;
  validationString: string | null;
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
  private readonly frames: TrackerFrame[] = [];
  private inFlightBytesVal = 0;
  private totalRetainedBytesVal = 0;
  private readonly partialStringPointers = new Set<string>();
  private readonly completedPointers = new Set<string>();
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

  inFlightState(activePointer: string | null): InFlightState {
    return {
      activePointer,
      partialStringPointers: new Set(this.partialStringPointers),
      completedPointers: new Set(this.completedPointers),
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
    this.partialStringPointers.clear();
    this.completedPointers.clear();
    this.fused = false;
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
        this.emitViolation(outer.pointer, "AnyOfNoMatch", "value matched 0 anyOf branches", out);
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
        parent.completedRequired.add(childSlot.key);
      }

      if (nextParentActive.size === 0) {
        if (enclosingAnyOf) {
          parent.activeNodes.clear();
          parent.failed = true;
          if (currParentIdx === 0 || !this.hasAnyOfAtOrAbove(currParentIdx - 1)) {
            this.reportAnyOfEmptied(parent.pointer, out);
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
    frame.requiredReadyEmitted = true;
    const satisfied = Array.from(node.required).sort(compareUnicodeCodePoints);
    out.push({
      kind: "required_fields_ready",
      pointer: frame.pointer,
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

  private enterChildFromParent(slot: ParentSlot, childPtr: string, out: SchemaEvent[]): ChildEntry {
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
      if (parent.seenKeys.has(slot.key)) {
        parent.failed = true;
        this.emitViolation(childPtr, "DuplicateKey", "duplicate object key", out);
      } else {
        parent.seenKeys.add(slot.key);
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
          this.reportAnyOfEmptied(parent.pointer, out);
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
        this.emitViolation(childPtr, "UnknownProperty", "additional property not allowed", out);
      } else if (arrayTooLongHit !== null && !parent.arrayTooLongEmitted) {
        parent.arrayTooLongEmitted = true;
        this.emitViolation(
          parent.pointer,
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
    const parentPtr = this.frames.length > 0 ? this.frames[this.frames.length - 1]!.pointer : "";
    const pointer = childPointerFromSlot(parentPtr, slot);

    out.push({ kind: "field_started", pointer, valueKind: kind });
    if (kind === "string") {
      this.partialStringPointers.add(pointer);
    }

    const { active: initialActive, fromAnyOf, parentChildMap, parentAlreadyFailed } =
      this.enterChildFromParent(slot, pointer, out);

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
        this.emitViolation(pointer, "AnyOfNoMatch", "value matched 0 anyOf branches", out);
        if (this.frames.length > 0) {
          this.frames[this.frames.length - 1]!.failed = true;
        }
      } else {
        const onlyId = initialActive.values().next().value as NodeId;
        const node = this.spec.node(onlyId);
        if (node.kind === "const") {
          this.emitViolation(pointer, "ConstMismatch", "value does not match const", out);
        } else if (node.kind === "enum") {
          this.emitViolation(pointer, "EnumMismatch", "value not in enum", out);
        } else {
          this.emitViolation(
            pointer,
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

    let needValString = false;
    if (kind === "string") {
      for (const nid of surviving) {
        const n = this.spec.node(nid);
        if (
          n.kind === "const" ||
          n.kind === "enum" ||
          (n.kind === "string" && n.enumValues !== undefined)
        ) {
          needValString = true;
          break;
        }
      }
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
          this.emitViolation(
            pointer,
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
      slot,
      kind,
      activeNodes: surviving,
      fromAnyOf,
      parentChildMap,
      failed,
      anyOfEmitted,
      seenKeys: new Set(),
      completedRequired: new Set(),
      requiredReadyEmitted: false,
      itemCount: 0,
      arrayTooLongEmitted: false,
      charLen: 0,
      stringTooLongEmitted: false,
      validationString: needValString && builder === null ? "" : null,
      builder,
    });
  }

  private handleStringAppend(_id: number, delta: string, out: SchemaEvent[]): void {
    if (this.frames.length === 0) return;
    const frameIdx = this.frames.length - 1;
    const frame = this.frames[frameIdx]!;
    out.push({ kind: "field_string_delta", pointer: frame.pointer, delta });

    const deltaEsc = jsonEscapedContentUtf8Len(delta);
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
            frame.pointer,
            "RetainedValueBudgetExceeded",
            "aggregate retained value budget exceeded",
            out,
          );
        }
      }
    }
    if (frame.validationString !== null) {
      if (frame.validationString.length + delta.length <= this.cfg.maxInFlightValueBytes) {
        frame.validationString += delta;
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
          this.reportAnyOfEmptied(frame.pointer, out);
          if (frameIdx > 0) {
            this.frames[frameIdx - 1]!.failed = true;
          }
        }
      } else {
        if (!frame.stringTooLongEmitted) {
          frame.stringTooLongEmitted = true;
          this.emitViolation(
            frame.pointer,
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
    const parentPtr = this.frames.length > 0 ? this.frames[this.frames.length - 1]!.pointer : "";
    const pointer = childPointerFromSlot(parentPtr, slot);

    const { active: initialActive, fromAnyOf, parentChildMap, parentAlreadyFailed } =
      this.enterChildFromParent(slot, pointer, out);

    const valBytes = canonicalUtf8ByteLength(value);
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
    const emitted = this.emitCompletedValue(cloneJsonValue(value), valBytes, pointer, out);
    out.push({
      kind: "field_completed",
      pointer,
      value: emitted.value,
      hasValue: emitted.hasValue,
    });
    this.completedPointers.add(pointer);

    if (parentAlreadyFailed || initialActive.size === 0) {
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
        this.emitViolation(pointer, "AnyOfNoMatch", "value matched 0 anyOf branches", out);
        if (this.frames.length > 0) {
          this.frames[this.frames.length - 1]!.failed = true;
        }
      } else if (firstErr !== null) {
        this.emitViolation(pointer, firstErr.code, firstErr.detail, out);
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

    if (frame.kind === "string") {
      this.partialStringPointers.delete(frame.pointer);
    }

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

    const valForChecks: JsonValue | null =
      builtVal !== null ? builtVal.val : frame.validationString;

    if (this.frames.length > 0) {
      const parentIdx = this.frames.length - 1;
      if (builtVal !== null) {
        this.attachCompletedToParent(
          parentIdx,
          frame.slot,
          builtVal.val,
          builtVal.bytes,
          frame.pointer,
          out,
        );
      } else {
        this.dropBuilderAndAncestors(parentIdx);
      }
    }

    const emitted =
      builtVal !== null
        ? this.emitCompletedValue(builtVal.val, builtVal.bytes, frame.pointer, out)
        : { hasValue: false, value: undefined };

    out.push({
      kind: "field_completed",
      pointer: frame.pointer,
      value: emitted.value,
      hasValue: emitted.hasValue,
    });
    this.completedPointers.add(frame.pointer);

    const hasOuterAnyOf =
      this.frames.length > 0 && this.hasAnyOfAtOrAbove(this.frames.length - 1);
    const inAnyOf = hasOuterAnyOf || frame.fromAnyOf;

    const surviving = new Set<NodeId>();
    const leafViolations: Array<{ ptr: string; code: SchemaViolationCode; detail: string }> = [];

    if (frame.activeNodes.size > 0) {
      for (const nid of frame.activeNodes) {
        const node = this.spec.node(nid);
        let ok = true;
        if (frame.kind === "string" && node.kind === "string") {
          if (node.minLength !== undefined && frame.charLen < node.minLength) {
            ok = false;
            if (!inAnyOf) {
              leafViolations.push({
                ptr: frame.pointer,
                code: "StringTooShort",
                detail: `string length ${frame.charLen} < minLength ${node.minLength}`,
              });
            }
          }
          if (node.maxLength !== undefined && frame.charLen > node.maxLength) {
            ok = false;
          }
          if (ok && node.enumValues !== undefined && valForChecks !== null) {
            if (!node.enumValues.some((ev) => jsonRfc6902Equals(valForChecks, ev))) {
              ok = false;
              if (!inAnyOf) {
                leafViolations.push({
                  ptr: frame.pointer,
                  code: "EnumMismatch",
                  detail: "value not in enum",
                });
              }
            }
          }
        } else if (frame.kind === "array" && node.kind === "array") {
          if (node.minItems !== undefined && frame.itemCount < node.minItems) {
            ok = false;
            if (!inAnyOf) {
              leafViolations.push({
                ptr: frame.pointer,
                code: "ArrayTooShort",
                detail: `array length ${frame.itemCount} < minItems ${node.minItems}`,
              });
            }
          }
          if (node.maxItems !== undefined && frame.itemCount > node.maxItems) {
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
                  ptr: childPointerFromSlot(frame.pointer, { kind: "key", key: rk }),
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
          if (valForChecks !== null && !jsonRfc6902Equals(valForChecks, node.value)) {
            ok = false;
            if (!inAnyOf) {
              leafViolations.push({
                ptr: frame.pointer,
                code: "ConstMismatch",
                detail: "value does not match const",
              });
            }
          }
        } else if (node.kind === "enum") {
          if (
            valForChecks !== null &&
            !node.values.some((ev) => jsonRfc6902Equals(valForChecks, ev))
          ) {
            ok = false;
            if (!inAnyOf) {
              leafViolations.push({
                ptr: frame.pointer,
                code: "EnumMismatch",
                detail: "value not in enum",
              });
            }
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
          this.emitViolation(frame.pointer, "AnyOfNoMatch", "value matched 0 anyOf branches", out);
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
  const completedPointers = Array.from(inFlight.completedPointers).sort(compareUnicodeCodePoints);
  if (snapshot.root.kind === "pending") {
    return {
      root: { kind: "pending" },
      filledDefaults: [],
      missingRequired: [],
      completedPointers,
    };
  }

  type Step =
    | {
        readonly kind: "enter";
        readonly val: JsonValue;
        readonly ptr: string;
        readonly candidates: Set<NodeId>;
      }
    | { readonly kind: "finish-array"; readonly len: number }
    | { readonly kind: "finish-object"; readonly keys: string[] };

  const rootCands = new Set<NodeId>(schema.expanded(schema.rootId));
  const stack: Step[] = [
    { kind: "enter", val: snapshot.root.value, ptr: "", candidates: rootCands },
  ];
  const results: JsonValue[] = [];
  const filledDefaults = new Set<string>();
  const missingRequired = new Set<string>();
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
      if (Array.isArray(val)) {
        addBytes(2 + (val.length > 1 ? val.length - 1 : 0));
        const surviving = new Set<NodeId>();
        for (const cid of step.candidates) {
          const n = schema.node(cid);
          if (n.kind === "any") {
            surviving.add(cid);
          } else if (n.kind === "array") {
            let ok = n.maxItems === undefined || val.length <= n.maxItems;
            if (ok && n.items !== undefined) {
              for (let i = 0; i < val.length; i += 1) {
                const iptr = childPointerFromSlot(step.ptr, { kind: "index", index: i });
                if (
                  inFlight.completedPointers.has(iptr) &&
                  !valueMatchesSchemaIter(val[i]!, n.items, schema)
                ) {
                  ok = false;
                  break;
                }
              }
            }
            if (ok) surviving.add(cid);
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
          stack.push({
            kind: "enter",
            val: val[i]!,
            ptr: childPointerFromSlot(step.ptr, { kind: "index", index: i }),
            candidates: new Set(childCands),
          });
        }
      } else if (isPlainJsonObject(val)) {
        const presentKeys = sortedOwnDataKeys(val);
        const activeKeyHere =
          inFlight.activePointer !== null
            ? activeDirectChildKey(step.ptr, inFlight.activePointer)
            : null;

        const surviving = new Set<NodeId>();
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
                const cptr = childPointerFromSlot(step.ptr, { kind: "key", key: k });
                const pid = n.properties.get(k);
                if (pid !== undefined) {
                  if (
                    inFlight.completedPointers.has(cptr) &&
                    !valueMatchesSchemaIter(val[k]!, pid, schema)
                  ) {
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

        let resolvedObjId: NodeId | null = null;
        if (surviving.size === 1) {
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
              const cptr = childPointerFromSlot(step.ptr, { kind: "key", key: pk });
              if (inFlight.activePointer === cptr || inFlight.partialStringPointers.has(cptr)) {
                continue;
              }
              const defVal = schema.node(objNode.properties.get(pk)!).defaultValue;
              if (defVal !== undefined) {
                injected.set(pk, defVal);
                filledDefaults.add(cptr);
              }
            }
            for (const rk of objNode.required) {
              const cptr = childPointerFromSlot(step.ptr, { kind: "key", key: rk });
              if (!inFlight.completedPointers.has(cptr) && !filledDefaults.has(cptr)) {
                missingRequired.add(cptr);
              }
            }
          }
        }

        const keySet = new Set<string>(presentKeys);
        for (const ik of injected.keys()) {
          keySet.add(ik);
        }
        const allKeys = Array.from(keySet).sort(compareUnicodeCodePoints);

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
            const childCands = new Set<NodeId>();
            for (const cid of surviving) {
              const n = schema.node(cid);
              const croot =
                n.kind === "object" ? (n.properties.get(k) ?? ANY_NODE_ID) : ANY_NODE_ID;
              for (const eid of schema.expanded(croot)) {
                childCands.add(eid);
              }
            }
            childSteps.push({
              kind: "enter",
              val: val[k]!,
              ptr: cptr,
              candidates: childCands,
            });
          } else {
            childSteps.push({
              kind: "enter",
              val: injected.get(k)!,
              ptr: cptr,
              candidates: new Set(),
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
    filledDefaults: Array.from(filledDefaults).sort(compareUnicodeCodePoints),
    missingRequired: Array.from(missingRequired).sort(compareUnicodeCodePoints),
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
