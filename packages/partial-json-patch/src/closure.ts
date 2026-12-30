/**
 * Iterative syntactic RFC 8259 prefix closure (`ProvisionalSnapshot`), strictly
 * separated at compile time and runtime from `VerifiedDocument`.
 */

import {
  cloneJsonValue,
  defineOwnDataProperty,
  type JsonArray,
  type JsonObject,
  type JsonValue,
} from "./value.js";

export type DomContainer =
  | { readonly kind: "object"; readonly map: Map<string, JsonValue> }
  | { readonly kind: "array"; readonly items: JsonArray };

export type ProvisionalRoot =
  | { readonly kind: "pending" }
  | { readonly kind: "value"; readonly value: JsonValue };

export interface ProvisionalSnapshot {
  readonly root: ProvisionalRoot;
  readonly bytesConsumed: number;
}

export function isPendingSnapshot(snap: ProvisionalSnapshot): boolean {
  return snap.root.kind === "pending";
}

export function buildProvisionalRootWithKeys(
  completedRoot: JsonValue | undefined,
  domStack: readonly DomContainer[],
  frameActiveKeys: readonly (string | null)[],
  openValueString: string | null,
): ProvisionalRoot {
  if (completedRoot !== undefined) {
    return { kind: "value", value: cloneJsonValue(completedRoot) };
  }

  if (domStack.length === 0) {
    if (openValueString !== null) {
      return { kind: "value", value: openValueString };
    }
    return { kind: "pending" };
  }

  let pending: JsonValue | undefined = openValueString !== null ? openValueString : undefined;

  for (let idx = domStack.length - 1; idx >= 0; idx -= 1) {
    const dom = domStack[idx]!;
    let closedVal: JsonValue;
    if (dom.kind === "object") {
      const obj: JsonObject = {};
      for (const [k, v] of dom.map.entries()) {
        defineOwnDataProperty(obj, k, cloneJsonValue(v));
      }
      if (pending !== undefined) {
        const activeKey = frameActiveKeys[idx] ?? null;
        if (activeKey !== null) {
          defineOwnDataProperty(obj, activeKey, pending);
        }
        pending = undefined;
      }
      closedVal = obj;
    } else {
      const arr: JsonArray = [];
      for (let i = 0; i < dom.items.length; i += 1) {
        arr.push(cloneJsonValue(dom.items[i]!));
      }
      if (pending !== undefined) {
        arr.push(pending);
        pending = undefined;
      }
      closedVal = arr;
    }

    if (idx === 0) {
      return { kind: "value", value: closedVal };
    }
    pending = closedVal;
  }

  return { kind: "pending" };
}
