//! Iterative syntactic RFC 8259 prefix closure (`ProvisionalSnapshot`).
//!
//! Strictly separated at compile time and runtime from `VerifiedDocument`.

use std::collections::BTreeMap;

use crate::value::JsonValue;

#[derive(Debug, Clone)]
pub(crate) enum DomContainer {
    Object(BTreeMap<String, JsonValue>),
    Array(Vec<JsonValue>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProvisionalRoot {
    /// Stream has not yet opened or completed any root value (`""`, `"   "`, `"tru"`, `"42"` mid-stream).
    /// Strictly distinct from `Value(JsonValue::Null)`.
    Pending,
    /// Detached syntactic closure of the active JSON prefix.
    Value(JsonValue),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionalSnapshot {
    pub root: ProvisionalRoot,
    pub bytes_consumed: u64,
}

impl ProvisionalSnapshot {
    pub const fn is_pending(&self) -> bool {
        matches!(self.root, ProvisionalRoot::Pending)
    }

    pub fn value(&self) -> Option<&JsonValue> {
        match &self.root {
            ProvisionalRoot::Pending => None,
            ProvisionalRoot::Value(v) => Some(v),
        }
    }
}

/// Iterative closure taking explicit active keys for each frame on `stack`.
pub(crate) fn build_provisional_root_with_keys(
    completed_root: Option<&JsonValue>,
    dom_stack: &[DomContainer],
    frame_active_keys: &[Option<&str>],
    open_value_string: Option<&str>,
) -> ProvisionalRoot {
    if let Some(root) = completed_root {
        return ProvisionalRoot::Value(root.clone());
    }

    if dom_stack.is_empty() {
        return match open_value_string {
            Some(s) => ProvisionalRoot::Value(JsonValue::String(s.to_owned())),
            None => ProvisionalRoot::Pending,
        };
    }

    debug_assert_eq!(dom_stack.len(), frame_active_keys.len());

    let mut pending: Option<JsonValue> = open_value_string.map(|s| JsonValue::String(s.to_owned()));

    for idx in (0..dom_stack.len()).rev() {
        let closed_val = match &dom_stack[idx] {
            DomContainer::Object(map) => {
                let mut cloned_map = BTreeMap::new();
                for (k, v) in map {
                    cloned_map.insert(k.clone(), v.clone());
                }
                if let Some(child_val) = pending.take() {
                    if let Some(active_k) = frame_active_keys[idx] {
                        cloned_map.insert(active_k.to_owned(), child_val);
                    }
                }
                JsonValue::Object(cloned_map)
            }
            DomContainer::Array(items) => {
                let mut cloned_items =
                    Vec::with_capacity(items.len() + usize::from(pending.is_some()));
                for v in items {
                    cloned_items.push(v.clone());
                }
                if let Some(child_val) = pending.take() {
                    cloned_items.push(child_val);
                }
                JsonValue::Array(cloned_items)
            }
        };

        if idx == 0 {
            return ProvisionalRoot::Value(closed_val);
        }
        pending = Some(closed_val);
    }

    unreachable!("non-empty dom_stack always returns at idx == 0")
}
