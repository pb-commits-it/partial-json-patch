//! Zero-dependency, iterative JSON Schema subset compiler, streaming
//! tool-call field-completion tracker (`SchemaStreamTracker`,
//! `SchemaToolCallPatcher`), and in-flight-aware provisional default
//! completion (`complete_provisional_with_schema`).

use core::cmp::Ordering;
use core::fmt;
use std::collections::{BTreeMap, BTreeSet, HashSet};

use crate::closure::{ProvisionalRoot, ProvisionalSnapshot};
use crate::error::ParseError;
use crate::lexer::NumberMode;
use crate::patch::{
    append_rfc6901_key_segment, rfc6901_key_segment_len, ParentSlot, PatchBatch, StreamEvent,
    ValueKind,
};
use crate::rfc_patch::{
    cmp_canonical_decimal, is_mathematical_integer, json_rfc6902_equals, CanonicalDecimal,
};
use crate::value::{
    json_escaped_content_len, write_json_escaped_str, JsonNumber, JsonValue, VerifiedDocument,
};
use crate::{
    DuplicateKeyPolicy, OutputMode, ParserConfig, ParserLimits, PartialJsonPatcher, StringEmitMode,
};

// ---------------------------------------------------------------------------
// Schema model, limits, arena compiler, and strict keyword policy.
// ---------------------------------------------------------------------------

/// Stable handle into a compiled [`SchemaSpec`] flat arena.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(pub usize);

/// Canonical `Any` node always stored at index `0` in every [`SchemaSpec`].
pub const ANY_NODE_ID: NodeId = NodeId(0);

/// Bounds enforced iteratively during schema compilation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaLimits {
    pub max_schema_depth: usize,
    pub max_schema_nodes: usize,
    pub max_any_of_branches: usize,
}

impl Default for SchemaLimits {
    fn default() -> Self {
        Self {
            max_schema_depth: 64,
            max_schema_nodes: 4_096,
            max_any_of_branches: 16,
        }
    }
}

/// Non-recursive compiled JSON Schema node stored in [`SchemaSpec`]'s arena.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaNode {
    Any {
        default: Option<JsonValue>,
    },
    Null {
        default: Option<JsonValue>,
    },
    Boolean {
        default: Option<JsonValue>,
    },
    Integer {
        minimum: Option<CanonicalDecimal>,
        maximum: Option<CanonicalDecimal>,
        enum_values: Option<Vec<JsonValue>>,
        default: Option<JsonValue>,
    },
    Number {
        minimum: Option<CanonicalDecimal>,
        maximum: Option<CanonicalDecimal>,
        enum_values: Option<Vec<JsonValue>>,
        default: Option<JsonValue>,
    },
    String {
        min_length: Option<usize>,
        max_length: Option<usize>,
        enum_values: Option<Vec<JsonValue>>,
        default: Option<JsonValue>,
    },
    Array {
        items: Option<NodeId>,
        min_items: Option<usize>,
        max_items: Option<usize>,
        default: Option<JsonValue>,
    },
    Object {
        properties: BTreeMap<String, NodeId>,
        required: BTreeSet<String>,
        additional_properties: bool,
        default: Option<JsonValue>,
    },
    Const {
        value: JsonValue,
        default: Option<JsonValue>,
    },
    Enum {
        values: Vec<JsonValue>,
        default: Option<JsonValue>,
    },
    AnyOf {
        branches: Vec<NodeId>,
        default: Option<JsonValue>,
    },
}

impl SchemaNode {
    pub fn default_value(&self) -> Option<&JsonValue> {
        match self {
            Self::Any { default }
            | Self::Null { default }
            | Self::Boolean { default }
            | Self::Integer { default, .. }
            | Self::Number { default, .. }
            | Self::String { default, .. }
            | Self::Array { default, .. }
            | Self::Object { default, .. }
            | Self::Const { default, .. }
            | Self::Enum { default, .. }
            | Self::AnyOf { default, .. } => default.as_ref(),
        }
    }

    fn expected_type_name(&self) -> &'static str {
        match self {
            Self::Any { .. } | Self::AnyOf { .. } | Self::Const { .. } | Self::Enum { .. } => "any",
            Self::Null { .. } => "null",
            Self::Boolean { .. } => "boolean",
            Self::Integer { .. } => "integer",
            Self::Number { .. } => "number",
            Self::String { .. } => "string",
            Self::Array { .. } => "array",
            Self::Object { .. } => "object",
        }
    }
}

/// Deterministic violation codes emitted by [`SchemaStreamTracker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaViolationCode {
    TypeMismatch,
    UnknownProperty,
    MissingRequiredField,
    EnumMismatch,
    ConstMismatch,
    StringTooShort,
    StringTooLong,
    NumberBelowMinimum,
    NumberAboveMaximum,
    ArrayTooShort,
    ArrayTooLong,
    AnyOfNoMatch,
    DuplicateKey,
    RetainedValueBudgetExceeded,
    InvalidSchema,
}

impl SchemaViolationCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TypeMismatch => "TypeMismatch",
            Self::UnknownProperty => "UnknownProperty",
            Self::MissingRequiredField => "MissingRequiredField",
            Self::EnumMismatch => "EnumMismatch",
            Self::ConstMismatch => "ConstMismatch",
            Self::StringTooShort => "StringTooShort",
            Self::StringTooLong => "StringTooLong",
            Self::NumberBelowMinimum => "NumberBelowMinimum",
            Self::NumberAboveMaximum => "NumberAboveMaximum",
            Self::ArrayTooShort => "ArrayTooShort",
            Self::ArrayTooLong => "ArrayTooLong",
            Self::AnyOfNoMatch => "AnyOfNoMatch",
            Self::DuplicateKey => "DuplicateKey",
            Self::RetainedValueBudgetExceeded => "RetainedValueBudgetExceeded",
            Self::InvalidSchema => "InvalidSchema",
        }
    }
}

/// Fixed-template schema violation payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaViolation {
    pub pointer: String,
    pub code: SchemaViolationCode,
    pub detail: String,
}

/// Errors produced by schema compilation, tracker enforcement, or provisional completion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaError {
    InvalidSchema(String),
    SchemaDepthExceeded,
    SchemaNodeLimitExceeded,
    AnyOfBranchLimitExceeded,
    DuplicateKeysMustBeRejected,
    MaxDocBytesExceeded,
    MaxEmittedEventBytesExceeded,
    StrictViolation {
        violation: SchemaViolation,
        partial_events: Vec<SchemaEvent>,
    },
    AlreadyFailed,
}

impl SchemaError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidSchema(_) => "InvalidSchema",
            Self::SchemaDepthExceeded => "SchemaDepthExceeded",
            Self::SchemaNodeLimitExceeded => "SchemaNodeLimitExceeded",
            Self::AnyOfBranchLimitExceeded => "AnyOfBranchLimitExceeded",
            Self::DuplicateKeysMustBeRejected => "DuplicateKeysMustBeRejected",
            Self::MaxDocBytesExceeded => "MaxDocBytesExceeded",
            Self::MaxEmittedEventBytesExceeded => "MaxEmittedEventBytesExceeded",
            Self::StrictViolation { violation, .. } => violation.code.as_str(),
            Self::AlreadyFailed => "AlreadyFailed",
        }
    }

    pub const fn is_limit_error(&self) -> bool {
        matches!(
            self,
            Self::SchemaDepthExceeded
                | Self::SchemaNodeLimitExceeded
                | Self::AnyOfBranchLimitExceeded
                | Self::MaxDocBytesExceeded
                | Self::MaxEmittedEventBytesExceeded
                | Self::StrictViolation {
                    violation: SchemaViolation {
                        code: SchemaViolationCode::RetainedValueBudgetExceeded,
                        ..
                    },
                    ..
                }
        )
    }
}

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSchema(reason) => {
                write!(f, "unsupported or invalid schema construct: {reason}")
            }
            Self::SchemaDepthExceeded => write!(f, "max_schema_depth exceeded"),
            Self::SchemaNodeLimitExceeded => write!(f, "max_schema_nodes exceeded"),
            Self::AnyOfBranchLimitExceeded => write!(f, "max_any_of_branches exceeded"),
            Self::DuplicateKeysMustBeRejected => {
                write!(
                    f,
                    "SchemaToolCallPatcher requires DuplicateKeyPolicy::RejectDuplicate"
                )
            }
            Self::MaxDocBytesExceeded => write!(f, "max_doc_bytes exceeded during completion"),
            Self::MaxEmittedEventBytesExceeded => {
                write!(f, "max_emitted_event_bytes exceeded")
            }
            Self::StrictViolation { violation, .. } => {
                write!(
                    f,
                    "{} at {}: {}",
                    violation.code.as_str(),
                    violation.pointer,
                    violation.detail
                )
            }
            Self::AlreadyFailed => write!(f, "schema tracker is permanently fused after error"),
        }
    }
}

impl std::error::Error for SchemaError {}

/// Combined error type returned by [`SchemaToolCallPatcher`].
#[derive(Debug, Clone, PartialEq)]
pub enum SchemaToolCallError {
    Parse(ParseError),
    Schema(SchemaError),
}

impl SchemaToolCallError {
    pub const fn is_limit_error(&self) -> bool {
        match self {
            Self::Parse(e) => e.code.is_limit_error(),
            Self::Schema(e) => e.is_limit_error(),
        }
    }
}

impl fmt::Display for SchemaToolCallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(e) => fmt::Display::fmt(e, f),
            Self::Schema(e) => fmt::Display::fmt(e, f),
        }
    }
}

impl std::error::Error for SchemaToolCallError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct ExactId(usize);

#[derive(Debug, Clone, PartialEq, Eq)]
enum ExactNode {
    Null,
    Bool(bool),
    Number(JsonNumber),
    String(String),
    Array(Vec<ExactId>),
    Object(BTreeMap<String, ExactId>),
}

/// Iteratively compiles a `JsonValue` into the flat `exact_nodes` arena so
/// `const` and `enum` matching can run incrementally without retaining values.
fn intern_exact_value_iter(root: &JsonValue, pool: &mut Vec<ExactNode>) -> ExactId {
    enum Step<'a> {
        Enter(&'a JsonValue),
        FinishArray(usize),
        FinishObject(Vec<String>),
    }

    let mut stack: Vec<Step<'_>> = vec![Step::Enter(root)];
    let mut built: Vec<ExactId> = Vec::new();

    while let Some(step) = stack.pop() {
        match step {
            Step::Enter(v) => match v {
                JsonValue::Null => {
                    let id = ExactId(pool.len());
                    pool.push(ExactNode::Null);
                    built.push(id);
                }
                JsonValue::Bool(b) => {
                    let id = ExactId(pool.len());
                    pool.push(ExactNode::Bool(*b));
                    built.push(id);
                }
                JsonValue::Number(n) => {
                    let id = ExactId(pool.len());
                    pool.push(ExactNode::Number(n.clone()));
                    built.push(id);
                }
                JsonValue::String(s) => {
                    let id = ExactId(pool.len());
                    pool.push(ExactNode::String(s.clone()));
                    built.push(id);
                }
                JsonValue::Array(items) => {
                    stack.push(Step::FinishArray(items.len()));
                    for item in items.iter().rev() {
                        stack.push(Step::Enter(item));
                    }
                }
                JsonValue::Object(map) => {
                    let keys: Vec<String> = map.keys().cloned().collect();
                    stack.push(Step::FinishObject(keys));
                    for val in map.values().rev() {
                        stack.push(Step::Enter(val));
                    }
                }
            },
            Step::FinishArray(len) => {
                let split = built.len() - len;
                let items = built.split_off(split);
                let id = ExactId(pool.len());
                pool.push(ExactNode::Array(items));
                built.push(id);
            }
            Step::FinishObject(keys) => {
                let split = built.len() - keys.len();
                let child_ids = built.split_off(split);
                let mut map = BTreeMap::new();
                for (k, cid) in keys.into_iter().zip(child_ids) {
                    map.insert(k, cid);
                }
                let id = ExactId(pool.len());
                pool.push(ExactNode::Object(map));
                built.push(id);
            }
        }
    }

    built.pop().expect("exact root interned")
}

/// Compiled, flat-arena JSON Schema specification with precomputed transitive
/// `anyOf` expansions bounded by `max_schema_nodes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaSpec {
    nodes: Vec<SchemaNode>,
    root: NodeId,
    expanded: Vec<Vec<NodeId>>,
    max_schema_nodes: usize,
    exact_nodes: Vec<ExactNode>,
    node_exact_roots: Vec<Vec<ExactId>>,
}

const PURE_METADATA_KEYWORDS: &[&str] = &[
    "$schema",
    "$id",
    "title",
    "description",
    "examples",
    "$comment",
    "readOnly",
    "writeOnly",
    "deprecated",
];

fn is_pure_metadata_keyword(key: &str) -> bool {
    PURE_METADATA_KEYWORDS.contains(&key)
}

fn parse_non_neg_usize(val: &JsonValue, kw: &str) -> Result<usize, SchemaError> {
    let JsonValue::Number(num) = val else {
        return Err(SchemaError::InvalidSchema(format!(
            "'{kw}' must be a non-negative integer"
        )));
    };
    let dec = CanonicalDecimal::from_json_number(num);
    if !is_mathematical_integer(&dec) {
        return Err(SchemaError::InvalidSchema(format!(
            "'{kw}' must be a non-negative integer"
        )));
    }
    let canon = dec.to_canonical_string();
    if canon.starts_with('-') {
        return Err(SchemaError::InvalidSchema(format!(
            "'{kw}' must be a non-negative integer"
        )));
    }
    canon.parse::<usize>().map_err(|_| {
        SchemaError::InvalidSchema(format!("'{kw}' integer out of supported usize range"))
    })
}

fn value_matches_primitive_type(val: &JsonValue, ty: &str) -> bool {
    match (ty, val) {
        ("null", JsonValue::Null) => true,
        ("boolean", JsonValue::Bool(_)) => true,
        ("integer", JsonValue::Number(n)) => {
            is_mathematical_integer(&CanonicalDecimal::from_json_number(n))
        }
        ("number", JsonValue::Number(_)) => true,
        ("string", JsonValue::String(_)) => true,
        ("array", JsonValue::Array(_)) => true,
        ("object", JsonValue::Object(_)) => true,
        _ => false,
    }
}

impl SchemaSpec {
    /// Parses raw UTF-8 JSON bytes (`NumberMode::RawLexeme`, `DuplicateKeyPolicy::RejectDuplicate`)
    /// and compiles them iteratively into a [`SchemaSpec`].
    pub fn from_json_bytes(bytes: &[u8], limits: SchemaLimits) -> Result<Self, SchemaError> {
        let cfg = ParserConfig {
            output_mode: OutputMode::EventsOnly,
            string_emit_mode: StringEmitMode::Atomic,
            duplicate_keys: DuplicateKeyPolicy::RejectDuplicate,
            number_mode: NumberMode::RawLexeme,
            retain_document_tree: true,
            allow_utf8_bom: false,
            limits: ParserLimits {
                max_depth: limits.max_schema_depth.saturating_mul(2).saturating_add(16),
                max_emitted_bytes: u64::MAX,
                ..ParserLimits::default()
            },
            ..ParserConfig::default()
        };
        let mut parser = PartialJsonPatcher::new(cfg);
        parser
            .push(bytes)
            .map_err(|e| SchemaError::InvalidSchema(format!("schema JSON parse error: {e}")))?;
        let (_, doc_opt) = parser
            .finish()
            .map_err(|e| SchemaError::InvalidSchema(format!("schema JSON parse error: {e}")))?;
        let root_val = doc_opt.expect("retain_document_tree is true").into_value();
        Self::from_json_value(&root_val, limits)
    }

    /// Compiles a [`JsonValue`] schema iteratively without call-stack recursion.
    pub fn from_json_value(
        root_val: &JsonValue,
        limits: SchemaLimits,
    ) -> Result<Self, SchemaError> {
        if limits.max_schema_nodes < 2 {
            return Err(SchemaError::SchemaNodeLimitExceeded);
        }

        // Index 0 is always the canonical `Any` node.
        let mut nodes: Vec<SchemaNode> = vec![SchemaNode::Any { default: None }];

        enum CompileTask<'a> {
            Enter {
                val: &'a JsonValue,
                depth: usize,
            },
            FinishArray {
                node_id: NodeId,
                has_items: bool,
            },
            FinishObject {
                node_id: NodeId,
                prop_keys: Vec<String>,
            },
            FinishAnyOf {
                node_id: NodeId,
                branch_count: usize,
            },
        }

        let mut stack: Vec<CompileTask<'_>> = vec![CompileTask::Enter {
            val: root_val,
            depth: 0,
        }];
        let mut built_ids: Vec<NodeId> = Vec::new();

        while let Some(task) = stack.pop() {
            match task {
                CompileTask::Enter { val, depth } => {
                    if depth > limits.max_schema_depth {
                        return Err(SchemaError::SchemaDepthExceeded);
                    }
                    let Some(map) = val.as_object() else {
                        return Err(SchemaError::InvalidSchema(
                            "schema node must be a JSON object".to_owned(),
                        ));
                    };

                    // Reject every unsupported/unknown keyword up front (strict fail-closed).
                    for key in map.keys() {
                        if is_pure_metadata_keyword(key) {
                            continue;
                        }
                        if !matches!(
                            key.as_str(),
                            "type"
                                | "default"
                                | "const"
                                | "enum"
                                | "anyOf"
                                | "minimum"
                                | "maximum"
                                | "minLength"
                                | "maxLength"
                                | "items"
                                | "minItems"
                                | "maxItems"
                                | "properties"
                                | "required"
                                | "additionalProperties"
                        ) {
                            return Err(SchemaError::InvalidSchema(format!(
                                "unsupported keyword '{key}'"
                            )));
                        }
                    }

                    let default_val = map.get("default").cloned();
                    let has_any_of = map.contains_key("anyOf");
                    let has_const = map.contains_key("const");
                    let has_type = map.contains_key("type");
                    let has_enum = map.contains_key("enum");
                    let has_num_kw = map.contains_key("minimum") || map.contains_key("maximum");
                    let has_str_kw = map.contains_key("minLength") || map.contains_key("maxLength");
                    let has_arr_kw = map.contains_key("items")
                        || map.contains_key("minItems")
                        || map.contains_key("maxItems");
                    let has_obj_kw = map.contains_key("properties")
                        || map.contains_key("required")
                        || map.contains_key("additionalProperties");

                    // 1. `anyOf`
                    if has_any_of {
                        if has_type
                            || has_const
                            || has_enum
                            || has_num_kw
                            || has_str_kw
                            || has_arr_kw
                            || has_obj_kw
                        {
                            return Err(SchemaError::InvalidSchema(
                                "'anyOf' cannot be combined with sibling validation keywords"
                                    .to_owned(),
                            ));
                        }
                        let Some(branches) = map.get("anyOf").and_then(JsonValue::as_array) else {
                            return Err(SchemaError::InvalidSchema(
                                "'anyOf' must be a non-empty array".to_owned(),
                            ));
                        };
                        if branches.is_empty() {
                            return Err(SchemaError::InvalidSchema(
                                "'anyOf' must be a non-empty array".to_owned(),
                            ));
                        }
                        if branches.len() > limits.max_any_of_branches {
                            return Err(SchemaError::AnyOfBranchLimitExceeded);
                        }
                        if nodes.len() >= limits.max_schema_nodes {
                            return Err(SchemaError::SchemaNodeLimitExceeded);
                        }
                        let node_id = NodeId(nodes.len());
                        nodes.push(SchemaNode::AnyOf {
                            branches: Vec::new(),
                            default: default_val,
                        });
                        stack.push(CompileTask::FinishAnyOf {
                            node_id,
                            branch_count: branches.len(),
                        });
                        for branch in branches.iter().rev() {
                            stack.push(CompileTask::Enter {
                                val: branch,
                                depth: depth + 1,
                            });
                        }
                        continue;
                    }

                    // 2. `const`
                    if has_const {
                        if has_enum || has_num_kw || has_str_kw || has_arr_kw || has_obj_kw {
                            return Err(SchemaError::InvalidSchema(
                                "'const' cannot be combined with container/range/enum keywords"
                                    .to_owned(),
                            ));
                        }
                        let const_val = map.get("const").expect("checked").clone();
                        if let Some(ty_val) = map.get("type") {
                            let Some(ty_str) = ty_val.as_str() else {
                                return Err(SchemaError::InvalidSchema(
                                    "'type' must be a single string".to_owned(),
                                ));
                            };
                            if !matches!(
                                ty_str,
                                "null"
                                    | "boolean"
                                    | "integer"
                                    | "number"
                                    | "string"
                                    | "array"
                                    | "object"
                            ) {
                                return Err(SchemaError::InvalidSchema(format!(
                                    "unsupported type '{ty_str}'"
                                )));
                            }
                            if !value_matches_primitive_type(&const_val, ty_str) {
                                return Err(SchemaError::InvalidSchema(format!(
                                    "'const' value does not match declared type '{ty_str}'"
                                )));
                            }
                        }
                        if nodes.len() >= limits.max_schema_nodes {
                            return Err(SchemaError::SchemaNodeLimitExceeded);
                        }
                        let node_id = NodeId(nodes.len());
                        nodes.push(SchemaNode::Const {
                            value: const_val,
                            default: default_val,
                        });
                        built_ids.push(node_id);
                        continue;
                    }

                    // 3. Determine effective type (explicit `type` or inferred `object`/`array`/etc.).
                    let inferred_type: Option<&str> = if let Some(ty_val) = map.get("type") {
                        let Some(ty_str) = ty_val.as_str() else {
                            return Err(SchemaError::InvalidSchema(
                                "'type' must be a single string (union types unsupported)"
                                    .to_owned(),
                            ));
                        };
                        if !matches!(
                            ty_str,
                            "null"
                                | "boolean"
                                | "integer"
                                | "number"
                                | "string"
                                | "array"
                                | "object"
                        ) {
                            return Err(SchemaError::InvalidSchema(format!(
                                "unsupported type '{ty_str}'"
                            )));
                        }
                        Some(ty_str)
                    } else if has_obj_kw && !has_arr_kw && !has_str_kw && !has_num_kw && !has_enum {
                        Some("object")
                    } else if has_arr_kw && !has_obj_kw && !has_str_kw && !has_num_kw && !has_enum {
                        Some("array")
                    } else if has_str_kw && !has_obj_kw && !has_arr_kw && !has_num_kw {
                        Some("string")
                    } else if has_num_kw && !has_obj_kw && !has_arr_kw && !has_str_kw {
                        Some("number")
                    } else if has_obj_kw || has_arr_kw || has_str_kw || has_num_kw {
                        return Err(SchemaError::InvalidSchema(
                            "conflicting type-specific keywords without explicit 'type'".to_owned(),
                        ));
                    } else {
                        None
                    };

                    // Parse optional `enum`
                    let parsed_enum: Option<Vec<JsonValue>> = if let Some(ev) = map.get("enum") {
                        let Some(arr) = ev.as_array() else {
                            return Err(SchemaError::InvalidSchema(
                                "'enum' must be a non-empty array".to_owned(),
                            ));
                        };
                        if arr.is_empty() {
                            return Err(SchemaError::InvalidSchema(
                                "'enum' must be a non-empty array".to_owned(),
                            ));
                        }
                        Some(arr.to_vec())
                    } else {
                        None
                    };

                    match inferred_type {
                        None => {
                            if let Some(enum_vals) = parsed_enum {
                                if nodes.len() >= limits.max_schema_nodes {
                                    return Err(SchemaError::SchemaNodeLimitExceeded);
                                }
                                let node_id = NodeId(nodes.len());
                                nodes.push(SchemaNode::Enum {
                                    values: enum_vals,
                                    default: default_val,
                                });
                                built_ids.push(node_id);
                            } else if default_val.is_none() {
                                built_ids.push(ANY_NODE_ID);
                            } else {
                                if nodes.len() >= limits.max_schema_nodes {
                                    return Err(SchemaError::SchemaNodeLimitExceeded);
                                }
                                let node_id = NodeId(nodes.len());
                                nodes.push(SchemaNode::Any {
                                    default: default_val,
                                });
                                built_ids.push(node_id);
                            }
                        }
                        Some("null") => {
                            if has_num_kw || has_str_kw || has_arr_kw || has_obj_kw || has_enum {
                                return Err(SchemaError::InvalidSchema(
                                    "unexpected keyword on 'null' schema".to_owned(),
                                ));
                            }
                            if nodes.len() >= limits.max_schema_nodes {
                                return Err(SchemaError::SchemaNodeLimitExceeded);
                            }
                            let node_id = NodeId(nodes.len());
                            nodes.push(SchemaNode::Null {
                                default: default_val,
                            });
                            built_ids.push(node_id);
                        }
                        Some("boolean") => {
                            if has_num_kw || has_str_kw || has_arr_kw || has_obj_kw || has_enum {
                                return Err(SchemaError::InvalidSchema(
                                    "unexpected keyword on 'boolean' schema".to_owned(),
                                ));
                            }
                            if nodes.len() >= limits.max_schema_nodes {
                                return Err(SchemaError::SchemaNodeLimitExceeded);
                            }
                            let node_id = NodeId(nodes.len());
                            nodes.push(SchemaNode::Boolean {
                                default: default_val,
                            });
                            built_ids.push(node_id);
                        }
                        Some("integer") | Some("number") => {
                            if has_str_kw || has_arr_kw || has_obj_kw {
                                return Err(SchemaError::InvalidSchema(
                                    "unexpected non-numeric keyword on numeric schema".to_owned(),
                                ));
                            }
                            let minimum = match map.get("minimum") {
                                None => None,
                                Some(JsonValue::Number(n)) => {
                                    Some(CanonicalDecimal::from_json_number(n))
                                }
                                Some(_) => {
                                    return Err(SchemaError::InvalidSchema(
                                        "'minimum' must be a number".to_owned(),
                                    ));
                                }
                            };
                            let maximum = match map.get("maximum") {
                                None => None,
                                Some(JsonValue::Number(n)) => {
                                    Some(CanonicalDecimal::from_json_number(n))
                                }
                                Some(_) => {
                                    return Err(SchemaError::InvalidSchema(
                                        "'maximum' must be a number".to_owned(),
                                    ));
                                }
                            };
                            if nodes.len() >= limits.max_schema_nodes {
                                return Err(SchemaError::SchemaNodeLimitExceeded);
                            }
                            let node_id = NodeId(nodes.len());
                            if inferred_type == Some("integer") {
                                nodes.push(SchemaNode::Integer {
                                    minimum,
                                    maximum,
                                    enum_values: parsed_enum,
                                    default: default_val,
                                });
                            } else {
                                nodes.push(SchemaNode::Number {
                                    minimum,
                                    maximum,
                                    enum_values: parsed_enum,
                                    default: default_val,
                                });
                            }
                            built_ids.push(node_id);
                        }
                        Some("string") => {
                            if has_num_kw || has_arr_kw || has_obj_kw {
                                return Err(SchemaError::InvalidSchema(
                                    "unexpected non-string keyword on 'string' schema".to_owned(),
                                ));
                            }
                            let min_length = match map.get("minLength") {
                                None => None,
                                Some(v) => Some(parse_non_neg_usize(v, "minLength")?),
                            };
                            let max_length = match map.get("maxLength") {
                                None => None,
                                Some(v) => Some(parse_non_neg_usize(v, "maxLength")?),
                            };
                            if nodes.len() >= limits.max_schema_nodes {
                                return Err(SchemaError::SchemaNodeLimitExceeded);
                            }
                            let node_id = NodeId(nodes.len());
                            nodes.push(SchemaNode::String {
                                min_length,
                                max_length,
                                enum_values: parsed_enum,
                                default: default_val,
                            });
                            built_ids.push(node_id);
                        }
                        Some("array") => {
                            if has_num_kw || has_str_kw || has_obj_kw || has_enum {
                                return Err(SchemaError::InvalidSchema(
                                    "unexpected non-array keyword on 'array' schema".to_owned(),
                                ));
                            }
                            let min_items = match map.get("minItems") {
                                None => None,
                                Some(v) => Some(parse_non_neg_usize(v, "minItems")?),
                            };
                            let max_items = match map.get("maxItems") {
                                None => None,
                                Some(v) => Some(parse_non_neg_usize(v, "maxItems")?),
                            };
                            if nodes.len() >= limits.max_schema_nodes {
                                return Err(SchemaError::SchemaNodeLimitExceeded);
                            }
                            let node_id = NodeId(nodes.len());
                            nodes.push(SchemaNode::Array {
                                items: None,
                                min_items,
                                max_items,
                                default: default_val,
                            });
                            if let Some(items_val) = map.get("items") {
                                stack.push(CompileTask::FinishArray {
                                    node_id,
                                    has_items: true,
                                });
                                stack.push(CompileTask::Enter {
                                    val: items_val,
                                    depth: depth + 1,
                                });
                            } else {
                                built_ids.push(node_id);
                            }
                        }
                        Some("object") => {
                            if has_num_kw || has_str_kw || has_arr_kw || has_enum {
                                return Err(SchemaError::InvalidSchema(
                                    "unexpected non-object keyword on 'object' schema".to_owned(),
                                ));
                            }
                            let additional_properties = match map.get("additionalProperties") {
                                None => true,
                                Some(JsonValue::Bool(b)) => *b,
                                Some(_) => {
                                    return Err(SchemaError::InvalidSchema(
                                        "'additionalProperties' must be a boolean".to_owned(),
                                    ));
                                }
                            };
                            let mut required = BTreeSet::new();
                            if let Some(req_val) = map.get("required") {
                                let Some(arr) = req_val.as_array() else {
                                    return Err(SchemaError::InvalidSchema(
                                        "'required' must be an array of strings".to_owned(),
                                    ));
                                };
                                for item in arr {
                                    let Some(s) = item.as_str() else {
                                        return Err(SchemaError::InvalidSchema(
                                            "'required' entries must be strings".to_owned(),
                                        ));
                                    };
                                    required.insert(s.to_owned());
                                }
                            }
                            let props_map_opt = match map.get("properties") {
                                None => None,
                                Some(JsonValue::Object(m)) => Some(m),
                                Some(_) => {
                                    return Err(SchemaError::InvalidSchema(
                                        "'properties' must be an object".to_owned(),
                                    ));
                                }
                            };
                            if nodes.len() >= limits.max_schema_nodes {
                                return Err(SchemaError::SchemaNodeLimitExceeded);
                            }
                            let node_id = NodeId(nodes.len());
                            nodes.push(SchemaNode::Object {
                                properties: BTreeMap::new(),
                                required,
                                additional_properties,
                                default: default_val,
                            });
                            if let Some(props_map) = props_map_opt {
                                if !props_map.is_empty() {
                                    let prop_keys: Vec<String> =
                                        props_map.keys().cloned().collect();
                                    let prop_vals: Vec<&JsonValue> = props_map.values().collect();
                                    stack.push(CompileTask::FinishObject { node_id, prop_keys });
                                    for pv in prop_vals.into_iter().rev() {
                                        stack.push(CompileTask::Enter {
                                            val: pv,
                                            depth: depth + 1,
                                        });
                                    }
                                    continue;
                                }
                            }
                            built_ids.push(node_id);
                        }
                        Some(_) => unreachable!(),
                    }
                }
                CompileTask::FinishArray { node_id, has_items } => {
                    if has_items {
                        let item_id = built_ids.pop().expect("items node compiled");
                        if let SchemaNode::Array { items, .. } = &mut nodes[node_id.0] {
                            *items = Some(item_id);
                        }
                    }
                    built_ids.push(node_id);
                }
                CompileTask::FinishObject { node_id, prop_keys } => {
                    let split_at = built_ids.len() - prop_keys.len();
                    let child_ids = built_ids.split_off(split_at);
                    if let SchemaNode::Object { properties, .. } = &mut nodes[node_id.0] {
                        for (k, cid) in prop_keys.into_iter().zip(child_ids) {
                            properties.insert(k, cid);
                        }
                    }
                    built_ids.push(node_id);
                }
                CompileTask::FinishAnyOf {
                    node_id,
                    branch_count,
                } => {
                    let split_at = built_ids.len() - branch_count;
                    let branch_ids = built_ids.split_off(split_at);
                    if let SchemaNode::AnyOf { branches, .. } = &mut nodes[node_id.0] {
                        *branches = branch_ids;
                    }
                    built_ids.push(node_id);
                }
            }
        }

        let root = built_ids.pop().expect("root schema compiled");

        // Precompute transitive de-duplicated `AnyOf` expansion for every node iteratively.
        let mut expanded: Vec<Vec<NodeId>> = Vec::with_capacity(nodes.len());
        let mut visited = vec![false; nodes.len()];
        let mut work: Vec<NodeId> = Vec::new();
        for start_idx in 0..nodes.len() {
            visited.fill(false);
            work.clear();
            work.push(NodeId(start_idx));
            let mut leaves: Vec<NodeId> = Vec::new();
            while let Some(nid) = work.pop() {
                if visited[nid.0] {
                    continue;
                }
                visited[nid.0] = true;
                match &nodes[nid.0] {
                    SchemaNode::AnyOf { branches, .. } => {
                        for &b in branches.iter().rev() {
                            work.push(b);
                        }
                    }
                    _ => leaves.push(nid),
                }
            }
            leaves.sort_unstable();
            leaves.dedup();
            expanded.push(leaves);
        }

        // Precompute flat exact-value trees for `const` and `enum` nodes iteratively.
        let mut exact_nodes: Vec<ExactNode> = Vec::new();
        let mut node_exact_roots: Vec<Vec<ExactId>> = Vec::with_capacity(nodes.len());
        for node in &nodes {
            match node {
                SchemaNode::Const { value, .. } => {
                    node_exact_roots.push(vec![intern_exact_value_iter(value, &mut exact_nodes)]);
                }
                SchemaNode::Enum { values, .. } => {
                    let mut ids = Vec::with_capacity(values.len());
                    for v in values {
                        ids.push(intern_exact_value_iter(v, &mut exact_nodes));
                    }
                    node_exact_roots.push(ids);
                }
                SchemaNode::String {
                    enum_values: Some(values),
                    ..
                } => {
                    let mut ids = Vec::with_capacity(values.len());
                    for v in values {
                        ids.push(intern_exact_value_iter(v, &mut exact_nodes));
                    }
                    node_exact_roots.push(ids);
                }
                _ => node_exact_roots.push(Vec::new()),
            }
        }

        Ok(Self {
            nodes,
            root,
            expanded,
            max_schema_nodes: limits.max_schema_nodes,
            exact_nodes,
            node_exact_roots,
        })
    }

    #[inline]
    pub fn root_id(&self) -> NodeId {
        self.root
    }

    #[inline]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    #[inline]
    pub fn max_schema_nodes(&self) -> usize {
        self.max_schema_nodes
    }

    #[inline]
    pub fn node(&self, id: NodeId) -> &SchemaNode {
        &self.nodes[id.0]
    }

    #[inline]
    pub fn expanded(&self, id: NodeId) -> &[NodeId] {
        &self.expanded[id.0]
    }

    #[inline]
    pub fn is_any_of(&self, id: NodeId) -> bool {
        matches!(self.nodes[id.0], SchemaNode::AnyOf { .. })
    }

    #[inline]
    fn exact_node(&self, id: ExactId) -> &ExactNode {
        &self.exact_nodes[id.0]
    }

    #[inline]
    fn node_exact_roots(&self, id: NodeId) -> &[ExactId] {
        &self.node_exact_roots[id.0]
    }
}

// ---------------------------------------------------------------------------
// Schema events, configuration, and in-flight state.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SchemaValidationMode {
    #[default]
    StrictFailClosed,
    DiagnosticCollect,
}

/// Controls which [`SchemaEvent`] variants [`SchemaStreamTracker`] constructs
/// and charges against [`SchemaTrackerConfig::max_emitted_event_bytes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SchemaEventMode {
    /// Emit all typed events (`FieldStarted`, `FieldStringDelta`,
    /// `FieldCompleted`, `RequiredFieldsReady`, `Violation`) and charge each
    /// event's canonical JSON wire bytes against `max_emitted_event_bytes`.
    #[default]
    AllEvents,
    /// Compute verdicts, live frame state, and the bounded `completed_pointers`
    /// sample without building or charging discarded per-field events
    /// (`FieldStarted`, `FieldStringDelta`, `FieldCompleted`,
    /// `RequiredFieldsReady`). Only `Violation` events are constructed and
    /// charged against `max_emitted_event_bytes`.
    ViolationsOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RetainedValueOverflowPolicy {
    #[default]
    OmitValue,
    FailClosed,
}

/// Default cumulative schema-event wire-byte budget (256 MiB, aligned with
/// [`ParserLimits::max_emitted_bytes`]).
pub const DEFAULT_MAX_EMITTED_SCHEMA_EVENT_BYTES: u64 = 268_435_456;
/// Default maximum number of completed pointers retained in [`InFlightState`].
pub const DEFAULT_MAX_COMPLETED_POINTERS: usize = 1_024;
/// Default maximum cumulative UTF-8 bytes of completed pointers retained in [`InFlightState`].
pub const DEFAULT_MAX_COMPLETED_POINTER_BYTES: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaTrackerConfig {
    pub validation_mode: SchemaValidationMode,
    /// Whether to emit all per-field [`SchemaEvent`]s or only [`SchemaEvent::Violation`]s.
    pub event_mode: SchemaEventMode,
    pub retain_completed_values: bool,
    pub max_tracked_value_bytes: usize,
    pub max_total_retained_value_bytes: usize,
    pub max_in_flight_value_bytes: usize,
    pub retained_value_overflow: RetainedValueOverflowPolicy,
    /// Cumulative canonical JSON wire-byte cap across all emitted [`SchemaEvent`]s.
    pub max_emitted_event_bytes: u64,
    /// Maximum completed JSON Pointers retained in [`InFlightState`].
    pub max_completed_pointers: usize,
    /// Maximum cumulative UTF-8 bytes of completed JSON Pointers retained in [`InFlightState`].
    pub max_completed_pointer_bytes: usize,
}

impl Default for SchemaTrackerConfig {
    fn default() -> Self {
        Self {
            validation_mode: SchemaValidationMode::StrictFailClosed,
            event_mode: SchemaEventMode::AllEvents,
            retain_completed_values: true,
            max_tracked_value_bytes: 1_048_576,         // 1 MiB
            max_total_retained_value_bytes: 16_777_216, // 16 MiB
            max_in_flight_value_bytes: 16_777_216,      // 16 MiB
            retained_value_overflow: RetainedValueOverflowPolicy::OmitValue,
            max_emitted_event_bytes: DEFAULT_MAX_EMITTED_SCHEMA_EVENT_BYTES,
            max_completed_pointers: DEFAULT_MAX_COMPLETED_POINTERS,
            max_completed_pointer_bytes: DEFAULT_MAX_COMPLETED_POINTER_BYTES,
        }
    }
}

/// Typed schema-guided streaming events with deterministic canonical JSON serialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaEvent {
    FieldStarted {
        pointer: String,
        value_kind: ValueKind,
    },
    FieldStringDelta {
        pointer: String,
        delta: String,
    },
    FieldCompleted {
        pointer: String,
        value: Option<JsonValue>,
    },
    RequiredFieldsReady {
        pointer: String,
        satisfied: Vec<String>,
    },
    Violation {
        pointer: String,
        code: SchemaViolationCode,
        detail: String,
    },
}

impl SchemaEvent {
    pub fn write_canonical_json(&self, out: &mut Vec<u8>) {
        match self {
            Self::FieldStarted {
                pointer,
                value_kind,
            } => {
                out.extend_from_slice(b"{\"kind\":\"field_started\",\"pointer\":");
                write_json_escaped_str(pointer, out);
                out.extend_from_slice(b",\"value_kind\":");
                write_json_escaped_str(value_kind.as_str(), out);
                out.push(b'}');
            }
            Self::FieldStringDelta { pointer, delta } => {
                out.extend_from_slice(b"{\"kind\":\"field_string_delta\",\"pointer\":");
                write_json_escaped_str(pointer, out);
                out.extend_from_slice(b",\"delta\":");
                write_json_escaped_str(delta, out);
                out.push(b'}');
            }
            Self::FieldCompleted { pointer, value } => {
                out.extend_from_slice(b"{\"kind\":\"field_completed\",\"pointer\":");
                write_json_escaped_str(pointer, out);
                match value {
                    Some(v) => {
                        out.extend_from_slice(b",\"value\":");
                        v.write_canonical_json(out);
                    }
                    None => {
                        out.extend_from_slice(b",\"value_omitted\":true");
                    }
                }
                out.push(b'}');
            }
            Self::RequiredFieldsReady { pointer, satisfied } => {
                out.extend_from_slice(b"{\"kind\":\"required_fields_ready\",\"pointer\":");
                write_json_escaped_str(pointer, out);
                out.extend_from_slice(b",\"satisfied\":[");
                for (idx, k) in satisfied.iter().enumerate() {
                    if idx > 0 {
                        out.push(b',');
                    }
                    write_json_escaped_str(k, out);
                }
                out.extend_from_slice(b"]}");
            }
            Self::Violation {
                pointer,
                code,
                detail,
            } => {
                out.extend_from_slice(b"{\"kind\":\"violation\",\"pointer\":");
                write_json_escaped_str(pointer, out);
                out.extend_from_slice(b",\"code\":");
                write_json_escaped_str(code.as_str(), out);
                out.extend_from_slice(b",\"detail\":");
                write_json_escaped_str(detail, out);
                out.push(b'}');
            }
        }
    }

    pub fn to_canonical_json(&self) -> String {
        let mut out = Vec::new();
        self.write_canonical_json(&mut out);
        String::from_utf8(out).expect("SchemaEvent JSON is valid UTF-8")
    }
}

/// Live post-pruning candidate and failure snapshot of one open tracker frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveFrameState {
    pub slot: ParentSlot,
    pub kind: ValueKind,
    pub active_nodes: Vec<NodeId>,
    pub failed: bool,
}

/// Live in-flight tracking metadata preventing defaults from clobbering active
/// streaming fields, mistaking partial strings for completed fields, or
/// injecting defaults into pruned `anyOf` branches or failed objects.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InFlightState {
    pub active_pointer: Option<String>,
    pub partial_string_pointer: Option<String>,
    pub completed_pointers: Vec<String>,
    pub completed_count: usize,
    pub completed_pointers_truncated: bool,
    pub live_frames: Vec<LiveFrameState>,
    pub root_completed: bool,
    pub root_failed: bool,
    pub root_active_nodes: Vec<NodeId>,
}

/// Output of [`complete_provisional_with_schema`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletionReport {
    pub root: ProvisionalRoot,
    pub filled_defaults: Vec<String>,
    pub missing_required: Vec<String>,
    pub completed_pointers: Vec<String>,
}

impl CompletionReport {
    pub fn write_canonical_json(&self, out: &mut Vec<u8>) {
        out.push(b'{');
        match &self.root {
            ProvisionalRoot::Pending => {
                out.extend_from_slice(b"\"state\":\"pending\"");
            }
            ProvisionalRoot::Value(v) => {
                out.extend_from_slice(b"\"state\":\"provisional\",\"value\":");
                v.write_canonical_json(out);
            }
        }
        out.extend_from_slice(b",\"filled_defaults\":[");
        for (i, p) in self.filled_defaults.iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            write_json_escaped_str(p, out);
        }
        out.extend_from_slice(b"],\"missing_required\":[");
        for (i, p) in self.missing_required.iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            write_json_escaped_str(p, out);
        }
        out.extend_from_slice(b"],\"completed_pointers\":[");
        for (i, p) in self.completed_pointers.iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            write_json_escaped_str(p, out);
        }
        out.extend_from_slice(b"]}");
    }

    pub fn to_canonical_json(&self) -> String {
        let mut out = Vec::new();
        self.write_canonical_json(&mut out);
        String::from_utf8(out).expect("CompletionReport JSON is valid UTF-8")
    }
}

// ---------------------------------------------------------------------------
// SchemaStreamTracker — bounded de-duplicated active-set + provenance pruning.
// ---------------------------------------------------------------------------

enum ValueBuilder {
    String {
        buf: String,
        tracked_bytes: usize,
    },
    Array {
        items: Vec<JsonValue>,
        tracked_bytes: usize,
    },
    Object {
        map: BTreeMap<String, JsonValue>,
        tracked_bytes: usize,
    },
}

impl ValueBuilder {
    fn tracked_bytes(&self) -> usize {
        match self {
            Self::String { tracked_bytes, .. }
            | Self::Array { tracked_bytes, .. }
            | Self::Object { tracked_bytes, .. } => *tracked_bytes,
        }
    }

    fn into_json_value(self) -> (JsonValue, usize) {
        match self {
            Self::String { buf, tracked_bytes } => (JsonValue::String(buf), tracked_bytes),
            Self::Array {
                items,
                tracked_bytes,
            } => (JsonValue::Array(items), tracked_bytes),
            Self::Object { map, tracked_bytes } => (JsonValue::Object(map), tracked_bytes),
        }
    }
}

struct StringExactMatcher {
    buf: String,
    max_len: usize,
    exceeded: bool,
}

impl StringExactMatcher {
    fn new(max_len: usize) -> Self {
        Self {
            buf: String::new(),
            max_len,
            exceeded: false,
        }
    }

    fn push_str(&mut self, delta: &str) {
        if self.exceeded || delta.is_empty() {
            return;
        }
        if self.buf.len().saturating_add(delta.len()) <= self.max_len {
            self.buf.push_str(delta);
        } else {
            self.exceeded = true;
            self.buf.clear();
            self.buf.shrink_to_fit();
        }
    }

    fn matches(&self, target: &str) -> bool {
        !self.exceeded && self.buf == target
    }
}

fn exact_node_accepts_kind(node: &ExactNode, kind: ValueKind) -> bool {
    matches!(
        (kind, node),
        (ValueKind::String, ExactNode::String(_))
            | (ValueKind::Array, ExactNode::Array(_))
            | (ValueKind::Object, ExactNode::Object(_))
    )
}

fn exact_node_matches_scalar(node: &ExactNode, val: &JsonValue) -> bool {
    match (node, val) {
        (ExactNode::Null, JsonValue::Null) => true,
        (ExactNode::Bool(a), JsonValue::Bool(b)) => a == b,
        (ExactNode::Number(a), JsonValue::Number(b)) => {
            json_rfc6902_equals(&JsonValue::Number(a.clone()), &JsonValue::Number(b.clone()))
        }
        _ => false,
    }
}

#[inline]
fn ascii_usize_len(mut n: usize) -> usize {
    if n == 0 {
        return 1;
    }
    let mut digits = 0usize;
    while n > 0 {
        digits += 1;
        n /= 10;
    }
    digits
}

#[inline]
fn slot_raw_pointer_len(slot: &ParentSlot) -> usize {
    match slot {
        ParentSlot::Root => 0,
        ParentSlot::ObjectKey(k) => rfc6901_key_segment_len(k),
        ParentSlot::ArrayIndex(idx) => 1usize.saturating_add(ascii_usize_len(*idx)),
    }
}

#[inline]
fn slot_escaped_pointer_len(slot: &ParentSlot) -> usize {
    match slot {
        ParentSlot::Root => 0,
        ParentSlot::ObjectKey(k) => {
            let mut len = 1usize; // leading '/'
            for b in k.bytes() {
                len += match b {
                    b'~' | b'/' => 2,
                    b'"' | b'\\' | 0x08 | 0x0C | b'\n' | b'\r' | b'\t' => 2,
                    0x00..=0x1F => 6,
                    _ => 1,
                };
            }
            len
        }
        ParentSlot::ArrayIndex(idx) => 1usize.saturating_add(ascii_usize_len(*idx)),
    }
}

fn append_slot_pointer_segment(slot: &ParentSlot, out: &mut String) {
    match slot {
        ParentSlot::Root => {}
        ParentSlot::ObjectKey(k) => {
            append_rfc6901_key_segment(k, out);
        }
        ParentSlot::ArrayIndex(idx) => {
            out.push('/');
            let mut buf = [0u8; 20];
            let mut n = *idx;
            let mut pos = buf.len();
            if n == 0 {
                pos -= 1;
                buf[pos] = b'0';
            } else {
                while n > 0 {
                    pos -= 1;
                    buf[pos] = b'0' + (n % 10) as u8;
                    n /= 10;
                }
            }
            out.push_str(std::str::from_utf8(&buf[pos..]).expect("ASCII index"));
        }
    }
}

struct TrackerFrame {
    id: u64,
    pointer: Option<String>,
    pointer_raw_len: usize,
    pointer_escaped_len: usize,
    slot: ParentSlot,
    kind: ValueKind,
    active_nodes: BTreeSet<NodeId>,
    from_any_of: bool,
    parent_child_map: BTreeMap<NodeId, NodeId>,
    failed: bool,
    any_of_emitted: bool,
    // Object-specific
    seen_keys: HashSet<String>,
    duplicate_key_seen: bool,
    completed_required: BTreeSet<String>,
    required_ready_emitted: bool,
    // Array-specific
    item_count: usize,
    array_too_long_emitted: bool,
    // String-specific
    char_len: usize,
    string_too_long_emitted: bool,
    // Retention-independent incremental const/enum exact-value state
    exact_active: BTreeSet<ExactId>,
    parent_exact_map: BTreeMap<ExactId, ExactId>,
    exact_string_matcher: Option<StringExactMatcher>,
    // Retained value builder
    builder: Option<ValueBuilder>,
}

fn child_pointer_from_slot(parent_ptr: &str, slot: &ParentSlot) -> String {
    match slot {
        ParentSlot::Root => String::new(),
        ParentSlot::ObjectKey(k) => {
            let mut s = String::with_capacity(parent_ptr.len() + rfc6901_key_segment_len(k));
            s.push_str(parent_ptr);
            append_rfc6901_key_segment(k, &mut s);
            s
        }
        ParentSlot::ArrayIndex(idx) => {
            let mut s = String::with_capacity(parent_ptr.len() + 1 + ascii_usize_len(*idx));
            s.push_str(parent_ptr);
            append_slot_pointer_segment(&ParentSlot::ArrayIndex(*idx), &mut s);
            s
        }
    }
}

fn materialize_frame_pointer_slice(frames: &[TrackerFrame], idx: usize) -> String {
    if let Some(ref ptr) = frames[idx].pointer {
        return ptr.clone();
    }
    let mut s = String::with_capacity(frames[idx].pointer_raw_len);
    for f in &frames[..=idx] {
        append_slot_pointer_segment(&f.slot, &mut s);
    }
    debug_assert_eq!(s.len(), frames[idx].pointer_raw_len);
    s
}

fn materialize_child_pointer_slice(
    frames: &[TrackerFrame],
    slot: &ParentSlot,
    raw_len: usize,
) -> String {
    if let Some(parent) = frames.last() {
        if let Some(ref ptr) = parent.pointer {
            return child_pointer_from_slot(ptr, slot);
        }
        let mut s = String::with_capacity(raw_len);
        for f in frames {
            append_slot_pointer_segment(&f.slot, &mut s);
        }
        append_slot_pointer_segment(slot, &mut s);
        debug_assert_eq!(s.len(), raw_len);
        s
    } else {
        child_pointer_from_slot("", slot)
    }
}

fn resolve_popped_frame_pointer<'a>(
    frames: &[TrackerFrame],
    cached: &'a mut Option<String>,
    slot: &ParentSlot,
    raw_len: usize,
) -> &'a str {
    if cached.is_none() {
        *cached = Some(materialize_child_pointer_slice(frames, slot, raw_len));
    }
    cached.as_deref().expect("just populated")
}

fn actual_value_type(val: &JsonValue) -> &'static str {
    match val {
        JsonValue::Null => "null",
        JsonValue::Bool(_) => "boolean",
        JsonValue::Number(_) => "number",
        JsonValue::String(_) => "string",
        JsonValue::Array(_) => "array",
        JsonValue::Object(_) => "object",
    }
}

fn node_accepts_value_kind(node: &SchemaNode, kind: ValueKind) -> bool {
    match (kind, node) {
        (_, SchemaNode::Any { .. }) => true,
        (ValueKind::Object, SchemaNode::Object { .. }) => true,
        (ValueKind::Array, SchemaNode::Array { .. }) => true,
        (ValueKind::String, SchemaNode::String { .. }) => true,
        (ValueKind::Object, SchemaNode::Const { value, .. }) => {
            matches!(value, JsonValue::Object(_))
        }
        (ValueKind::Array, SchemaNode::Const { value, .. }) => matches!(value, JsonValue::Array(_)),
        (ValueKind::String, SchemaNode::Const { value, .. }) => {
            matches!(value, JsonValue::String(_))
        }
        (ValueKind::Object, SchemaNode::Enum { values, .. }) => {
            values.iter().any(|v| matches!(v, JsonValue::Object(_)))
        }
        (ValueKind::Array, SchemaNode::Enum { values, .. }) => {
            values.iter().any(|v| matches!(v, JsonValue::Array(_)))
        }
        (ValueKind::String, SchemaNode::Enum { values, .. }) => {
            values.iter().any(|v| matches!(v, JsonValue::String(_)))
        }
        _ => false,
    }
}

fn evaluate_scalar_against_node(
    val: &JsonValue,
    node: &SchemaNode,
) -> Option<(SchemaViolationCode, String)> {
    match node {
        SchemaNode::Any { .. } => None,
        SchemaNode::Null { .. } => {
            if matches!(val, JsonValue::Null) {
                None
            } else {
                Some((
                    SchemaViolationCode::TypeMismatch,
                    format!("expected null, got {}", actual_value_type(val)),
                ))
            }
        }
        SchemaNode::Boolean { .. } => {
            if matches!(val, JsonValue::Bool(_)) {
                None
            } else {
                Some((
                    SchemaViolationCode::TypeMismatch,
                    format!("expected boolean, got {}", actual_value_type(val)),
                ))
            }
        }
        SchemaNode::Integer {
            minimum,
            maximum,
            enum_values,
            ..
        } => {
            let JsonValue::Number(num) = val else {
                return Some((
                    SchemaViolationCode::TypeMismatch,
                    format!("expected integer, got {}", actual_value_type(val)),
                ));
            };
            let dec = CanonicalDecimal::from_json_number(num);
            if !is_mathematical_integer(&dec) {
                return Some((
                    SchemaViolationCode::TypeMismatch,
                    "expected integer, got number".to_owned(),
                ));
            }
            if let Some(min) = minimum {
                if cmp_canonical_decimal(&dec, min) == Ordering::Less {
                    return Some((
                        SchemaViolationCode::NumberBelowMinimum,
                        format!("number < minimum {}", min.to_canonical_string()),
                    ));
                }
            }
            if let Some(max) = maximum {
                if cmp_canonical_decimal(&dec, max) == Ordering::Greater {
                    return Some((
                        SchemaViolationCode::NumberAboveMaximum,
                        format!("number > maximum {}", max.to_canonical_string()),
                    ));
                }
            }
            if let Some(enums) = enum_values {
                if !enums.iter().any(|ev| json_rfc6902_equals(val, ev)) {
                    return Some((
                        SchemaViolationCode::EnumMismatch,
                        "value not in enum".to_owned(),
                    ));
                }
            }
            None
        }
        SchemaNode::Number {
            minimum,
            maximum,
            enum_values,
            ..
        } => {
            let JsonValue::Number(num) = val else {
                return Some((
                    SchemaViolationCode::TypeMismatch,
                    format!("expected number, got {}", actual_value_type(val)),
                ));
            };
            let dec = CanonicalDecimal::from_json_number(num);
            if let Some(min) = minimum {
                if cmp_canonical_decimal(&dec, min) == Ordering::Less {
                    return Some((
                        SchemaViolationCode::NumberBelowMinimum,
                        format!("number < minimum {}", min.to_canonical_string()),
                    ));
                }
            }
            if let Some(max) = maximum {
                if cmp_canonical_decimal(&dec, max) == Ordering::Greater {
                    return Some((
                        SchemaViolationCode::NumberAboveMaximum,
                        format!("number > maximum {}", max.to_canonical_string()),
                    ));
                }
            }
            if let Some(enums) = enum_values {
                if !enums.iter().any(|ev| json_rfc6902_equals(val, ev)) {
                    return Some((
                        SchemaViolationCode::EnumMismatch,
                        "value not in enum".to_owned(),
                    ));
                }
            }
            None
        }
        SchemaNode::String { .. } => Some((
            SchemaViolationCode::TypeMismatch,
            format!("expected string, got {}", actual_value_type(val)),
        )),
        SchemaNode::Array { .. } => Some((
            SchemaViolationCode::TypeMismatch,
            format!("expected array, got {}", actual_value_type(val)),
        )),
        SchemaNode::Object { .. } => Some((
            SchemaViolationCode::TypeMismatch,
            format!("expected object, got {}", actual_value_type(val)),
        )),
        SchemaNode::Const { value, .. } => {
            if json_rfc6902_equals(val, value) {
                None
            } else {
                Some((
                    SchemaViolationCode::ConstMismatch,
                    "value does not match const".to_owned(),
                ))
            }
        }
        SchemaNode::Enum { values, .. } => {
            if values.iter().any(|ev| json_rfc6902_equals(val, ev)) {
                None
            } else {
                Some((
                    SchemaViolationCode::EnumMismatch,
                    "value not in enum".to_owned(),
                ))
            }
        }
        SchemaNode::AnyOf { .. } => unreachable!("expanded sets contain no AnyOf"),
    }
}

/// Stateful schema-guided streaming event tracker driven by [`StreamEvent`]s.
pub struct SchemaStreamTracker {
    schema: SchemaSpec,
    cfg: SchemaTrackerConfig,
    frames: Vec<TrackerFrame>,
    in_flight_bytes: usize,
    total_retained_bytes: usize,
    emitted_event_bytes: u64,
    completed_pointers: Vec<String>,
    completed_pointers_bytes: usize,
    completed_count: usize,
    completed_pointers_truncated: bool,
    root_completed: bool,
    root_failed: bool,
    root_active_nodes: Vec<NodeId>,
    fused: bool,
}

struct ChildEntry {
    active: BTreeSet<NodeId>,
    from_any_of: bool,
    parent_child_map: BTreeMap<NodeId, NodeId>,
    parent_already_failed: bool,
}

impl SchemaStreamTracker {
    pub fn new(schema: SchemaSpec, cfg: SchemaTrackerConfig) -> Self {
        Self {
            schema,
            cfg,
            frames: Vec::new(),
            in_flight_bytes: 0,
            total_retained_bytes: 0,
            emitted_event_bytes: 0,
            completed_pointers: Vec::new(),
            completed_pointers_bytes: 0,
            completed_count: 0,
            completed_pointers_truncated: false,
            root_completed: false,
            root_failed: false,
            root_active_nodes: Vec::new(),
            fused: false,
        }
    }

    pub fn schema(&self) -> &SchemaSpec {
        &self.schema
    }

    pub fn total_retained_bytes(&self) -> usize {
        self.total_retained_bytes
    }

    pub fn in_flight_bytes(&self) -> usize {
        self.in_flight_bytes
    }

    pub fn emitted_event_bytes(&self) -> u64 {
        self.emitted_event_bytes
    }

    pub fn completed_count(&self) -> usize {
        self.completed_count
    }

    pub fn in_flight_state(&self, active_pointer: Option<String>) -> InFlightState {
        let partial_string_pointer = self
            .frames
            .last()
            .filter(|f| f.kind == ValueKind::String)
            .map(|_| materialize_frame_pointer_slice(&self.frames, self.frames.len() - 1));
        let mut completed_pointers = self.completed_pointers.clone();
        completed_pointers.sort();
        completed_pointers.dedup();
        let live_frames = self
            .frames
            .iter()
            .map(|f| LiveFrameState {
                slot: f.slot.clone(),
                kind: f.kind,
                active_nodes: f.active_nodes.iter().copied().collect(),
                failed: f.failed,
            })
            .collect();
        InFlightState {
            active_pointer,
            partial_string_pointer,
            completed_pointers,
            completed_count: self.completed_count,
            completed_pointers_truncated: self.completed_pointers_truncated,
            live_frames,
            root_completed: self.root_completed,
            root_failed: self.root_failed,
            root_active_nodes: self.root_active_nodes.clone(),
        }
    }

    /// Maximum active candidate set size across currently open frames (for diagnostics/tests).
    pub fn max_active_candidates(&self) -> usize {
        self.frames
            .iter()
            .map(|f| f.active_nodes.len().max(f.parent_child_map.len()))
            .max()
            .unwrap_or(0)
    }

    pub fn reset(&mut self) {
        self.frames.clear();
        self.in_flight_bytes = 0;
        self.total_retained_bytes = 0;
        self.emitted_event_bytes = 0;
        self.completed_pointers.clear();
        self.completed_pointers_bytes = 0;
        self.completed_count = 0;
        self.completed_pointers_truncated = false;
        self.root_completed = false;
        self.root_failed = false;
        self.root_active_nodes.clear();
        self.fused = false;
    }

    fn frame_pointer(&self, idx: usize) -> String {
        materialize_frame_pointer_slice(&self.frames, idx)
    }

    fn child_pointer_at_top(&self, slot: &ParentSlot) -> String {
        let parent_raw = self.frames.last().map(|f| f.pointer_raw_len).unwrap_or(0);
        let raw_len = parent_raw.saturating_add(slot_raw_pointer_len(slot));
        materialize_child_pointer_slice(&self.frames, slot, raw_len)
    }

    fn child_pointer_at_frame(&self, frame_idx: usize, slot: &ParentSlot) -> String {
        let raw_len = self.frames[frame_idx]
            .pointer_raw_len
            .saturating_add(slot_raw_pointer_len(slot));
        materialize_child_pointer_slice(&self.frames[..=frame_idx], slot, raw_len)
    }

    fn charge_event_bytes(&mut self, delta: usize) -> Result<(), SchemaError> {
        let next = self.emitted_event_bytes.saturating_add(delta as u64);
        if next > self.cfg.max_emitted_event_bytes {
            self.fused = true;
            return Err(SchemaError::MaxEmittedEventBytesExceeded);
        }
        self.emitted_event_bytes = next;
        Ok(())
    }

    fn record_completed_pointer(&mut self, pointer: &str) {
        self.completed_count = self.completed_count.saturating_add(1);
        if self.completed_pointers_truncated {
            return;
        }
        let next_bytes = self.completed_pointers_bytes.saturating_add(pointer.len());
        if self.completed_pointers.len() >= self.cfg.max_completed_pointers
            || next_bytes > self.cfg.max_completed_pointer_bytes
        {
            self.completed_pointers_truncated = true;
            return;
        }
        self.completed_pointers_bytes = next_bytes;
        self.completed_pointers.push(pointer.to_owned());
    }

    fn record_completed_child_pointer_lazy(&mut self, slot: &ParentSlot, raw_len: usize) {
        self.completed_count = self.completed_count.saturating_add(1);
        if self.completed_pointers_truncated {
            return;
        }
        let next_bytes = self.completed_pointers_bytes.saturating_add(raw_len);
        if self.completed_pointers.len() >= self.cfg.max_completed_pointers
            || next_bytes > self.cfg.max_completed_pointer_bytes
        {
            self.completed_pointers_truncated = true;
            return;
        }
        let pointer = materialize_child_pointer_slice(&self.frames, slot, raw_len);
        self.completed_pointers_bytes = next_bytes;
        self.completed_pointers.push(pointer);
    }

    fn outermost_any_of_idx(&self) -> Option<usize> {
        self.frames.iter().position(|f| f.from_any_of)
    }

    fn has_any_of_at_or_above(&self, idx: usize) -> bool {
        self.frames[..=idx].iter().any(|f| f.from_any_of)
    }

    fn emit_violation(
        &mut self,
        pointer: String,
        code: SchemaViolationCode,
        detail: String,
        out: &mut Vec<SchemaEvent>,
    ) -> Result<(), SchemaError> {
        let wire_bytes = 55usize
            .saturating_add(json_escaped_content_len(&pointer))
            .saturating_add(code.as_str().len())
            .saturating_add(json_escaped_content_len(&detail));
        self.charge_event_bytes(wire_bytes)?;
        let ev = SchemaEvent::Violation {
            pointer: pointer.clone(),
            code,
            detail: detail.clone(),
        };
        out.push(ev);
        if self.cfg.validation_mode == SchemaValidationMode::StrictFailClosed {
            self.fused = true;
            let partial = std::mem::take(out);
            return Err(SchemaError::StrictViolation {
                violation: SchemaViolation {
                    pointer,
                    code,
                    detail,
                },
                partial_events: partial,
            });
        }
        Ok(())
    }

    /// Emits `AnyOfNoMatch` once at the outermost `from_any_of` frame on the stack
    /// (reporting once at the outermost failing `anyOf`, never twice).
    fn report_any_of_emptied(
        &mut self,
        fallback_ptr: &str,
        out: &mut Vec<SchemaEvent>,
    ) -> Result<(), SchemaError> {
        if let Some(outer_idx) = self.outermost_any_of_idx() {
            if !self.frames[outer_idx].any_of_emitted {
                self.frames[outer_idx].any_of_emitted = true;
                self.frames[outer_idx].failed = true;
                let ptr = self.frame_pointer(outer_idx);
                self.emit_violation(
                    ptr,
                    SchemaViolationCode::AnyOfNoMatch,
                    "value matched 0 anyOf branches".to_owned(),
                    out,
                )?;
            }
            // Mark any inner frames as failed too so no spurious leaf events fire.
            for f in &mut self.frames[outer_idx..] {
                f.failed = true;
                if f.from_any_of {
                    f.any_of_emitted = true;
                }
            }
            return Ok(());
        }
        self.emit_violation(
            fallback_ptr.to_owned(),
            SchemaViolationCode::AnyOfNoMatch,
            "value matched 0 anyOf branches".to_owned(),
            out,
        )
    }

    /// Propagates child survival upward through `parent_child_map` provenance.
    ///
    /// - Inside any enclosing `anyOf`, prunes every parent candidate whose assigned
    ///   child root has zero overlap with `surviving`. If the outermost `anyOf`
    ///   frame empties, reports `AnyOfNoMatch` once at that outermost `anyOf` frame.
    /// - Outside any enclosing `anyOf` (in `DiagnosticCollect`), when pruning would
    ///   empty a frame, keeps its candidate in `active_nodes` while marking
    ///   `frame.failed = true` so subsequent sibling fields and `MissingRequiredField`
    ///   checks still run while `RequiredFieldsReady` and default-filling stay off.
    fn propagate_child_survival(
        &mut self,
        parent_idx: usize,
        parent_child_map: &BTreeMap<NodeId, NodeId>,
        child_surviving: &BTreeSet<NodeId>,
        child_slot: &ParentSlot,
        out: &mut Vec<SchemaEvent>,
    ) -> Result<(), SchemaError> {
        let mut curr_parent_idx = parent_idx;
        let mut curr_map = parent_child_map.clone();
        let mut curr_surviving = child_surviving.clone();
        let mut is_first_step = true;

        loop {
            let enclosing_any_of = self.has_any_of_at_or_above(curr_parent_idx);
            let mut next_parent_active: BTreeSet<NodeId> = BTreeSet::new();
            for &p in &self.frames[curr_parent_idx].active_nodes {
                let Some(&assigned_child_root) = curr_map.get(&p) else {
                    continue;
                };
                let exp = self.schema.expanded(assigned_child_root);
                if exp.iter().any(|nid| curr_surviving.contains(nid)) {
                    next_parent_active.insert(p);
                }
            }

            if is_first_step && !curr_surviving.is_empty() {
                if let ParentSlot::ObjectKey(k) = child_slot {
                    self.frames[curr_parent_idx]
                        .completed_required
                        .insert(k.to_string());
                }
            }

            if next_parent_active.is_empty() {
                if enclosing_any_of {
                    self.frames[curr_parent_idx].active_nodes.clear();
                    self.frames[curr_parent_idx].failed = true;
                    if curr_parent_idx == 0 || !self.has_any_of_at_or_above(curr_parent_idx - 1) {
                        let ptr = self.frame_pointer(curr_parent_idx);
                        self.report_any_of_emptied(&ptr, out)?;
                        if curr_parent_idx > 0 {
                            self.frames[curr_parent_idx - 1].failed = true;
                        }
                        return Ok(());
                    }
                    // Continue propagating empty set upward until reaching outermost anyOf!
                    curr_map = self.frames[curr_parent_idx].parent_child_map.clone();
                    curr_surviving.clear();
                    curr_parent_idx -= 1;
                    is_first_step = false;
                    continue;
                } else {
                    // Outside any enclosing anyOf: keep candidate(s) so DiagnosticCollect
                    // continues checking later sibling fields, but mark frame failed!
                    self.frames[curr_parent_idx].failed = true;
                    return Ok(());
                }
            } else {
                self.frames[curr_parent_idx].active_nodes = next_parent_active;
                // Even if non-empty, if we are inside a nested anyOf and a parent candidate was pruned,
                // keep propagating upward so outer ancestors prune branches whose inner child died.
                if curr_parent_idx > 0 && self.has_any_of_at_or_above(curr_parent_idx - 1) {
                    curr_map = self.frames[curr_parent_idx].parent_child_map.clone();
                    curr_surviving = self.frames[curr_parent_idx].active_nodes.clone();
                    curr_parent_idx -= 1;
                    is_first_step = false;
                    continue;
                }
                return Ok(());
            }
        }
    }

    /// Evaluates `RequiredFieldsReady` strictly AFTER child-to-parent pruning.
    fn maybe_emit_required_fields_ready(
        &mut self,
        frame_idx: usize,
        out: &mut Vec<SchemaEvent>,
    ) -> Result<(), SchemaError> {
        if self.cfg.event_mode == SchemaEventMode::ViolationsOnly {
            return Ok(());
        }
        let (ptr_esc_len, pointer, satisfied) = {
            let frame = &self.frames[frame_idx];
            if frame.kind != ValueKind::Object || frame.failed || frame.required_ready_emitted {
                return Ok(());
            }
            if frame.active_nodes.len() != 1 {
                return Ok(());
            }
            let &only_id = frame.active_nodes.iter().next().expect("len == 1");
            let SchemaNode::Object { required, .. } = self.schema.node(only_id) else {
                return Ok(());
            };
            if required.is_empty() {
                return Ok(());
            }
            if !required
                .iter()
                .all(|req| frame.completed_required.contains(req))
            {
                return Ok(());
            }
            let satisfied: Vec<String> = required.iter().cloned().collect();
            (
                frame.pointer_escaped_len,
                materialize_frame_pointer_slice(&self.frames, frame_idx),
                satisfied,
            )
        };

        let mut sat_bytes = 0usize;
        for (idx, k) in satisfied.iter().enumerate() {
            if idx > 0 {
                sat_bytes = sat_bytes.saturating_add(1);
            }
            sat_bytes = sat_bytes
                .saturating_add(2)
                .saturating_add(json_escaped_content_len(k));
        }
        self.charge_event_bytes(
            60usize
                .saturating_add(ptr_esc_len)
                .saturating_add(sat_bytes),
        )?;
        self.frames[frame_idx].required_ready_emitted = true;
        out.push(SchemaEvent::RequiredFieldsReady { pointer, satisfied });
        Ok(())
    }

    fn drop_builder_and_ancestors(&mut self, from_idx: usize) {
        for idx in (0..=from_idx).rev() {
            if let Some(b) = self.frames[idx].builder.take() {
                self.in_flight_bytes = self.in_flight_bytes.saturating_sub(b.tracked_bytes());
            }
        }
    }

    fn enter_child_from_parent(
        &mut self,
        slot: &ParentSlot,
        out: &mut Vec<SchemaEvent>,
    ) -> Result<ChildEntry, SchemaError> {
        if self.frames.is_empty() {
            let root_id = self.schema.root_id();
            let active: BTreeSet<NodeId> = self.schema.expanded(root_id).iter().copied().collect();
            let from_any_of = self.schema.is_any_of(root_id) || active.len() > 1;
            return Ok(ChildEntry {
                active,
                from_any_of,
                parent_child_map: BTreeMap::new(),
                parent_already_failed: false,
            });
        }

        let parent_idx = self.frames.len() - 1;
        let enclosing_any_of = self.has_any_of_at_or_above(parent_idx);

        // Duplicate-key check on raw event feeds + array count tracking.
        match slot {
            ParentSlot::ObjectKey(k) => {
                if !self.frames[parent_idx].seen_keys.insert(k.to_string()) {
                    self.frames[parent_idx].failed = true;
                    self.frames[parent_idx].duplicate_key_seen = true;
                    let child_ptr = self.child_pointer_at_frame(parent_idx, slot);
                    self.emit_violation(
                        child_ptr,
                        SchemaViolationCode::DuplicateKey,
                        "duplicate object key".to_owned(),
                        out,
                    )?;
                }
            }
            ParentSlot::ArrayIndex(_) => {
                self.frames[parent_idx].item_count += 1;
            }
            ParentSlot::Root => {}
        }

        if self.frames[parent_idx].active_nodes.is_empty() {
            // Parent already failed & emptied; skip cascading child checks.
            return Ok(ChildEntry {
                active: BTreeSet::new(),
                from_any_of: false,
                parent_child_map: BTreeMap::new(),
                parent_already_failed: true,
            });
        }

        let mut parent_child_map: BTreeMap<NodeId, NodeId> = BTreeMap::new();
        let mut surviving_parents: BTreeSet<NodeId> = BTreeSet::new();
        let mut unknown_prop_hit = false;
        let mut array_too_long_hit: Option<(usize, usize)> = None;

        let item_count = self.frames[parent_idx].item_count;
        for &p in &self.frames[parent_idx].active_nodes {
            match (slot, self.schema.node(p)) {
                (
                    ParentSlot::ObjectKey(k),
                    SchemaNode::Object {
                        properties,
                        additional_properties,
                        ..
                    },
                ) => {
                    if let Some(&prop_node) = properties.get(k.as_ref()) {
                        parent_child_map.insert(p, prop_node);
                        surviving_parents.insert(p);
                    } else if *additional_properties {
                        parent_child_map.insert(p, ANY_NODE_ID);
                        surviving_parents.insert(p);
                    } else {
                        unknown_prop_hit = true;
                    }
                }
                (ParentSlot::ObjectKey(_), SchemaNode::Any { .. }) => {
                    parent_child_map.insert(p, ANY_NODE_ID);
                    surviving_parents.insert(p);
                }
                (
                    ParentSlot::ArrayIndex(_),
                    SchemaNode::Array {
                        items, max_items, ..
                    },
                ) => {
                    if let Some(max_it) = max_items {
                        if item_count > *max_it {
                            array_too_long_hit = Some((item_count, *max_it));
                            continue;
                        }
                    }
                    let child_root = items.unwrap_or(ANY_NODE_ID);
                    parent_child_map.insert(p, child_root);
                    surviving_parents.insert(p);
                }
                (ParentSlot::ArrayIndex(_), SchemaNode::Any { .. }) => {
                    parent_child_map.insert(p, ANY_NODE_ID);
                    surviving_parents.insert(p);
                }
                (_, SchemaNode::Const { .. } | SchemaNode::Enum { .. }) => {
                    parent_child_map.insert(p, ANY_NODE_ID);
                    surviving_parents.insert(p);
                }
                _ => {}
            }
        }

        if surviving_parents.is_empty() {
            if enclosing_any_of {
                self.frames[parent_idx].active_nodes.clear();
                self.frames[parent_idx].failed = true;
                // Propagate parent emptiness up to outermost anyOf.
                if parent_idx > 0 && self.has_any_of_at_or_above(parent_idx - 1) {
                    let pmap = self.frames[parent_idx].parent_child_map.clone();
                    let pslot = self.frames[parent_idx].slot.clone();
                    self.propagate_child_survival(
                        parent_idx - 1,
                        &pmap,
                        &BTreeSet::new(),
                        &pslot,
                        out,
                    )?;
                } else {
                    let ptr = self.frame_pointer(parent_idx);
                    self.report_any_of_emptied(&ptr, out)?;
                    if parent_idx > 0 {
                        self.frames[parent_idx - 1].failed = true;
                    }
                }
                return Ok(ChildEntry {
                    active: BTreeSet::new(),
                    from_any_of: false,
                    parent_child_map: BTreeMap::new(),
                    parent_already_failed: true,
                });
            } else {
                // Outside any enclosing anyOf: report specific violation and keep parent candidate!
                self.frames[parent_idx].failed = true;
                if unknown_prop_hit {
                    let child_ptr = self.child_pointer_at_frame(parent_idx, slot);
                    self.emit_violation(
                        child_ptr,
                        SchemaViolationCode::UnknownProperty,
                        "additional property not allowed".to_owned(),
                        out,
                    )?;
                } else if let Some((actual, max_it)) = array_too_long_hit {
                    if !self.frames[parent_idx].array_too_long_emitted {
                        self.frames[parent_idx].array_too_long_emitted = true;
                        let parent_ptr = self.frame_pointer(parent_idx);
                        self.emit_violation(
                            parent_ptr,
                            SchemaViolationCode::ArrayTooLong,
                            format!("array length {actual} > maxItems {max_it}"),
                            out,
                        )?;
                    }
                }
                // Still check the child value against its items schema if array overflowed (so item errors aren't lost),
                // or skip child checks on unknown property (since no property schema exists).
                if let (ParentSlot::ArrayIndex(_), Some(&only_p)) =
                    (slot, self.frames[parent_idx].active_nodes.iter().next())
                {
                    if let SchemaNode::Array { items, .. } = self.schema.node(only_p) {
                        let cr = items.unwrap_or(ANY_NODE_ID);
                        let child_active: BTreeSet<NodeId> =
                            self.schema.expanded(cr).iter().copied().collect();
                        let child_from_any_of = self.schema.is_any_of(cr) || child_active.len() > 1;
                        let mut pmap = BTreeMap::new();
                        pmap.insert(only_p, cr);
                        return Ok(ChildEntry {
                            active: child_active,
                            from_any_of: child_from_any_of,
                            parent_child_map: pmap,
                            parent_already_failed: false,
                        });
                    }
                }
                return Ok(ChildEntry {
                    active: BTreeSet::new(),
                    from_any_of: false,
                    parent_child_map: BTreeMap::new(),
                    parent_already_failed: true,
                });
            }
        }

        // Update parent's surviving candidates (and propagate upward if parent shrank inside anyOf).
        if surviving_parents.len() < self.frames[parent_idx].active_nodes.len() {
            self.frames[parent_idx].active_nodes = surviving_parents;
            if parent_idx > 0 && self.has_any_of_at_or_above(parent_idx - 1) {
                let pmap = self.frames[parent_idx].parent_child_map.clone();
                let surv = self.frames[parent_idx].active_nodes.clone();
                let pslot = self.frames[parent_idx].slot.clone();
                self.propagate_child_survival(parent_idx - 1, &pmap, &surv, &pslot, out)?;
            }
        }

        let mut distinct_roots: BTreeSet<NodeId> = BTreeSet::new();
        let mut child_active: BTreeSet<NodeId> = BTreeSet::new();
        for &child_root in parent_child_map.values() {
            distinct_roots.insert(child_root);
            for &nid in self.schema.expanded(child_root) {
                child_active.insert(nid);
            }
        }
        let child_from_any_of = distinct_roots.len() > 1
            || distinct_roots.iter().any(|&r| self.schema.is_any_of(r))
            || child_active.len() > 1;

        Ok(ChildEntry {
            active: child_active,
            from_any_of: child_from_any_of,
            parent_child_map,
            parent_already_failed: false,
        })
    }

    pub fn ingest_events(
        &mut self,
        events: &[StreamEvent],
    ) -> Result<Vec<SchemaEvent>, SchemaError> {
        if self.fused {
            return Err(SchemaError::AlreadyFailed);
        }
        let mut out: Vec<SchemaEvent> = Vec::new();
        for ev in events {
            match ev {
                StreamEvent::ValueStart { id, slot, kind, .. } => {
                    self.handle_value_start(*id, slot, *kind, &mut out)?;
                }
                StreamEvent::StringAppend { id, delta } => {
                    self.handle_string_append(*id, delta, &mut out)?;
                }
                StreamEvent::ScalarComplete { slot, value, .. } => {
                    self.handle_scalar_complete(slot, value, &mut out)?;
                }
                StreamEvent::ValueEnd { id } => {
                    self.handle_value_end(*id, &mut out)?;
                }
            }
        }
        Ok(out)
    }

    fn handle_value_start(
        &mut self,
        id: u64,
        slot: &ParentSlot,
        kind: ValueKind,
        out: &mut Vec<SchemaEvent>,
    ) -> Result<(), SchemaError> {
        let (parent_raw_len, parent_esc_len) = self
            .frames
            .last()
            .map(|f| (f.pointer_raw_len, f.pointer_escaped_len))
            .unwrap_or((0, 0));
        let pointer_raw_len = parent_raw_len.saturating_add(slot_raw_pointer_len(slot));
        let pointer_escaped_len = parent_esc_len.saturating_add(slot_escaped_pointer_len(slot));

        let emit_all = self.cfg.event_mode == SchemaEventMode::AllEvents;
        let pointer_opt = if emit_all {
            let started_wire = 53usize
                .saturating_add(pointer_escaped_len)
                .saturating_add(kind.as_str().len());
            self.charge_event_bytes(started_wire)?;
            let pointer = materialize_child_pointer_slice(&self.frames, slot, pointer_raw_len);
            out.push(SchemaEvent::FieldStarted {
                pointer: pointer.clone(),
                value_kind: kind,
            });
            Some(pointer)
        } else {
            None
        };

        let ChildEntry {
            active: initial_active,
            from_any_of,
            parent_child_map,
            parent_already_failed,
        } = self.enter_child_from_parent(slot, out)?;

        // Filter candidates by container ValueKind.
        let mut surviving: BTreeSet<NodeId> = BTreeSet::new();
        for &nid in &initial_active {
            if node_accepts_value_kind(self.schema.node(nid), kind) {
                surviving.insert(nid);
            }
        }

        let mut failed = parent_already_failed;
        let mut any_of_emitted = false;

        if !parent_already_failed && surviving.is_empty() && !initial_active.is_empty() {
            failed = true;
            let has_outer_any_of =
                !self.frames.is_empty() && self.has_any_of_at_or_above(self.frames.len() - 1);
            if has_outer_any_of {
                // Propagate empty survival to parent immediately.
                let parent_idx = self.frames.len() - 1;
                self.propagate_child_survival(
                    parent_idx,
                    &parent_child_map,
                    &surviving,
                    slot,
                    out,
                )?;
                any_of_emitted = true;
            } else if from_any_of {
                any_of_emitted = true;
                let ptr = pointer_opt
                    .clone()
                    .unwrap_or_else(|| self.child_pointer_at_top(slot));
                self.emit_violation(
                    ptr,
                    SchemaViolationCode::AnyOfNoMatch,
                    "value matched 0 anyOf branches".to_owned(),
                    out,
                )?;
                if !self.frames.is_empty() {
                    let parent_idx = self.frames.len() - 1;
                    self.frames[parent_idx].failed = true;
                }
            } else {
                // Single non-anyOf candidate failed type check.
                let &only_id = initial_active.iter().next().expect("non-empty");
                let node = self.schema.node(only_id);
                let (code, detail) = match node {
                    SchemaNode::Const { .. } => (
                        SchemaViolationCode::ConstMismatch,
                        "value does not match const".to_owned(),
                    ),
                    SchemaNode::Enum { .. } => (
                        SchemaViolationCode::EnumMismatch,
                        "value not in enum".to_owned(),
                    ),
                    _ => (
                        SchemaViolationCode::TypeMismatch,
                        format!(
                            "expected {}, got {}",
                            node.expected_type_name(),
                            kind.as_str()
                        ),
                    ),
                };
                let ptr = pointer_opt
                    .clone()
                    .unwrap_or_else(|| self.child_pointer_at_top(slot));
                self.emit_violation(ptr, code, detail, out)?;
                if !self.frames.is_empty() {
                    let parent_idx = self.frames.len() - 1;
                    self.frames[parent_idx].failed = true;
                }
            }
        } else if !parent_already_failed
            && surviving.len() < initial_active.len()
            && !self.frames.is_empty()
            && self.has_any_of_at_or_above(self.frames.len() - 1)
        {
            // Eagerly prune parent branches incompatible with this container ValueKind.
            let parent_idx = self.frames.len() - 1;
            self.propagate_child_survival(parent_idx, &parent_child_map, &surviving, slot, out)?;
        }

        // Advance retention-independent incremental `const`/`enum` exact-value state.
        let mut exact_active: BTreeSet<ExactId> = BTreeSet::new();
        let mut parent_exact_map: BTreeMap<ExactId, ExactId> = BTreeMap::new();
        if let Some(parent) = self.frames.last_mut() {
            if !parent.exact_active.is_empty() {
                let mut next_parent_exact: BTreeSet<ExactId> = BTreeSet::new();
                for &peid in &parent.exact_active {
                    let child_eid_opt = match (slot, self.schema.exact_node(peid)) {
                        (ParentSlot::ObjectKey(k), ExactNode::Object(map)) => {
                            map.get(k.as_ref()).copied()
                        }
                        (ParentSlot::ArrayIndex(idx), ExactNode::Array(items)) => {
                            items.get(*idx).copied()
                        }
                        _ => None,
                    };
                    if let Some(ceid) = child_eid_opt {
                        if exact_node_accepts_kind(self.schema.exact_node(ceid), kind) {
                            next_parent_exact.insert(peid);
                            parent_exact_map.insert(peid, ceid);
                            exact_active.insert(ceid);
                        }
                    }
                }
                parent.exact_active = next_parent_exact;
            }
        }
        for &nid in &surviving {
            for &eid in self.schema.node_exact_roots(nid) {
                if exact_node_accepts_kind(self.schema.exact_node(eid), kind) {
                    exact_active.insert(eid);
                }
            }
        }
        let exact_string_matcher = if kind == ValueKind::String && !exact_active.is_empty() {
            let max_len = exact_active
                .iter()
                .filter_map(|&eid| match self.schema.exact_node(eid) {
                    ExactNode::String(s) => Some(s.len()),
                    _ => None,
                })
                .max()
                .unwrap_or(0);
            Some(StringExactMatcher::new(max_len))
        } else {
            None
        };

        // Initialize in-flight value builder if retention is enabled.
        let builder = if self.cfg.retain_completed_values {
            if 2 <= self.cfg.max_tracked_value_bytes
                && self.in_flight_bytes.saturating_add(2) <= self.cfg.max_in_flight_value_bytes
            {
                self.in_flight_bytes += 2;
                Some(match kind {
                    ValueKind::String => ValueBuilder::String {
                        buf: String::new(),
                        tracked_bytes: 2,
                    },
                    ValueKind::Array => ValueBuilder::Array {
                        items: Vec::new(),
                        tracked_bytes: 2,
                    },
                    ValueKind::Object => ValueBuilder::Object {
                        map: BTreeMap::new(),
                        tracked_bytes: 2,
                    },
                })
            } else {
                if !self.frames.is_empty() {
                    self.drop_builder_and_ancestors(self.frames.len() - 1);
                }
                if self.cfg.retained_value_overflow == RetainedValueOverflowPolicy::FailClosed {
                    let ptr = pointer_opt
                        .clone()
                        .unwrap_or_else(|| self.child_pointer_at_top(slot));
                    self.emit_violation(
                        ptr,
                        SchemaViolationCode::RetainedValueBudgetExceeded,
                        "aggregate retained value budget exceeded".to_owned(),
                        out,
                    )?;
                }
                None
            }
        } else {
            None
        };

        self.frames.push(TrackerFrame {
            id,
            pointer: pointer_opt,
            pointer_raw_len,
            pointer_escaped_len,
            slot: slot.clone(),
            kind,
            active_nodes: surviving,
            from_any_of,
            parent_child_map,
            failed,
            any_of_emitted,
            seen_keys: HashSet::new(),
            duplicate_key_seen: false,
            completed_required: BTreeSet::new(),
            required_ready_emitted: false,
            item_count: 0,
            array_too_long_emitted: false,
            char_len: 0,
            string_too_long_emitted: false,
            exact_active,
            parent_exact_map,
            exact_string_matcher,
            builder,
        });

        Ok(())
    }

    fn handle_string_append(
        &mut self,
        id: u64,
        delta: &str,
        out: &mut Vec<SchemaEvent>,
    ) -> Result<(), SchemaError> {
        let Some(frame_idx) = self.frames.len().checked_sub(1) else {
            return Ok(());
        };
        debug_assert_eq!(self.frames[frame_idx].id, id);

        let emit_all = self.cfg.event_mode == SchemaEventMode::AllEvents;
        let need_delta_esc = emit_all || self.frames[frame_idx].builder.is_some();
        let delta_esc = if need_delta_esc {
            json_escaped_content_len(delta)
        } else {
            0
        };

        if emit_all {
            let ptr_esc_len = self.frames[frame_idx].pointer_escaped_len;
            let delta_wire = 53usize
                .saturating_add(ptr_esc_len)
                .saturating_add(delta_esc);
            self.charge_event_bytes(delta_wire)?;

            let pointer = self.frame_pointer(frame_idx);
            out.push(SchemaEvent::FieldStringDelta {
                pointer,
                delta: delta.to_owned(),
            });
        }

        // Update bounded exact-string matcher independent of value retention.
        if let Some(matcher) = &mut self.frames[frame_idx].exact_string_matcher {
            matcher.push_str(delta);
        }

        // Update retained builder under in-flight cap.
        let mut overflow = false;
        if let Some(ValueBuilder::String { buf, tracked_bytes }) =
            &mut self.frames[frame_idx].builder
        {
            if tracked_bytes.saturating_add(delta_esc) <= self.cfg.max_tracked_value_bytes
                && self.in_flight_bytes.saturating_add(delta_esc)
                    <= self.cfg.max_in_flight_value_bytes
            {
                buf.push_str(delta);
                *tracked_bytes += delta_esc;
                self.in_flight_bytes += delta_esc;
            } else {
                overflow = true;
            }
        }
        if overflow {
            self.drop_builder_and_ancestors(frame_idx);
            if self.cfg.retained_value_overflow == RetainedValueOverflowPolicy::FailClosed {
                let pointer = self.frame_pointer(frame_idx);
                self.emit_violation(
                    pointer,
                    SchemaViolationCode::RetainedValueBudgetExceeded,
                    "aggregate retained value budget exceeded".to_owned(),
                    out,
                )?;
            }
        }

        // Incremental Unicode scalar length check (fails fast on maxLength!).
        let added_chars = delta.chars().count();
        self.frames[frame_idx].char_len += added_chars;
        let cur_chars = self.frames[frame_idx].char_len;

        if self.frames[frame_idx].active_nodes.is_empty() {
            return Ok(());
        }

        let mut surviving: BTreeSet<NodeId> = BTreeSet::new();
        let mut max_len_breached: Option<usize> = None;
        for &nid in &self.frames[frame_idx].active_nodes {
            if let SchemaNode::String {
                max_length: Some(max_l),
                ..
            } = self.schema.node(nid)
            {
                if cur_chars > *max_l {
                    max_len_breached = Some(*max_l);
                    continue;
                }
            }
            surviving.insert(nid);
        }

        if surviving.len() == self.frames[frame_idx].active_nodes.len() {
            return Ok(());
        }

        let has_any_of = self.has_any_of_at_or_above(frame_idx);
        if surviving.is_empty() {
            self.frames[frame_idx].failed = true;
            if has_any_of {
                self.frames[frame_idx].active_nodes.clear();
                if frame_idx > 0 && self.has_any_of_at_or_above(frame_idx - 1) {
                    let pmap = self.frames[frame_idx].parent_child_map.clone();
                    let slot = self.frames[frame_idx].slot.clone();
                    self.propagate_child_survival(frame_idx - 1, &pmap, &surviving, &slot, out)?;
                } else {
                    let pointer = self.frame_pointer(frame_idx);
                    self.report_any_of_emptied(&pointer, out)?;
                    if frame_idx > 0 {
                        self.frames[frame_idx - 1].failed = true;
                    }
                }
            } else {
                // Non-anyOf string breached maxLength: report immediately at leaf once.
                if !self.frames[frame_idx].string_too_long_emitted {
                    self.frames[frame_idx].string_too_long_emitted = true;
                    let max_l = max_len_breached.unwrap_or(0);
                    let pointer = self.frame_pointer(frame_idx);
                    self.emit_violation(
                        pointer,
                        SchemaViolationCode::StringTooLong,
                        format!("string length {cur_chars} > maxLength {max_l}"),
                        out,
                    )?;
                }
                if frame_idx > 0 {
                    self.frames[frame_idx - 1].failed = true;
                }
            }
        } else {
            self.frames[frame_idx].active_nodes = surviving;
            if frame_idx > 0 && self.has_any_of_at_or_above(frame_idx - 1) {
                let pmap = self.frames[frame_idx].parent_child_map.clone();
                let surv = self.frames[frame_idx].active_nodes.clone();
                let slot = self.frames[frame_idx].slot.clone();
                self.propagate_child_survival(frame_idx - 1, &pmap, &surv, &slot, out)?;
            }
        }

        Ok(())
    }

    fn handle_scalar_complete(
        &mut self,
        slot: &ParentSlot,
        value: &JsonValue,
        out: &mut Vec<SchemaEvent>,
    ) -> Result<(), SchemaError> {
        let emit_all = self.cfg.event_mode == SchemaEventMode::AllEvents;

        // Zero-allocation fast path for non-retained, verdict-only scalars in a
        // single non-anyOf Array / Any frame (e.g. multi-million-element dense arrays).
        if !emit_all
            && !self.cfg.retain_completed_values
            && matches!(slot, ParentSlot::ArrayIndex(_))
            && !self.frames.is_empty()
        {
            let parent_idx = self.frames.len() - 1;
            if self.frames[parent_idx].active_nodes.len() == 1
                && self.frames[parent_idx].exact_active.is_empty()
                && !self.has_any_of_at_or_above(parent_idx)
            {
                let &parent_nid = self.frames[parent_idx]
                    .active_nodes
                    .iter()
                    .next()
                    .expect("len == 1");
                let child_root_opt = match self.schema.node(parent_nid) {
                    SchemaNode::Any { .. } => Some(ANY_NODE_ID),
                    SchemaNode::Array {
                        items, max_items, ..
                    } => {
                        let next_count = self.frames[parent_idx].item_count + 1;
                        if max_items.is_some_and(|m| next_count > m) {
                            None
                        } else {
                            Some(items.unwrap_or(ANY_NODE_ID))
                        }
                    }
                    _ => None,
                };
                if let Some(child_root) = child_root_opt {
                    let expanded = self.schema.expanded(child_root);
                    if expanded.len() == 1 && !self.schema.is_any_of(child_root) {
                        let child_nid = expanded[0];
                        self.frames[parent_idx].item_count += 1;
                        let ptr_raw_len = self.frames[parent_idx]
                            .pointer_raw_len
                            .saturating_add(slot_raw_pointer_len(slot));
                        self.record_completed_child_pointer_lazy(slot, ptr_raw_len);
                        if let Some((code, detail)) =
                            evaluate_scalar_against_node(value, self.schema.node(child_nid))
                        {
                            let pointer = self.child_pointer_at_top(slot);
                            self.emit_violation(pointer, code, detail, out)?;
                            self.frames[parent_idx].failed = true;
                        }
                        return Ok(());
                    }
                }
            }
        }

        let (parent_raw_len, parent_esc_len) = self
            .frames
            .last()
            .map(|f| (f.pointer_raw_len, f.pointer_escaped_len))
            .unwrap_or((0, 0));
        let ptr_raw_len = parent_raw_len.saturating_add(slot_raw_pointer_len(slot));
        let ptr_esc_len = parent_esc_len.saturating_add(slot_escaped_pointer_len(slot));

        let ChildEntry {
            active: initial_active,
            from_any_of,
            parent_child_map,
            parent_already_failed,
        } = self.enter_child_from_parent(slot, out)?;

        // Update parent's retention-independent exact-value candidates.
        if let Some(parent) = self.frames.last_mut() {
            if !parent.exact_active.is_empty() {
                let mut next_parent_exact: BTreeSet<ExactId> = BTreeSet::new();
                for &peid in &parent.exact_active {
                    let child_eid_opt = match (slot, self.schema.exact_node(peid)) {
                        (ParentSlot::ObjectKey(k), ExactNode::Object(map)) => {
                            map.get(k.as_ref()).copied()
                        }
                        (ParentSlot::ArrayIndex(idx), ExactNode::Array(items)) => {
                            items.get(*idx).copied()
                        }
                        _ => None,
                    };
                    if let Some(ceid) = child_eid_opt {
                        if exact_node_matches_scalar(self.schema.exact_node(ceid), value) {
                            next_parent_exact.insert(peid);
                        }
                    }
                }
                parent.exact_active = next_parent_exact;
            }
        }

        let val_bytes = if self.cfg.retain_completed_values {
            value.canonical_utf8_len()
        } else {
            0
        };

        let mut pointer_opt: Option<String> = None;
        if emit_all {
            // Preflight event byte budget BEFORE allocating the child pointer string.
            let will_retain_emitted = self.cfg.retain_completed_values
                && val_bytes <= self.cfg.max_tracked_value_bytes
                && self.total_retained_bytes.saturating_add(val_bytes)
                    <= self.cfg.max_total_retained_value_bytes;
            let completed_wire = if will_retain_emitted {
                48usize
                    .saturating_add(ptr_esc_len)
                    .saturating_add(val_bytes)
            } else {
                60usize.saturating_add(ptr_esc_len)
            };
            self.charge_event_bytes(completed_wire)?;

            let pointer = materialize_child_pointer_slice(&self.frames, slot, ptr_raw_len);
            if self.cfg.retain_completed_values {
                if let Some(parent_idx) = self.frames.len().checked_sub(1) {
                    self.attach_completed_to_parent(
                        parent_idx, slot, value, val_bytes, &pointer, out,
                    )?;
                }
            }
            let emitted_val = if self.cfg.retain_completed_values {
                self.emit_completed_value(value.clone(), val_bytes, &pointer, out)?
            } else {
                None
            };
            out.push(SchemaEvent::FieldCompleted {
                pointer: pointer.clone(),
                value: emitted_val,
            });
            self.record_completed_pointer(&pointer);
            pointer_opt = Some(pointer);
        } else if self.cfg.retain_completed_values {
            let pointer = materialize_child_pointer_slice(&self.frames, slot, ptr_raw_len);
            if let Some(parent_idx) = self.frames.len().checked_sub(1) {
                self.attach_completed_to_parent(parent_idx, slot, value, val_bytes, &pointer, out)?;
            }
            let _ = self.emit_completed_value(value.clone(), val_bytes, &pointer, out)?;
            self.record_completed_pointer(&pointer);
            pointer_opt = Some(pointer);
        } else {
            self.record_completed_child_pointer_lazy(slot, ptr_raw_len);
        }

        if parent_already_failed || initial_active.is_empty() {
            if self.frames.is_empty() {
                self.root_completed = true;
                self.root_failed = parent_already_failed;
                self.root_active_nodes.clear();
            }
            return Ok(());
        }

        let mut surviving: BTreeSet<NodeId> = BTreeSet::new();
        let mut first_err: Option<(SchemaViolationCode, String)> = None;
        for &nid in &initial_active {
            match evaluate_scalar_against_node(value, self.schema.node(nid)) {
                None => {
                    surviving.insert(nid);
                }
                Some(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }

        if self.frames.is_empty() {
            self.root_completed = true;
            self.root_failed = surviving.is_empty();
            self.root_active_nodes = surviving.iter().copied().collect();
        }

        let has_outer_any_of =
            !self.frames.is_empty() && self.has_any_of_at_or_above(self.frames.len() - 1);

        if surviving.is_empty() {
            if has_outer_any_of {
                let parent_idx = self.frames.len() - 1;
                self.propagate_child_survival(
                    parent_idx,
                    &parent_child_map,
                    &surviving,
                    slot,
                    out,
                )?;
            } else if from_any_of {
                let ptr = pointer_opt.unwrap_or_else(|| self.child_pointer_at_top(slot));
                self.emit_violation(
                    ptr,
                    SchemaViolationCode::AnyOfNoMatch,
                    "value matched 0 anyOf branches".to_owned(),
                    out,
                )?;
                if let Some(parent_idx) = self.frames.len().checked_sub(1) {
                    self.frames[parent_idx].failed = true;
                }
            } else if let Some((code, detail)) = first_err {
                let ptr = pointer_opt.unwrap_or_else(|| self.child_pointer_at_top(slot));
                self.emit_violation(ptr, code, detail, out)?;
                if let Some(parent_idx) = self.frames.len().checked_sub(1) {
                    self.frames[parent_idx].failed = true;
                }
            }
        } else if let Some(parent_idx) = self.frames.len().checked_sub(1) {
            self.propagate_child_survival(parent_idx, &parent_child_map, &surviving, slot, out)?;
            self.maybe_emit_required_fields_ready(parent_idx, out)?;
        }

        Ok(())
    }

    fn handle_value_end(&mut self, id: u64, out: &mut Vec<SchemaEvent>) -> Result<(), SchemaError> {
        let Some(frame) = self.frames.pop() else {
            return Ok(());
        };
        debug_assert_eq!(frame.id, id);

        let emit_all = self.cfg.event_mode == SchemaEventMode::AllEvents;
        let mut cached_frame_ptr = frame.pointer;

        // Extract built value (releasing its in-flight bytes) and attach to parent builder.
        let built_pair = frame.builder.map(|b| {
            let (v, bytes) = b.into_json_value();
            self.in_flight_bytes = self.in_flight_bytes.saturating_sub(bytes);
            (v, bytes)
        });

        if let Some(parent_idx) = self.frames.len().checked_sub(1) {
            if let Some((ref v, bytes)) = built_pair {
                let fptr = resolve_popped_frame_pointer(
                    &self.frames,
                    &mut cached_frame_ptr,
                    &frame.slot,
                    frame.pointer_raw_len,
                )
                .to_owned();
                self.attach_completed_to_parent(parent_idx, &frame.slot, v, bytes, &fptr, out)?;
            } else if self.cfg.retain_completed_values {
                self.drop_builder_and_ancestors(parent_idx);
            }
        }

        let emitted_val = match built_pair {
            Some((v, bytes)) => {
                let fptr = resolve_popped_frame_pointer(
                    &self.frames,
                    &mut cached_frame_ptr,
                    &frame.slot,
                    frame.pointer_raw_len,
                )
                .to_owned();
                self.emit_completed_value(v, bytes, &fptr, out)?
            }
            None => None,
        };

        if emit_all {
            let completed_wire = match &emitted_val {
                Some(v) => 48usize
                    .saturating_add(frame.pointer_escaped_len)
                    .saturating_add(v.canonical_utf8_len()),
                None => 60usize.saturating_add(frame.pointer_escaped_len),
            };
            self.charge_event_bytes(completed_wire)?;

            let fptr = resolve_popped_frame_pointer(
                &self.frames,
                &mut cached_frame_ptr,
                &frame.slot,
                frame.pointer_raw_len,
            )
            .to_owned();
            out.push(SchemaEvent::FieldCompleted {
                pointer: fptr.clone(),
                value: emitted_val,
            });
            self.record_completed_pointer(&fptr);
        } else if let Some(ref fptr) = cached_frame_ptr {
            self.record_completed_pointer(fptr);
        } else {
            self.record_completed_child_pointer_lazy(&frame.slot, frame.pointer_raw_len);
        }

        // Finalize retention-independent exact-value matches and propagate to parent.
        let mut surviving_exact: BTreeSet<ExactId> = BTreeSet::new();
        for &eid in &frame.exact_active {
            let matched = match (frame.kind, self.schema.exact_node(eid)) {
                (ValueKind::String, ExactNode::String(target)) => frame
                    .exact_string_matcher
                    .as_ref()
                    .is_some_and(|m| m.matches(target)),
                (ValueKind::Array, ExactNode::Array(items)) => frame.item_count == items.len(),
                (ValueKind::Object, ExactNode::Object(map)) => {
                    !frame.duplicate_key_seen
                        && frame.seen_keys.len() == map.len()
                        && map.keys().all(|k| frame.seen_keys.contains(k))
                }
                _ => false,
            };
            if matched {
                surviving_exact.insert(eid);
            }
        }
        if let Some(parent) = self.frames.last_mut() {
            if !parent.exact_active.is_empty() {
                parent.exact_active.retain(|peid| {
                    frame
                        .parent_exact_map
                        .get(peid)
                        .is_some_and(|ceid| surviving_exact.contains(ceid))
                });
            }
        }

        // Finalize surviving candidates for this closing container/string.
        let has_outer_any_of =
            !self.frames.is_empty() && self.has_any_of_at_or_above(self.frames.len() - 1);
        let in_any_of = has_outer_any_of || frame.from_any_of;

        let mut surviving: BTreeSet<NodeId> = BTreeSet::new();
        let mut leaf_violations: Vec<(String, SchemaViolationCode, String)> = Vec::new();

        if !frame.active_nodes.is_empty() {
            for &nid in &frame.active_nodes {
                let mut ok = true;
                match (frame.kind, self.schema.node(nid)) {
                    (
                        ValueKind::String,
                        SchemaNode::String {
                            min_length,
                            max_length,
                            enum_values,
                            ..
                        },
                    ) => {
                        if let Some(min_l) = min_length {
                            if frame.char_len < *min_l {
                                ok = false;
                                if !in_any_of {
                                    let fptr = resolve_popped_frame_pointer(
                                        &self.frames,
                                        &mut cached_frame_ptr,
                                        &frame.slot,
                                        frame.pointer_raw_len,
                                    )
                                    .to_owned();
                                    leaf_violations.push((
                                        fptr,
                                        SchemaViolationCode::StringTooShort,
                                        format!(
                                            "string length {} < minLength {}",
                                            frame.char_len, min_l
                                        ),
                                    ));
                                }
                            }
                        }
                        if let Some(max_l) = max_length {
                            if frame.char_len > *max_l {
                                ok = false;
                                // Already emitted mid-string for non-anyOf.
                            }
                        }
                        if frame.failed && !in_any_of {
                            ok = false;
                        }
                        if ok && enum_values.is_some() {
                            let matched_enum = self
                                .schema
                                .node_exact_roots(nid)
                                .iter()
                                .any(|eid| surviving_exact.contains(eid));
                            if !matched_enum {
                                ok = false;
                                if !in_any_of {
                                    let fptr = resolve_popped_frame_pointer(
                                        &self.frames,
                                        &mut cached_frame_ptr,
                                        &frame.slot,
                                        frame.pointer_raw_len,
                                    )
                                    .to_owned();
                                    leaf_violations.push((
                                        fptr,
                                        SchemaViolationCode::EnumMismatch,
                                        "value not in enum".to_owned(),
                                    ));
                                }
                            }
                        }
                    }
                    (
                        ValueKind::Array,
                        SchemaNode::Array {
                            min_items,
                            max_items,
                            ..
                        },
                    ) => {
                        if let Some(min_it) = min_items {
                            if frame.item_count < *min_it {
                                ok = false;
                                if !in_any_of {
                                    let fptr = resolve_popped_frame_pointer(
                                        &self.frames,
                                        &mut cached_frame_ptr,
                                        &frame.slot,
                                        frame.pointer_raw_len,
                                    )
                                    .to_owned();
                                    leaf_violations.push((
                                        fptr,
                                        SchemaViolationCode::ArrayTooShort,
                                        format!(
                                            "array length {} < minItems {}",
                                            frame.item_count, min_it
                                        ),
                                    ));
                                }
                            }
                        }
                        if let Some(max_it) = max_items {
                            if frame.item_count > *max_it {
                                ok = false;
                            }
                        }
                        if frame.failed && !in_any_of {
                            ok = false;
                        }
                    }
                    (ValueKind::Object, SchemaNode::Object { required, .. }) => {
                        for req_key in required {
                            if !frame.seen_keys.contains(req_key) {
                                ok = false;
                                if !in_any_of {
                                    let fptr = resolve_popped_frame_pointer(
                                        &self.frames,
                                        &mut cached_frame_ptr,
                                        &frame.slot,
                                        frame.pointer_raw_len,
                                    );
                                    let missing_ptr = child_pointer_from_slot(
                                        fptr,
                                        &ParentSlot::ObjectKey(req_key.as_str().into()),
                                    );
                                    leaf_violations.push((
                                        missing_ptr,
                                        SchemaViolationCode::MissingRequiredField,
                                        "missing required property".to_owned(),
                                    ));
                                }
                            }
                        }
                        if frame.failed && !in_any_of {
                            ok = false;
                        }
                    }
                    (_, SchemaNode::Const { .. }) => {
                        let matched_const = self
                            .schema
                            .node_exact_roots(nid)
                            .iter()
                            .any(|eid| surviving_exact.contains(eid));
                        if !matched_const {
                            ok = false;
                            if !in_any_of {
                                let fptr = resolve_popped_frame_pointer(
                                    &self.frames,
                                    &mut cached_frame_ptr,
                                    &frame.slot,
                                    frame.pointer_raw_len,
                                )
                                .to_owned();
                                leaf_violations.push((
                                    fptr,
                                    SchemaViolationCode::ConstMismatch,
                                    "value does not match const".to_owned(),
                                ));
                            }
                        }
                        if frame.failed && !in_any_of {
                            ok = false;
                        }
                    }
                    (_, SchemaNode::Enum { .. }) => {
                        let matched_enum = self
                            .schema
                            .node_exact_roots(nid)
                            .iter()
                            .any(|eid| surviving_exact.contains(eid));
                        if !matched_enum {
                            ok = false;
                            if !in_any_of {
                                let fptr = resolve_popped_frame_pointer(
                                    &self.frames,
                                    &mut cached_frame_ptr,
                                    &frame.slot,
                                    frame.pointer_raw_len,
                                )
                                .to_owned();
                                leaf_violations.push((
                                    fptr,
                                    SchemaViolationCode::EnumMismatch,
                                    "value not in enum".to_owned(),
                                ));
                            }
                        }
                        if frame.failed && !in_any_of {
                            ok = false;
                        }
                    }
                    (_, SchemaNode::Any { .. }) => {}
                    _ => {
                        ok = false;
                    }
                }
                if ok {
                    surviving.insert(nid);
                }
            }
        }

        if self.frames.is_empty() {
            self.root_completed = true;
            self.root_failed = frame.failed || surviving.is_empty();
            if self.root_failed {
                self.root_active_nodes.clear();
            } else {
                self.root_active_nodes = surviving.iter().copied().collect();
            }
        }

        if surviving.is_empty() {
            if has_outer_any_of {
                let parent_idx = self.frames.len() - 1;
                self.propagate_child_survival(
                    parent_idx,
                    &frame.parent_child_map,
                    &surviving,
                    &frame.slot,
                    out,
                )?;
            } else if frame.from_any_of {
                if !frame.any_of_emitted {
                    let fptr = resolve_popped_frame_pointer(
                        &self.frames,
                        &mut cached_frame_ptr,
                        &frame.slot,
                        frame.pointer_raw_len,
                    )
                    .to_owned();
                    self.emit_violation(
                        fptr,
                        SchemaViolationCode::AnyOfNoMatch,
                        "value matched 0 anyOf branches".to_owned(),
                        out,
                    )?;
                }
                if let Some(parent_idx) = self.frames.len().checked_sub(1) {
                    self.frames[parent_idx].failed = true;
                }
            } else {
                for (vptr, vcode, vdetail) in leaf_violations {
                    self.emit_violation(vptr, vcode, vdetail, out)?;
                }
                if let Some(parent_idx) = self.frames.len().checked_sub(1) {
                    self.frames[parent_idx].failed = true;
                }
            }
        } else if let Some(parent_idx) = self.frames.len().checked_sub(1) {
            self.propagate_child_survival(
                parent_idx,
                &frame.parent_child_map,
                &surviving,
                &frame.slot,
                out,
            )?;
            self.maybe_emit_required_fields_ready(parent_idx, out)?;
        }

        Ok(())
    }

    fn attach_completed_to_parent(
        &mut self,
        parent_idx: usize,
        slot: &ParentSlot,
        val: &JsonValue,
        val_bytes: usize,
        child_ptr: &str,
        out: &mut Vec<SchemaEvent>,
    ) -> Result<(), SchemaError> {
        let mut overflow = false;
        match (&mut self.frames[parent_idx].builder, slot) {
            (
                Some(ValueBuilder::Array {
                    items,
                    tracked_bytes,
                }),
                ParentSlot::ArrayIndex(_),
            ) => {
                let comma: usize = if items.is_empty() { 0 } else { 1 };
                let delta = comma.saturating_add(val_bytes);
                if tracked_bytes.saturating_add(delta) <= self.cfg.max_tracked_value_bytes
                    && self.in_flight_bytes.saturating_add(delta)
                        <= self.cfg.max_in_flight_value_bytes
                {
                    items.push(val.clone());
                    *tracked_bytes += delta;
                    self.in_flight_bytes += delta;
                } else {
                    overflow = true;
                }
            }
            (Some(ValueBuilder::Object { map, tracked_bytes }), ParentSlot::ObjectKey(k)) => {
                let comma: usize = if map.is_empty() { 0 } else { 1 };
                let key_overhead = 2 + json_escaped_content_len(k) + 1;
                let delta = comma.saturating_add(key_overhead).saturating_add(val_bytes);
                if tracked_bytes.saturating_add(delta) <= self.cfg.max_tracked_value_bytes
                    && self.in_flight_bytes.saturating_add(delta)
                        <= self.cfg.max_in_flight_value_bytes
                {
                    map.insert(k.to_string(), val.clone());
                    *tracked_bytes += delta;
                    self.in_flight_bytes += delta;
                } else {
                    overflow = true;
                }
            }
            _ => {}
        }
        if overflow {
            self.drop_builder_and_ancestors(parent_idx);
            if self.cfg.retained_value_overflow == RetainedValueOverflowPolicy::FailClosed {
                self.emit_violation(
                    child_ptr.to_owned(),
                    SchemaViolationCode::RetainedValueBudgetExceeded,
                    "aggregate retained value budget exceeded".to_owned(),
                    out,
                )?;
            }
        }
        Ok(())
    }

    fn emit_completed_value(
        &mut self,
        val: JsonValue,
        val_bytes: usize,
        pointer: &str,
        out: &mut Vec<SchemaEvent>,
    ) -> Result<Option<JsonValue>, SchemaError> {
        if !self.cfg.retain_completed_values {
            return Ok(None);
        }
        if val_bytes <= self.cfg.max_tracked_value_bytes
            && self.total_retained_bytes.saturating_add(val_bytes)
                <= self.cfg.max_total_retained_value_bytes
        {
            self.total_retained_bytes += val_bytes;
            return Ok(Some(val));
        }
        if self.cfg.retained_value_overflow == RetainedValueOverflowPolicy::FailClosed {
            self.emit_violation(
                pointer.to_owned(),
                SchemaViolationCode::RetainedValueBudgetExceeded,
                "aggregate retained value budget exceeded".to_owned(),
                out,
            )?;
        }
        Ok(None)
    }
}

// ---------------------------------------------------------------------------
// Iterative full-value schema match helper + in-flight-aware completion.
// ---------------------------------------------------------------------------

/// Iterative check whether a completed `JsonValue` matches `schema_root` under `schema`.
fn value_matches_schema_iter(val: &JsonValue, schema_root: NodeId, schema: &SchemaSpec) -> bool {
    // Iterative post-order evaluator over (val, node_id) subproblems (zero call-stack recursion).
    // Uses a small stack of work items with explicit result propagation for AnyOf/Array/Object.
    enum Step<'a> {
        Eval(&'a JsonValue, NodeId),
        ReduceAnyOf(usize),
        ReduceAll(usize),
    }

    let mut stack: Vec<Step<'_>> = vec![Step::Eval(val, schema_root)];
    let mut results: Vec<bool> = Vec::new();

    while let Some(step) = stack.pop() {
        match step {
            Step::ReduceAnyOf(count) => {
                let split = results.len() - count;
                let any_ok = results.drain(split..).any(|b| b);
                results.push(any_ok);
            }
            Step::ReduceAll(count) => {
                let split = results.len() - count;
                let all_ok = results.drain(split..).all(|b| b);
                results.push(all_ok);
            }
            Step::Eval(v, nid) => {
                let expanded = schema.expanded(nid);
                if expanded.len() > 1 {
                    stack.push(Step::ReduceAnyOf(expanded.len()));
                    for &cand in expanded.iter().rev() {
                        stack.push(Step::Eval(v, cand));
                    }
                    continue;
                }
                let leaf_id = expanded[0];
                let node = schema.node(leaf_id);
                match (v, node) {
                    (_, SchemaNode::Any { .. }) => results.push(true),
                    (_, SchemaNode::Const { value: cv, .. }) => {
                        results.push(json_rfc6902_equals(v, cv));
                    }
                    (_, SchemaNode::Enum { values, .. }) => {
                        results.push(values.iter().any(|ev| json_rfc6902_equals(v, ev)));
                    }
                    (
                        JsonValue::String(s),
                        SchemaNode::String {
                            min_length,
                            max_length,
                            enum_values,
                            ..
                        },
                    ) => {
                        let clen = s.chars().count();
                        let ok = min_length.map_or(true, |m| clen >= m)
                            && max_length.map_or(true, |m| clen <= m)
                            && enum_values
                                .as_ref()
                                .map_or(true, |es| es.iter().any(|ev| json_rfc6902_equals(v, ev)));
                        results.push(ok);
                    }
                    (
                        JsonValue::Array(arr),
                        SchemaNode::Array {
                            items,
                            min_items,
                            max_items,
                            ..
                        },
                    ) => {
                        if min_items.is_some_and(|m| arr.len() < m)
                            || max_items.is_some_and(|m| arr.len() > m)
                        {
                            results.push(false);
                        } else if let Some(item_id) = items {
                            if arr.is_empty() {
                                results.push(true);
                            } else {
                                stack.push(Step::ReduceAll(arr.len()));
                                for item in arr.iter().rev() {
                                    stack.push(Step::Eval(item, *item_id));
                                }
                            }
                        } else {
                            results.push(true);
                        }
                    }
                    (
                        JsonValue::Object(map),
                        SchemaNode::Object {
                            properties,
                            required,
                            additional_properties,
                            ..
                        },
                    ) => {
                        if !required.iter().all(|rk| map.contains_key(rk)) {
                            results.push(false);
                            continue;
                        }
                        let mut forbidden = false;
                        let mut checks: Vec<(&JsonValue, NodeId)> = Vec::new();
                        for (k, child_v) in map {
                            if let Some(&pid) = properties.get(k) {
                                checks.push((child_v, pid));
                            } else if !*additional_properties {
                                forbidden = true;
                                break;
                            }
                        }
                        if forbidden {
                            results.push(false);
                        } else if checks.is_empty() {
                            results.push(true);
                        } else {
                            stack.push(Step::ReduceAll(checks.len()));
                            for (cv, cid) in checks.into_iter().rev() {
                                stack.push(Step::Eval(cv, cid));
                            }
                        }
                    }
                    _ => {
                        results.push(evaluate_scalar_against_node(v, node).is_none());
                    }
                }
            }
        }
    }

    results.pop().unwrap_or(false)
}

/// Extracts an immediate direct child key name of `parent_ptr` from `active_pointer`, if any.
fn active_direct_child_key(parent_ptr: &str, active_ptr: &str) -> Option<String> {
    let rest = if parent_ptr.is_empty() {
        active_ptr.strip_prefix('/')?
    } else {
        active_ptr.strip_prefix(parent_ptr)?.strip_prefix('/')?
    };
    let first_seg = rest.split('/').next()?;
    let decoded = crate::patch::decode_rfc6901_pointer(&format!("/{first_seg}")).ok()?;
    decoded.into_iter().next()
}

/// Iteratively clones `snapshot` under `max_doc_bytes` and injects schema `default`
/// values ONLY for absent properties of unambiguously resolved, non-failed `Object`
/// nodes whose pointer is NOT actively streaming.
///
/// Driven directly from `in_flight`'s live post-pruning `live_frames` and failure
/// state so defaults are NEVER injected into a pruned `anyOf` branch or a failed
/// container (including mid-string failures).
pub fn complete_provisional_with_schema(
    snapshot: &ProvisionalSnapshot,
    schema: &SchemaSpec,
    in_flight: &InFlightState,
    max_doc_bytes: usize,
) -> Result<CompletionReport, SchemaError> {
    let completed_pointers: Vec<String> = in_flight.completed_pointers.clone();
    let ProvisionalRoot::Value(root_val) = &snapshot.root else {
        return Ok(CompletionReport {
            root: ProvisionalRoot::Pending,
            filled_defaults: Vec::new(),
            missing_required: Vec::new(),
            completed_pointers,
        });
    };

    let has_live_tracker_state = !in_flight.live_frames.is_empty() || in_flight.root_completed;
    let completed_lookup: Option<BTreeSet<&str>> = if has_live_tracker_state {
        None
    } else {
        Some(completed_pointers.iter().map(String::as_str).collect())
    };

    enum Step<'a> {
        Enter {
            val: &'a JsonValue,
            ptr: String,
            candidates: BTreeSet<NodeId>,
            live_depth: Option<usize>,
            ancestor_failed: bool,
        },
        FinishArray(usize),
        FinishObject(Vec<String>),
    }

    let (root_cands, root_live_depth, root_failed) = if !in_flight.live_frames.is_empty() {
        let lf = &in_flight.live_frames[0];
        if lf.failed {
            (BTreeSet::new(), Some(0), true)
        } else {
            (lf.active_nodes.iter().copied().collect(), Some(0), false)
        }
    } else if in_flight.root_completed {
        if in_flight.root_failed {
            (BTreeSet::new(), None, true)
        } else {
            (
                in_flight.root_active_nodes.iter().copied().collect(),
                None,
                false,
            )
        }
    } else {
        (
            schema.expanded(schema.root_id()).iter().copied().collect(),
            None,
            false,
        )
    };

    let mut stack: Vec<Step<'_>> = vec![Step::Enter {
        val: root_val,
        ptr: String::new(),
        candidates: root_cands,
        live_depth: root_live_depth,
        ancestor_failed: root_failed,
    }];
    let mut results: Vec<JsonValue> = Vec::new();
    let mut filled_defaults: BTreeSet<String> = BTreeSet::new();
    let mut missing_required: BTreeSet<String> = BTreeSet::new();
    let mut running_bytes = 0usize;

    let add_bytes = |running: &mut usize, delta: usize| -> Result<(), SchemaError> {
        let next = running
            .checked_add(delta)
            .ok_or(SchemaError::MaxDocBytesExceeded)?;
        if next > max_doc_bytes {
            return Err(SchemaError::MaxDocBytesExceeded);
        }
        *running = next;
        Ok(())
    };

    while let Some(step) = stack.pop() {
        match step {
            Step::FinishArray(len) => {
                let split = results.len() - len;
                let items = results.split_off(split);
                results.push(JsonValue::Array(items));
            }
            Step::FinishObject(keys) => {
                let split = results.len() - keys.len();
                let vals = results.split_off(split);
                let mut map = BTreeMap::new();
                for (k, v) in keys.into_iter().zip(vals) {
                    map.insert(k, v);
                }
                results.push(JsonValue::Object(map));
            }
            Step::Enter {
                val,
                ptr,
                candidates,
                live_depth,
                ancestor_failed,
            } => match val {
                JsonValue::Array(items) => {
                    let mut overhead = 2usize;
                    if items.len() > 1 {
                        overhead += items.len() - 1;
                    }
                    add_bytes(&mut running_bytes, overhead)?;

                    let live_frame = live_depth.and_then(|d| in_flight.live_frames.get(d));
                    let node_failed = ancestor_failed || live_frame.is_some_and(|lf| lf.failed);

                    let mut surviving: BTreeSet<NodeId> = BTreeSet::new();
                    if !node_failed {
                        if let Some(lf) = live_frame {
                            for &cid in &lf.active_nodes {
                                surviving.insert(cid);
                            }
                        } else {
                            for &cid in &candidates {
                                if matches!(
                                    schema.node(cid),
                                    SchemaNode::Array { .. } | SchemaNode::Any { .. }
                                ) {
                                    let mut ok = true;
                                    if let SchemaNode::Array {
                                        items: item_schema,
                                        max_items,
                                        ..
                                    } = schema.node(cid)
                                    {
                                        if max_items.is_some_and(|m| items.len() > m) {
                                            ok = false;
                                        } else if let Some(is_id) = item_schema {
                                            for (idx, it) in items.iter().enumerate() {
                                                let is_done = match &completed_lookup {
                                                    None => true,
                                                    Some(set) => {
                                                        let iptr = child_pointer_from_slot(
                                                            &ptr,
                                                            &ParentSlot::ArrayIndex(idx),
                                                        );
                                                        set.contains(iptr.as_str())
                                                    }
                                                };
                                                if is_done
                                                    && !value_matches_schema_iter(
                                                        it, *is_id, schema,
                                                    )
                                                {
                                                    ok = false;
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                    if ok {
                                        surviving.insert(cid);
                                    }
                                }
                            }
                        }
                    }

                    let mut child_cands: BTreeSet<NodeId> = BTreeSet::new();
                    for &cid in &surviving {
                        let croot = match schema.node(cid) {
                            SchemaNode::Array {
                                items: Some(id), ..
                            } => *id,
                            _ => ANY_NODE_ID,
                        };
                        for &eid in schema.expanded(croot) {
                            child_cands.insert(eid);
                        }
                    }

                    let next_live_idx = live_depth.and_then(|d| {
                        let next_d = d + 1;
                        if next_d < in_flight.live_frames.len() {
                            Some(next_d)
                        } else {
                            None
                        }
                    });

                    stack.push(Step::FinishArray(items.len()));
                    for (idx, it) in items.iter().enumerate().rev() {
                        let iptr = child_pointer_from_slot(&ptr, &ParentSlot::ArrayIndex(idx));
                        let child_live = next_live_idx.filter(|&nd| {
                            matches!(
                                in_flight.live_frames[nd].slot,
                                ParentSlot::ArrayIndex(ci) if ci == idx
                            )
                        });
                        let (c_cands, c_failed) = match child_live {
                            Some(nd) => {
                                let clf = &in_flight.live_frames[nd];
                                if node_failed || clf.failed {
                                    (BTreeSet::new(), true)
                                } else {
                                    (clf.active_nodes.iter().copied().collect(), false)
                                }
                            }
                            None => (child_cands.clone(), node_failed),
                        };
                        stack.push(Step::Enter {
                            val: it,
                            ptr: iptr,
                            candidates: c_cands,
                            live_depth: child_live,
                            ancestor_failed: c_failed,
                        });
                    }
                }
                JsonValue::Object(map) => {
                    let active_key_here = in_flight
                        .active_pointer
                        .as_deref()
                        .and_then(|ap| active_direct_child_key(&ptr, ap));

                    let live_frame = live_depth.and_then(|d| in_flight.live_frames.get(d));
                    let next_live_idx = live_depth.and_then(|d| {
                        let next_d = d + 1;
                        if next_d < in_flight.live_frames.len() {
                            Some(next_d)
                        } else {
                            None
                        }
                    });
                    let open_child_key: Option<&str> =
                        next_live_idx.and_then(|nd| match &in_flight.live_frames[nd].slot {
                            ParentSlot::ObjectKey(k) => Some(k.as_ref()),
                            _ => None,
                        });

                    let node_failed = ancestor_failed || live_frame.is_some_and(|lf| lf.failed);

                    let mut surviving: BTreeSet<NodeId> = BTreeSet::new();
                    if !node_failed {
                        if let Some(lf) = live_frame {
                            // Use the tracker's live post-pruning candidates directly, plus
                            // lookahead pruning for an active key parsed right after `:` before
                            // its value StreamEvent fires.
                            for &cid in &lf.active_nodes {
                                match schema.node(cid) {
                                    SchemaNode::Any { .. } => {
                                        surviving.insert(cid);
                                    }
                                    SchemaNode::Object {
                                        properties,
                                        additional_properties,
                                        ..
                                    } => {
                                        let mut ok = true;
                                        if let Some(ref ak) = active_key_here {
                                            if !*additional_properties
                                                && !properties.contains_key(ak)
                                            {
                                                ok = false;
                                            }
                                        }
                                        if ok {
                                            surviving.insert(cid);
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        } else {
                            for &cid in &candidates {
                                match schema.node(cid) {
                                    SchemaNode::Any { .. } => {
                                        surviving.insert(cid);
                                    }
                                    SchemaNode::Object {
                                        properties,
                                        additional_properties,
                                        ..
                                    } => {
                                        let mut ok = true;
                                        if let Some(ref ak) = active_key_here {
                                            if !*additional_properties
                                                && !properties.contains_key(ak)
                                            {
                                                ok = false;
                                            }
                                        }
                                        if ok {
                                            for (k, child_v) in map {
                                                let is_done = match &completed_lookup {
                                                    None => true,
                                                    Some(set) => {
                                                        let cptr = child_pointer_from_slot(
                                                            &ptr,
                                                            &ParentSlot::ObjectKey(
                                                                k.as_str().into(),
                                                            ),
                                                        );
                                                        set.contains(cptr.as_str())
                                                    }
                                                };
                                                if let Some(&pid) = properties.get(k) {
                                                    if is_done
                                                        && !value_matches_schema_iter(
                                                            child_v, pid, schema,
                                                        )
                                                    {
                                                        ok = false;
                                                        break;
                                                    }
                                                } else if !*additional_properties {
                                                    ok = false;
                                                    break;
                                                }
                                            }
                                        }
                                        if ok {
                                            surviving.insert(cid);
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }

                    // Determine unambiguously resolved single Object node (post-pruning, non-failed).
                    let resolved_obj: Option<NodeId> = if !node_failed && surviving.len() == 1 {
                        let &only_id = surviving.iter().next().expect("len == 1");
                        if matches!(schema.node(only_id), SchemaNode::Object { .. }) {
                            Some(only_id)
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                    // Collect defaults to inject for absent, non-in-flight properties.
                    let mut injected: BTreeMap<String, &JsonValue> = BTreeMap::new();
                    if let Some(obj_id) = resolved_obj {
                        if let SchemaNode::Object {
                            properties,
                            required,
                            ..
                        } = schema.node(obj_id)
                        {
                            for (prop_k, &prop_nid) in properties {
                                if map.contains_key(prop_k) {
                                    continue;
                                }
                                if active_key_here.as_deref() == Some(prop_k.as_str())
                                    || open_child_key == Some(prop_k.as_str())
                                {
                                    continue;
                                }
                                let cptr = child_pointer_from_slot(
                                    &ptr,
                                    &ParentSlot::ObjectKey(prop_k.as_str().into()),
                                );
                                if in_flight.active_pointer.as_deref() == Some(cptr.as_str())
                                    || in_flight.partial_string_pointer.as_deref()
                                        == Some(cptr.as_str())
                                {
                                    continue;
                                }
                                if let Some(def_val) = schema.node(prop_nid).default_value() {
                                    injected.insert(prop_k.clone(), def_val);
                                    filled_defaults.insert(cptr);
                                }
                            }
                            for req_k in required {
                                let cptr = child_pointer_from_slot(
                                    &ptr,
                                    &ParentSlot::ObjectKey(req_k.as_str().into()),
                                );
                                let is_complete = if filled_defaults.contains(&cptr) {
                                    true
                                } else if has_live_tracker_state {
                                    map.contains_key(req_k)
                                        && open_child_key != Some(req_k.as_str())
                                        && active_key_here.as_deref() != Some(req_k.as_str())
                                } else {
                                    completed_lookup
                                        .as_ref()
                                        .is_some_and(|set| set.contains(cptr.as_str()))
                                };
                                if !is_complete {
                                    missing_required.insert(cptr);
                                }
                            }
                        }
                    }

                    // Merge keys from `map` and `injected` in sorted Unicode scalar order.
                    let mut all_keys: Vec<String> = Vec::with_capacity(map.len() + injected.len());
                    let mut child_steps: Vec<Step<'_>> =
                        Vec::with_capacity(map.len() + injected.len());

                    let mut keys_union: BTreeSet<&str> = BTreeSet::new();
                    for k in map.keys() {
                        keys_union.insert(k.as_str());
                    }
                    for k in injected.keys() {
                        keys_union.insert(k.as_str());
                    }

                    for k in keys_union {
                        all_keys.push(k.to_owned());
                        let cptr = child_pointer_from_slot(&ptr, &ParentSlot::ObjectKey(k.into()));
                        if let Some(existing_v) = map.get(k) {
                            let child_live = next_live_idx.filter(|&nd| {
                                matches!(
                                    &in_flight.live_frames[nd].slot,
                                    ParentSlot::ObjectKey(ck) if ck.as_ref() == k
                                )
                            });
                            let (child_cands, c_failed) = match child_live {
                                Some(nd) => {
                                    let clf = &in_flight.live_frames[nd];
                                    if node_failed || clf.failed {
                                        (BTreeSet::new(), true)
                                    } else {
                                        (clf.active_nodes.iter().copied().collect(), false)
                                    }
                                }
                                None => {
                                    let mut cc: BTreeSet<NodeId> = BTreeSet::new();
                                    for &cid in &surviving {
                                        let croot = match schema.node(cid) {
                                            SchemaNode::Object { properties, .. } => {
                                                properties.get(k).copied().unwrap_or(ANY_NODE_ID)
                                            }
                                            _ => ANY_NODE_ID,
                                        };
                                        for &eid in schema.expanded(croot) {
                                            cc.insert(eid);
                                        }
                                    }
                                    (cc, node_failed)
                                }
                            };
                            child_steps.push(Step::Enter {
                                val: existing_v,
                                ptr: cptr,
                                candidates: child_cands,
                                live_depth: child_live,
                                ancestor_failed: c_failed,
                            });
                        } else if let Some(&def_v) = injected.get(k) {
                            // Default value is injected verbatim (no further schema default rewrite).
                            child_steps.push(Step::Enter {
                                val: def_v,
                                ptr: cptr,
                                candidates: BTreeSet::new(),
                                live_depth: None,
                                ancestor_failed: false,
                            });
                        }
                    }

                    let mut overhead = 2usize;
                    if all_keys.len() > 1 {
                        overhead += all_keys.len() - 1;
                    }
                    for k in &all_keys {
                        overhead += 2 + json_escaped_content_len(k) + 1;
                    }
                    add_bytes(&mut running_bytes, overhead)?;

                    stack.push(Step::FinishObject(all_keys));
                    for cs in child_steps.into_iter().rev() {
                        stack.push(cs);
                    }
                }
                scalar => {
                    add_bytes(&mut running_bytes, scalar.canonical_utf8_len())?;
                    results.push(scalar.clone());
                }
            },
        }
    }

    let completed_val = results.pop().expect("root completion produced value");
    Ok(CompletionReport {
        root: ProvisionalRoot::Value(completed_val),
        filled_defaults: filled_defaults.into_iter().collect(),
        missing_required: missing_required.into_iter().collect(),
        completed_pointers,
    })
}

// ---------------------------------------------------------------------------
// SchemaToolCallPatcher — end-to-end streaming parser + schema tracker.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct SchemaPushOutput {
    pub patches: PatchBatch,
    pub stream_events: Vec<StreamEvent>,
    pub schema_events: Vec<SchemaEvent>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SchemaFinishOutput {
    pub patches: PatchBatch,
    pub stream_events: Vec<StreamEvent>,
    pub schema_events: Vec<SchemaEvent>,
    pub document: Option<VerifiedDocument>,
}

/// Composes [`PartialJsonPatcher`] (`DuplicateKeyPolicy::RejectDuplicate`, events enabled)
/// with [`SchemaStreamTracker`] for live LLM tool-call validation and default completion.
pub struct SchemaToolCallPatcher {
    patcher: PartialJsonPatcher,
    tracker: SchemaStreamTracker,
    max_completion_doc_bytes: usize,
    fused: bool,
}

impl SchemaToolCallPatcher {
    pub fn new(
        schema: SchemaSpec,
        mut parser_cfg: ParserConfig,
        tracker_cfg: SchemaTrackerConfig,
    ) -> Result<Self, SchemaError> {
        if parser_cfg.duplicate_keys != DuplicateKeyPolicy::RejectDuplicate {
            return Err(SchemaError::DuplicateKeysMustBeRejected);
        }
        if !parser_cfg.output_mode.emits_events() {
            parser_cfg.output_mode = OutputMode::PatchesAndEvents;
        }
        let max_completion_doc_bytes = 134_217_728; // 128 MiB
        Ok(Self {
            patcher: PartialJsonPatcher::new(parser_cfg),
            tracker: SchemaStreamTracker::new(schema, tracker_cfg),
            max_completion_doc_bytes,
            fused: false,
        })
    }

    pub fn with_defaults(schema: SchemaSpec) -> Self {
        let parser_cfg = ParserConfig {
            output_mode: OutputMode::EventsOnly,
            string_emit_mode: StringEmitMode::EveryChunk,
            duplicate_keys: DuplicateKeyPolicy::RejectDuplicate,
            number_mode: NumberMode::RawLexeme,
            retain_document_tree: true,
            allow_utf8_bom: false,
            limits: ParserLimits {
                max_emitted_bytes: u64::MAX,
                ..ParserLimits::default()
            },
            ..ParserConfig::default()
        };
        Self::new(schema, parser_cfg, SchemaTrackerConfig::default())
            .expect("default SchemaToolCallPatcher config enforces RejectDuplicate")
    }

    pub fn set_max_completion_doc_bytes(&mut self, max_bytes: usize) {
        self.max_completion_doc_bytes = max_bytes;
    }

    pub fn tracker(&self) -> &SchemaStreamTracker {
        &self.tracker
    }

    pub fn in_flight_state(&self) -> InFlightState {
        self.tracker
            .in_flight_state(self.patcher.current_in_flight_pointer())
    }

    pub fn push(&mut self, chunk: &[u8]) -> Result<SchemaPushOutput, SchemaToolCallError> {
        if self.fused {
            return Err(SchemaToolCallError::Schema(SchemaError::AlreadyFailed));
        }
        let out = self.patcher.push(chunk).map_err(|e| {
            self.fused = true;
            SchemaToolCallError::Parse(e)
        })?;
        let schema_events = self.tracker.ingest_events(&out.events).map_err(|e| {
            self.fused = true;
            SchemaToolCallError::Schema(e)
        })?;
        Ok(SchemaPushOutput {
            patches: out.patches,
            stream_events: out.events,
            schema_events,
        })
    }

    pub fn flush_pending(&mut self) -> Result<SchemaPushOutput, SchemaToolCallError> {
        if self.fused {
            return Err(SchemaToolCallError::Schema(SchemaError::AlreadyFailed));
        }
        let out = self.patcher.flush_pending().map_err(|e| {
            self.fused = true;
            SchemaToolCallError::Parse(e)
        })?;
        let schema_events = self.tracker.ingest_events(&out.events).map_err(|e| {
            self.fused = true;
            SchemaToolCallError::Schema(e)
        })?;
        Ok(SchemaPushOutput {
            patches: out.patches,
            stream_events: out.events,
            schema_events,
        })
    }

    pub fn snapshot_completed(&self) -> Option<Result<CompletionReport, SchemaError>> {
        if self.fused {
            return None;
        }
        let snap = self.patcher.snapshot_provisional()?;
        let in_flight = self.in_flight_state();
        Some(complete_provisional_with_schema(
            &snap,
            self.tracker.schema(),
            &in_flight,
            self.max_completion_doc_bytes,
        ))
    }

    pub fn finish(&mut self) -> Result<SchemaFinishOutput, SchemaToolCallError> {
        if self.fused {
            return Err(SchemaToolCallError::Schema(SchemaError::AlreadyFailed));
        }
        let (patches, events, document) = self.patcher.finish_with_events().map_err(|e| {
            self.fused = true;
            SchemaToolCallError::Parse(e)
        })?;
        let schema_events = self.tracker.ingest_events(&events).map_err(|e| {
            self.fused = true;
            SchemaToolCallError::Schema(e)
        })?;
        Ok(SchemaFinishOutput {
            patches,
            stream_events: events,
            schema_events,
            document,
        })
    }
}
