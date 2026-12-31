//! Full RFC 6902 transactional patch execution (`add`, `remove`, `replace`,
//! `move`, `copy`, `test`), exact arbitrary-exponent decimal comparison
//! (`CanonicalDecimal`), linear-time two-phase bidirectional RFC 6902 diffing,
//! and RFC 7396 JSON Merge Patch.

use core::cmp::Ordering;
use core::fmt;
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasher, Hash, Hasher};

use crate::error::ErrorCode;
use crate::lexer::NumberMode;
use crate::patch::{
    append_rfc6901_key_segment, decode_rfc6901_pointer, parse_checked_array_index,
    rfc6901_key_segment_len, ArrayShiftLimit, CheckedArrayIndex, ReplayError, ReplayLimits,
    ShiftMeter,
};
use crate::value::{
    json_escaped_content_len, write_json_escaped_str, write_u64_ascii, JsonNumber, JsonValue,
};
use crate::{
    DuplicateKeyPolicy, OutputMode, ParserConfig, ParserLimits, PartialJsonPatcher, StringEmitMode,
};

// ---------------------------------------------------------------------------
// Exact arbitrary-exponent decimal normalization (shared by RFC 6902 `test`
// and schema numeric bounds).
// ---------------------------------------------------------------------------

/// Arbitrary-length signed decimal integer used for overflow-free scientific exponents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedBigInt {
    negative: bool,
    digits: String,
}

impl SignedBigInt {
    pub fn zero() -> Self {
        Self {
            negative: false,
            digits: "0".to_owned(),
        }
    }

    pub fn from_isize(value: isize) -> Self {
        if value == 0 {
            return Self::zero();
        }
        Self {
            negative: value < 0,
            digits: value.unsigned_abs().to_string(),
        }
    }

    pub fn from_usize(value: usize) -> Self {
        if value == 0 {
            return Self::zero();
        }
        Self {
            negative: false,
            digits: value.to_string(),
        }
    }

    pub fn parse_exponent(raw: &str) -> Result<Self, &'static str> {
        let bytes = raw.as_bytes();
        if bytes.is_empty() {
            return Err("empty exponent");
        }
        let (neg, start) = match bytes[0] {
            b'+' => (false, 1),
            b'-' => (true, 1),
            _ => (false, 0),
        };
        if start >= bytes.len() {
            return Err("missing exponent digits");
        }
        if !bytes[start..].iter().all(u8::is_ascii_digit) {
            return Err("non-digit in exponent");
        }
        let trimmed = trim_leading_zeros(&raw[start..]);
        if trimmed == "0" {
            Ok(Self::zero())
        } else {
            Ok(Self {
                negative: neg,
                digits: trimmed.to_owned(),
            })
        }
    }

    pub fn add(&self, other: &Self) -> Self {
        if self.negative == other.negative {
            let digits = add_unsigned_ascii(self.digits.as_bytes(), other.digits.as_bytes());
            if digits == "0" {
                Self::zero()
            } else {
                Self {
                    negative: self.negative,
                    digits,
                }
            }
        } else {
            match cmp_unsigned_ascii(self.digits.as_bytes(), other.digits.as_bytes()) {
                Ordering::Equal => Self::zero(),
                Ordering::Greater => {
                    let digits =
                        sub_unsigned_ascii(self.digits.as_bytes(), other.digits.as_bytes());
                    if digits == "0" {
                        Self::zero()
                    } else {
                        Self {
                            negative: self.negative,
                            digits,
                        }
                    }
                }
                Ordering::Less => {
                    let digits =
                        sub_unsigned_ascii(other.digits.as_bytes(), self.digits.as_bytes());
                    if digits == "0" {
                        Self::zero()
                    } else {
                        Self {
                            negative: other.negative,
                            digits,
                        }
                    }
                }
            }
        }
    }

    pub fn to_i32_checked(&self) -> Option<i32> {
        if self.digits.len() > 11 {
            return None;
        }
        if self.negative {
            let mut s = String::with_capacity(self.digits.len() + 1);
            s.push('-');
            s.push_str(&self.digits);
            s.parse::<i32>().ok()
        } else {
            self.digits.parse::<i32>().ok()
        }
    }

    #[inline]
    pub fn is_negative(&self) -> bool {
        self.negative
    }
}

impl Ord for SignedBigInt {
    fn cmp(&self, other: &Self) -> Ordering {
        if self.negative != other.negative {
            return if self.negative {
                Ordering::Less
            } else {
                Ordering::Greater
            };
        }
        if self.negative {
            cmp_unsigned_ascii(other.digits.as_bytes(), self.digits.as_bytes())
        } else {
            cmp_unsigned_ascii(self.digits.as_bytes(), other.digits.as_bytes())
        }
    }
}

impl PartialOrd for SignedBigInt {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for SignedBigInt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.negative {
            f.write_str("-")?;
        }
        f.write_str(&self.digits)
    }
}

fn trim_leading_zeros(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i + 1 < bytes.len() && bytes[i] == b'0' {
        i += 1;
    }
    &s[i..]
}

fn cmp_unsigned_ascii(a: &[u8], b: &[u8]) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn add_unsigned_ascii(a: &[u8], b: &[u8]) -> String {
    let mut out = Vec::with_capacity(a.len().max(b.len()) + 1);
    let mut i = a.len();
    let mut j = b.len();
    let mut carry = 0u8;
    while i > 0 || j > 0 || carry > 0 {
        let da = if i > 0 {
            i -= 1;
            a[i] - b'0'
        } else {
            0
        };
        let db = if j > 0 {
            j -= 1;
            b[j] - b'0'
        } else {
            0
        };
        let sum = da + db + carry;
        out.push(b'0' + (sum % 10));
        carry = sum / 10;
    }
    out.reverse();
    let s = String::from_utf8(out).expect("ASCII digits");
    trim_leading_zeros(&s).to_owned()
}

fn sub_unsigned_ascii(a: &[u8], b: &[u8]) -> String {
    debug_assert!(cmp_unsigned_ascii(a, b) != Ordering::Less);
    let mut out = Vec::with_capacity(a.len());
    let mut i = a.len();
    let mut j = b.len();
    let mut borrow = 0i8;
    while i > 0 {
        i -= 1;
        let da = (a[i] - b'0') as i8;
        let db = if j > 0 {
            j -= 1;
            (b[j] - b'0') as i8
        } else {
            0
        };
        let mut diff = da - db - borrow;
        if diff < 0 {
            diff += 10;
            borrow = 1;
        } else {
            borrow = 0;
        }
        out.push(b'0' + (diff as u8));
    }
    out.reverse();
    let s = String::from_utf8(out).expect("ASCII digits");
    trim_leading_zeros(&s).to_owned()
}

/// Exact overflow-free normalized decimal value.
///
/// Unifies `-0`, `0`, `0.0` as [`CanonicalDecimal::Zero`], and stores every
/// nonzero value as `± d_0.d_1...d_{k-1} * 10^scientific_exp` with leading and
/// trailing zeroes stripped from `sig_digits`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanonicalDecimal {
    Zero,
    NonZero {
        negative: bool,
        sig_digits: String,
        scientific_exp: SignedBigInt,
    },
}

impl CanonicalDecimal {
    /// Parses a strict RFC 8259 ASCII JSON number lexeme without expanding digits
    /// or overflowing exponent arithmetic.
    pub fn parse_rfc8259_lexeme(lexeme: &str) -> Result<Self, &'static str> {
        let bytes = lexeme.as_bytes();
        if bytes.is_empty() {
            return Err("empty number lexeme");
        }
        let mut pos = 0usize;
        let negative = if bytes[pos] == b'-' {
            pos += 1;
            true
        } else {
            false
        };
        if pos >= bytes.len() {
            return Err("missing digits after minus");
        }

        let int_start = pos;
        if bytes[pos] == b'0' {
            pos += 1;
        } else if (b'1'..=b'9').contains(&bytes[pos]) {
            pos += 1;
            while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                pos += 1;
            }
        } else {
            return Err("invalid integer part");
        }
        let int_part = &lexeme[int_start..pos];

        let frac_part = if pos < bytes.len() && bytes[pos] == b'.' {
            pos += 1;
            let frac_start = pos;
            while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                pos += 1;
            }
            if pos == frac_start {
                return Err("missing fractional digits");
            }
            &lexeme[frac_start..pos]
        } else {
            ""
        };

        let exp_val = if pos < bytes.len() && matches!(bytes[pos], b'e' | b'E') {
            pos += 1;
            let exp_start = pos;
            if pos < bytes.len() && matches!(bytes[pos], b'+' | b'-') {
                pos += 1;
            }
            let digits_start = pos;
            while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                pos += 1;
            }
            if pos == digits_start {
                return Err("missing exponent digits");
            }
            SignedBigInt::parse_exponent(&lexeme[exp_start..pos])?
        } else {
            SignedBigInt::zero()
        };

        if pos != bytes.len() {
            return Err("trailing characters in number lexeme");
        }

        // Locate first nonzero significant digit across int_part then frac_part.
        if let Some(first_nz) = int_part.bytes().position(|b| b != b'0') {
            let shift = (int_part.len() - 1 - first_nz) as isize;
            let mut sig = String::with_capacity((int_part.len() - first_nz) + frac_part.len());
            sig.push_str(&int_part[first_nz..]);
            sig.push_str(frac_part);
            while sig.ends_with('0') {
                sig.pop();
            }
            let scientific_exp = exp_val.add(&SignedBigInt::from_isize(shift));
            Ok(Self::NonZero {
                negative,
                sig_digits: sig,
                scientific_exp,
            })
        } else if let Some(first_nz) = frac_part.bytes().position(|b| b != b'0') {
            let shift = -((first_nz + 1) as isize);
            let mut sig = frac_part[first_nz..].to_owned();
            while sig.ends_with('0') {
                sig.pop();
            }
            let scientific_exp = exp_val.add(&SignedBigInt::from_isize(shift));
            Ok(Self::NonZero {
                negative,
                sig_digits: sig,
                scientific_exp,
            })
        } else {
            Ok(Self::Zero)
        }
    }

    /// Normalizes a [`JsonNumber`] into a [`CanonicalDecimal`].
    ///
    /// `JsonNumber::F64` operands are converted via their ECMA-262 shortest
    /// round-trip decimal string (`JsonNumber::format_ecma_f64`).
    pub fn from_json_number(num: &JsonNumber) -> Self {
        match num {
            JsonNumber::U64(u) => {
                let s = u.to_string();
                Self::parse_rfc8259_lexeme(&s).expect("u64 formats as valid RFC 8259 lexeme")
            }
            JsonNumber::I64(i) => {
                let s = i.to_string();
                Self::parse_rfc8259_lexeme(&s).expect("i64 formats as valid RFC 8259 lexeme")
            }
            JsonNumber::F64(f) => {
                let mut buf = Vec::with_capacity(32);
                JsonNumber::format_ecma_f64(*f, &mut buf);
                let s = std::str::from_utf8(&buf).expect("ECMA f64 output is ASCII");
                Self::parse_rfc8259_lexeme(s).expect("ECMA f64 formats as valid RFC 8259 lexeme")
            }
            JsonNumber::Raw(raw) => {
                Self::parse_rfc8259_lexeme(raw).expect("JsonNumber::Raw holds valid RFC 8259")
            }
        }
    }

    /// Returns `true` iff this decimal represents an exact mathematical integer
    /// (`1.0`, `10e-1`, `-0`, and `1e400` are all integers; `1.5` and `1e-400` are not).
    pub fn is_mathematical_integer(&self) -> bool {
        match self {
            Self::Zero => true,
            Self::NonZero {
                sig_digits,
                scientific_exp,
                ..
            } => {
                let min_exp = SignedBigInt::from_usize(sig_digits.len() - 1);
                scientific_exp >= &min_exp
            }
        }
    }

    /// Deterministic, locale-free canonical ASCII rendering (ECMA-262 style for
    /// small exponents, normalized scientific notation for large/tiny exponents
    /// without expanding zeros).
    pub fn to_canonical_string(&self) -> String {
        match self {
            Self::Zero => "0".to_owned(),
            Self::NonZero {
                negative,
                sig_digits,
                scientific_exp,
            } => {
                let mut out = String::new();
                if *negative {
                    out.push('-');
                }
                let k = sig_digits.len() as i32;
                if let Some(exp) = scientific_exp.to_i32_checked() {
                    if (-6..=20).contains(&exp) {
                        let n = exp + 1;
                        if k <= n && n <= 21 {
                            out.push_str(sig_digits);
                            for _ in 0..(n - k) {
                                out.push('0');
                            }
                            return out;
                        } else if 0 < n && n < k {
                            let split = n as usize;
                            out.push_str(&sig_digits[..split]);
                            out.push('.');
                            out.push_str(&sig_digits[split..]);
                            return out;
                        } else if (-5..=0).contains(&n) {
                            out.push_str("0.");
                            for _ in 0..(-n) {
                                out.push('0');
                            }
                            out.push_str(sig_digits);
                            return out;
                        }
                    }
                }
                out.push(sig_digits.as_bytes()[0] as char);
                if sig_digits.len() > 1 {
                    out.push('.');
                    out.push_str(&sig_digits[1..]);
                }
                out.push('e');
                if !scientific_exp.is_negative() {
                    out.push('+');
                }
                out.push_str(&scientific_exp.to_string());
                out
            }
        }
    }
}

impl Ord for CanonicalDecimal {
    fn cmp(&self, other: &Self) -> Ordering {
        cmp_canonical_decimal(self, other)
    }
}

impl PartialOrd for CanonicalDecimal {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Exact O(len) comparison between two normalized [`CanonicalDecimal`] values.
pub fn cmp_canonical_decimal(a: &CanonicalDecimal, b: &CanonicalDecimal) -> Ordering {
    match (a, b) {
        (CanonicalDecimal::Zero, CanonicalDecimal::Zero) => Ordering::Equal,
        (CanonicalDecimal::Zero, CanonicalDecimal::NonZero { negative, .. }) => {
            if *negative {
                Ordering::Greater
            } else {
                Ordering::Less
            }
        }
        (CanonicalDecimal::NonZero { negative, .. }, CanonicalDecimal::Zero) => {
            if *negative {
                Ordering::Less
            } else {
                Ordering::Greater
            }
        }
        (
            CanonicalDecimal::NonZero {
                negative: neg_a,
                sig_digits: sig_a,
                scientific_exp: exp_a,
            },
            CanonicalDecimal::NonZero {
                negative: neg_b,
                sig_digits: sig_b,
                scientific_exp: exp_b,
            },
        ) => {
            if neg_a != neg_b {
                return if *neg_a {
                    Ordering::Less
                } else {
                    Ordering::Greater
                };
            }
            let mag_ord = exp_a
                .cmp(exp_b)
                .then_with(|| sig_a.as_bytes().cmp(sig_b.as_bytes()));
            if *neg_a {
                mag_ord.reverse()
            } else {
                mag_ord
            }
        }
    }
}

/// Returns `true` iff `d` represents an exact mathematical integer.
pub fn is_mathematical_integer(d: &CanonicalDecimal) -> bool {
    d.is_mathematical_integer()
}

/// Iterative RFC 6902 §4.6 equality using exact [`CanonicalDecimal`] numeric comparison.
pub fn json_rfc6902_equals(a: &JsonValue, b: &JsonValue) -> bool {
    let mut stack = vec![(a, b)];
    while let Some((lhs, rhs)) = stack.pop() {
        match (lhs, rhs) {
            (JsonValue::Null, JsonValue::Null) => {}
            (JsonValue::Bool(x), JsonValue::Bool(y)) => {
                if x != y {
                    return false;
                }
            }
            (JsonValue::String(x), JsonValue::String(y)) => {
                if x != y {
                    return false;
                }
            }
            (JsonValue::Number(x), JsonValue::Number(y)) => {
                let da = CanonicalDecimal::from_json_number(x);
                let db = CanonicalDecimal::from_json_number(y);
                if cmp_canonical_decimal(&da, &db) != Ordering::Equal {
                    return false;
                }
            }
            (JsonValue::Array(x), JsonValue::Array(y)) => {
                if x.len() != y.len() {
                    return false;
                }
                for (vx, vy) in x.iter().zip(y.iter()) {
                    stack.push((vx, vy));
                }
            }
            (JsonValue::Object(x), JsonValue::Object(y)) => {
                if x.len() != y.len() {
                    return false;
                }
                for ((kx, vx), (ky, vy)) in x.iter().zip(y.iter()) {
                    if kx != ky {
                        return false;
                    }
                    stack.push((vx, vy));
                }
            }
            _ => return false,
        }
    }
    true
}

fn json_rfc6902_equals_budgeted(
    a: &JsonValue,
    b: &JsonValue,
    traversal_nodes: &mut usize,
    max_traversal_nodes: usize,
) -> Result<bool, FullPatchError> {
    let mut stack = vec![(a, b)];
    while let Some((lhs, rhs)) = stack.pop() {
        charge_traversal_node(traversal_nodes, max_traversal_nodes)?;
        match (lhs, rhs) {
            (JsonValue::Null, JsonValue::Null) => {}
            (JsonValue::Bool(x), JsonValue::Bool(y)) => {
                if x != y {
                    return Ok(false);
                }
            }
            (JsonValue::String(x), JsonValue::String(y)) => {
                if x != y {
                    return Ok(false);
                }
            }
            (JsonValue::Number(x), JsonValue::Number(y)) => {
                let da = CanonicalDecimal::from_json_number(x);
                let db = CanonicalDecimal::from_json_number(y);
                if cmp_canonical_decimal(&da, &db) != Ordering::Equal {
                    return Ok(false);
                }
            }
            (JsonValue::Array(x), JsonValue::Array(y)) => {
                if x.len() != y.len() {
                    return Ok(false);
                }
                for (vx, vy) in x.iter().zip(y.iter()) {
                    stack.push((vx, vy));
                }
            }
            (JsonValue::Object(x), JsonValue::Object(y)) => {
                if x.len() != y.len() {
                    return Ok(false);
                }
                for ((kx, vx), (ky, vy)) in x.iter().zip(y.iter()) {
                    if kx != ky {
                        return Ok(false);
                    }
                    stack.push((vx, vy));
                }
            }
            _ => return Ok(false),
        }
    }
    Ok(true)
}

// ---------------------------------------------------------------------------
// Full RFC 6902 types, limits, stats, error codes, and parsing.
// ---------------------------------------------------------------------------

/// All 6 RFC 6902 JSON Patch operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FullPatchOp {
    Add { path: String, value: JsonValue },
    Remove { path: String },
    Replace { path: String, value: JsonValue },
    Move { from: String, path: String },
    Copy { from: String, path: String },
    Test { path: String, value: JsonValue },
}

impl FullPatchOp {
    pub fn path(&self) -> &str {
        match self {
            Self::Add { path, .. }
            | Self::Remove { path }
            | Self::Replace { path, .. }
            | Self::Move { path, .. }
            | Self::Copy { path, .. }
            | Self::Test { path, .. } => path,
        }
    }

    pub fn write_canonical_json(&self, out: &mut Vec<u8>) {
        match self {
            Self::Add { path, value } => {
                out.extend_from_slice(b"{\"op\":\"add\",\"path\":");
                write_json_escaped_str(path, out);
                out.extend_from_slice(b",\"value\":");
                value.write_canonical_json(out);
                out.push(b'}');
            }
            Self::Remove { path } => {
                out.extend_from_slice(b"{\"op\":\"remove\",\"path\":");
                write_json_escaped_str(path, out);
                out.push(b'}');
            }
            Self::Replace { path, value } => {
                out.extend_from_slice(b"{\"op\":\"replace\",\"path\":");
                write_json_escaped_str(path, out);
                out.extend_from_slice(b",\"value\":");
                value.write_canonical_json(out);
                out.push(b'}');
            }
            Self::Move { from, path } => {
                out.extend_from_slice(b"{\"op\":\"move\",\"from\":");
                write_json_escaped_str(from, out);
                out.extend_from_slice(b",\"path\":");
                write_json_escaped_str(path, out);
                out.push(b'}');
            }
            Self::Copy { from, path } => {
                out.extend_from_slice(b"{\"op\":\"copy\",\"from\":");
                write_json_escaped_str(from, out);
                out.extend_from_slice(b",\"path\":");
                write_json_escaped_str(path, out);
                out.push(b'}');
            }
            Self::Test { path, value } => {
                out.extend_from_slice(b"{\"op\":\"test\",\"path\":");
                write_json_escaped_str(path, out);
                out.extend_from_slice(b",\"value\":");
                value.write_canonical_json(out);
                out.push(b'}');
            }
        }
    }

    pub fn to_canonical_json(&self) -> String {
        let mut out = Vec::new();
        self.write_canonical_json(&mut out);
        String::from_utf8(out).expect("FullPatchOp JSON is valid UTF-8")
    }
}

/// Serializes a slice of [`FullPatchOp`] as a compact canonical JSON array `[...]`.
pub fn write_full_patch_ops_json(ops: &[FullPatchOp], out: &mut Vec<u8>) {
    out.push(b'[');
    for (idx, op) in ops.iter().enumerate() {
        if idx > 0 {
            out.push(b',');
        }
        op.write_canonical_json(out);
    }
    out.push(b']');
}

/// Serializes a slice of [`FullPatchOp`] as a compact canonical JSON string `[...]`.
pub fn serialize_full_patch_ops(ops: &[FullPatchOp]) -> String {
    let mut out = Vec::new();
    write_full_patch_ops_json(ops, &mut out);
    String::from_utf8(out).expect("FullPatchOp array JSON is valid UTF-8")
}

/// Limits enforced by [`FullPatchEngine`], extending [`ReplayLimits`] with
/// non-refunded per-transaction clone and subtree traversal budgets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FullPatchLimits {
    pub replay: ReplayLimits,
    /// Cumulative canonical UTF-8 bytes produced by `copy` across a single transaction.
    /// When `None`, defaults to `replay.max_replay_doc_bytes`.
    pub max_tx_cloned_bytes: Option<usize>,
    /// Cumulative JSON nodes produced by `copy` across a single transaction.
    pub max_tx_cloned_nodes: usize,
    /// Cumulative JSON nodes traversed while measuring subtrees across a single transaction.
    pub max_tx_traversal_nodes: usize,
}

impl FullPatchLimits {
    /// Returns the effective per-transaction clone byte cap, defaulting to
    /// `self.replay.max_replay_doc_bytes` when `self.max_tx_cloned_bytes` is `None`.
    #[inline]
    pub const fn effective_max_tx_cloned_bytes(&self) -> usize {
        match self.max_tx_cloned_bytes {
            Some(v) => v,
            None => self.replay.max_replay_doc_bytes,
        }
    }
}

impl Default for FullPatchLimits {
    fn default() -> Self {
        let replay = ReplayLimits::default();
        Self {
            max_tx_cloned_bytes: None,
            max_tx_cloned_nodes: 1_000_000,
            max_tx_traversal_nodes: 4_000_000,
            replay,
        }
    }
}

/// Deterministic per-transaction work counters reported by [`FullPatchEngine::last_tx_stats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FullPatchStats {
    pub cloned_bytes: usize,
    pub cloned_nodes: usize,
    pub traversal_nodes: usize,
    pub array_shifts: u64,
}

/// Errors produced by full RFC 6902 patching, RFC 6902 diffing, and RFC 7396 merge patching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FullPatchError {
    InvalidPointer,
    InvalidArrayIndex,
    ArrayIndexOutOfBounds,
    MissingParentPointer,
    NonContainerParent,
    MissingTargetKey,
    SourceNotFound { from: String },
    CannotRemoveRoot,
    MoveIntoDescendant { from: String, path: String },
    TestFailed { op_index: usize, path: String },
    MaxOpsExceeded,
    MaxDepthExceeded,
    MaxDocBytesExceeded,
    MaxArrayShiftsExceeded,
    MaxTxClonedBytesExceeded,
    MaxTxClonedNodesExceeded,
    MaxTxTraversalNodesExceeded,
    MaxOutputBytesExceeded,
    MergePatchNullValueAmbiguity { path: String },
    InvalidPatchJson(String),
}

impl FullPatchError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidPointer => "InvalidPointer",
            Self::InvalidArrayIndex => "InvalidArrayIndex",
            Self::ArrayIndexOutOfBounds => "ArrayIndexOutOfBounds",
            Self::MissingParentPointer => "MissingParentPointer",
            Self::NonContainerParent => "NonContainerParent",
            Self::MissingTargetKey => "MissingTargetKey",
            Self::SourceNotFound { .. } => "SourceNotFound",
            Self::CannotRemoveRoot => "CannotRemoveRoot",
            Self::MoveIntoDescendant { .. } => "MoveIntoDescendant",
            Self::TestFailed { .. } => "TestFailed",
            Self::MaxOpsExceeded => "MaxOpsExceeded",
            Self::MaxDepthExceeded => "MaxDepthExceeded",
            Self::MaxDocBytesExceeded => "MaxDocBytesExceeded",
            Self::MaxArrayShiftsExceeded => "MaxArrayShiftsExceeded",
            Self::MaxTxClonedBytesExceeded => "MaxTxClonedBytesExceeded",
            Self::MaxTxClonedNodesExceeded => "MaxTxClonedNodesExceeded",
            Self::MaxTxTraversalNodesExceeded => "MaxTxTraversalNodesExceeded",
            Self::MaxOutputBytesExceeded => "MaxOutputBytesExceeded",
            Self::MergePatchNullValueAmbiguity { .. } => "MergePatchNullValueAmbiguity",
            Self::InvalidPatchJson(_) => "InvalidPatchJson",
        }
    }

    pub const fn is_limit_error(&self) -> bool {
        matches!(
            self,
            Self::MaxOpsExceeded
                | Self::MaxDepthExceeded
                | Self::MaxDocBytesExceeded
                | Self::MaxArrayShiftsExceeded
                | Self::MaxTxClonedBytesExceeded
                | Self::MaxTxClonedNodesExceeded
                | Self::MaxTxTraversalNodesExceeded
                | Self::MaxOutputBytesExceeded
        )
    }

    pub fn write_diagnostic_json(
        &self,
        layer: &str,
        fallback_op_index: Option<usize>,
        fallback_path: Option<&str>,
        out: &mut Vec<u8>,
    ) {
        let op_index = match self {
            Self::TestFailed { op_index, .. } => Some(*op_index),
            _ => fallback_op_index,
        };
        let path = match self {
            Self::TestFailed { path, .. }
            | Self::MoveIntoDescendant { path, .. }
            | Self::MergePatchNullValueAmbiguity { path } => Some(path.as_str()),
            Self::SourceNotFound { from } => Some(from.as_str()),
            _ => fallback_path,
        };
        out.extend_from_slice(b"{\"error_code\":");
        write_json_escaped_str(self.code(), out);
        out.extend_from_slice(b",\"layer\":");
        write_json_escaped_str(layer, out);
        if let Some(idx) = op_index {
            out.extend_from_slice(b",\"op_index\":");
            write_u64_ascii(idx as u64, out);
        }
        if let Some(p) = path {
            out.extend_from_slice(b",\"path\":");
            write_json_escaped_str(p, out);
        }
        out.extend_from_slice(b",\"detail\":");
        write_json_escaped_str(&self.to_string(), out);
        out.push(b'}');
    }

    pub fn to_diagnostic_json(
        &self,
        layer: &str,
        fallback_op_index: Option<usize>,
        fallback_path: Option<&str>,
    ) -> String {
        let mut out = Vec::with_capacity(128);
        self.write_diagnostic_json(layer, fallback_op_index, fallback_path, &mut out);
        String::from_utf8(out).expect("diagnostic JSON is valid UTF-8")
    }
}

impl fmt::Display for FullPatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPointer => write!(f, "invalid RFC 6901 JSON Pointer"),
            Self::InvalidArrayIndex => write!(f, "invalid RFC 6902 array index"),
            Self::ArrayIndexOutOfBounds => write!(f, "array index out of bounds"),
            Self::MissingParentPointer => write!(f, "missing intermediate parent pointer"),
            Self::NonContainerParent => write!(f, "cannot traverse scalar or null parent"),
            Self::MissingTargetKey => write!(f, "target member does not exist"),
            Self::SourceNotFound { from } => write!(f, "source pointer not found: {from}"),
            Self::CannotRemoveRoot => write!(f, "cannot remove document root"),
            Self::MoveIntoDescendant { from, path } => {
                write!(f, "cannot move {from} into its own descendant {path}")
            }
            Self::TestFailed { op_index, path } => {
                write!(f, "test operation {op_index} failed at {path}")
            }
            Self::MaxOpsExceeded => write!(f, "max_replay_ops exceeded"),
            Self::MaxDepthExceeded => write!(f, "max_depth exceeded"),
            Self::MaxDocBytesExceeded => write!(f, "max_replay_doc_bytes exceeded"),
            Self::MaxArrayShiftsExceeded => write!(f, "max_array_shifts exceeded"),
            Self::MaxTxClonedBytesExceeded => write!(f, "max_tx_cloned_bytes exceeded"),
            Self::MaxTxClonedNodesExceeded => write!(f, "max_tx_cloned_nodes exceeded"),
            Self::MaxTxTraversalNodesExceeded => write!(f, "max_tx_traversal_nodes exceeded"),
            Self::MaxOutputBytesExceeded => write!(f, "max_output_bytes exceeded"),
            Self::MergePatchNullValueAmbiguity { path } => {
                write!(
                    f,
                    "explicit null object member at {path} is ambiguous in RFC 7396"
                )
            }
            Self::InvalidPatchJson(msg) => write!(f, "invalid RFC 6902 patch JSON: {msg}"),
        }
    }
}

impl std::error::Error for FullPatchError {}

fn map_replay_err(err: ReplayError) -> FullPatchError {
    match err {
        ReplayError::InvalidPointer => FullPatchError::InvalidPointer,
        ReplayError::InvalidArrayIndex => FullPatchError::InvalidArrayIndex,
        ReplayError::ArrayIndexOutOfBounds => FullPatchError::ArrayIndexOutOfBounds,
        ReplayError::MissingParentPointer => FullPatchError::MissingParentPointer,
        ReplayError::NonContainerParent => FullPatchError::NonContainerParent,
        ReplayError::MissingTargetKey => FullPatchError::MissingTargetKey,
        ReplayError::MaxOpsExceeded => FullPatchError::MaxOpsExceeded,
        ReplayError::MaxDepthExceeded => FullPatchError::MaxDepthExceeded,
        ReplayError::MaxDocBytesExceeded => FullPatchError::MaxDocBytesExceeded,
        ReplayError::MaxArrayShiftsExceeded => FullPatchError::MaxArrayShiftsExceeded,
        other => FullPatchError::InvalidPatchJson(other.to_string()),
    }
}

/// Parses an RFC 6902 JSON Patch document using the internal `PartialJsonPatcher`
/// (`NumberMode::RawLexeme`, `DuplicateKeyPolicy::RejectDuplicate`).
///
/// Strictly follows RFC 6902 §4 / Appendix A.11: unknown members on operation
/// objects are ignored, absent `"value"` is rejected while `"value": null` is
/// accepted, `"from"` is required on `move`/`copy`, and non-string `"op"`/`"path"`/`"from"`
/// or unknown operations are rejected with [`FullPatchError::InvalidPatchJson`].
pub fn parse_full_patch_json(
    input: &[u8],
    limits: &FullPatchLimits,
) -> Result<Vec<FullPatchOp>, FullPatchError> {
    let max_input = limits.replay.max_replay_line_bytes.max(1);
    let cfg = ParserConfig {
        output_mode: OutputMode::EventsOnly,
        string_emit_mode: StringEmitMode::Atomic,
        duplicate_keys: DuplicateKeyPolicy::RejectDuplicate,
        number_mode: NumberMode::RawLexeme,
        retain_document_tree: true,
        allow_utf8_bom: false,
        limits: ParserLimits {
            // Patch wrapper adds 2 container levels: `[ { "value": ... } ]`.
            max_depth: limits.replay.max_depth.saturating_add(4),
            max_string_bytes: max_input,
            max_number_bytes: 4096,
            max_object_keys: 65_536,
            max_pointer_bytes: 65_536,
            max_total_input_bytes: max_input as u64,
            max_sse_line_bytes: 262_144,
            max_sse_event_bytes: 16_777_216,
            max_emitted_bytes: u64::MAX,
        },
        ..ParserConfig::default()
    };

    let mut parser = PartialJsonPatcher::new(cfg);
    if let Err(err) = parser.push(input) {
        return Err(map_parse_err_to_full(err));
    }
    let (_, doc_opt) = parser.finish().map_err(map_parse_err_to_full)?;
    let mut root = doc_opt.expect("retain_document_tree is true").into_value();
    let items = match &mut root {
        JsonValue::Array(arr) => std::mem::take(arr),
        _ => {
            return Err(FullPatchError::InvalidPatchJson(
                "patch document must be a JSON array".to_owned(),
            ));
        }
    };
    if items.len() > limits.replay.max_replay_ops {
        return Err(FullPatchError::MaxOpsExceeded);
    }

    let mut ops = Vec::with_capacity(items.len());
    for (idx, mut item) in items.into_iter().enumerate() {
        let mut map = match &mut item {
            JsonValue::Object(m) => std::mem::take(m),
            _ => {
                return Err(FullPatchError::InvalidPatchJson(format!(
                    "op {idx} must be a JSON object"
                )));
            }
        };
        let op_name = match map.remove("op").as_mut() {
            Some(JsonValue::String(s)) => std::mem::take(s),
            _ => {
                return Err(FullPatchError::InvalidPatchJson(format!(
                    "op {idx} requires string 'op' member"
                )));
            }
        };
        let path = match map.remove("path").as_mut() {
            Some(JsonValue::String(s)) => std::mem::take(s),
            _ => {
                return Err(FullPatchError::InvalidPatchJson(format!(
                    "op {idx} requires string 'path' member"
                )));
            }
        };

        let parsed = match op_name.as_str() {
            "add" => {
                let value = map.remove("value").ok_or_else(|| {
                    FullPatchError::InvalidPatchJson(format!(
                        "op {idx} ('add') requires 'value' member"
                    ))
                })?;
                FullPatchOp::Add { path, value }
            }
            "remove" => FullPatchOp::Remove { path },
            "replace" => {
                let value = map.remove("value").ok_or_else(|| {
                    FullPatchError::InvalidPatchJson(format!(
                        "op {idx} ('replace') requires 'value' member"
                    ))
                })?;
                FullPatchOp::Replace { path, value }
            }
            "move" => {
                let from = match map.remove("from").as_mut() {
                    Some(JsonValue::String(s)) => std::mem::take(s),
                    _ => {
                        return Err(FullPatchError::InvalidPatchJson(format!(
                            "op {idx} ('move') requires string 'from' member"
                        )));
                    }
                };
                FullPatchOp::Move { from, path }
            }
            "copy" => {
                let from = match map.remove("from").as_mut() {
                    Some(JsonValue::String(s)) => std::mem::take(s),
                    _ => {
                        return Err(FullPatchError::InvalidPatchJson(format!(
                            "op {idx} ('copy') requires string 'from' member"
                        )));
                    }
                };
                FullPatchOp::Copy { from, path }
            }
            "test" => {
                let value = map.remove("value").ok_or_else(|| {
                    FullPatchError::InvalidPatchJson(format!(
                        "op {idx} ('test') requires 'value' member"
                    ))
                })?;
                FullPatchOp::Test { path, value }
            }
            other => {
                return Err(FullPatchError::InvalidPatchJson(format!(
                    "op {idx} has unsupported op {other:?}"
                )));
            }
        };
        ops.push(parsed);
    }
    Ok(ops)
}

fn map_parse_err_to_full(err: crate::error::ParseError) -> FullPatchError {
    match err.code {
        ErrorCode::MaxDepthExceeded => FullPatchError::MaxDepthExceeded,
        ErrorCode::MaxInputBytesExceeded => FullPatchError::MaxDocBytesExceeded,
        _ => FullPatchError::InvalidPatchJson(err.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Bounded subtree measurement helpers.
// ---------------------------------------------------------------------------

#[inline]
fn charge_traversal_node(
    traversal_nodes: &mut usize,
    max_traversal_nodes: usize,
) -> Result<(), FullPatchError> {
    let next = traversal_nodes
        .checked_add(1)
        .ok_or(FullPatchError::MaxTxTraversalNodesExceeded)?;
    if next > max_traversal_nodes {
        return Err(FullPatchError::MaxTxTraversalNodesExceeded);
    }
    *traversal_nodes = next;
    Ok(())
}

struct SubtreeMetrics {
    canonical_bytes: usize,
    nodes: usize,
    container_depth: usize,
}

fn measure_subtree_budgeted(
    root: &JsonValue,
    traversal_nodes: &mut usize,
    max_traversal_nodes: usize,
) -> Result<SubtreeMetrics, FullPatchError> {
    let mut canonical_bytes = 0usize;
    let mut nodes = 0usize;
    let mut max_depth = 0usize;
    let mut stack: Vec<(&JsonValue, usize)> = vec![(root, 0)];

    while let Some((node, depth_above)) = stack.pop() {
        charge_traversal_node(traversal_nodes, max_traversal_nodes)?;
        nodes = nodes.saturating_add(1);
        match node {
            JsonValue::Null => canonical_bytes = canonical_bytes.saturating_add(4),
            JsonValue::Bool(true) => canonical_bytes = canonical_bytes.saturating_add(4),
            JsonValue::Bool(false) => canonical_bytes = canonical_bytes.saturating_add(5),
            JsonValue::Number(num) => {
                canonical_bytes = canonical_bytes.saturating_add(num.canonical_utf8_len());
            }
            JsonValue::String(s) => {
                canonical_bytes = canonical_bytes.saturating_add(2 + json_escaped_content_len(s));
            }
            JsonValue::Array(items) => {
                let d = depth_above + 1;
                if d > max_depth {
                    max_depth = d;
                }
                canonical_bytes = canonical_bytes.saturating_add(2);
                if items.len() > 1 {
                    canonical_bytes = canonical_bytes.saturating_add(items.len() - 1);
                }
                for item in items {
                    stack.push((item, d));
                }
            }
            JsonValue::Object(map) => {
                let d = depth_above + 1;
                if d > max_depth {
                    max_depth = d;
                }
                canonical_bytes = canonical_bytes.saturating_add(2);
                if map.len() > 1 {
                    canonical_bytes = canonical_bytes.saturating_add(map.len() - 1);
                }
                for (k, v) in map {
                    canonical_bytes =
                        canonical_bytes.saturating_add(2 + json_escaped_content_len(k) + 1);
                    stack.push((v, d));
                }
            }
        }
    }

    Ok(SubtreeMetrics {
        canonical_bytes,
        nodes,
        container_depth: max_depth,
    })
}

fn measure_container_depth_budgeted(
    root: &JsonValue,
    traversal_nodes: &mut usize,
    max_traversal_nodes: usize,
) -> Result<usize, FullPatchError> {
    let mut max_depth = 0usize;
    let mut stack: Vec<(&JsonValue, usize)> = vec![(root, 0)];
    while let Some((node, depth_above)) = stack.pop() {
        charge_traversal_node(traversal_nodes, max_traversal_nodes)?;
        match node {
            JsonValue::Array(items) => {
                let d = depth_above + 1;
                if d > max_depth {
                    max_depth = d;
                }
                for item in items {
                    if matches!(item, JsonValue::Array(_) | JsonValue::Object(_)) {
                        stack.push((item, d));
                    } else {
                        charge_traversal_node(traversal_nodes, max_traversal_nodes)?;
                    }
                }
            }
            JsonValue::Object(map) => {
                let d = depth_above + 1;
                if d > max_depth {
                    max_depth = d;
                }
                for child in map.values() {
                    if matches!(child, JsonValue::Array(_) | JsonValue::Object(_)) {
                        stack.push((child, d));
                    } else {
                        charge_traversal_node(traversal_nodes, max_traversal_nodes)?;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(max_depth)
}

// ---------------------------------------------------------------------------
// Transactional full 6-op RFC 6902 engine.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum UndoPathStep {
    ObjectKey(String),
    ArrayIndex(usize),
}

#[derive(Debug, Clone)]
enum SlotLoc {
    ObjectKey(String),
    ArrayIndex(usize),
}

#[derive(Debug)]
enum UndoEntry {
    NoOp,
    RestoreRoot {
        prev_doc: JsonValue,
        prev_doc_bytes: usize,
    },
    RemoveObjectKey {
        parent_steps: Vec<UndoPathStep>,
        key: String,
        prev_doc_bytes: usize,
    },
    RestoreObjectKey {
        parent_steps: Vec<UndoPathStep>,
        key: String,
        prev_val: JsonValue,
        prev_doc_bytes: usize,
    },
    RemoveArrayIndex {
        parent_steps: Vec<UndoPathStep>,
        pos: usize,
        prev_doc_bytes: usize,
    },
    RestoreArrayIndex {
        parent_steps: Vec<UndoPathStep>,
        pos: usize,
        prev_val: JsonValue,
        prev_doc_bytes: usize,
    },
    InsertArrayIndex {
        parent_steps: Vec<UndoPathStep>,
        pos: usize,
        prev_val: JsonValue,
        prev_doc_bytes: usize,
    },
    MoveBack {
        from_steps: Vec<UndoPathStep>,
        from_slot: SlotLoc,
        to_steps: Vec<UndoPathStep>,
        to_slot: SlotLoc,
        overwritten: Option<JsonValue>,
        prev_doc_bytes: usize,
    },
    MoveToRootBack {
        prior_root_without_v: JsonValue,
        from_steps: Vec<UndoPathStep>,
        from_slot: SlotLoc,
        prev_doc_bytes: usize,
    },
}

/// Bounded, non-recursive, transactional full RFC 6902 patch executor supporting
/// `add`, `remove`, `replace`, `move`, `copy`, and `test`.
#[derive(Debug, Clone)]
pub struct FullPatchEngine {
    doc: JsonValue,
    doc_bytes: usize,
    ops_applied: usize,
    limits: FullPatchLimits,
    shift_meter: ShiftMeter,
    last_tx_stats: FullPatchStats,
}

impl FullPatchEngine {
    pub fn new(doc: JsonValue, limits: FullPatchLimits) -> Result<Self, FullPatchError> {
        Self::with_shift_limit(doc, limits, ArrayShiftLimit::default())
    }

    pub fn with_shift_limit(
        doc: JsonValue,
        limits: FullPatchLimits,
        shift_limit: ArrayShiftLimit,
    ) -> Result<Self, FullPatchError> {
        if doc.container_depth() > limits.replay.max_depth {
            return Err(FullPatchError::MaxDepthExceeded);
        }
        let doc_bytes = doc.canonical_utf8_len();
        if doc_bytes > limits.replay.max_replay_doc_bytes {
            return Err(FullPatchError::MaxDocBytesExceeded);
        }
        Ok(Self {
            doc,
            doc_bytes,
            ops_applied: 0,
            limits,
            shift_meter: ShiftMeter::new(shift_limit),
            last_tx_stats: FullPatchStats::default(),
        })
    }

    pub fn document(&self) -> &JsonValue {
        &self.doc
    }

    pub fn into_document(self) -> JsonValue {
        self.doc
    }

    pub fn document_bytes(&self) -> usize {
        self.doc_bytes
    }

    pub fn ops_applied(&self) -> usize {
        self.ops_applied
    }

    pub fn last_tx_stats(&self) -> FullPatchStats {
        self.last_tx_stats
    }

    pub fn apply_op(&mut self, op: &FullPatchOp) -> Result<(), FullPatchError> {
        let mut tx_stats = FullPatchStats::default();
        let res = self.apply_op_inner(op, 0, false, &mut tx_stats).map(|_| ());
        self.last_tx_stats = tx_stats;
        res
    }

    /// Executes `ops` atomically in place using a LIFO undo journal.
    ///
    /// On any error (including `TestFailed` or any budget cap), every executed
    /// mutation is unwound in reverse order while retaining all spent shift,
    /// clone, and traversal charges (no rollback refunds).
    pub fn apply_ops(&mut self, ops: &[FullPatchOp]) -> Result<(), FullPatchError> {
        let mut tx_stats = FullPatchStats::default();
        if ops.is_empty() {
            self.last_tx_stats = tx_stats;
            return Ok(());
        }
        if self.ops_applied.saturating_add(ops.len()) > self.limits.replay.max_replay_ops {
            self.last_tx_stats = tx_stats;
            return Err(FullPatchError::MaxOpsExceeded);
        }
        if ops.len() == 1 {
            let res = self
                .apply_op_inner(&ops[0], 0, false, &mut tx_stats)
                .map(|_| ());
            self.last_tx_stats = tx_stats;
            return res;
        }

        let mut journal: Vec<UndoEntry> = Vec::with_capacity(ops.len() - 1);
        let last_idx = ops.len() - 1;
        for (idx, op) in ops.iter().enumerate() {
            let need_undo = idx < last_idx;
            match self.apply_op_inner(op, idx, need_undo, &mut tx_stats) {
                Ok(Some(entry)) => journal.push(entry),
                Ok(None) => {}
                Err(err) => {
                    while let Some(entry) = journal.pop() {
                        self.undo_entry(entry);
                    }
                    self.last_tx_stats = tx_stats;
                    return Err(err);
                }
            }
        }
        self.last_tx_stats = tx_stats;
        Ok(())
    }

    fn apply_op_inner(
        &mut self,
        op: &FullPatchOp,
        op_index: usize,
        record_undo: bool,
        tx_stats: &mut FullPatchStats,
    ) -> Result<Option<UndoEntry>, FullPatchError> {
        if self.ops_applied + 1 > self.limits.replay.max_replay_ops {
            return Err(FullPatchError::MaxOpsExceeded);
        }

        match op {
            FullPatchOp::Add { path, value } => {
                self.apply_add_or_replace(false, path, value, record_undo, tx_stats)
            }
            FullPatchOp::Replace { path, value } => {
                self.apply_add_or_replace(true, path, value, record_undo, tx_stats)
            }
            FullPatchOp::Remove { path } => self.apply_remove(path, record_undo, tx_stats),
            FullPatchOp::Copy { from, path } => self.apply_copy(from, path, record_undo, tx_stats),
            FullPatchOp::Move { from, path } => self.apply_move(from, path, record_undo, tx_stats),
            FullPatchOp::Test { path, value } => {
                self.apply_test(path, value, op_index, record_undo, tx_stats)
            }
        }
    }

    fn apply_add_or_replace(
        &mut self,
        is_replace: bool,
        path: &str,
        new_val: &JsonValue,
        record_undo: bool,
        tx_stats: &mut FullPatchStats,
    ) -> Result<Option<UndoEntry>, FullPatchError> {
        let segments = decode_rfc6901_pointer(path).map_err(map_replay_err)?;
        let metrics = measure_subtree_budgeted(
            new_val,
            &mut tx_stats.traversal_nodes,
            self.limits.max_tx_traversal_nodes,
        )?;
        if segments.len() + metrics.container_depth > self.limits.replay.max_depth {
            return Err(FullPatchError::MaxDepthExceeded);
        }

        if segments.is_empty() {
            if metrics.canonical_bytes > self.limits.replay.max_replay_doc_bytes {
                return Err(FullPatchError::MaxDocBytesExceeded);
            }
            let cloned_root = new_val.clone();
            let prev_doc = std::mem::replace(&mut self.doc, cloned_root);
            let prev_doc_bytes = self.doc_bytes;
            self.doc_bytes = metrics.canonical_bytes;
            self.ops_applied += 1;
            return Ok(if record_undo {
                Some(UndoEntry::RestoreRoot {
                    prev_doc,
                    prev_doc_bytes,
                })
            } else {
                None
            });
        }

        let parent_segs = &segments[..segments.len() - 1];
        let last_seg = &segments[segments.len() - 1];
        let (curr, resolved_indices) = navigate_parent_ref(&self.doc, parent_segs)?;

        enum TerminalPlan {
            ObjectInsert,
            ObjectOverwrite,
            ArrayInsert { pos: usize, shift_delta: u64 },
            ArrayReplace(usize),
        }

        let (plan, new_doc_bytes) = match curr {
            JsonValue::Object(map) => {
                if let Some(existing) = map.get(last_seg) {
                    let old_metrics = measure_subtree_budgeted(
                        existing,
                        &mut tx_stats.traversal_nodes,
                        self.limits.max_tx_traversal_nodes,
                    )?;
                    let updated = self
                        .doc_bytes
                        .checked_sub(old_metrics.canonical_bytes)
                        .and_then(|b| b.checked_add(metrics.canonical_bytes))
                        .ok_or(FullPatchError::MaxDocBytesExceeded)?;
                    (TerminalPlan::ObjectOverwrite, updated)
                } else if is_replace {
                    return Err(FullPatchError::MissingTargetKey);
                } else {
                    let comma = if map.is_empty() { 0 } else { 1 };
                    let member_bytes = comma
                        + 2
                        + json_escaped_content_len(last_seg)
                        + 1
                        + metrics.canonical_bytes;
                    let updated = self
                        .doc_bytes
                        .checked_add(member_bytes)
                        .ok_or(FullPatchError::MaxDocBytesExceeded)?;
                    (TerminalPlan::ObjectInsert, updated)
                }
            }
            JsonValue::Array(arr) => {
                if is_replace {
                    let CheckedArrayIndex::At(idx) =
                        parse_checked_array_index(last_seg, false).map_err(map_replay_err)?
                    else {
                        unreachable!();
                    };
                    if idx >= arr.len() {
                        return Err(FullPatchError::ArrayIndexOutOfBounds);
                    }
                    let old_metrics = measure_subtree_budgeted(
                        &arr[idx],
                        &mut tx_stats.traversal_nodes,
                        self.limits.max_tx_traversal_nodes,
                    )?;
                    let updated = self
                        .doc_bytes
                        .checked_sub(old_metrics.canonical_bytes)
                        .and_then(|b| b.checked_add(metrics.canonical_bytes))
                        .ok_or(FullPatchError::MaxDocBytesExceeded)?;
                    (TerminalPlan::ArrayReplace(idx), updated)
                } else {
                    let pre_len = arr.len();
                    let pos =
                        match parse_checked_array_index(last_seg, true).map_err(map_replay_err)? {
                            CheckedArrayIndex::Append => pre_len,
                            CheckedArrayIndex::At(idx) => {
                                if idx > pre_len {
                                    return Err(FullPatchError::ArrayIndexOutOfBounds);
                                }
                                idx
                            }
                        };
                    let comma = if pre_len == 0 { 0 } else { 1 };
                    let updated = self
                        .doc_bytes
                        .checked_add(comma + metrics.canonical_bytes)
                        .ok_or(FullPatchError::MaxDocBytesExceeded)?;
                    let shift_delta = u64::try_from(pre_len - pos)
                        .map_err(|_| FullPatchError::MaxArrayShiftsExceeded)?;
                    (TerminalPlan::ArrayInsert { pos, shift_delta }, updated)
                }
            }
            _ => return Err(FullPatchError::NonContainerParent),
        };

        if new_doc_bytes > self.limits.replay.max_replay_doc_bytes {
            return Err(FullPatchError::MaxDocBytesExceeded);
        }
        if let TerminalPlan::ArrayInsert { shift_delta, .. } = plan {
            self.shift_meter
                .check_can_charge(shift_delta)
                .map_err(map_replay_err)?;
        }

        let prev_doc_bytes = self.doc_bytes;
        let cloned_val = new_val.clone();
        let (curr_mut, parent_steps) =
            navigate_parent_mut(&mut self.doc, parent_segs, &resolved_indices, record_undo);

        let undo = match (curr_mut, plan) {
            (JsonValue::Object(map), TerminalPlan::ObjectInsert) => {
                let prev = map.insert(last_seg.clone(), cloned_val);
                debug_assert!(prev.is_none());
                if record_undo {
                    Some(UndoEntry::RemoveObjectKey {
                        parent_steps,
                        key: last_seg.clone(),
                        prev_doc_bytes,
                    })
                } else {
                    None
                }
            }
            (JsonValue::Object(map), TerminalPlan::ObjectOverwrite) => {
                let prev_val = map
                    .insert(last_seg.clone(), cloned_val)
                    .expect("validated existing key");
                if record_undo {
                    Some(UndoEntry::RestoreObjectKey {
                        parent_steps,
                        key: last_seg.clone(),
                        prev_val,
                        prev_doc_bytes,
                    })
                } else {
                    None
                }
            }
            (JsonValue::Array(arr), TerminalPlan::ArrayInsert { pos, shift_delta }) => {
                self.shift_meter
                    .charge(shift_delta)
                    .map_err(map_replay_err)?;
                tx_stats.array_shifts = tx_stats.array_shifts.saturating_add(shift_delta);
                arr.insert(pos, cloned_val);
                if record_undo {
                    Some(UndoEntry::RemoveArrayIndex {
                        parent_steps,
                        pos,
                        prev_doc_bytes,
                    })
                } else {
                    None
                }
            }
            (JsonValue::Array(arr), TerminalPlan::ArrayReplace(pos)) => {
                let prev_val = std::mem::replace(&mut arr[pos], cloned_val);
                if record_undo {
                    Some(UndoEntry::RestoreArrayIndex {
                        parent_steps,
                        pos,
                        prev_val,
                        prev_doc_bytes,
                    })
                } else {
                    None
                }
            }
            _ => unreachable!(),
        };

        self.doc_bytes = new_doc_bytes;
        self.ops_applied += 1;
        Ok(undo)
    }

    fn apply_remove(
        &mut self,
        path: &str,
        record_undo: bool,
        tx_stats: &mut FullPatchStats,
    ) -> Result<Option<UndoEntry>, FullPatchError> {
        let segments = decode_rfc6901_pointer(path).map_err(map_replay_err)?;
        if segments.is_empty() {
            return Err(FullPatchError::CannotRemoveRoot);
        }

        let parent_segs = &segments[..segments.len() - 1];
        let last_seg = &segments[segments.len() - 1];
        let (curr, resolved_indices) = navigate_parent_ref(&self.doc, parent_segs)?;

        enum RemovePlan {
            ObjectKey,
            ArrayIndex { pos: usize, shift_delta: u64 },
        }

        let (plan, new_doc_bytes) = match curr {
            JsonValue::Object(map) => {
                let existing = map.get(last_seg).ok_or(FullPatchError::MissingTargetKey)?;
                let old_metrics = measure_subtree_budgeted(
                    existing,
                    &mut tx_stats.traversal_nodes,
                    self.limits.max_tx_traversal_nodes,
                )?;
                let comma = if map.len() > 1 { 1 } else { 0 };
                let removed = comma
                    + 2
                    + json_escaped_content_len(last_seg)
                    + 1
                    + old_metrics.canonical_bytes;
                let updated = self
                    .doc_bytes
                    .checked_sub(removed)
                    .ok_or(FullPatchError::MaxDocBytesExceeded)?;
                (RemovePlan::ObjectKey, updated)
            }
            JsonValue::Array(arr) => {
                let CheckedArrayIndex::At(idx) =
                    parse_checked_array_index(last_seg, false).map_err(map_replay_err)?
                else {
                    unreachable!();
                };
                if idx >= arr.len() {
                    return Err(FullPatchError::ArrayIndexOutOfBounds);
                }
                let shift_delta = u64::try_from(arr.len() - 1 - idx)
                    .map_err(|_| FullPatchError::MaxArrayShiftsExceeded)?;
                self.shift_meter
                    .check_can_charge(shift_delta)
                    .map_err(map_replay_err)?;
                let old_metrics = measure_subtree_budgeted(
                    &arr[idx],
                    &mut tx_stats.traversal_nodes,
                    self.limits.max_tx_traversal_nodes,
                )?;
                let comma = if arr.len() > 1 { 1 } else { 0 };
                let removed = comma + old_metrics.canonical_bytes;
                let updated = self
                    .doc_bytes
                    .checked_sub(removed)
                    .ok_or(FullPatchError::MaxDocBytesExceeded)?;
                (
                    RemovePlan::ArrayIndex {
                        pos: idx,
                        shift_delta,
                    },
                    updated,
                )
            }
            _ => return Err(FullPatchError::NonContainerParent),
        };

        let prev_doc_bytes = self.doc_bytes;
        let (curr_mut, parent_steps) =
            navigate_parent_mut(&mut self.doc, parent_segs, &resolved_indices, record_undo);

        let undo = match (curr_mut, plan) {
            (JsonValue::Object(map), RemovePlan::ObjectKey) => {
                let prev_val = map.remove(last_seg).expect("validated existing key");
                if record_undo {
                    Some(UndoEntry::RestoreObjectKey {
                        parent_steps,
                        key: last_seg.clone(),
                        prev_val,
                        prev_doc_bytes,
                    })
                } else {
                    None
                }
            }
            (JsonValue::Array(arr), RemovePlan::ArrayIndex { pos, shift_delta }) => {
                self.shift_meter
                    .charge(shift_delta)
                    .map_err(map_replay_err)?;
                tx_stats.array_shifts = tx_stats.array_shifts.saturating_add(shift_delta);
                let prev_val = arr.remove(pos);
                if record_undo {
                    Some(UndoEntry::InsertArrayIndex {
                        parent_steps,
                        pos,
                        prev_val,
                        prev_doc_bytes,
                    })
                } else {
                    None
                }
            }
            _ => unreachable!(),
        };

        self.doc_bytes = new_doc_bytes;
        self.ops_applied += 1;
        Ok(undo)
    }

    fn apply_copy(
        &mut self,
        from: &str,
        path: &str,
        record_undo: bool,
        tx_stats: &mut FullPatchStats,
    ) -> Result<Option<UndoEntry>, FullPatchError> {
        let from_segs = decode_rfc6901_pointer(from).map_err(map_replay_err)?;
        let path_segs = decode_rfc6901_pointer(path).map_err(map_replay_err)?;

        let src_ref = lookup_source_ref(&self.doc, &from_segs, from)?;
        let src_metrics = measure_subtree_budgeted(
            src_ref,
            &mut tx_stats.traversal_nodes,
            self.limits.max_tx_traversal_nodes,
        )?;

        if path_segs.len() + src_metrics.container_depth > self.limits.replay.max_depth {
            return Err(FullPatchError::MaxDepthExceeded);
        }

        // Validate target and compute resulting document bytes & array shifts BEFORE cloning.
        if path_segs.is_empty() {
            if src_metrics.canonical_bytes > self.limits.replay.max_replay_doc_bytes {
                return Err(FullPatchError::MaxDocBytesExceeded);
            }
            let next_cloned_bytes = tx_stats
                .cloned_bytes
                .checked_add(src_metrics.canonical_bytes)
                .ok_or(FullPatchError::MaxTxClonedBytesExceeded)?;
            if next_cloned_bytes > self.limits.effective_max_tx_cloned_bytes() {
                return Err(FullPatchError::MaxTxClonedBytesExceeded);
            }
            let next_cloned_nodes = tx_stats
                .cloned_nodes
                .checked_add(src_metrics.nodes)
                .ok_or(FullPatchError::MaxTxClonedNodesExceeded)?;
            if next_cloned_nodes > self.limits.max_tx_cloned_nodes {
                return Err(FullPatchError::MaxTxClonedNodesExceeded);
            }
            tx_stats.cloned_bytes = next_cloned_bytes;
            tx_stats.cloned_nodes = next_cloned_nodes;

            let cloned = src_ref.clone();
            let prev_doc = std::mem::replace(&mut self.doc, cloned);
            let prev_doc_bytes = self.doc_bytes;
            self.doc_bytes = src_metrics.canonical_bytes;
            self.ops_applied += 1;
            return Ok(if record_undo {
                Some(UndoEntry::RestoreRoot {
                    prev_doc,
                    prev_doc_bytes,
                })
            } else {
                None
            });
        }

        let parent_segs = &path_segs[..path_segs.len() - 1];
        let last_seg = &path_segs[path_segs.len() - 1];
        let (target_parent, resolved_indices) = navigate_parent_ref(&self.doc, parent_segs)?;

        enum CopyTargetPlan {
            ObjectInsert,
            ObjectOverwrite,
            ArrayInsert { pos: usize, shift_delta: u64 },
        }

        let (plan, new_doc_bytes) = match target_parent {
            JsonValue::Object(map) => {
                if let Some(existing) = map.get(last_seg) {
                    let old_metrics = measure_subtree_budgeted(
                        existing,
                        &mut tx_stats.traversal_nodes,
                        self.limits.max_tx_traversal_nodes,
                    )?;
                    let updated = self
                        .doc_bytes
                        .checked_sub(old_metrics.canonical_bytes)
                        .and_then(|b| b.checked_add(src_metrics.canonical_bytes))
                        .ok_or(FullPatchError::MaxDocBytesExceeded)?;
                    (CopyTargetPlan::ObjectOverwrite, updated)
                } else {
                    let comma = if map.is_empty() { 0 } else { 1 };
                    let member_bytes = comma
                        + 2
                        + json_escaped_content_len(last_seg)
                        + 1
                        + src_metrics.canonical_bytes;
                    let updated = self
                        .doc_bytes
                        .checked_add(member_bytes)
                        .ok_or(FullPatchError::MaxDocBytesExceeded)?;
                    (CopyTargetPlan::ObjectInsert, updated)
                }
            }
            JsonValue::Array(arr) => {
                let pre_len = arr.len();
                let pos = match parse_checked_array_index(last_seg, true).map_err(map_replay_err)? {
                    CheckedArrayIndex::Append => pre_len,
                    CheckedArrayIndex::At(idx) => {
                        if idx > pre_len {
                            return Err(FullPatchError::ArrayIndexOutOfBounds);
                        }
                        idx
                    }
                };
                let comma = if pre_len == 0 { 0 } else { 1 };
                let updated = self
                    .doc_bytes
                    .checked_add(comma + src_metrics.canonical_bytes)
                    .ok_or(FullPatchError::MaxDocBytesExceeded)?;
                let shift_delta = u64::try_from(pre_len - pos)
                    .map_err(|_| FullPatchError::MaxArrayShiftsExceeded)?;
                (CopyTargetPlan::ArrayInsert { pos, shift_delta }, updated)
            }
            _ => return Err(FullPatchError::NonContainerParent),
        };

        if new_doc_bytes > self.limits.replay.max_replay_doc_bytes {
            return Err(FullPatchError::MaxDocBytesExceeded);
        }
        if let CopyTargetPlan::ArrayInsert { shift_delta, .. } = plan {
            self.shift_meter
                .check_can_charge(shift_delta)
                .map_err(map_replay_err)?;
        }

        // Preflight per-transaction cumulative clone budgets BEFORE cloning.
        let next_cloned_bytes = tx_stats
            .cloned_bytes
            .checked_add(src_metrics.canonical_bytes)
            .ok_or(FullPatchError::MaxTxClonedBytesExceeded)?;
        if next_cloned_bytes > self.limits.effective_max_tx_cloned_bytes() {
            return Err(FullPatchError::MaxTxClonedBytesExceeded);
        }
        let next_cloned_nodes = tx_stats
            .cloned_nodes
            .checked_add(src_metrics.nodes)
            .ok_or(FullPatchError::MaxTxClonedNodesExceeded)?;
        if next_cloned_nodes > self.limits.max_tx_cloned_nodes {
            return Err(FullPatchError::MaxTxClonedNodesExceeded);
        }
        tx_stats.cloned_bytes = next_cloned_bytes;
        tx_stats.cloned_nodes = next_cloned_nodes;

        // Re-borrow src_ref to clone (zero prior mutation has occurred).
        let cloned = lookup_source_ref(&self.doc, &from_segs, from)
            .expect("source already validated")
            .clone();

        let prev_doc_bytes = self.doc_bytes;
        let (curr_mut, parent_steps) =
            navigate_parent_mut(&mut self.doc, parent_segs, &resolved_indices, record_undo);

        let undo = match (curr_mut, plan) {
            (JsonValue::Object(map), CopyTargetPlan::ObjectInsert) => {
                let prev = map.insert(last_seg.clone(), cloned);
                debug_assert!(prev.is_none());
                if record_undo {
                    Some(UndoEntry::RemoveObjectKey {
                        parent_steps,
                        key: last_seg.clone(),
                        prev_doc_bytes,
                    })
                } else {
                    None
                }
            }
            (JsonValue::Object(map), CopyTargetPlan::ObjectOverwrite) => {
                let prev_val = map
                    .insert(last_seg.clone(), cloned)
                    .expect("validated existing key");
                if record_undo {
                    Some(UndoEntry::RestoreObjectKey {
                        parent_steps,
                        key: last_seg.clone(),
                        prev_val,
                        prev_doc_bytes,
                    })
                } else {
                    None
                }
            }
            (JsonValue::Array(arr), CopyTargetPlan::ArrayInsert { pos, shift_delta }) => {
                self.shift_meter
                    .charge(shift_delta)
                    .map_err(map_replay_err)?;
                tx_stats.array_shifts = tx_stats.array_shifts.saturating_add(shift_delta);
                arr.insert(pos, cloned);
                if record_undo {
                    Some(UndoEntry::RemoveArrayIndex {
                        parent_steps,
                        pos,
                        prev_doc_bytes,
                    })
                } else {
                    None
                }
            }
            _ => unreachable!(),
        };

        self.doc_bytes = new_doc_bytes;
        self.ops_applied += 1;
        Ok(undo)
    }

    fn apply_move(
        &mut self,
        from: &str,
        path: &str,
        record_undo: bool,
        tx_stats: &mut FullPatchStats,
    ) -> Result<Option<UndoEntry>, FullPatchError> {
        let from_segs = decode_rfc6901_pointer(from).map_err(map_replay_err)?;
        let path_segs = decode_rfc6901_pointer(path).map_err(map_replay_err)?;

        // Segment-wise descendant check (RFC 6902 §4.4).
        if from_segs.len() < path_segs.len() && path_segs[..from_segs.len()] == from_segs[..] {
            return Err(FullPatchError::MoveIntoDescendant {
                from: from.to_owned(),
                path: path.to_owned(),
            });
        }

        // Self-move: validated 0-shift, 0-clone, 0-traversal no-op.
        if from_segs == path_segs {
            let _ = lookup_source_ref(&self.doc, &from_segs, from)?;
            self.ops_applied += 1;
            return Ok(if record_undo {
                Some(UndoEntry::NoOp)
            } else {
                None
            });
        }

        // From here on, `from_segs` is strictly non-empty (because empty `from_segs`
        // would either equal `path_segs` or be a proper prefix of `path_segs`).
        debug_assert!(!from_segs.is_empty());

        // Step 1: Validate `from` location read-only without traversing subtree `V`.
        let from_parent_segs = &from_segs[..from_segs.len() - 1];
        let from_last = &from_segs[from_segs.len() - 1];
        let (from_parent, from_steps) =
            resolve_source_parent_steps(&self.doc, from_parent_segs, from)?;

        let (from_slot, from_overhead, remove_shift_delta) = match from_parent {
            JsonValue::Object(map) => {
                if !map.contains_key(from_last) {
                    return Err(FullPatchError::SourceNotFound {
                        from: from.to_owned(),
                    });
                }
                let comma = if map.len() > 1 { 1 } else { 0 };
                let overhead = comma + 2 + json_escaped_content_len(from_last) + 1;
                (SlotLoc::ObjectKey(from_last.clone()), overhead, 0u64)
            }
            JsonValue::Array(arr) => {
                let CheckedArrayIndex::At(idx) =
                    parse_checked_array_index(from_last, false).map_err(map_replay_err)?
                else {
                    unreachable!();
                };
                if idx >= arr.len() {
                    return Err(FullPatchError::SourceNotFound {
                        from: from.to_owned(),
                    });
                }
                let comma = if arr.len() > 1 { 1 } else { 0 };
                let shift_delta = u64::try_from(arr.len() - 1 - idx)
                    .map_err(|_| FullPatchError::MaxArrayShiftsExceeded)?;
                (SlotLoc::ArrayIndex(idx), comma, shift_delta)
            }
            _ => {
                return Err(FullPatchError::SourceNotFound {
                    from: from.to_owned(),
                });
            }
        };

        self.shift_meter
            .check_can_charge(remove_shift_delta)
            .map_err(map_replay_err)?;

        // Root-target move: replaces the entire document with V (no O(1) byte shortcut).
        if path_segs.is_empty() {
            let src_ref = lookup_source_ref(&self.doc, &from_segs, from)?;
            let v_metrics = measure_subtree_budgeted(
                src_ref,
                &mut tx_stats.traversal_nodes,
                self.limits.max_tx_traversal_nodes,
            )?;
            if v_metrics.canonical_bytes > self.limits.replay.max_replay_doc_bytes {
                return Err(FullPatchError::MaxDocBytesExceeded);
            }
            self.shift_meter
                .charge(remove_shift_delta)
                .map_err(map_replay_err)?;
            tx_stats.array_shifts = tx_stats.array_shifts.saturating_add(remove_shift_delta);

            let v = detach_at_slot(&mut self.doc, &from_steps, &from_slot);
            let prior_root_without_v = std::mem::replace(&mut self.doc, v);
            let prev_doc_bytes = self.doc_bytes;
            self.doc_bytes = v_metrics.canonical_bytes;
            self.ops_applied += 1;
            return Ok(if record_undo {
                Some(UndoEntry::MoveToRootBack {
                    prior_root_without_v,
                    from_steps,
                    from_slot,
                    prev_doc_bytes,
                })
            } else {
                None
            });
        }

        // Non-root disjoint move: detach V by ownership (0 clones), preflight destination
        // on the post-removal document, and re-attach V at `from` if any preflight fails.
        let v = detach_at_slot(&mut self.doc, &from_steps, &from_slot);

        let dest_parent_segs = &path_segs[..path_segs.len() - 1];
        let dest_last = &path_segs[path_segs.len() - 1];

        let preflight = (|| -> Result<(Vec<UndoPathStep>, SlotLoc, usize, u64), FullPatchError> {
            let (dest_parent, resolved_dest_indices) =
                navigate_parent_ref(&self.doc, dest_parent_segs)?;

            let (to_slot, to_overhead, overwritten_bytes, insert_shift_delta) = match dest_parent {
                JsonValue::Object(map) => {
                    if let Some(existing) = map.get(dest_last) {
                        let w_metrics = measure_subtree_budgeted(
                            existing,
                            &mut tx_stats.traversal_nodes,
                            self.limits.max_tx_traversal_nodes,
                        )?;
                        (
                            SlotLoc::ObjectKey(dest_last.clone()),
                            0usize,
                            w_metrics.canonical_bytes,
                            0u64,
                        )
                    } else {
                        let comma = if map.is_empty() { 0 } else { 1 };
                        let overhead = comma + 2 + json_escaped_content_len(dest_last) + 1;
                        (
                            SlotLoc::ObjectKey(dest_last.clone()),
                            overhead,
                            0usize,
                            0u64,
                        )
                    }
                }
                JsonValue::Array(arr) => {
                    let post_len = arr.len();
                    let pos =
                        match parse_checked_array_index(dest_last, true).map_err(map_replay_err)? {
                            CheckedArrayIndex::Append => post_len,
                            CheckedArrayIndex::At(idx) => {
                                if idx > post_len {
                                    return Err(FullPatchError::ArrayIndexOutOfBounds);
                                }
                                idx
                            }
                        };
                    let comma = if post_len == 0 { 0 } else { 1 };
                    let shift_delta = u64::try_from(post_len - pos)
                        .map_err(|_| FullPatchError::MaxArrayShiftsExceeded)?;
                    (SlotLoc::ArrayIndex(pos), comma, 0usize, shift_delta)
                }
                _ => return Err(FullPatchError::NonContainerParent),
            };

            let total_shift = remove_shift_delta
                .checked_add(insert_shift_delta)
                .ok_or(FullPatchError::MaxArrayShiftsExceeded)?;
            self.shift_meter
                .check_can_charge(total_shift)
                .map_err(map_replay_err)?;

            // Conditional depth check: O(1) with zero traversal when moving to same or shallower depth!
            if path_segs.len() > from_segs.len() {
                let v_depth = measure_container_depth_budgeted(
                    &v,
                    &mut tx_stats.traversal_nodes,
                    self.limits.max_tx_traversal_nodes,
                )?;
                if path_segs.len() + v_depth > self.limits.replay.max_depth {
                    return Err(FullPatchError::MaxDepthExceeded);
                }
            }

            let new_doc_bytes = self
                .doc_bytes
                .checked_sub(from_overhead)
                .and_then(|b| b.checked_sub(overwritten_bytes))
                .and_then(|b| b.checked_add(to_overhead))
                .ok_or(FullPatchError::MaxDocBytesExceeded)?;
            if new_doc_bytes > self.limits.replay.max_replay_doc_bytes {
                return Err(FullPatchError::MaxDocBytesExceeded);
            }

            let to_steps = build_undo_steps(&self.doc, dest_parent_segs, &resolved_dest_indices);
            Ok((to_steps, to_slot, new_doc_bytes, total_shift))
        })();

        let (to_steps, to_slot, new_doc_bytes, total_shift) = match preflight {
            Ok(ok) => ok,
            Err(err) => {
                // Restore V back into `from` atomically (0 clones).
                reattach_at_slot(&mut self.doc, &from_steps, &from_slot, v);
                return Err(err);
            }
        };

        self.shift_meter
            .charge(total_shift)
            .map_err(map_replay_err)?;
        tx_stats.array_shifts = tx_stats.array_shifts.saturating_add(total_shift);

        let overwritten = attach_at_slot(&mut self.doc, &to_steps, &to_slot, v);
        let prev_doc_bytes = self.doc_bytes;
        self.doc_bytes = new_doc_bytes;
        self.ops_applied += 1;

        Ok(if record_undo {
            Some(UndoEntry::MoveBack {
                from_steps,
                from_slot,
                to_steps,
                to_slot,
                overwritten,
                prev_doc_bytes,
            })
        } else {
            None
        })
    }

    fn apply_test(
        &mut self,
        path: &str,
        expected: &JsonValue,
        op_index: usize,
        record_undo: bool,
        tx_stats: &mut FullPatchStats,
    ) -> Result<Option<UndoEntry>, FullPatchError> {
        let segments = decode_rfc6901_pointer(path).map_err(map_replay_err)?;
        let target = match lookup_test_target(&self.doc, &segments)? {
            Some(val) => val,
            None => {
                return Err(FullPatchError::TestFailed {
                    op_index,
                    path: path.to_owned(),
                });
            }
        };
        let eq = json_rfc6902_equals_budgeted(
            target,
            expected,
            &mut tx_stats.traversal_nodes,
            self.limits.max_tx_traversal_nodes,
        )?;
        if !eq {
            return Err(FullPatchError::TestFailed {
                op_index,
                path: path.to_owned(),
            });
        }
        self.ops_applied += 1;
        Ok(if record_undo {
            Some(UndoEntry::NoOp)
        } else {
            None
        })
    }

    fn undo_entry(&mut self, entry: UndoEntry) {
        self.ops_applied -= 1;
        match entry {
            UndoEntry::NoOp => {}
            UndoEntry::RestoreRoot {
                prev_doc,
                prev_doc_bytes,
            } => {
                self.doc = prev_doc;
                self.doc_bytes = prev_doc_bytes;
            }
            UndoEntry::RemoveObjectKey {
                parent_steps,
                key,
                prev_doc_bytes,
            } => {
                if let JsonValue::Object(map) = navigate_steps_mut(&mut self.doc, &parent_steps) {
                    map.remove(&key);
                } else {
                    unreachable!();
                }
                self.doc_bytes = prev_doc_bytes;
            }
            UndoEntry::RestoreObjectKey {
                parent_steps,
                key,
                prev_val,
                prev_doc_bytes,
            } => {
                if let JsonValue::Object(map) = navigate_steps_mut(&mut self.doc, &parent_steps) {
                    map.insert(key, prev_val);
                } else {
                    unreachable!();
                }
                self.doc_bytes = prev_doc_bytes;
            }
            UndoEntry::RemoveArrayIndex {
                parent_steps,
                pos,
                prev_doc_bytes,
            } => {
                if let JsonValue::Array(arr) = navigate_steps_mut(&mut self.doc, &parent_steps) {
                    arr.remove(pos);
                } else {
                    unreachable!();
                }
                self.doc_bytes = prev_doc_bytes;
            }
            UndoEntry::RestoreArrayIndex {
                parent_steps,
                pos,
                prev_val,
                prev_doc_bytes,
            } => {
                if let JsonValue::Array(arr) = navigate_steps_mut(&mut self.doc, &parent_steps) {
                    arr[pos] = prev_val;
                } else {
                    unreachable!();
                }
                self.doc_bytes = prev_doc_bytes;
            }
            UndoEntry::InsertArrayIndex {
                parent_steps,
                pos,
                prev_val,
                prev_doc_bytes,
            } => {
                if let JsonValue::Array(arr) = navigate_steps_mut(&mut self.doc, &parent_steps) {
                    arr.insert(pos, prev_val);
                } else {
                    unreachable!();
                }
                self.doc_bytes = prev_doc_bytes;
            }
            UndoEntry::MoveBack {
                from_steps,
                from_slot,
                to_steps,
                to_slot,
                overwritten,
                prev_doc_bytes,
            } => {
                // Reverse step 2 first to recover V and restore post-step-1 structure.
                let v = match (navigate_steps_mut(&mut self.doc, &to_steps), to_slot) {
                    (JsonValue::Object(map), SlotLoc::ObjectKey(k)) => match overwritten {
                        Some(w) => map.insert(k, w).expect("moved key present"),
                        None => map.remove(&k).expect("moved key present"),
                    },
                    (JsonValue::Array(arr), SlotLoc::ArrayIndex(pos)) => arr.remove(pos),
                    _ => unreachable!(),
                };
                // Reverse step 1: put V back into `from`.
                reattach_at_slot(&mut self.doc, &from_steps, &from_slot, v);
                self.doc_bytes = prev_doc_bytes;
            }
            UndoEntry::MoveToRootBack {
                prior_root_without_v,
                from_steps,
                from_slot,
                prev_doc_bytes,
            } => {
                // Take V back from root by ownership and re-insert into restored prior root.
                let v = std::mem::replace(&mut self.doc, prior_root_without_v);
                reattach_at_slot(&mut self.doc, &from_steps, &from_slot, v);
                self.doc_bytes = prev_doc_bytes;
            }
        }
    }
}

fn navigate_parent_ref<'a>(
    root: &'a JsonValue,
    parent_segs: &[String],
) -> Result<(&'a JsonValue, Vec<usize>), FullPatchError> {
    let mut resolved_indices = Vec::new();
    let mut curr = root;
    for seg in parent_segs {
        match curr {
            JsonValue::Object(map) => {
                curr = map.get(seg).ok_or(FullPatchError::MissingParentPointer)?;
            }
            JsonValue::Array(arr) => {
                let CheckedArrayIndex::At(idx) =
                    parse_checked_array_index(seg, false).map_err(map_replay_err)?
                else {
                    unreachable!();
                };
                if idx >= arr.len() {
                    return Err(FullPatchError::ArrayIndexOutOfBounds);
                }
                resolved_indices.push(idx);
                curr = &arr[idx];
            }
            _ => return Err(FullPatchError::NonContainerParent),
        }
    }
    Ok((curr, resolved_indices))
}

fn build_undo_steps(
    root: &JsonValue,
    parent_segs: &[String],
    resolved_indices: &[usize],
) -> Vec<UndoPathStep> {
    let mut steps = Vec::with_capacity(parent_segs.len());
    let mut curr = root;
    let mut arr_step = 0usize;
    for seg in parent_segs {
        match curr {
            JsonValue::Object(map) => {
                steps.push(UndoPathStep::ObjectKey(seg.clone()));
                curr = map.get(seg).expect("validated parent key");
            }
            JsonValue::Array(arr) => {
                let idx = resolved_indices[arr_step];
                arr_step += 1;
                steps.push(UndoPathStep::ArrayIndex(idx));
                curr = &arr[idx];
            }
            _ => unreachable!(),
        }
    }
    steps
}

fn navigate_parent_mut<'a>(
    root: &'a mut JsonValue,
    parent_segs: &[String],
    resolved_indices: &[usize],
    record_undo: bool,
) -> (&'a mut JsonValue, Vec<UndoPathStep>) {
    let mut steps = if record_undo {
        Vec::with_capacity(parent_segs.len())
    } else {
        Vec::new()
    };
    let mut curr = root;
    let mut arr_step = 0usize;
    for seg in parent_segs {
        match curr {
            JsonValue::Object(map) => {
                if record_undo {
                    steps.push(UndoPathStep::ObjectKey(seg.clone()));
                }
                curr = map.get_mut(seg).expect("validated parent key");
            }
            JsonValue::Array(arr) => {
                let idx = resolved_indices[arr_step];
                arr_step += 1;
                if record_undo {
                    steps.push(UndoPathStep::ArrayIndex(idx));
                }
                curr = &mut arr[idx];
            }
            _ => unreachable!(),
        }
    }
    (curr, steps)
}

fn navigate_steps_mut<'a>(root: &'a mut JsonValue, steps: &[UndoPathStep]) -> &'a mut JsonValue {
    let mut curr = root;
    for step in steps {
        curr = match (curr, step) {
            (JsonValue::Object(map), UndoPathStep::ObjectKey(k)) => {
                map.get_mut(k).expect("valid undo object key")
            }
            (JsonValue::Array(arr), UndoPathStep::ArrayIndex(idx)) => &mut arr[*idx],
            _ => unreachable!("valid undo container step"),
        };
    }
    curr
}

fn lookup_source_ref<'a>(
    root: &'a JsonValue,
    segments: &[String],
    raw_from: &str,
) -> Result<&'a JsonValue, FullPatchError> {
    let mut curr = root;
    for seg in segments {
        match curr {
            JsonValue::Object(map) => {
                curr = map.get(seg).ok_or_else(|| FullPatchError::SourceNotFound {
                    from: raw_from.to_owned(),
                })?;
            }
            JsonValue::Array(arr) => {
                let CheckedArrayIndex::At(idx) =
                    parse_checked_array_index(seg, false).map_err(map_replay_err)?
                else {
                    unreachable!();
                };
                if idx >= arr.len() {
                    return Err(FullPatchError::SourceNotFound {
                        from: raw_from.to_owned(),
                    });
                }
                curr = &arr[idx];
            }
            _ => {
                return Err(FullPatchError::SourceNotFound {
                    from: raw_from.to_owned(),
                });
            }
        }
    }
    Ok(curr)
}

fn resolve_source_parent_steps<'a>(
    root: &'a JsonValue,
    parent_segs: &[String],
    raw_from: &str,
) -> Result<(&'a JsonValue, Vec<UndoPathStep>), FullPatchError> {
    let mut steps = Vec::with_capacity(parent_segs.len());
    let mut curr = root;
    for seg in parent_segs {
        match curr {
            JsonValue::Object(map) => {
                let next = map.get(seg).ok_or_else(|| FullPatchError::SourceNotFound {
                    from: raw_from.to_owned(),
                })?;
                steps.push(UndoPathStep::ObjectKey(seg.clone()));
                curr = next;
            }
            JsonValue::Array(arr) => {
                let CheckedArrayIndex::At(idx) =
                    parse_checked_array_index(seg, false).map_err(map_replay_err)?
                else {
                    unreachable!();
                };
                if idx >= arr.len() {
                    return Err(FullPatchError::SourceNotFound {
                        from: raw_from.to_owned(),
                    });
                }
                steps.push(UndoPathStep::ArrayIndex(idx));
                curr = &arr[idx];
            }
            _ => {
                return Err(FullPatchError::SourceNotFound {
                    from: raw_from.to_owned(),
                });
            }
        }
    }
    Ok((curr, steps))
}

fn lookup_test_target<'a>(
    root: &'a JsonValue,
    segments: &[String],
) -> Result<Option<&'a JsonValue>, FullPatchError> {
    let mut curr = root;
    for seg in segments {
        match curr {
            JsonValue::Object(map) => match map.get(seg) {
                Some(v) => curr = v,
                None => return Ok(None),
            },
            JsonValue::Array(arr) => {
                let CheckedArrayIndex::At(idx) =
                    parse_checked_array_index(seg, false).map_err(map_replay_err)?
                else {
                    unreachable!();
                };
                if idx >= arr.len() {
                    return Ok(None);
                }
                curr = &arr[idx];
            }
            _ => return Ok(None),
        }
    }
    Ok(Some(curr))
}

fn detach_at_slot(root: &mut JsonValue, steps: &[UndoPathStep], slot: &SlotLoc) -> JsonValue {
    match (navigate_steps_mut(root, steps), slot) {
        (JsonValue::Object(map), SlotLoc::ObjectKey(k)) => {
            map.remove(k).expect("validated source key")
        }
        (JsonValue::Array(arr), SlotLoc::ArrayIndex(idx)) => arr.remove(*idx),
        _ => unreachable!(),
    }
}

fn attach_at_slot(
    root: &mut JsonValue,
    steps: &[UndoPathStep],
    slot: &SlotLoc,
    value: JsonValue,
) -> Option<JsonValue> {
    match (navigate_steps_mut(root, steps), slot) {
        (JsonValue::Object(map), SlotLoc::ObjectKey(k)) => map.insert(k.clone(), value),
        (JsonValue::Array(arr), SlotLoc::ArrayIndex(idx)) => {
            arr.insert(*idx, value);
            None
        }
        _ => unreachable!(),
    }
}

fn reattach_at_slot(
    root: &mut JsonValue,
    steps: &[UndoPathStep],
    slot: &SlotLoc,
    value: JsonValue,
) {
    match (navigate_steps_mut(root, steps), slot) {
        (JsonValue::Object(map), SlotLoc::ObjectKey(k)) => {
            map.insert(k.clone(), value);
        }
        (JsonValue::Array(arr), SlotLoc::ArrayIndex(idx)) => {
            arr.insert(*idx, value);
        }
        _ => unreachable!(),
    }
}

/// Convenience single-shot helper applying full RFC 6902 `ops` to a cloned copy of `doc`.
pub fn apply_full_patch(
    doc: &JsonValue,
    ops: &[FullPatchOp],
    limits: FullPatchLimits,
) -> Result<JsonValue, FullPatchError> {
    apply_full_patch_with_shift_limit(doc, ops, limits, ArrayShiftLimit::default())
}

/// Single-shot helper applying full RFC 6902 `ops` under explicit `limits` and [`ArrayShiftLimit`].
pub fn apply_full_patch_with_shift_limit(
    doc: &JsonValue,
    ops: &[FullPatchOp],
    limits: FullPatchLimits,
    shift_limit: ArrayShiftLimit,
) -> Result<JsonValue, FullPatchError> {
    if doc.container_depth() > limits.replay.max_depth {
        return Err(FullPatchError::MaxDepthExceeded);
    }
    if doc.canonical_utf8_len() > limits.replay.max_replay_doc_bytes {
        return Err(FullPatchError::MaxDocBytesExceeded);
    }
    let mut engine = FullPatchEngine::with_shift_limit(doc.clone(), limits, shift_limit)?;
    engine.apply_ops(ops)?;
    Ok(engine.into_document())
}

// ---------------------------------------------------------------------------
// Two-phase O(N) structural digest + pair-memoized equality verification
// (shared by RFC 6902 diffing and RFC 7396 merge-patch generation).
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum NodeChildren<'a> {
    Leaf,
    Array(Vec<usize>),
    Object(Vec<(&'a str, usize)>),
}

#[derive(Debug)]
struct DigestNode<'a> {
    value: &'a JsonValue,
    h1: u64,
    h2: u64,
    subtree_nodes: usize,
    canonical_bytes: usize,
    children: NodeChildren<'a>,
}

struct KeyedDigestState {
    s1: RandomState,
    s2: RandomState,
    force_zero_for_test: bool,
}

impl KeyedDigestState {
    fn new_random() -> Self {
        Self {
            s1: RandomState::new(),
            s2: RandomState::new(),
            force_zero_for_test: false,
        }
    }

    #[cfg(test)]
    fn new_forced_collision() -> Self {
        Self {
            s1: RandomState::new(),
            s2: RandomState::new(),
            force_zero_for_test: true,
        }
    }

    fn hash_pair<F: Fn(&mut std::collections::hash_map::DefaultHasher)>(
        &self,
        feed: F,
    ) -> (u64, u64) {
        if self.force_zero_for_test {
            return (0, 0);
        }
        let mut h1 = self.s1.build_hasher();
        feed(&mut h1);
        let mut h2 = self.s2.build_hasher();
        feed(&mut h2);
        (h1.finish(), h2.finish())
    }
}

fn build_digest_table<'a>(
    root: &'a JsonValue,
    max_depth: usize,
    keys: &KeyedDigestState,
) -> Result<(Vec<DigestNode<'a>>, usize), FullPatchError> {
    enum Step<'a> {
        Enter(&'a JsonValue, usize),
        FinishArray(usize),
        FinishObject(usize),
    }

    let mut nodes: Vec<DigestNode<'a>> = Vec::new();
    let mut stack: Vec<Step<'a>> = vec![Step::Enter(root, 0)];
    let mut child_ids_stack: Vec<usize> = Vec::new();

    while let Some(step) = stack.pop() {
        match step {
            Step::Enter(val, depth_above) => match val {
                JsonValue::Null => {
                    let (h1, h2) = keys.hash_pair(|h| {
                        0u8.hash(h);
                    });
                    let id = nodes.len();
                    nodes.push(DigestNode {
                        value: val,
                        h1,
                        h2,
                        subtree_nodes: 1,
                        canonical_bytes: 4,
                        children: NodeChildren::Leaf,
                    });
                    child_ids_stack.push(id);
                }
                JsonValue::Bool(b) => {
                    let (h1, h2) = keys.hash_pair(|h| {
                        1u8.hash(h);
                        b.hash(h);
                    });
                    let id = nodes.len();
                    nodes.push(DigestNode {
                        value: val,
                        h1,
                        h2,
                        subtree_nodes: 1,
                        canonical_bytes: if *b { 4 } else { 5 },
                        children: NodeChildren::Leaf,
                    });
                    child_ids_stack.push(id);
                }
                JsonValue::Number(num) => {
                    let (h1, h2, canonical_bytes) = match num {
                        JsonNumber::Raw(raw) => {
                            let (a, b) = keys.hash_pair(|h| {
                                20u8.hash(h);
                                raw.as_bytes().hash(h);
                            });
                            (a, b, raw.len())
                        }
                        other => {
                            let mut buf = Vec::with_capacity(32);
                            other.write_canonical(&mut buf);
                            let (a, b) = keys.hash_pair(|h| {
                                21u8.hash(h);
                                buf.as_slice().hash(h);
                            });
                            (a, b, buf.len())
                        }
                    };
                    let id = nodes.len();
                    nodes.push(DigestNode {
                        value: val,
                        h1,
                        h2,
                        subtree_nodes: 1,
                        canonical_bytes,
                        children: NodeChildren::Leaf,
                    });
                    child_ids_stack.push(id);
                }
                JsonValue::String(s) => {
                    let (h1, h2) = keys.hash_pair(|h| {
                        3u8.hash(h);
                        s.as_bytes().hash(h);
                    });
                    let id = nodes.len();
                    nodes.push(DigestNode {
                        value: val,
                        h1,
                        h2,
                        subtree_nodes: 1,
                        canonical_bytes: 2usize.saturating_add(json_escaped_content_len(s)),
                        children: NodeChildren::Leaf,
                    });
                    child_ids_stack.push(id);
                }
                JsonValue::Array(items) => {
                    let d = depth_above + 1;
                    if d > max_depth {
                        return Err(FullPatchError::MaxDepthExceeded);
                    }
                    let id = nodes.len();
                    nodes.push(DigestNode {
                        value: val,
                        h1: 0,
                        h2: 0,
                        subtree_nodes: 1,
                        canonical_bytes: 2,
                        children: NodeChildren::Array(Vec::new()),
                    });
                    stack.push(Step::FinishArray(id));
                    for item in items.iter().rev() {
                        stack.push(Step::Enter(item, d));
                    }
                }
                JsonValue::Object(map) => {
                    let d = depth_above + 1;
                    if d > max_depth {
                        return Err(FullPatchError::MaxDepthExceeded);
                    }
                    let id = nodes.len();
                    nodes.push(DigestNode {
                        value: val,
                        h1: 0,
                        h2: 0,
                        subtree_nodes: 1,
                        canonical_bytes: 2,
                        children: NodeChildren::Object(Vec::new()),
                    });
                    stack.push(Step::FinishObject(id));
                    for v in map.values().rev() {
                        stack.push(Step::Enter(v, d));
                    }
                }
            },
            Step::FinishArray(id) => {
                let len = match nodes[id].value {
                    JsonValue::Array(a) => a.len(),
                    _ => unreachable!(),
                };
                let split_at = child_ids_stack.len() - len;
                let children = child_ids_stack.split_off(split_at);
                let mut total_nodes = 1usize;
                let mut canonical_bytes = 2usize.saturating_add(len.saturating_sub(1));
                for &cid in &children {
                    total_nodes = total_nodes.saturating_add(nodes[cid].subtree_nodes);
                    canonical_bytes = canonical_bytes.saturating_add(nodes[cid].canonical_bytes);
                }
                let (h1, h2) = keys.hash_pair(|h| {
                    4u8.hash(h);
                    len.hash(h);
                    for &cid in &children {
                        let cn = &nodes[cid];
                        cn.h1.hash(h);
                        cn.h2.hash(h);
                        cn.subtree_nodes.hash(h);
                    }
                });
                nodes[id].h1 = h1;
                nodes[id].h2 = h2;
                nodes[id].subtree_nodes = total_nodes;
                nodes[id].canonical_bytes = canonical_bytes;
                nodes[id].children = NodeChildren::Array(children);
                child_ids_stack.push(id);
            }
            Step::FinishObject(id) => {
                let map = match nodes[id].value {
                    JsonValue::Object(m) => m,
                    _ => unreachable!(),
                };
                let len = map.len();
                let split_at = child_ids_stack.len() - len;
                let child_ids = child_ids_stack.split_off(split_at);
                let mut entries: Vec<(&'a str, usize)> = Vec::with_capacity(len);
                let mut total_nodes = 1usize;
                let mut canonical_bytes = 2usize.saturating_add(len.saturating_sub(1));
                for ((k, _), cid) in map.iter().zip(child_ids) {
                    total_nodes = total_nodes.saturating_add(nodes[cid].subtree_nodes);
                    let key_wire = 3usize.saturating_add(json_escaped_content_len(k));
                    canonical_bytes = canonical_bytes
                        .saturating_add(key_wire)
                        .saturating_add(nodes[cid].canonical_bytes);
                    entries.push((k.as_str(), cid));
                }
                let (h1, h2) = keys.hash_pair(|h| {
                    5u8.hash(h);
                    len.hash(h);
                    for &(k, cid) in &entries {
                        k.as_bytes().hash(h);
                        let cn = &nodes[cid];
                        cn.h1.hash(h);
                        cn.h2.hash(h);
                        cn.subtree_nodes.hash(h);
                    }
                });
                nodes[id].h1 = h1;
                nodes[id].h2 = h2;
                nodes[id].subtree_nodes = total_nodes;
                nodes[id].canonical_bytes = canonical_bytes;
                nodes[id].children = NodeChildren::Object(entries);
                child_ids_stack.push(id);
            }
        }
    }

    let root_id = child_ids_stack.pop().expect("root node produced");
    Ok((nodes, root_id))
}

/// Pair-memoized exact canonical equality check on pre-digested node tables.
///
/// On a hash match with no collision (probability `1 - 2^-128`), `memo` stays
/// empty with zero allocation overhead. If a collision ever occurs, every
/// failed ancestor pair and every already-verified equal sub-container pair is
/// committed to `memo` so subsequent levels resolve in O(1), strictly preventing
/// quadratic re-verification even under forced collisions.
struct PairVerifier<'a> {
    from_nodes: &'a [DigestNode<'a>],
    to_nodes: &'a [DigestNode<'a>],
    memo: HashMap<(usize, usize), bool>,
}

impl<'a> PairVerifier<'a> {
    fn new(from_nodes: &'a [DigestNode<'a>], to_nodes: &'a [DigestNode<'a>]) -> Self {
        Self {
            from_nodes,
            to_nodes,
            memo: HashMap::new(),
        }
    }

    fn subtrees_equal(&mut self, root_u: usize, root_v: usize, visits: &mut usize) -> bool {
        let a = &self.from_nodes[root_u];
        let b = &self.to_nodes[root_v];
        if a.h1 != b.h1 || a.h2 != b.h2 || a.subtree_nodes != b.subtree_nodes {
            return false;
        }
        if let Some(&cached) = self.memo.get(&(root_u, root_v)) {
            return cached;
        }

        enum Step {
            Enter(usize, usize),
            Finish(usize, usize),
        }

        let mut stack: Vec<Step> = vec![Step::Enter(root_u, root_v)];
        let mut verified_true: Vec<(usize, usize)> = Vec::new();
        let mut equal = true;

        while let Some(step) = stack.pop() {
            match step {
                Step::Finish(u, v) => {
                    verified_true.push((u, v));
                }
                Step::Enter(u, v) => {
                    *visits = visits.saturating_add(1);
                    let nu = &self.from_nodes[u];
                    let nv = &self.to_nodes[v];
                    if nu.h1 != nv.h1 || nu.h2 != nv.h2 || nu.subtree_nodes != nv.subtree_nodes {
                        equal = false;
                        break;
                    }
                    if let Some(&cached) = self.memo.get(&(u, v)) {
                        if !cached {
                            equal = false;
                            break;
                        }
                        continue;
                    }
                    match (&nu.value, &nv.value) {
                        (JsonValue::Null, JsonValue::Null) => {}
                        (JsonValue::Bool(x), JsonValue::Bool(y)) => {
                            if x != y {
                                equal = false;
                                break;
                            }
                        }
                        (JsonValue::Number(x), JsonValue::Number(y)) => {
                            if x != y {
                                equal = false;
                                break;
                            }
                        }
                        (JsonValue::String(x), JsonValue::String(y)) => {
                            if x != y {
                                equal = false;
                                break;
                            }
                        }
                        (JsonValue::Array(_), JsonValue::Array(_)) => {
                            let NodeChildren::Array(cu) = &nu.children else {
                                unreachable!();
                            };
                            let NodeChildren::Array(cv) = &nv.children else {
                                unreachable!();
                            };
                            if cu.len() != cv.len() {
                                equal = false;
                                break;
                            }
                            stack.push(Step::Finish(u, v));
                            for (&xu, &xv) in cu.iter().zip(cv.iter()).rev() {
                                stack.push(Step::Enter(xu, xv));
                            }
                        }
                        (JsonValue::Object(_), JsonValue::Object(_)) => {
                            let NodeChildren::Object(cu) = &nu.children else {
                                unreachable!();
                            };
                            let NodeChildren::Object(cv) = &nv.children else {
                                unreachable!();
                            };
                            if cu.len() != cv.len() {
                                equal = false;
                                break;
                            }
                            let mut keys_match = true;
                            for (&(ku, _), &(kv, _)) in cu.iter().zip(cv.iter()) {
                                if ku != kv {
                                    keys_match = false;
                                    break;
                                }
                            }
                            if !keys_match {
                                equal = false;
                                break;
                            }
                            stack.push(Step::Finish(u, v));
                            for (&(_, xu), &(_, xv)) in cu.iter().zip(cv.iter()).rev() {
                                stack.push(Step::Enter(xu, xv));
                            }
                        }
                        _ => {
                            equal = false;
                            break;
                        }
                    }
                }
            }
        }

        if !equal {
            // Collision encountered: memoize verified sub-containers and all active ancestors.
            for pair in verified_true {
                self.memo.insert(pair, true);
            }
            self.memo.insert((root_u, root_v), false);
            for step in stack {
                if let Step::Finish(u, v) = step {
                    self.memo.insert((u, v), false);
                }
            }
        }

        equal
    }
}

// ---------------------------------------------------------------------------
// Bidirectional RFC 6902 diffing.
// ---------------------------------------------------------------------------

/// Default serialized output-byte cap for RFC 6902 diffing (256 MiB, aligned
/// with [`crate::ParserLimits::max_emitted_bytes`]).
pub const DEFAULT_DIFF_MAX_OUTPUT_BYTES: usize = 268_435_456;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiffOptions {
    pub max_depth: usize,
    pub max_ops: usize,
    pub emit_test_guards: bool,
    /// Cumulative canonical JSON output-byte cap across all emitted operations
    /// (including `inverse` operations when generating a [`BidirectionalPatch`]).
    pub max_output_bytes: usize,
}

impl Default for DiffOptions {
    fn default() -> Self {
        Self {
            max_depth: 256,
            max_ops: 1_000_000,
            emit_test_guards: false,
            max_output_bytes: DEFAULT_DIFF_MAX_OUTPUT_BYTES,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiffStats {
    pub from_nodes: usize,
    pub to_nodes: usize,
    pub node_visits: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BidirectionalPatch {
    pub forward: Vec<FullPatchOp>,
    pub inverse: Vec<FullPatchOp>,
}

impl BidirectionalPatch {
    pub fn write_canonical_json(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"{\"forward\":");
        write_full_patch_ops_json(&self.forward, out);
        out.extend_from_slice(b",\"inverse\":");
        write_full_patch_ops_json(&self.inverse, out);
        out.push(b'}');
    }

    pub fn to_canonical_json(&self) -> String {
        let mut out = Vec::new();
        self.write_canonical_json(&mut out);
        String::from_utf8(out).expect("BidirectionalPatch JSON is valid UTF-8")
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
fn rfc6901_and_json_escaped_key_segment_len(key: &str) -> usize {
    let mut len = 1usize; // leading '/'
    for b in key.bytes() {
        len += match b {
            b'~' | b'/' => 2,
            b'"' | b'\\' | 0x08 | 0x0C | b'\n' | b'\r' | b'\t' => 2,
            0x00..=0x1F => 6,
            _ => 1,
        };
    }
    len
}

fn append_index_pointer_segment(index: usize, out: &mut String) {
    out.push('/');
    let mut buf = Vec::with_capacity(20);
    write_u64_ascii(index as u64, &mut buf);
    out.push_str(std::str::from_utf8(&buf).expect("ASCII index"));
}

fn child_key_pointer(parent: &str, key: &str) -> String {
    let mut s = String::with_capacity(parent.len() + rfc6901_key_segment_len(key));
    s.push_str(parent);
    append_rfc6901_key_segment(key, &mut s);
    s
}

fn child_index_pointer(parent: &str, index: usize) -> String {
    let mut s = String::with_capacity(parent.len() + 21);
    s.push_str(parent);
    append_index_pointer_segment(index, &mut s);
    s
}

pub fn diff_rfc6902(
    from: &JsonValue,
    to: &JsonValue,
    opts: DiffOptions,
) -> Result<Vec<FullPatchOp>, FullPatchError> {
    let (ops, _) = diff_rfc6902_with_stats(from, to, opts)?;
    Ok(ops)
}

pub fn diff_rfc6902_with_stats(
    from: &JsonValue,
    to: &JsonValue,
    opts: DiffOptions,
) -> Result<(Vec<FullPatchOp>, DiffStats), FullPatchError> {
    let keys = KeyedDigestState::new_random();
    let (patch, stats) = diff_core(from, to, opts, false, &keys)?;
    Ok((patch.forward, stats))
}

pub fn diff_rfc6902_with_inverse(
    from: &JsonValue,
    to: &JsonValue,
    opts: DiffOptions,
) -> Result<BidirectionalPatch, FullPatchError> {
    let (patch, _) = diff_rfc6902_with_inverse_and_stats(from, to, opts)?;
    Ok(patch)
}

pub fn diff_rfc6902_with_inverse_and_stats(
    from: &JsonValue,
    to: &JsonValue,
    opts: DiffOptions,
) -> Result<(BidirectionalPatch, DiffStats), FullPatchError> {
    let keys = KeyedDigestState::new_random();
    diff_core(from, to, opts, true, &keys)
}

fn diff_core(
    from: &JsonValue,
    to: &JsonValue,
    opts: DiffOptions,
    build_inverse: bool,
    keys: &KeyedDigestState,
) -> Result<(BidirectionalPatch, DiffStats), FullPatchError> {
    let (from_nodes, from_root) = build_digest_table(from, opts.max_depth, keys)?;
    let (to_nodes, to_root) = build_digest_table(to, opts.max_depth, keys)?;

    let mut stats = DiffStats {
        from_nodes: from_nodes.len(),
        to_nodes: to_nodes.len(),
        node_visits: from_nodes.len().saturating_add(to_nodes.len()),
    };

    let initial_framing = if build_inverse { 27usize } else { 2usize };
    if initial_framing > opts.max_output_bytes {
        return Err(FullPatchError::MaxOutputBytesExceeded);
    }
    let mut output_bytes = initial_framing;

    let mut verifier = PairVerifier::new(&from_nodes, &to_nodes);
    let mut forward: Vec<FullPatchOp> = Vec::new();
    let mut inverse_groups: Vec<Vec<FullPatchOp>> = Vec::new();
    let mut inverse_op_count = 0usize;

    enum PathSeg<'a> {
        Root,
        Key(&'a str),
        Index(usize),
    }

    enum DiffTask<'a> {
        PopSegment {
            prev_ptr_len: usize,
            prev_esc_len: usize,
        },
        Compare {
            seg: PathSeg<'a>,
            u: usize,
            v: usize,
        },
        EmitAdd {
            seg: PathSeg<'a>,
            to_id: usize,
        },
        EmitRemove {
            seg: PathSeg<'a>,
            from_id: usize,
        },
        EmitReplace {
            seg: PathSeg<'a>,
            from_id: usize,
            to_id: usize,
        },
    }

    let op_esc_path_len = |cur_esc_len: usize, seg: &PathSeg<'_>| -> usize {
        match seg {
            PathSeg::Root => cur_esc_len,
            PathSeg::Key(k) => {
                cur_esc_len.saturating_add(rfc6901_and_json_escaped_key_segment_len(k))
            }
            PathSeg::Index(idx) => cur_esc_len
                .saturating_add(1)
                .saturating_add(ascii_usize_len(*idx)),
        }
    };

    let materialize_ptr = |cur_ptr: &str, seg: &PathSeg<'_>| -> String {
        match seg {
            PathSeg::Root => cur_ptr.to_owned(),
            PathSeg::Key(k) => child_key_pointer(cur_ptr, k),
            PathSeg::Index(idx) => child_index_pointer(cur_ptr, *idx),
        }
    };

    let charge_bytes = |running: &mut usize, delta: usize| -> Result<(), FullPatchError> {
        let next = running
            .checked_add(delta)
            .ok_or(FullPatchError::MaxOutputBytesExceeded)?;
        if next > opts.max_output_bytes {
            return Err(FullPatchError::MaxOutputBytesExceeded);
        }
        *running = next;
        Ok(())
    };

    let mut cur_ptr = String::new();
    let mut cur_ptr_esc_len = 0usize;
    let mut worklist: Vec<DiffTask<'_>> = vec![DiffTask::Compare {
        seg: PathSeg::Root,
        u: from_root,
        v: to_root,
    }];

    while let Some(task) = worklist.pop() {
        match task {
            DiffTask::PopSegment {
                prev_ptr_len,
                prev_esc_len,
            } => {
                cur_ptr.truncate(prev_ptr_len);
                cur_ptr_esc_len = prev_esc_len;
            }
            DiffTask::EmitAdd { seg, to_id } => {
                let inv_count_delta = if build_inverse {
                    if opts.emit_test_guards {
                        2usize
                    } else {
                        1usize
                    }
                } else {
                    0usize
                };
                if build_inverse {
                    let next_inv = inverse_op_count
                        .checked_add(inv_count_delta)
                        .ok_or(FullPatchError::MaxOpsExceeded)?;
                    if next_inv > opts.max_ops {
                        return Err(FullPatchError::MaxOpsExceeded);
                    }
                }
                if forward.len() >= opts.max_ops {
                    return Err(FullPatchError::MaxOpsExceeded);
                }

                let esc_path = op_esc_path_len(cur_ptr_esc_len, &seg);
                let new_bytes = to_nodes[to_id].canonical_bytes;
                let fwd_add_wire = 31usize
                    .checked_add(esc_path)
                    .and_then(|b| b.checked_add(new_bytes))
                    .ok_or(FullPatchError::MaxOutputBytesExceeded)?;
                let mut total_delta = if forward.is_empty() { 0usize } else { 1usize }
                    .checked_add(fwd_add_wire)
                    .ok_or(FullPatchError::MaxOutputBytesExceeded)?;

                if build_inverse {
                    let inv_rm_wire = 25usize
                        .checked_add(esc_path)
                        .ok_or(FullPatchError::MaxOutputBytesExceeded)?;
                    let inv_delta = if opts.emit_test_guards {
                        let inv_test_wire = 32usize
                            .checked_add(esc_path)
                            .and_then(|b| b.checked_add(new_bytes))
                            .ok_or(FullPatchError::MaxOutputBytesExceeded)?;
                        let lead_comma = if inverse_op_count == 0 {
                            0usize
                        } else {
                            1usize
                        };
                        lead_comma
                            .checked_add(inv_test_wire)
                            .and_then(|b| b.checked_add(1))
                            .and_then(|b| b.checked_add(inv_rm_wire))
                            .ok_or(FullPatchError::MaxOutputBytesExceeded)?
                    } else {
                        let lead_comma = if inverse_op_count == 0 {
                            0usize
                        } else {
                            1usize
                        };
                        lead_comma
                            .checked_add(inv_rm_wire)
                            .ok_or(FullPatchError::MaxOutputBytesExceeded)?
                    };
                    total_delta = total_delta
                        .checked_add(inv_delta)
                        .ok_or(FullPatchError::MaxOutputBytesExceeded)?;
                }

                charge_bytes(&mut output_bytes, total_delta)?;

                let ptr = materialize_ptr(&cur_ptr, &seg);
                let new_val = to_nodes[to_id].value;
                if build_inverse {
                    let mut inv = Vec::with_capacity(inv_count_delta);
                    if opts.emit_test_guards {
                        inv.push(FullPatchOp::Test {
                            path: ptr.clone(),
                            value: new_val.clone(),
                        });
                    }
                    inv.push(FullPatchOp::Remove { path: ptr.clone() });
                    inverse_op_count += inv.len();
                    inverse_groups.push(inv);
                }
                forward.push(FullPatchOp::Add {
                    path: ptr,
                    value: new_val.clone(),
                });
            }
            DiffTask::EmitRemove { seg, from_id } => {
                let fwd_count_delta = if opts.emit_test_guards {
                    2usize
                } else {
                    1usize
                };
                let next_fwd = forward
                    .len()
                    .checked_add(fwd_count_delta)
                    .ok_or(FullPatchError::MaxOpsExceeded)?;
                if next_fwd > opts.max_ops {
                    return Err(FullPatchError::MaxOpsExceeded);
                }
                if build_inverse && inverse_op_count >= opts.max_ops {
                    return Err(FullPatchError::MaxOpsExceeded);
                }

                let esc_path = op_esc_path_len(cur_ptr_esc_len, &seg);
                let old_bytes = from_nodes[from_id].canonical_bytes;
                let fwd_rm_wire = 25usize
                    .checked_add(esc_path)
                    .ok_or(FullPatchError::MaxOutputBytesExceeded)?;
                let mut total_delta = if opts.emit_test_guards {
                    let fwd_test_wire = 32usize
                        .checked_add(esc_path)
                        .and_then(|b| b.checked_add(old_bytes))
                        .ok_or(FullPatchError::MaxOutputBytesExceeded)?;
                    let lead_comma = if forward.is_empty() { 0usize } else { 1usize };
                    lead_comma
                        .checked_add(fwd_test_wire)
                        .and_then(|b| b.checked_add(1))
                        .and_then(|b| b.checked_add(fwd_rm_wire))
                        .ok_or(FullPatchError::MaxOutputBytesExceeded)?
                } else {
                    let lead_comma = if forward.is_empty() { 0usize } else { 1usize };
                    lead_comma
                        .checked_add(fwd_rm_wire)
                        .ok_or(FullPatchError::MaxOutputBytesExceeded)?
                };

                if build_inverse {
                    let inv_add_wire = 31usize
                        .checked_add(esc_path)
                        .and_then(|b| b.checked_add(old_bytes))
                        .ok_or(FullPatchError::MaxOutputBytesExceeded)?;
                    let lead_comma = if inverse_op_count == 0 {
                        0usize
                    } else {
                        1usize
                    };
                    total_delta = total_delta
                        .checked_add(lead_comma)
                        .and_then(|b| b.checked_add(inv_add_wire))
                        .ok_or(FullPatchError::MaxOutputBytesExceeded)?;
                }

                charge_bytes(&mut output_bytes, total_delta)?;

                let ptr = materialize_ptr(&cur_ptr, &seg);
                let old_val = from_nodes[from_id].value;
                if opts.emit_test_guards {
                    forward.push(FullPatchOp::Test {
                        path: ptr.clone(),
                        value: old_val.clone(),
                    });
                }
                forward.push(FullPatchOp::Remove { path: ptr.clone() });
                if build_inverse {
                    inverse_op_count += 1;
                    inverse_groups.push(vec![FullPatchOp::Add {
                        path: ptr,
                        value: old_val.clone(),
                    }]);
                }
            }
            DiffTask::EmitReplace {
                seg,
                from_id,
                to_id,
            } => {
                let count_delta = if opts.emit_test_guards {
                    2usize
                } else {
                    1usize
                };
                let next_fwd = forward
                    .len()
                    .checked_add(count_delta)
                    .ok_or(FullPatchError::MaxOpsExceeded)?;
                if next_fwd > opts.max_ops {
                    return Err(FullPatchError::MaxOpsExceeded);
                }
                if build_inverse {
                    let next_inv = inverse_op_count
                        .checked_add(count_delta)
                        .ok_or(FullPatchError::MaxOpsExceeded)?;
                    if next_inv > opts.max_ops {
                        return Err(FullPatchError::MaxOpsExceeded);
                    }
                }

                let esc_path = op_esc_path_len(cur_ptr_esc_len, &seg);
                let old_bytes = from_nodes[from_id].canonical_bytes;
                let new_bytes = to_nodes[to_id].canonical_bytes;
                let fwd_rep_wire = 35usize
                    .checked_add(esc_path)
                    .and_then(|b| b.checked_add(new_bytes))
                    .ok_or(FullPatchError::MaxOutputBytesExceeded)?;
                let mut total_delta = if opts.emit_test_guards {
                    let fwd_test_wire = 32usize
                        .checked_add(esc_path)
                        .and_then(|b| b.checked_add(old_bytes))
                        .ok_or(FullPatchError::MaxOutputBytesExceeded)?;
                    let lead_comma = if forward.is_empty() { 0usize } else { 1usize };
                    lead_comma
                        .checked_add(fwd_test_wire)
                        .and_then(|b| b.checked_add(1))
                        .and_then(|b| b.checked_add(fwd_rep_wire))
                        .ok_or(FullPatchError::MaxOutputBytesExceeded)?
                } else {
                    let lead_comma = if forward.is_empty() { 0usize } else { 1usize };
                    lead_comma
                        .checked_add(fwd_rep_wire)
                        .ok_or(FullPatchError::MaxOutputBytesExceeded)?
                };

                if build_inverse {
                    let inv_rep_wire = 35usize
                        .checked_add(esc_path)
                        .and_then(|b| b.checked_add(old_bytes))
                        .ok_or(FullPatchError::MaxOutputBytesExceeded)?;
                    let inv_delta = if opts.emit_test_guards {
                        let inv_test_wire = 32usize
                            .checked_add(esc_path)
                            .and_then(|b| b.checked_add(new_bytes))
                            .ok_or(FullPatchError::MaxOutputBytesExceeded)?;
                        let lead_comma = if inverse_op_count == 0 {
                            0usize
                        } else {
                            1usize
                        };
                        lead_comma
                            .checked_add(inv_test_wire)
                            .and_then(|b| b.checked_add(1))
                            .and_then(|b| b.checked_add(inv_rep_wire))
                            .ok_or(FullPatchError::MaxOutputBytesExceeded)?
                    } else {
                        let lead_comma = if inverse_op_count == 0 {
                            0usize
                        } else {
                            1usize
                        };
                        lead_comma
                            .checked_add(inv_rep_wire)
                            .ok_or(FullPatchError::MaxOutputBytesExceeded)?
                    };
                    total_delta = total_delta
                        .checked_add(inv_delta)
                        .ok_or(FullPatchError::MaxOutputBytesExceeded)?;
                }

                charge_bytes(&mut output_bytes, total_delta)?;

                let ptr = materialize_ptr(&cur_ptr, &seg);
                let old_val = from_nodes[from_id].value;
                let new_val = to_nodes[to_id].value;
                if opts.emit_test_guards {
                    forward.push(FullPatchOp::Test {
                        path: ptr.clone(),
                        value: old_val.clone(),
                    });
                }
                forward.push(FullPatchOp::Replace {
                    path: ptr.clone(),
                    value: new_val.clone(),
                });
                if build_inverse {
                    let mut inv = Vec::with_capacity(count_delta);
                    if opts.emit_test_guards {
                        inv.push(FullPatchOp::Test {
                            path: ptr.clone(),
                            value: new_val.clone(),
                        });
                    }
                    inv.push(FullPatchOp::Replace {
                        path: ptr,
                        value: old_val.clone(),
                    });
                    inverse_op_count += inv.len();
                    inverse_groups.push(inv);
                }
            }
            DiffTask::Compare { seg, u, v } => {
                stats.node_visits = stats.node_visits.saturating_add(1);
                if verifier.subtrees_equal(u, v, &mut stats.node_visits) {
                    continue;
                }

                match (&from_nodes[u].children, &to_nodes[v].children) {
                    (NodeChildren::Object(cu), NodeChildren::Object(cv)) => {
                        match seg {
                            PathSeg::Root => {}
                            PathSeg::Key(k) => {
                                worklist.push(DiffTask::PopSegment {
                                    prev_ptr_len: cur_ptr.len(),
                                    prev_esc_len: cur_ptr_esc_len,
                                });
                                append_rfc6901_key_segment(k, &mut cur_ptr);
                                cur_ptr_esc_len = cur_ptr_esc_len
                                    .saturating_add(rfc6901_and_json_escaped_key_segment_len(k));
                            }
                            PathSeg::Index(idx) => {
                                worklist.push(DiffTask::PopSegment {
                                    prev_ptr_len: cur_ptr.len(),
                                    prev_esc_len: cur_ptr_esc_len,
                                });
                                append_index_pointer_segment(idx, &mut cur_ptr);
                                cur_ptr_esc_len = cur_ptr_esc_len
                                    .saturating_add(1)
                                    .saturating_add(ascii_usize_len(idx));
                            }
                        }

                        let mut sub_tasks: Vec<DiffTask<'_>> =
                            Vec::with_capacity(cu.len().max(cv.len()));
                        let mut iu = 0usize;
                        let mut iv = 0usize;
                        while iu < cu.len() || iv < cv.len() {
                            match (cu.get(iu), cv.get(iv)) {
                                (Some(&(ku, cid_u)), Some(&(kv, cid_v))) => match ku.cmp(kv) {
                                    Ordering::Less => {
                                        sub_tasks.push(DiffTask::EmitRemove {
                                            seg: PathSeg::Key(ku),
                                            from_id: cid_u,
                                        });
                                        iu += 1;
                                    }
                                    Ordering::Greater => {
                                        sub_tasks.push(DiffTask::EmitAdd {
                                            seg: PathSeg::Key(kv),
                                            to_id: cid_v,
                                        });
                                        iv += 1;
                                    }
                                    Ordering::Equal => {
                                        sub_tasks.push(DiffTask::Compare {
                                            seg: PathSeg::Key(ku),
                                            u: cid_u,
                                            v: cid_v,
                                        });
                                        iu += 1;
                                        iv += 1;
                                    }
                                },
                                (Some(&(ku, cid_u)), None) => {
                                    sub_tasks.push(DiffTask::EmitRemove {
                                        seg: PathSeg::Key(ku),
                                        from_id: cid_u,
                                    });
                                    iu += 1;
                                }
                                (None, Some(&(kv, cid_v))) => {
                                    sub_tasks.push(DiffTask::EmitAdd {
                                        seg: PathSeg::Key(kv),
                                        to_id: cid_v,
                                    });
                                    iv += 1;
                                }
                                (None, None) => break,
                            }
                        }
                        for st in sub_tasks.into_iter().rev() {
                            worklist.push(st);
                        }
                    }
                    (NodeChildren::Array(cu), NodeChildren::Array(cv)) => {
                        match seg {
                            PathSeg::Root => {}
                            PathSeg::Key(k) => {
                                worklist.push(DiffTask::PopSegment {
                                    prev_ptr_len: cur_ptr.len(),
                                    prev_esc_len: cur_ptr_esc_len,
                                });
                                append_rfc6901_key_segment(k, &mut cur_ptr);
                                cur_ptr_esc_len = cur_ptr_esc_len
                                    .saturating_add(rfc6901_and_json_escaped_key_segment_len(k));
                            }
                            PathSeg::Index(idx) => {
                                worklist.push(DiffTask::PopSegment {
                                    prev_ptr_len: cur_ptr.len(),
                                    prev_esc_len: cur_ptr_esc_len,
                                });
                                append_index_pointer_segment(idx, &mut cur_ptr);
                                cur_ptr_esc_len = cur_ptr_esc_len
                                    .saturating_add(1)
                                    .saturating_add(ascii_usize_len(idx));
                            }
                        }

                        let n = cu.len();
                        let m = cv.len();
                        let mut prefix = 0usize;
                        while prefix < n && prefix < m {
                            stats.node_visits = stats.node_visits.saturating_add(1);
                            if verifier.subtrees_equal(
                                cu[prefix],
                                cv[prefix],
                                &mut stats.node_visits,
                            ) {
                                prefix += 1;
                            } else {
                                break;
                            }
                        }
                        let mut suffix = 0usize;
                        while suffix < n - prefix && suffix < m - prefix {
                            stats.node_visits = stats.node_visits.saturating_add(1);
                            if verifier.subtrees_equal(
                                cu[n - 1 - suffix],
                                cv[m - 1 - suffix],
                                &mut stats.node_visits,
                            ) {
                                suffix += 1;
                            } else {
                                break;
                            }
                        }

                        let from_mid = (n - suffix) - prefix;
                        let to_mid = (m - suffix) - prefix;
                        let overlap = from_mid.min(to_mid);

                        let mut sub_tasks: Vec<DiffTask<'_>> =
                            Vec::with_capacity(from_mid.max(to_mid));
                        // 1. Descend on overlapping interior indices.
                        for off in 0..overlap {
                            let idx = prefix + off;
                            sub_tasks.push(DiffTask::Compare {
                                seg: PathSeg::Index(idx),
                                u: cu[idx],
                                v: cv[idx],
                            });
                        }
                        // 2. Remove excess elements from highest index down to lowest.
                        if from_mid > overlap {
                            for off in (overlap..from_mid).rev() {
                                let idx = prefix + off;
                                sub_tasks.push(DiffTask::EmitRemove {
                                    seg: PathSeg::Index(idx),
                                    from_id: cu[idx],
                                });
                            }
                        }
                        // 3. Insert new tail elements from lowest index up to highest.
                        if to_mid > overlap {
                            for off in overlap..to_mid {
                                let idx = prefix + off;
                                sub_tasks.push(DiffTask::EmitAdd {
                                    seg: PathSeg::Index(idx),
                                    to_id: cv[idx],
                                });
                            }
                        }
                        for st in sub_tasks.into_iter().rev() {
                            worklist.push(st);
                        }
                    }
                    _ => {
                        worklist.push(DiffTask::EmitReplace {
                            seg,
                            from_id: u,
                            to_id: v,
                        });
                    }
                }
            }
        }
    }

    let mut inverse = Vec::with_capacity(inverse_op_count);
    if build_inverse {
        for group in inverse_groups.into_iter().rev() {
            inverse.extend(group);
        }
    }

    Ok((BidirectionalPatch { forward, inverse }, stats))
}

// ---------------------------------------------------------------------------
// RFC 7396 JSON Merge Patch.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MergePatchLimits {
    pub max_depth: usize,
    pub max_doc_bytes: usize,
}

impl Default for MergePatchLimits {
    fn default() -> Self {
        Self {
            max_depth: 256,
            max_doc_bytes: 134_217_728, // 128 MiB
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MergePatchNullPolicy {
    /// Reject any explicit `null` object member at any depth inside an emitted
    /// merge-patch object with [`FullPatchError::MergePatchNullValueAmbiguity`].
    /// Preserves the exact round-trip theorem `apply_merge_patch(from, generate_merge_patch(from, to)) == to`.
    #[default]
    RejectExplicitNull,
    /// Recursively omit object members whose target value is `null` inside
    /// emitted merge-patch objects (lossy for explicit object-member `null`s).
    DropExplicitNull,
}

/// Iterative RFC 7396 §2 JSON Merge Patch application with depth and output byte bounds.
pub fn apply_merge_patch(
    target: &JsonValue,
    patch: &JsonValue,
    limits: MergePatchLimits,
) -> Result<JsonValue, FullPatchError> {
    enum Step<'a> {
        Enter {
            target: Option<&'a JsonValue>,
            patch: &'a JsonValue,
            depth_above: usize,
        },
        CloneExisting {
            value: &'a JsonValue,
            depth_above: usize,
        },
        FinishObject {
            keys: Vec<String>,
        },
    }

    let mut stack: Vec<Step<'_>> = vec![Step::Enter {
        target: Some(target),
        patch,
        depth_above: 0,
    }];
    let mut results: Vec<JsonValue> = Vec::new();
    let mut running_bytes = 0usize;

    let add_bytes = |running: &mut usize, delta: usize| -> Result<(), FullPatchError> {
        let next = running
            .checked_add(delta)
            .ok_or(FullPatchError::MaxDocBytesExceeded)?;
        if next > limits.max_doc_bytes {
            return Err(FullPatchError::MaxDocBytesExceeded);
        }
        *running = next;
        Ok(())
    };

    while let Some(step) = stack.pop() {
        match step {
            Step::CloneExisting { value, depth_above } => {
                if depth_above + value.container_depth() > limits.max_depth {
                    return Err(FullPatchError::MaxDepthExceeded);
                }
                add_bytes(&mut running_bytes, value.canonical_utf8_len())?;
                results.push(value.clone());
            }
            Step::Enter {
                target: tgt,
                patch: pch,
                depth_above,
            } => {
                if let JsonValue::Object(patch_map) = pch {
                    let next_depth = depth_above + 1;
                    if next_depth > limits.max_depth {
                        return Err(FullPatchError::MaxDepthExceeded);
                    }
                    let tgt_map = tgt.and_then(JsonValue::as_object);

                    // Collect surviving keys in sorted order by merging tgt_map and patch_map.
                    let mut keys: Vec<String> = Vec::new();
                    let mut child_steps: Vec<Step<'_>> = Vec::new();

                    let mut keys_iter_t =
                        tgt_map.map(|m| m.iter()).into_iter().flatten().peekable();
                    let mut keys_iter_p = patch_map.iter().peekable();

                    loop {
                        match (keys_iter_t.peek(), keys_iter_p.peek()) {
                            (Some(&(kt, vt)), Some(&(kp, vp))) => match kt.cmp(kp) {
                                Ordering::Less => {
                                    keys.push(kt.clone());
                                    child_steps.push(Step::CloneExisting {
                                        value: vt,
                                        depth_above: next_depth,
                                    });
                                    keys_iter_t.next();
                                }
                                Ordering::Greater => {
                                    if !matches!(vp, JsonValue::Null) {
                                        keys.push(kp.clone());
                                        child_steps.push(Step::Enter {
                                            target: None,
                                            patch: vp,
                                            depth_above: next_depth,
                                        });
                                    }
                                    keys_iter_p.next();
                                }
                                Ordering::Equal => {
                                    if !matches!(vp, JsonValue::Null) {
                                        keys.push(kp.clone());
                                        child_steps.push(Step::Enter {
                                            target: Some(vt),
                                            patch: vp,
                                            depth_above: next_depth,
                                        });
                                    }
                                    keys_iter_t.next();
                                    keys_iter_p.next();
                                }
                            },
                            (Some(&(kt, vt)), None) => {
                                keys.push(kt.clone());
                                child_steps.push(Step::CloneExisting {
                                    value: vt,
                                    depth_above: next_depth,
                                });
                                keys_iter_t.next();
                            }
                            (None, Some(&(kp, vp))) => {
                                if !matches!(vp, JsonValue::Null) {
                                    keys.push(kp.clone());
                                    child_steps.push(Step::Enter {
                                        target: None,
                                        patch: vp,
                                        depth_above: next_depth,
                                    });
                                }
                                keys_iter_p.next();
                            }
                            (None, None) => break,
                        }
                    }

                    // Account for `{` + `}` + commas + `"key":` overheads up front.
                    let mut overhead = 2usize;
                    if keys.len() > 1 {
                        overhead = overhead.saturating_add(keys.len() - 1);
                    }
                    for k in &keys {
                        overhead = overhead.saturating_add(2 + json_escaped_content_len(k) + 1);
                    }
                    add_bytes(&mut running_bytes, overhead)?;

                    stack.push(Step::FinishObject { keys });
                    for cs in child_steps.into_iter().rev() {
                        stack.push(cs);
                    }
                } else {
                    if depth_above + pch.container_depth() > limits.max_depth {
                        return Err(FullPatchError::MaxDepthExceeded);
                    }
                    add_bytes(&mut running_bytes, pch.canonical_utf8_len())?;
                    results.push(pch.clone());
                }
            }
            Step::FinishObject { keys } => {
                let split_at = results.len() - keys.len();
                let vals = results.split_off(split_at);
                let mut map = BTreeMap::new();
                for (k, v) in keys.into_iter().zip(vals) {
                    map.insert(k, v);
                }
                results.push(JsonValue::Object(map));
            }
        }
    }

    Ok(results.pop().expect("merge patch produces root value"))
}

/// Iterative linear-time RFC 7396 JSON Merge Patch generator backed by
/// randomly keyed 128-bit structural digests and pair-memoized equality verification.
pub fn generate_merge_patch(
    from: &JsonValue,
    to: &JsonValue,
    limits: MergePatchLimits,
    null_policy: MergePatchNullPolicy,
) -> Result<JsonValue, FullPatchError> {
    let keys = KeyedDigestState::new_random();
    let (patch, _) = generate_merge_patch_core(from, to, limits, null_policy, &keys)?;
    Ok(patch)
}

fn generate_merge_patch_core(
    from: &JsonValue,
    to: &JsonValue,
    limits: MergePatchLimits,
    null_policy: MergePatchNullPolicy,
    keys: &KeyedDigestState,
) -> Result<(JsonValue, DiffStats), FullPatchError> {
    let (from_nodes, from_root) = build_digest_table(from, limits.max_depth, keys)?;
    let (to_nodes, to_root) = build_digest_table(to, limits.max_depth, keys)?;

    let mut stats = DiffStats {
        from_nodes: from_nodes.len(),
        to_nodes: to_nodes.len(),
        node_visits: from_nodes.len().saturating_add(to_nodes.len()),
    };
    let mut verifier = PairVerifier::new(&from_nodes, &to_nodes);

    enum Step {
        Enter {
            from_id: Option<usize>,
            to_id: usize,
            ptr: String,
            depth_above: usize,
        },
        EmitLiteral(JsonValue),
        FinishObject {
            keys: Vec<String>,
        },
    }

    let mut stack: Vec<Step> = vec![Step::Enter {
        from_id: Some(from_root),
        to_id: to_root,
        ptr: String::new(),
        depth_above: 0,
    }];
    let mut results: Vec<JsonValue> = Vec::new();
    let mut running_bytes = 0usize;

    let add_bytes = |running: &mut usize, delta: usize| -> Result<(), FullPatchError> {
        let next = running
            .checked_add(delta)
            .ok_or(FullPatchError::MaxDocBytesExceeded)?;
        if next > limits.max_doc_bytes {
            return Err(FullPatchError::MaxDocBytesExceeded);
        }
        *running = next;
        Ok(())
    };

    while let Some(step) = stack.pop() {
        match step {
            Step::EmitLiteral(val) => {
                add_bytes(&mut running_bytes, val.canonical_utf8_len())?;
                results.push(val);
            }
            Step::Enter {
                from_id,
                to_id,
                ptr,
                depth_above,
            } => {
                stats.node_visits = stats.node_visits.saturating_add(1);
                let to_node = &to_nodes[to_id];
                match &to_node.children {
                    NodeChildren::Object(to_entries) => {
                        let next_depth = depth_above + 1;
                        if next_depth > limits.max_depth {
                            return Err(FullPatchError::MaxDepthExceeded);
                        }
                        let from_entries_opt =
                            from_id.and_then(|fid| match &from_nodes[fid].children {
                                NodeChildren::Object(entries) => Some(entries.as_slice()),
                                _ => None,
                            });
                        let from_entries: &[(&str, usize)] = from_entries_opt.unwrap_or(&[]);

                        let mut patch_keys: Vec<String> = Vec::new();
                        let mut child_steps: Vec<Step> = Vec::new();

                        let mut iu = 0usize;
                        let mut iv = 0usize;
                        while iu < from_entries.len() || iv < to_entries.len() {
                            match (from_entries.get(iu), to_entries.get(iv)) {
                                (Some(&(ku, _)), Some(&(kv, cid_v))) => match ku.cmp(kv) {
                                    Ordering::Less => {
                                        patch_keys.push(ku.to_owned());
                                        child_steps.push(Step::EmitLiteral(JsonValue::Null));
                                        iu += 1;
                                    }
                                    Ordering::Greater => {
                                        let child_ptr = child_key_pointer(&ptr, kv);
                                        if matches!(to_nodes[cid_v].value, JsonValue::Null) {
                                            match null_policy {
                                                MergePatchNullPolicy::RejectExplicitNull => {
                                                    return Err(
                                                        FullPatchError::MergePatchNullValueAmbiguity {
                                                            path: child_ptr,
                                                        },
                                                    );
                                                }
                                                MergePatchNullPolicy::DropExplicitNull => {}
                                            }
                                        } else {
                                            patch_keys.push(kv.to_owned());
                                            child_steps.push(Step::Enter {
                                                from_id: None,
                                                to_id: cid_v,
                                                ptr: child_ptr,
                                                depth_above: next_depth,
                                            });
                                        }
                                        iv += 1;
                                    }
                                    Ordering::Equal => {
                                        let cid_u = from_entries[iu].1;
                                        if !verifier.subtrees_equal(
                                            cid_u,
                                            cid_v,
                                            &mut stats.node_visits,
                                        ) {
                                            let child_ptr = child_key_pointer(&ptr, kv);
                                            if matches!(to_nodes[cid_v].value, JsonValue::Null) {
                                                match null_policy {
                                                    MergePatchNullPolicy::RejectExplicitNull => {
                                                        return Err(
                                                            FullPatchError::MergePatchNullValueAmbiguity {
                                                                path: child_ptr,
                                                            },
                                                        );
                                                    }
                                                    MergePatchNullPolicy::DropExplicitNull => {}
                                                }
                                            } else {
                                                patch_keys.push(kv.to_owned());
                                                child_steps.push(Step::Enter {
                                                    from_id: Some(cid_u),
                                                    to_id: cid_v,
                                                    ptr: child_ptr,
                                                    depth_above: next_depth,
                                                });
                                            }
                                        }
                                        iu += 1;
                                        iv += 1;
                                    }
                                },
                                (Some(&(ku, _)), None) => {
                                    patch_keys.push(ku.to_owned());
                                    child_steps.push(Step::EmitLiteral(JsonValue::Null));
                                    iu += 1;
                                }
                                (None, Some(&(kv, cid_v))) => {
                                    let child_ptr = child_key_pointer(&ptr, kv);
                                    if matches!(to_nodes[cid_v].value, JsonValue::Null) {
                                        match null_policy {
                                            MergePatchNullPolicy::RejectExplicitNull => {
                                                return Err(
                                                    FullPatchError::MergePatchNullValueAmbiguity {
                                                        path: child_ptr,
                                                    },
                                                );
                                            }
                                            MergePatchNullPolicy::DropExplicitNull => {}
                                        }
                                    } else {
                                        patch_keys.push(kv.to_owned());
                                        child_steps.push(Step::Enter {
                                            from_id: None,
                                            to_id: cid_v,
                                            ptr: child_ptr,
                                            depth_above: next_depth,
                                        });
                                    }
                                    iv += 1;
                                }
                                (None, None) => break,
                            }
                        }

                        let mut overhead = 2usize;
                        if patch_keys.len() > 1 {
                            overhead = overhead.saturating_add(patch_keys.len() - 1);
                        }
                        for k in &patch_keys {
                            overhead = overhead.saturating_add(2 + json_escaped_content_len(k) + 1);
                        }
                        add_bytes(&mut running_bytes, overhead)?;

                        stack.push(Step::FinishObject { keys: patch_keys });
                        for cs in child_steps.into_iter().rev() {
                            stack.push(cs);
                        }
                    }
                    _ => {
                        let val = to_node.value;
                        add_bytes(&mut running_bytes, val.canonical_utf8_len())?;
                        results.push(val.clone());
                    }
                }
            }
            Step::FinishObject { keys: obj_keys } => {
                let split_at = results.len() - obj_keys.len();
                let vals = results.split_off(split_at);
                let mut map = BTreeMap::new();
                for (k, v) in obj_keys.into_iter().zip(vals) {
                    map.insert(k, v);
                }
                results.push(JsonValue::Object(map));
            }
        }
    }

    Ok((
        results.pop().expect("merge patch generation produces root"),
        stats,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value::{disable_and_read_test_clone_stats, reset_and_enable_test_clone_stats};

    fn make_deep_array_chain(depth: usize, leaf: JsonValue) -> JsonValue {
        let mut curr = leaf;
        for _ in 0..depth {
            curr = JsonValue::Array(vec![curr]);
        }
        curr
    }

    fn make_wide_tree(nodes: usize) -> JsonValue {
        let mut arr = Vec::with_capacity(nodes);
        for i in 0..nodes {
            arr.push(JsonValue::Number(JsonNumber::U64(i as u64)));
        }
        JsonValue::Array(arr)
    }

    #[test]
    fn canonical_decimal_exact_normalization_and_huge_exponents() {
        let a = CanonicalDecimal::from_json_number(&JsonNumber::F64(0.1));
        let b = CanonicalDecimal::parse_rfc8259_lexeme("0.1").unwrap();
        assert_eq!(cmp_canonical_decimal(&a, &b), Ordering::Equal);
        assert_eq!(a.to_canonical_string(), "0.1");

        let one_i = CanonicalDecimal::from_json_number(&JsonNumber::U64(1));
        let one_f = CanonicalDecimal::parse_rfc8259_lexeme("1.0").unwrap();
        let one_e = CanonicalDecimal::parse_rfc8259_lexeme("1e0").unwrap();
        let ten_em1 = CanonicalDecimal::parse_rfc8259_lexeme("10e-1").unwrap();
        assert_eq!(cmp_canonical_decimal(&one_i, &one_f), Ordering::Equal);
        assert_eq!(cmp_canonical_decimal(&one_i, &one_e), Ordering::Equal);
        assert_eq!(cmp_canonical_decimal(&one_i, &ten_em1), Ordering::Equal);
        assert!(is_mathematical_integer(&ten_em1));

        let neg_zero = CanonicalDecimal::from_json_number(&JsonNumber::F64(-0.0));
        let pos_zero = CanonicalDecimal::from_json_number(&JsonNumber::U64(0));
        assert_eq!(cmp_canonical_decimal(&neg_zero, &pos_zero), Ordering::Equal);
        assert!(is_mathematical_integer(&neg_zero));

        let raw_big = CanonicalDecimal::parse_rfc8259_lexeme("9007199254740993").unwrap();
        let u64_big = CanonicalDecimal::from_json_number(&JsonNumber::U64(9_007_199_254_740_993));
        let raw_prev = CanonicalDecimal::parse_rfc8259_lexeme("9007199254740992").unwrap();
        assert_eq!(cmp_canonical_decimal(&raw_big, &u64_big), Ordering::Equal);
        assert_eq!(
            cmp_canonical_decimal(&raw_big, &raw_prev),
            Ordering::Greater
        );

        let e400_a = CanonicalDecimal::parse_rfc8259_lexeme("1e400").unwrap();
        let e400_b = CanonicalDecimal::parse_rfc8259_lexeme("10e399").unwrap();
        assert_eq!(cmp_canonical_decimal(&e400_a, &e400_b), Ordering::Equal);
        assert!(is_mathematical_integer(&e400_a));
        assert_eq!(e400_a.to_canonical_string(), "1e+400");

        let em400 = CanonicalDecimal::parse_rfc8259_lexeme("1e-400").unwrap();
        assert!(!is_mathematical_integer(&em400));

        // 4,000-digit exponent carry test without overflow.
        let exp_a = format!("1e{}", "9".repeat(4000));
        let exp_b = format!("10e{}8", "9".repeat(3999));
        let dec_a = CanonicalDecimal::parse_rfc8259_lexeme(&exp_a).unwrap();
        let dec_b = CanonicalDecimal::parse_rfc8259_lexeme(&exp_b).unwrap();
        assert_eq!(cmp_canonical_decimal(&dec_a, &dec_b), Ordering::Equal);
        assert!(is_mathematical_integer(&dec_a));
    }

    #[test]
    fn forced_digest_collision_stays_linear_and_exact_for_diff_and_merge_patch() {
        let depth = 256;
        let from_doc = JsonValue::Array(vec![
            make_deep_array_chain(depth, JsonValue::Number(JsonNumber::U64(1))),
            make_deep_array_chain(depth, JsonValue::Number(JsonNumber::U64(2))),
        ]);
        let to_doc = JsonValue::Array(vec![
            make_deep_array_chain(depth, JsonValue::Number(JsonNumber::U64(1))),
            make_deep_array_chain(depth, JsonValue::Number(JsonNumber::U64(9))),
        ]);

        let forced = KeyedDigestState::new_forced_collision();
        let opts = DiffOptions {
            max_depth: 512,
            max_ops: 1000,
            emit_test_guards: false,
            ..DiffOptions::default()
        };
        let (bidir, stats) = diff_core(&from_doc, &to_doc, opts, true, &forced).unwrap();
        assert_eq!(bidir.forward.len(), 1);
        assert!(
            stats.node_visits <= 4 * (stats.from_nodes + stats.to_nodes),
            "forced collision diff exceeded linear visits: {:?}",
            stats
        );
        let applied = apply_full_patch(
            &from_doc,
            &bidir.forward,
            FullPatchLimits {
                replay: ReplayLimits {
                    max_depth: 512,
                    ..ReplayLimits::default()
                },
                ..FullPatchLimits::default()
            },
        )
        .unwrap();
        assert_eq!(applied.to_canonical_json(), to_doc.to_canonical_json());

        // Forced collision on merge-patch generation for deeply nested objects.
        let mut obj_from = JsonValue::Number(JsonNumber::U64(1));
        let mut obj_to = JsonValue::Number(JsonNumber::U64(2));
        for _ in 0..depth {
            let mut mf = BTreeMap::new();
            mf.insert("k".to_owned(), obj_from);
            obj_from = JsonValue::Object(mf);
            let mut mt = BTreeMap::new();
            mt.insert("k".to_owned(), obj_to);
            obj_to = JsonValue::Object(mt);
        }
        let merge_limits = MergePatchLimits {
            max_depth: 512,
            max_doc_bytes: 1_048_576,
        };
        let (mp, mp_stats) = generate_merge_patch_core(
            &obj_from,
            &obj_to,
            merge_limits,
            MergePatchNullPolicy::RejectExplicitNull,
            &forced,
        )
        .unwrap();
        assert!(
            mp_stats.node_visits <= 4 * (mp_stats.from_nodes + mp_stats.to_nodes),
            "forced collision merge patch exceeded linear visits: {:?}",
            mp_stats
        );
        let merged = apply_merge_patch(&obj_from, &mp, merge_limits).unwrap();
        assert_eq!(merged.to_canonical_json(), obj_to.to_canonical_json());
    }

    #[test]
    fn clone_tracker_cross_checks_copy_churn_and_zero_clone_moves() {
        // 1. Copy-overwrite churn: 64 KiB string, 200 copies, cap 262_144 bytes.
        let payload = "x".repeat(65_536);
        let mut root_map = BTreeMap::new();
        root_map.insert("a".to_owned(), JsonValue::String(payload));
        root_map.insert("b".to_owned(), JsonValue::Number(JsonNumber::U64(0)));
        let doc = JsonValue::Object(root_map);
        let initial_canon = doc.to_canonical_json();
        let limits = FullPatchLimits {
            max_tx_cloned_bytes: Some(262_144),
            ..FullPatchLimits::default()
        };
        let mut engine = FullPatchEngine::new(doc, limits).unwrap();
        let ops: Vec<FullPatchOp> = (0..200)
            .map(|_| FullPatchOp::Copy {
                from: "/a".to_owned(),
                path: "/b".to_owned(),
            })
            .collect();

        reset_and_enable_test_clone_stats();
        let err = engine.apply_ops(&ops).unwrap_err();
        let actual_clones = disable_and_read_test_clone_stats();

        assert_eq!(err, FullPatchError::MaxTxClonedBytesExceeded);
        assert_eq!(engine.document().to_canonical_json(), initial_canon);
        let stats = engine.last_tx_stats();
        assert!(stats.cloned_bytes <= 262_144);
        assert_eq!(stats.cloned_nodes, actual_clones.cloned_nodes);
        assert!(actual_clones.cloned_string_bytes <= 262_144);

        // 2. Copy + remove churn.
        let mut map2 = BTreeMap::new();
        map2.insert("a".to_owned(), JsonValue::String("y".repeat(65_536)));
        let doc2 = JsonValue::Object(map2);
        let canon2 = doc2.to_canonical_json();
        let mut engine2 = FullPatchEngine::new(doc2, limits).unwrap();
        let mut ops2 = Vec::with_capacity(400);
        for _ in 0..200 {
            ops2.push(FullPatchOp::Copy {
                from: "/a".to_owned(),
                path: "/tmp".to_owned(),
            });
            ops2.push(FullPatchOp::Remove {
                path: "/tmp".to_owned(),
            });
        }
        reset_and_enable_test_clone_stats();
        let err2 = engine2.apply_ops(&ops2).unwrap_err();
        let actual2 = disable_and_read_test_clone_stats();
        assert_eq!(err2, FullPatchError::MaxTxClonedBytesExceeded);
        assert_eq!(engine2.document().to_canonical_json(), canon2);
        assert!(engine2.last_tx_stats().cloned_bytes <= 262_144);
        assert_eq!(engine2.last_tx_stats().cloned_nodes, actual2.cloned_nodes);
        assert!(actual2.cloned_string_bytes <= 262_144);

        // 3. Same-depth move ping-pong: 0 clones AND 0 traversal nodes.
        let mut map3 = BTreeMap::new();
        map3.insert("a".to_owned(), make_wide_tree(10_000));
        let doc3 = JsonValue::Object(map3);
        let mut engine3 = FullPatchEngine::new(doc3, FullPatchLimits::default()).unwrap();
        let mut ops3 = Vec::with_capacity(1_000);
        for _ in 0..500 {
            ops3.push(FullPatchOp::Move {
                from: "/a".to_owned(),
                path: "/b".to_owned(),
            });
            ops3.push(FullPatchOp::Move {
                from: "/b".to_owned(),
                path: "/a".to_owned(),
            });
        }
        reset_and_enable_test_clone_stats();
        engine3.apply_ops(&ops3).unwrap();
        let actual3 = disable_and_read_test_clone_stats();
        assert_eq!(actual3.cloned_nodes, 0);
        assert_eq!(engine3.last_tx_stats().cloned_nodes, 0);
        assert_eq!(engine3.last_tx_stats().traversal_nodes, 0);

        // 4. Root-target move rollback restores moved value with 0 clones.
        let mut inner = BTreeMap::new();
        inner.insert("c".to_owned(), JsonValue::Number(JsonNumber::U64(2)));
        let mut map4 = BTreeMap::new();
        map4.insert("a".to_owned(), JsonValue::Number(JsonNumber::U64(1)));
        map4.insert("b".to_owned(), JsonValue::Object(inner));
        let doc4 = JsonValue::Object(map4);
        let canon4 = doc4.to_canonical_json();
        let orig_bytes4 = doc4.canonical_utf8_len();
        let mut engine4 = FullPatchEngine::new(doc4, FullPatchLimits::default()).unwrap();
        let ops4 = vec![
            FullPatchOp::Move {
                from: "/b".to_owned(),
                path: String::new(),
            },
            FullPatchOp::Test {
                path: "/c".to_owned(),
                value: JsonValue::Number(JsonNumber::U64(999)),
            },
        ];
        reset_and_enable_test_clone_stats();
        let err4 = engine4.apply_ops(&ops4).unwrap_err();
        let actual4 = disable_and_read_test_clone_stats();
        assert_eq!(
            err4,
            FullPatchError::TestFailed {
                op_index: 1,
                path: "/c".to_owned()
            }
        );
        assert_eq!(actual4.cloned_nodes, 0);
        assert_eq!(engine4.document().to_canonical_json(), canon4);
        assert_eq!(engine4.document_bytes(), orig_bytes4);
        assert_eq!(engine4.ops_applied(), 0);
        assert!(engine4.last_tx_stats().traversal_nodes > 0);
    }
}
