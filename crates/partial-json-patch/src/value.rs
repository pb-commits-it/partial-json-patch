//! JSON value model, numeric representations, ECMA-262 canonical float/JSON
//! serialization, iterative Drop/Clone/PartialEq/depth, and VerifiedDocument.

use std::collections::BTreeMap;

/// Numeric value representation across `NumberMode` policies.
#[derive(Debug, Clone)]
pub enum JsonNumber {
    U64(u64),
    I64(i64),
    F64(f64),
    Raw(Box<str>),
}

impl JsonNumber {
    /// Formats a finite `f64` identically to ECMA-262 §6.1.6.1.20 `Number::toString`,
    /// except `-0.0` is preserved as `"-0"`.
    pub fn format_ecma_f64(value: f64, out: &mut Vec<u8>) {
        debug_assert!(value.is_finite(), "JsonNumber::F64 must be finite");
        if value == 0.0 {
            if value.is_sign_negative() {
                out.extend_from_slice(b"-0");
            } else {
                out.push(b'0');
            }
            return;
        }

        if value.is_sign_negative() {
            out.push(b'-');
        }
        let abs_val = value.abs();
        let sci = format!("{:e}", abs_val);
        let e_pos = sci.find('e').expect("LowerExp always writes 'e'");
        let mantissa = &sci[..e_pos];
        let exp: i32 = sci[e_pos + 1..]
            .parse()
            .expect("LowerExp exponent is valid i32");

        let mut digits = Vec::with_capacity(mantissa.len());
        for b in mantissa.bytes() {
            if b != b'.' {
                digits.push(b);
            }
        }
        while digits.len() > 1 && digits.last() == Some(&b'0') {
            digits.pop();
        }

        let k = digits.len() as i32;
        let n = exp + 1;

        if k <= n && n <= 21 {
            out.extend_from_slice(&digits);
            for _ in 0..(n - k) {
                out.push(b'0');
            }
        } else if 0 < n && n < k {
            let split = n as usize;
            out.extend_from_slice(&digits[..split]);
            out.push(b'.');
            out.extend_from_slice(&digits[split..]);
        } else if (-5..=0).contains(&n) {
            out.extend_from_slice(b"0.");
            for _ in 0..(-n) {
                out.push(b'0');
            }
            out.extend_from_slice(&digits);
        } else {
            out.push(digits[0]);
            if digits.len() > 1 {
                out.push(b'.');
                out.extend_from_slice(&digits[1..]);
            }
            out.push(b'e');
            if exp >= 0 {
                out.push(b'+');
            } else {
                out.push(b'-');
            }
            out.extend_from_slice(exp.unsigned_abs().to_string().as_bytes());
        }
    }

    pub fn write_canonical(&self, out: &mut Vec<u8>) {
        match self {
            Self::U64(u) => write_u64_ascii(*u, out),
            Self::I64(i) => write_i64_ascii(*i, out),
            Self::F64(f) => Self::format_ecma_f64(*f, out),
            Self::Raw(raw) => out.extend_from_slice(raw.as_bytes()),
        }
    }

    pub fn canonical_utf8_len(&self) -> usize {
        match self {
            Self::U64(u) => ascii_u64_len(*u),
            Self::I64(i) => ascii_i64_len(*i),
            Self::F64(f) => {
                let mut scratch = Vec::with_capacity(24);
                Self::format_ecma_f64(*f, &mut scratch);
                scratch.len()
            }
            Self::Raw(raw) => raw.len(),
        }
    }

    pub fn as_f64_lossy(&self) -> Option<f64> {
        match self {
            Self::U64(u) => Some(*u as f64),
            Self::I64(i) => Some(*i as f64),
            Self::F64(f) => Some(*f),
            Self::Raw(s) => s.parse::<f64>().ok().filter(|f| f.is_finite()),
        }
    }
}

impl PartialEq for JsonNumber {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::U64(a), Self::U64(b)) => a == b,
            (Self::I64(a), Self::I64(b)) => a == b,
            (Self::U64(a), Self::I64(b)) => *b >= 0 && *a == (*b as u64),
            (Self::I64(a), Self::U64(b)) => *a >= 0 && (*a as u64) == *b,
            (Self::F64(a), Self::F64(b)) => a.to_bits() == b.to_bits(),
            (Self::Raw(a), Self::Raw(b)) => a == b,
            // Mathematical integer-float equivalence when non-negative-zero exact integer:
            (Self::U64(u), Self::F64(f)) | (Self::F64(f), Self::U64(u)) => {
                if *u == 0 {
                    f.to_bits() == 0.0f64.to_bits()
                } else {
                    *f >= 0.0 && f.fract() == 0.0 && *u <= (1u64 << 53) && (*u as f64) == *f
                }
            }
            (Self::I64(i), Self::F64(f)) | (Self::F64(f), Self::I64(i)) => {
                if *i == 0 {
                    f.to_bits() == 0.0f64.to_bits()
                } else {
                    f.fract() == 0.0
                        && *i >= -(1i64 << 53)
                        && *i <= (1i64 << 53)
                        && (*i as f64) == *f
                }
            }
            _ => false,
        }
    }
}

impl Eq for JsonNumber {}

/// Detached JSON value tree with non-recursive `Drop`, `Clone`, `PartialEq`,
/// depth measurement, and canonical UTF-8 serialization.
#[derive(Debug)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(JsonNumber),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl Drop for JsonValue {
    fn drop(&mut self) {
        let mut worklist: Vec<JsonValue> = Vec::new();
        match self {
            Self::Array(items) if !items.is_empty() => {
                worklist.extend(std::mem::take(items));
            }
            Self::Object(map) if !map.is_empty() => {
                for (_k, v) in std::mem::take(map) {
                    if matches!(v, Self::Array(_) | Self::Object(_)) {
                        worklist.push(v);
                    }
                }
            }
            _ => return,
        }

        while let Some(mut node) = worklist.pop() {
            match &mut node {
                Self::Array(items) if !items.is_empty() => {
                    for child in std::mem::take(items) {
                        if matches!(child, Self::Array(_) | Self::Object(_)) {
                            worklist.push(child);
                        }
                    }
                }
                Self::Object(map) if !map.is_empty() => {
                    for (_k, child) in std::mem::take(map) {
                        if matches!(child, Self::Array(_) | Self::Object(_)) {
                            worklist.push(child);
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

impl Clone for JsonValue {
    fn clone(&self) -> Self {
        enum Step<'a> {
            Enter(&'a JsonValue),
            FinishArray(usize),
            FinishObject(Vec<&'a str>),
        }

        match self {
            Self::Null => {
                #[cfg(test)]
                record_test_clone(1, 0);
                return Self::Null;
            }
            Self::Bool(b) => {
                #[cfg(test)]
                record_test_clone(1, 0);
                return Self::Bool(*b);
            }
            Self::Number(n) => {
                #[cfg(test)]
                record_test_clone(1, 0);
                return Self::Number(n.clone());
            }
            Self::String(s) => {
                #[cfg(test)]
                record_test_clone(1, s.len());
                return Self::String(s.clone());
            }
            Self::Array(a) if a.is_empty() => {
                #[cfg(test)]
                record_test_clone(1, 0);
                return Self::Array(Vec::new());
            }
            Self::Object(o) if o.is_empty() => {
                #[cfg(test)]
                record_test_clone(1, 0);
                return Self::Object(BTreeMap::new());
            }
            _ => {}
        }

        let mut steps = vec![Step::Enter(self)];
        let mut results: Vec<JsonValue> = Vec::new();

        while let Some(step) = steps.pop() {
            match step {
                Step::Enter(val) => {
                    #[cfg(test)]
                    record_test_clone(
                        1,
                        if let Self::String(s) = val {
                            s.len()
                        } else {
                            0
                        },
                    );
                    match val {
                        Self::Null => results.push(Self::Null),
                        Self::Bool(b) => results.push(Self::Bool(*b)),
                        Self::Number(n) => results.push(Self::Number(n.clone())),
                        Self::String(s) => results.push(Self::String(s.clone())),
                        Self::Array(items) => {
                            steps.push(Step::FinishArray(items.len()));
                            for item in items.iter().rev() {
                                steps.push(Step::Enter(item));
                            }
                        }
                        Self::Object(map) => {
                            let keys: Vec<&str> = map.keys().map(String::as_str).collect();
                            let vals: Vec<&JsonValue> = map.values().collect();
                            steps.push(Step::FinishObject(keys));
                            for item in vals.into_iter().rev() {
                                steps.push(Step::Enter(item));
                            }
                        }
                    }
                }
                Step::FinishArray(len) => {
                    let split_at = results.len() - len;
                    let arr = results.split_off(split_at);
                    results.push(Self::Array(arr));
                }
                Step::FinishObject(keys) => {
                    let split_at = results.len() - keys.len();
                    let vals = results.split_off(split_at);
                    let mut map = BTreeMap::new();
                    for (k, v) in keys.into_iter().zip(vals) {
                        map.insert(k.to_owned(), v);
                    }
                    results.push(Self::Object(map));
                }
            }
        }

        results.pop().expect("root clone produced one value")
    }
}

impl PartialEq for JsonValue {
    fn eq(&self, other: &Self) -> bool {
        let mut stack = vec![(self, other)];
        while let Some((lhs, rhs)) = stack.pop() {
            match (lhs, rhs) {
                (Self::Null, Self::Null) => {}
                (Self::Bool(a), Self::Bool(b)) => {
                    if a != b {
                        return false;
                    }
                }
                (Self::Number(a), Self::Number(b)) => {
                    if a != b {
                        return false;
                    }
                }
                (Self::String(a), Self::String(b)) => {
                    if a != b {
                        return false;
                    }
                }
                (Self::Array(a), Self::Array(b)) => {
                    if a.len() != b.len() {
                        return false;
                    }
                    for (va, vb) in a.iter().zip(b.iter()) {
                        stack.push((va, vb));
                    }
                }
                (Self::Object(a), Self::Object(b)) => {
                    if a.len() != b.len() {
                        return false;
                    }
                    for ((ka, va), (kb, vb)) in a.iter().zip(b.iter()) {
                        if ka != kb {
                            return false;
                        }
                        stack.push((va, vb));
                    }
                }
                _ => return false,
            }
        }
        true
    }
}

impl Eq for JsonValue {}

impl JsonValue {
    pub fn empty_object() -> Self {
        Self::Object(BTreeMap::new())
    }

    pub fn empty_array() -> Self {
        Self::Array(Vec::new())
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns container nesting depth of `self` (`0` for scalars, `1` for `{}`/`[]`, etc.)
    /// using an explicit heap worklist.
    pub fn container_depth(&self) -> usize {
        let mut max_d = 0usize;
        let mut stack: Vec<(&JsonValue, usize)> = vec![(self, 0)];
        while let Some((node, depth_above)) = stack.pop() {
            match node {
                Self::Array(items) => {
                    let d = depth_above + 1;
                    if d > max_d {
                        max_d = d;
                    }
                    for child in items {
                        if matches!(child, Self::Array(_) | Self::Object(_)) {
                            stack.push((child, d));
                        }
                    }
                }
                Self::Object(map) => {
                    let d = depth_above + 1;
                    if d > max_d {
                        max_d = d;
                    }
                    for child in map.values() {
                        if matches!(child, Self::Array(_) | Self::Object(_)) {
                            stack.push((child, d));
                        }
                    }
                }
                _ => {}
            }
        }
        max_d
    }

    /// Exact UTF-8 byte length of `write_canonical_json`, computed iteratively.
    pub fn canonical_utf8_len(&self) -> usize {
        let mut total = 0usize;
        let mut stack: Vec<&JsonValue> = vec![self];
        while let Some(node) = stack.pop() {
            match node {
                Self::Null => total += 4,
                Self::Bool(true) => total += 4,
                Self::Bool(false) => total += 5,
                Self::Number(num) => total += num.canonical_utf8_len(),
                Self::String(s) => total += 2 + json_escaped_content_len(s),
                Self::Array(items) => {
                    total += 2; // '[' and ']'
                    if items.len() > 1 {
                        total += items.len() - 1; // commas
                    }
                    for item in items {
                        stack.push(item);
                    }
                }
                Self::Object(map) => {
                    total += 2; // '{' and '}'
                    if map.len() > 1 {
                        total += map.len() - 1; // commas
                    }
                    for (k, v) in map {
                        total += 2 + json_escaped_content_len(k) + 1; // "key":
                        stack.push(v);
                    }
                }
            }
        }
        total
    }

    /// Writes compact canonical UTF-8 JSON without recursion.
    pub fn write_canonical_json(&self, out: &mut Vec<u8>) {
        enum Emit<'a> {
            Value(&'a JsonValue),
            RawByte(u8),
            KeyAndValue(&'a str, &'a JsonValue),
        }

        let mut stack = vec![Emit::Value(self)];
        while let Some(task) = stack.pop() {
            match task {
                Emit::RawByte(b) => out.push(b),
                Emit::KeyAndValue(k, v) => {
                    write_json_escaped_str(k, out);
                    out.push(b':');
                    // Push Value immediately so it runs next:
                    stack.push(Emit::Value(v));
                }
                Emit::Value(val) => match val {
                    Self::Null => out.extend_from_slice(b"null"),
                    Self::Bool(true) => out.extend_from_slice(b"true"),
                    Self::Bool(false) => out.extend_from_slice(b"false"),
                    Self::Number(n) => n.write_canonical(out),
                    Self::String(s) => write_json_escaped_str(s, out),
                    Self::Array(items) => {
                        out.push(b'[');
                        stack.push(Emit::RawByte(b']'));
                        for (idx, item) in items.iter().enumerate().rev() {
                            stack.push(Emit::Value(item));
                            if idx > 0 {
                                stack.push(Emit::RawByte(b','));
                            }
                        }
                    }
                    Self::Object(map) => {
                        out.push(b'{');
                        stack.push(Emit::RawByte(b'}'));
                        let entries: Vec<(&String, &JsonValue)> = map.iter().collect();
                        for (idx, (k, v)) in entries.into_iter().enumerate().rev() {
                            stack.push(Emit::KeyAndValue(k.as_str(), v));
                            if idx > 0 {
                                stack.push(Emit::RawByte(b','));
                            }
                        }
                    }
                },
            }
        }
    }

    pub fn to_canonical_json(&self) -> String {
        let mut out = Vec::with_capacity(self.canonical_utf8_len());
        self.write_canonical_json(&mut out);
        String::from_utf8(out).expect("canonical JSON is valid UTF-8")
    }
}

/// Complete, grammar- and policy-verified JSON document produced solely by `finish()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDocument(JsonValue);

impl VerifiedDocument {
    pub(crate) fn new(value: JsonValue) -> Self {
        Self(value)
    }

    pub fn value(&self) -> &JsonValue {
        &self.0
    }

    pub fn into_value(self) -> JsonValue {
        self.0
    }

    pub fn to_canonical_json(&self) -> String {
        self.0.to_canonical_json()
    }
}

#[inline]
pub const fn json_escaped_scalar_len(ch: char) -> usize {
    match ch {
        '"' | '\\' | '\x08' | '\x0C' | '\n' | '\r' | '\t' => 2,
        '\x00'..='\x1F' => 6,
        _ => ch.len_utf8(),
    }
}

#[inline]
pub fn json_escaped_content_len(s: &str) -> usize {
    let mut len = 0usize;
    for b in s.bytes() {
        len += match b {
            b'"' | b'\\' | 0x08 | 0x0C | b'\n' | b'\r' | b'\t' => 2,
            0x00..=0x1F => 6,
            _ => 1,
        };
    }
    len
}

pub fn write_json_escaped_content(s: &str, out: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in s.as_bytes() {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0C => out.extend_from_slice(b"\\f"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x00..=0x1F => {
                out.extend_from_slice(&[
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[(b >> 4) as usize],
                    HEX[(b & 0x0F) as usize],
                ]);
            }
            _ => out.push(b),
        }
    }
}

pub fn write_json_escaped_str(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    write_json_escaped_content(s, out);
    out.push(b'"');
}

#[inline]
pub const fn ascii_u64_len(mut v: u64) -> usize {
    let mut digits = 1usize;
    while v >= 10 {
        v /= 10;
        digits += 1;
    }
    digits
}

#[inline]
pub const fn ascii_usize_len(v: usize) -> usize {
    ascii_u64_len(v as u64)
}

#[inline]
pub const fn ascii_i64_len(v: i64) -> usize {
    if v < 0 {
        1 + ascii_u64_len(v.unsigned_abs())
    } else {
        ascii_u64_len(v as u64)
    }
}

pub fn write_u64_ascii(mut v: u64, out: &mut Vec<u8>) {
    let mut buf = [0u8; 20];
    let mut pos = buf.len();
    loop {
        pos -= 1;
        buf[pos] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    out.extend_from_slice(&buf[pos..]);
}

#[inline]
pub fn write_usize_ascii_helper(v: usize, out: &mut Vec<u8>) {
    write_u64_ascii(v as u64, out);
}

pub fn write_i64_ascii(v: i64, out: &mut Vec<u8>) {
    if v < 0 {
        out.push(b'-');
        write_u64_ascii(v.unsigned_abs(), out);
    } else {
        write_u64_ascii(v as u64, out);
    }
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct TestCloneStats {
    pub cloned_nodes: usize,
    pub cloned_string_bytes: usize,
}

#[cfg(test)]
std::thread_local! {
    static TEST_CLONE_TRACKER: core::cell::Cell<(bool, usize, usize)> = const { core::cell::Cell::new((false, 0, 0)) };
}

#[cfg(test)]
#[inline]
fn record_test_clone(nodes: usize, string_bytes: usize) {
    TEST_CLONE_TRACKER.with(|c| {
        let (enabled, n, sb) = c.get();
        if enabled {
            c.set((
                true,
                n.saturating_add(nodes),
                sb.saturating_add(string_bytes),
            ));
        }
    });
}

#[cfg(test)]
pub(crate) fn reset_and_enable_test_clone_stats() {
    TEST_CLONE_TRACKER.with(|c| c.set((true, 0, 0)));
}

#[cfg(test)]
pub(crate) fn disable_and_read_test_clone_stats() -> TestCloneStats {
    TEST_CLONE_TRACKER.with(|c| {
        let (_, cloned_nodes, cloned_string_bytes) = c.get();
        c.set((false, 0, 0));
        TestCloneStats {
            cloned_nodes,
            cloned_string_bytes,
        }
    })
}
