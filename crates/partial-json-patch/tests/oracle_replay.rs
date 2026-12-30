//! Seeded differential replay over L(cfg) and out-of-L(cfg) streams
//! against an independent slice-based reference classifier and reference applier,
//! comparing raw numeric lexemes lexically (`1e400`, `-0`, `1E+05`) without f64 round-trip.

use std::collections::{BTreeMap, HashSet};

use partial_json_patch::{
    apply_patch_ops, DuplicateKeyPolicy, JsonNumber, JsonValue, NumberMode, OutputMode,
    ParserConfig, PartialJsonPatcher, StringEmitMode, SurrogatePolicy,
};

/// Deterministic SplitMix64 PRNG (zero external crates).
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }
}

/// Independent reference full-slice RFC 8259 + L(cfg) classifier/parser (preserves
/// raw validated numeric lexemes lexically in `RawLexeme` mode).
struct RefSliceParser<'a> {
    s: &'a str,
    bytes: &'a [u8],
    pos: usize,
    cfg: &'a ParserConfig,
}

impl<'a> RefSliceParser<'a> {
    fn classify(bytes: &'a [u8], cfg: &'a ParserConfig) -> Result<JsonValue, ()> {
        if bytes.len() as u64 > cfg.limits.max_total_input_bytes {
            return Err(());
        }
        let Ok(s) = std::str::from_utf8(bytes) else {
            return Err(());
        };
        let mut pos = 0usize;
        if s.starts_with('\u{FEFF}') {
            if cfg.allow_utf8_bom {
                pos = 3;
            } else {
                return Err(());
            }
        }
        let mut p = Self { s, bytes, pos, cfg };
        p.skip_ws();
        let val = p.parse_value(0, "")?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err(());
        }
        Ok(val)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }

    fn parse_string(&mut self) -> Result<String, ()> {
        if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'"' {
            return Err(());
        }
        self.pos += 1;
        let mut out = String::new();
        let mut high_sur: Option<u16> = None;

        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b <= 0x1F {
                return Err(());
            }
            if b == b'"' {
                self.pos += 1;
                if high_sur.take().is_some() {
                    match self.cfg.surrogate_policy {
                        SurrogatePolicy::RejectLoneSurrogates => return Err(()),
                        SurrogatePolicy::ReplaceWithFffd => {
                            if out.len() + 3 > self.cfg.limits.max_string_bytes {
                                return Err(());
                            }
                            out.push('\u{FFFD}');
                        }
                    }
                }
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return Err(());
                }
                let esc = self.bytes[self.pos];
                self.pos += 1;
                if esc == b'u' {
                    if self.pos + 4 > self.bytes.len() {
                        return Err(());
                    }
                    let hex = &self.s[self.pos..self.pos + 4];
                    if !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
                        return Err(());
                    }
                    let code = u16::from_str_radix(hex, 16).map_err(|_| ())?;
                    self.pos += 4;

                    if let Some(h) = high_sur.take() {
                        if (0xDC00..=0xDFFF).contains(&code) {
                            let cp = 0x10000u32
                                + (((h - 0xD800) as u32) << 10)
                                + ((code - 0xDC00) as u32);
                            let ch = char::from_u32(cp).ok_or(())?;
                            if out.len() + ch.len_utf8() > self.cfg.limits.max_string_bytes {
                                return Err(());
                            }
                            out.push(ch);
                            continue;
                        }
                        match self.cfg.surrogate_policy {
                            SurrogatePolicy::RejectLoneSurrogates => return Err(()),
                            SurrogatePolicy::ReplaceWithFffd => {
                                if out.len() + 3 > self.cfg.limits.max_string_bytes {
                                    return Err(());
                                }
                                out.push('\u{FFFD}');
                            }
                        }
                    }

                    if (0xD800..=0xDBFF).contains(&code) {
                        high_sur = Some(code);
                    } else if (0xDC00..=0xDFFF).contains(&code) {
                        match self.cfg.surrogate_policy {
                            SurrogatePolicy::RejectLoneSurrogates => return Err(()),
                            SurrogatePolicy::ReplaceWithFffd => {
                                if out.len() + 3 > self.cfg.limits.max_string_bytes {
                                    return Err(());
                                }
                                out.push('\u{FFFD}');
                            }
                        }
                    } else {
                        let ch = char::from_u32(code as u32).ok_or(())?;
                        if out.len() + ch.len_utf8() > self.cfg.limits.max_string_bytes {
                            return Err(());
                        }
                        out.push(ch);
                    }
                } else {
                    let ch = match esc {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\x08',
                        b'f' => '\x0C',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        _ => return Err(()),
                    };
                    if high_sur.take().is_some() {
                        match self.cfg.surrogate_policy {
                            SurrogatePolicy::RejectLoneSurrogates => return Err(()),
                            SurrogatePolicy::ReplaceWithFffd => {
                                if out.len() + 3 > self.cfg.limits.max_string_bytes {
                                    return Err(());
                                }
                                out.push('\u{FFFD}');
                            }
                        }
                    }
                    if out.len() + 1 > self.cfg.limits.max_string_bytes {
                        return Err(());
                    }
                    out.push(ch);
                }
            } else {
                let ch = self.s[self.pos..].chars().next().ok_or(())?;
                self.pos += ch.len_utf8();
                if high_sur.take().is_some() {
                    match self.cfg.surrogate_policy {
                        SurrogatePolicy::RejectLoneSurrogates => return Err(()),
                        SurrogatePolicy::ReplaceWithFffd => {
                            if out.len() + 3 > self.cfg.limits.max_string_bytes {
                                return Err(());
                            }
                            out.push('\u{FFFD}');
                        }
                    }
                }
                if out.len() + ch.len_utf8() > self.cfg.limits.max_string_bytes {
                    return Err(());
                }
                out.push(ch);
            }
        }
        Err(())
    }

    fn parse_number(&mut self) -> Result<JsonNumber, ()> {
        let start = self.pos;
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        if self.pos >= self.bytes.len() {
            return Err(());
        }
        match self.bytes[self.pos] {
            b'0' => {
                self.pos += 1;
            }
            b'1'..=b'9' => {
                self.pos += 1;
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
            }
            _ => return Err(()),
        }
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'.' {
            self.pos += 1;
            if self.pos >= self.bytes.len() || !self.bytes[self.pos].is_ascii_digit() {
                return Err(());
            }
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'e' | b'E') {
            self.pos += 1;
            if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'+' | b'-') {
                self.pos += 1;
            }
            if self.pos >= self.bytes.len() || !self.bytes[self.pos].is_ascii_digit() {
                return Err(());
            }
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        // Must be followed by EOF or JSON delimiter:
        if self.pos < self.bytes.len()
            && !matches!(
                self.bytes[self.pos],
                b' ' | b'\t' | b'\n' | b'\r' | b',' | b']' | b'}'
            )
        {
            return Err(());
        }
        let lexeme = &self.s[start..self.pos];
        if lexeme.len() > self.cfg.limits.max_number_bytes {
            return Err(());
        }
        match self.cfg.number_mode {
            NumberMode::RawLexeme => Ok(JsonNumber::Raw(lexeme.into())),
            NumberMode::IJsonSafeInt => {
                let is_int =
                    lexeme != "-0" && !lexeme.bytes().any(|b| matches!(b, b'.' | b'e' | b'E'));
                if is_int {
                    let v: i64 = lexeme.parse().map_err(|_| ())?;
                    if !(-9_007_199_254_740_991..=9_007_199_254_740_991).contains(&v) {
                        return Err(());
                    }
                    if v >= 0 {
                        Ok(JsonNumber::U64(v as u64))
                    } else {
                        Ok(JsonNumber::I64(v))
                    }
                } else {
                    let f: f64 = lexeme.parse().map_err(|_| ())?;
                    if !f.is_finite() {
                        return Err(());
                    }
                    Ok(JsonNumber::F64(f))
                }
            }
            NumberMode::Ieee754AndInt64 => {
                let is_int =
                    lexeme != "-0" && !lexeme.bytes().any(|b| matches!(b, b'.' | b'e' | b'E'));
                if is_int {
                    if lexeme.starts_with('-') {
                        if let Ok(i) = lexeme.parse::<i64>() {
                            return Ok(JsonNumber::I64(i));
                        }
                    } else if let Ok(u) = lexeme.parse::<u64>() {
                        return Ok(JsonNumber::U64(u));
                    }
                }
                let f: f64 = lexeme.parse().map_err(|_| ())?;
                if !f.is_finite() {
                    return Err(());
                }
                Ok(JsonNumber::F64(f))
            }
        }
    }

    fn parse_value(&mut self, depth: usize, ptr: &str) -> Result<JsonValue, ()> {
        if self.pos >= self.bytes.len() {
            return Err(());
        }
        match self.bytes[self.pos] {
            b'{' => {
                if depth + 1 > self.cfg.limits.max_depth {
                    return Err(());
                }
                self.pos += 1;
                self.skip_ws();
                let mut map = BTreeMap::new();
                let mut seen = HashSet::new();
                let mut count = 0usize;
                if self.pos < self.bytes.len() && self.bytes[self.pos] == b'}' {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                loop {
                    if count + 1 > self.cfg.limits.max_object_keys {
                        return Err(());
                    }
                    count += 1;
                    let key = self.parse_string()?;
                    if !seen.insert(key.clone())
                        && self.cfg.duplicate_keys == DuplicateKeyPolicy::RejectDuplicate
                    {
                        return Err(());
                    }
                    let mut child_ptr = String::from(ptr);
                    child_ptr.push('/');
                    for ch in key.chars() {
                        match ch {
                            '~' => child_ptr.push_str("~0"),
                            '/' => child_ptr.push_str("~1"),
                            _ => child_ptr.push(ch),
                        }
                    }
                    if child_ptr.len() > self.cfg.limits.max_pointer_bytes {
                        return Err(());
                    }
                    self.skip_ws();
                    if self.pos >= self.bytes.len() || self.bytes[self.pos] != b':' {
                        return Err(());
                    }
                    self.pos += 1;
                    self.skip_ws();
                    let val = self.parse_value(depth + 1, &child_ptr)?;
                    map.insert(key, val);
                    self.skip_ws();
                    if self.pos >= self.bytes.len() {
                        return Err(());
                    }
                    match self.bytes[self.pos] {
                        b',' => {
                            self.pos += 1;
                            self.skip_ws();
                            if self.pos < self.bytes.len() && self.bytes[self.pos] == b'}' {
                                return Err(());
                            }
                        }
                        b'}' => {
                            self.pos += 1;
                            return Ok(JsonValue::Object(map));
                        }
                        _ => return Err(()),
                    }
                }
            }
            b'[' => {
                if depth + 1 > self.cfg.limits.max_depth {
                    return Err(());
                }
                self.pos += 1;
                self.skip_ws();
                let mut arr = Vec::new();
                if self.pos < self.bytes.len() && self.bytes[self.pos] == b']' {
                    self.pos += 1;
                    return Ok(JsonValue::Array(arr));
                }
                let mut idx = 0usize;
                loop {
                    let child_ptr = format!("{ptr}/{idx}");
                    if child_ptr.len() > self.cfg.limits.max_pointer_bytes {
                        return Err(());
                    }
                    let val = self.parse_value(depth + 1, &child_ptr)?;
                    arr.push(val);
                    idx += 1;
                    self.skip_ws();
                    if self.pos >= self.bytes.len() {
                        return Err(());
                    }
                    match self.bytes[self.pos] {
                        b',' => {
                            self.pos += 1;
                            self.skip_ws();
                            if self.pos < self.bytes.len() && self.bytes[self.pos] == b']' {
                                return Err(());
                            }
                        }
                        b']' => {
                            self.pos += 1;
                            return Ok(JsonValue::Array(arr));
                        }
                        _ => return Err(()),
                    }
                }
            }
            b'"' => Ok(JsonValue::String(self.parse_string()?)),
            b'-' | b'0'..=b'9' => Ok(JsonValue::Number(self.parse_number()?)),
            b't' if self.bytes[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(JsonValue::Bool(true))
            }
            b'f' if self.bytes[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(JsonValue::Bool(false))
            }
            b'n' if self.bytes[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(JsonValue::Null)
            }
            _ => Err(()),
        }
    }
}

fn generate_valid_json(rng: &mut Rng, depth: usize, raw_mode: bool) -> String {
    if depth >= 3 {
        return match rng.range(7) {
            0 => "null".to_owned(),
            1 => "true".to_owned(),
            2 => "false".to_owned(),
            3 => "-0".to_owned(),
            4 => {
                if raw_mode && rng.range(2) == 0 {
                    "1e400".to_owned()
                } else {
                    "1e16".to_owned()
                }
            }
            5 => format!("{}", (rng.next_u64() % 1_000_000) as i64 - 500_000),
            _ => {
                let samples = [
                    "\"\"",
                    "\"hello\\nworld\"",
                    "\"😀\u{FFFD}~0/x\"",
                    "\"\\uD83D\\uDE00\\uFFFD\"",
                ];
                samples[rng.range(samples.len())].to_owned()
            }
        };
    }

    match rng.range(4) {
        0 => {
            let count = rng.range(4);
            let keys = ["a", "\\u0061", "~0/k", "", "__proto__", "\u{FFFD}", "num"];
            let mut parts = Vec::new();
            for _ in 0..count {
                let k = keys[rng.range(keys.len())];
                let v = generate_valid_json(rng, depth + 1, raw_mode);
                parts.push(format!("\"{k}\": {v}"));
            }
            format!("{{{}}}", parts.join(", "))
        }
        1 => {
            let count = rng.range(4);
            let mut items = Vec::new();
            for _ in 0..count {
                items.push(generate_valid_json(rng, depth + 1, raw_mode));
            }
            format!("[{}]", items.join(","))
        }
        _ => generate_valid_json(rng, 3, raw_mode),
    }
}

/// Independent RFC 6902 (`add`/`replace`) replayer operating purely on external
/// `serde_json::Value` trees (used on all non-`RawLexeme` streams).
fn apply_rfc6902_on_serde_value(
    doc: &mut serde_json::Value,
    op_wire_json: &str,
) -> Result<(), String> {
    let op_val: serde_json::Value =
        serde_json::from_str(op_wire_json).map_err(|e| format!("bad op json: {e}"))?;
    let obj = op_val.as_object().ok_or("op not object")?;
    let kind = obj
        .get("op")
        .and_then(serde_json::Value::as_str)
        .ok_or("missing op")?;
    let path = obj
        .get("path")
        .and_then(serde_json::Value::as_str)
        .ok_or("missing path")?;
    let value = obj.get("value").ok_or("missing value")?.clone();

    if path.is_empty() {
        *doc = value;
        return Ok(());
    }
    if !path.starts_with('/') {
        return Err("path must start with /".to_owned());
    }
    let segs: Vec<String> = path[1..]
        .split('/')
        .map(|s| s.replace("~1", "/").replace("~0", "~"))
        .collect();

    let mut curr = doc;
    for seg in &segs[..segs.len() - 1] {
        match curr {
            serde_json::Value::Object(m) => {
                curr = m.get_mut(seg).ok_or("missing parent key")?;
            }
            serde_json::Value::Array(a) => {
                let idx: usize = seg.parse().map_err(|_| "bad array index")?;
                curr = a.get_mut(idx).ok_or("array index oob")?;
            }
            _ => return Err("non-container parent".to_owned()),
        }
    }

    let last = &segs[segs.len() - 1];
    match curr {
        serde_json::Value::Object(m) => {
            if kind == "replace" && !m.contains_key(last) {
                return Err("replace missing key".to_owned());
            }
            m.insert(last.clone(), value);
            Ok(())
        }
        serde_json::Value::Array(a) => {
            if kind == "add" {
                if last == "-" {
                    a.push(value);
                } else {
                    let idx: usize = last.parse().map_err(|_| "bad add index")?;
                    if idx > a.len() {
                        return Err("add index oob".to_owned());
                    }
                    a.insert(idx, value);
                }
                Ok(())
            } else if kind == "replace" {
                let idx: usize = last.parse().map_err(|_| "bad replace index")?;
                if idx >= a.len() {
                    return Err("replace index oob".to_owned());
                }
                a[idx] = value;
                Ok(())
            } else {
                Err("unsupported op".to_owned())
            }
        }
        _ => Err("non-container target parent".to_owned()),
    }
}

fn oracle_value_eq_serde(lhs: &JsonValue, rhs: &serde_json::Value) -> bool {
    match (lhs, rhs) {
        (JsonValue::Null, serde_json::Value::Null) => true,
        (JsonValue::Bool(a), serde_json::Value::Bool(b)) => a == b,
        (JsonValue::String(a), serde_json::Value::String(b)) => a == b,
        (JsonValue::Number(a), serde_json::Value::Number(b)) => match a {
            JsonNumber::U64(u) => {
                b.as_u64() == Some(*u) || b.as_f64().is_some_and(|f| (*u as f64) == f)
            }
            JsonNumber::I64(i) => {
                b.as_i64() == Some(*i) || b.as_f64().is_some_and(|f| (*i as f64) == f)
            }
            JsonNumber::F64(f) => {
                if *f == 0.0 {
                    // Check numeric zero; exact -0.0 sign bit is strictly asserted against RefSliceParser!
                    b.as_f64().is_some_and(|bf| bf == 0.0)
                        || b.as_i64() == Some(0)
                        || b.as_u64() == Some(0)
                } else {
                    b.as_f64()
                        .is_some_and(|bf| f.to_bits() == bf.to_bits() || (*f - bf).abs() == 0.0)
                }
            }
            JsonNumber::Raw(_) => false,
        },
        (JsonValue::Array(a), serde_json::Value::Array(b)) => {
            a.len() == b.len()
                && a.iter()
                    .zip(b.iter())
                    .all(|(x, y)| oracle_value_eq_serde(x, y))
        }
        (JsonValue::Object(a), serde_json::Value::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(k, vx)| b.get(k).is_some_and(|vy| oracle_value_eq_serde(vx, vy)))
        }
        _ => false,
    }
}

fn strict_exact_bits_eq(lhs: &JsonValue, rhs: &JsonValue) -> bool {
    match (lhs, rhs) {
        (JsonValue::Number(JsonNumber::F64(a)), JsonValue::Number(JsonNumber::F64(b))) => {
            a.to_bits() == b.to_bits()
        }
        (JsonValue::Array(a), JsonValue::Array(b)) => {
            a.len() == b.len()
                && a.iter()
                    .zip(b.iter())
                    .all(|(x, y)| strict_exact_bits_eq(x, y))
        }
        (JsonValue::Object(a), JsonValue::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .zip(b.iter())
                    .all(|((ka, va), (kb, vb))| ka == kb && strict_exact_bits_eq(va, vb))
        }
        _ => lhs == rhs,
    }
}

#[test]
fn seeded_differential_oracle_parity_1000_valid_and_300_invalid_streams() {
    let mut rng = Rng::new(0x504A_5036_3200_0001);
    let mut valid_checked = 0usize;
    let mut invalid_checked = 0usize;

    // 1. Exact 1,000 seeded valid L(cfg) streams across NumberModes and StringEmitModes:
    for case_idx in 0..1_000 {
        let num_mode = match case_idx % 3 {
            0 => NumberMode::Ieee754AndInt64,
            1 => NumberMode::IJsonSafeInt,
            _ => NumberMode::RawLexeme,
        };
        let str_mode = match (case_idx / 3) % 3 {
            0 => StringEmitMode::default(),
            1 => StringEmitMode::EveryChunk,
            _ => StringEmitMode::Atomic,
        };
        let cfg = ParserConfig {
            output_mode: OutputMode::PatchesAndEvents,
            string_emit_mode: str_mode,
            number_mode: num_mode,
            ..ParserConfig::default()
        };

        let doc_text = generate_valid_json(&mut rng, 0, num_mode == NumberMode::RawLexeme);
        let bytes = doc_text.as_bytes();
        assert!(bytes.len() <= 32_768);
        let ref_val = RefSliceParser::classify(bytes, &cfg).expect("generator emits valid L(cfg)");

        let serde_direct: Option<serde_json::Value> = if num_mode != NumberMode::RawLexeme {
            Some(serde_json::from_slice(bytes).expect("serde_json accepts valid non-raw L(cfg)"))
        } else {
            None
        };

        // Test 1-byte, prime-stride (7 B), and pseudo-random chunks with b"" insertions:
        for scheme in 0..3 {
            let mut patcher = PartialJsonPatcher::new(cfg.clone());
            let mut all_ops = Vec::new();
            let mut pos = 0usize;
            if rng.range(3) == 0 {
                patcher.push(b"").unwrap();
            }
            while pos < bytes.len() {
                if rng.range(4) == 0 {
                    patcher.push(b"").unwrap();
                }
                let step = match scheme {
                    0 => 1,
                    1 => 7,
                    _ => 1 + rng.range(13),
                };
                let end = (pos + step).min(bytes.len());
                let out = patcher.push(&bytes[pos..end]).unwrap();
                all_ops.extend(out.patches.ops);
                pos = end;
            }
            let (fin, verified) = patcher.finish().unwrap();
            all_ops.extend(fin.ops);

            let replayed = apply_patch_ops(&JsonValue::Null, &all_ops).unwrap();
            let vdoc = verified.unwrap().into_value();
            assert!(
                strict_exact_bits_eq(&replayed, &ref_val),
                "replay mismatch (incl -0.0 sign bit) on case {case_idx}: {doc_text}"
            );
            assert!(
                strict_exact_bits_eq(&vdoc, &ref_val),
                "verified doc mismatch on case {case_idx}: {doc_text}"
            );
            // Verify canonical lexical equality (covers RawLexeme `1e400`, `-0`, etc.)
            assert_eq!(replayed.to_canonical_json(), ref_val.to_canonical_json());

            // External serde_json parse + independent serde_json::Value RFC 6902 replay check:
            if let Some(expected_serde) = &serde_direct {
                let mut serde_state = serde_json::Value::Null;
                for op in &all_ops {
                    apply_rfc6902_on_serde_value(&mut serde_state, &op.to_canonical_json())
                        .expect("serde_json RFC 6902 oracle replay succeeds");
                }
                assert!(
                    oracle_value_eq_serde(&replayed, &serde_state),
                    "serde_json replay mismatch on case {case_idx}"
                );
                assert!(
                    oracle_value_eq_serde(&vdoc, expected_serde),
                    "serde_json direct parse mismatch on case {case_idx}"
                );
            }
        }
        valid_checked += 1;
    }
    assert_eq!(valid_checked, 1_000);

    // 2. Exact 300 seeded out-of-L(cfg) streams: verify 100% rejection & coordinate invariance across splits:
    for bad_idx in 0..300 {
        let base = generate_valid_json(&mut rng, 0, false);
        let mut cfg = ParserConfig {
            number_mode: NumberMode::IJsonSafeInt,
            duplicate_keys: DuplicateKeyPolicy::RejectDuplicate,
            ..ParserConfig::default()
        };

        let mutated: Vec<u8> = match bad_idx % 10 {
            0 => {
                // Truncate non-empty container/string prefix so EOF is incomplete
                let mut v = format!("{{\"k\":{base}").into_bytes();
                let cut = 1 + rng.range(v.len());
                v.truncate(cut);
                if RefSliceParser::classify(&v, &cfg).is_ok() {
                    b"{\"unclosed\":[1,2".to_vec()
                } else {
                    v
                }
            }
            1 => {
                let mut v = base.into_bytes();
                let idx = rng.range(v.len().max(1));
                v.insert(idx, 0xFF);
                v
            }
            2 => {
                let mut v = base.into_bytes();
                v.extend_from_slice(b" trailing");
                v
            }
            3 => b"[1, 1e400]".to_vec(),
            4 => b"[9007199254740992]".to_vec(),
            5 => b"{\"s\":\"\\uD83D\"}".to_vec(),
            6 => b"{\"a\":1,\"\\u0061\":2}".to_vec(),
            7 => {
                cfg.limits.max_depth = 2;
                b"[[[1]]]".to_vec()
            }
            8 => {
                cfg.limits.max_string_bytes = 3;
                b"\"abcd\"".to_vec()
            }
            _ => {
                cfg.limits.max_pointer_bytes = 3;
                b"{\"abcd\":1}".to_vec()
            }
        };

        let ref_res = RefSliceParser::classify(&mutated, &cfg);
        assert!(
            ref_res.is_err(),
            "out-of-L(cfg) generator produced accepted input at {bad_idx}"
        );

        let mut expected_err_sig: Option<(partial_json_patch::ErrorCode, u64, u64, u64)> = None;
        for scheme in 0..4 {
            let mut patcher = PartialJsonPatcher::new(cfg.clone());
            let mut caught = None;
            let mut pos = 0usize;
            while pos < mutated.len() {
                if scheme == 3 && rng.range(3) == 0 {
                    let _ = patcher.push(b"");
                }
                let step = match scheme {
                    0 => 1,
                    1 => 5,
                    2 => mutated.len(),
                    _ => 1 + rng.range(11),
                };
                let end = (pos + step).min(mutated.len());
                if let Err(e) = patcher.push(&mutated[pos..end]) {
                    caught = Some(e);
                    break;
                }
                pos = end;
            }
            if caught.is_none() {
                caught = Some(
                    patcher
                        .finish()
                        .expect_err("out-of-L(cfg) stream must be rejected"),
                );
            }
            let err = caught.unwrap();
            let sig = (err.code, err.byte_offset, err.line, err.column);
            if let Some(exp) = expected_err_sig {
                assert_eq!(
                    sig, exp,
                    "error coordinate drift across splits at {bad_idx}"
                );
            } else {
                expected_err_sig = Some(sig);
            }
        }
        invalid_checked += 1;
    }
    assert_eq!(invalid_checked, 300);
}
