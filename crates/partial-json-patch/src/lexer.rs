//! Lexical-first string/escape/surrogate DFA, RFC 8259 number DFA, and keyword states.

use crate::error::{ErrorCode, SourceCoords};
use crate::utf8::{Utf8Decoder, Utf8Step};
use crate::value::{json_escaped_scalar_len, JsonNumber};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SurrogatePolicy {
    #[default]
    RejectLoneSurrogates,
    ReplaceWithFffd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NumberMode {
    #[default]
    Ieee754AndInt64,
    IJsonSafeInt,
    RawLexeme,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EscapeState {
    Normal,
    EscapeStart {
        backslash_coords: SourceCoords,
    },
    HexEscape {
        digits: u8,
        acc: u16,
        backslash_coords: SourceCoords,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringStep {
    Incomplete,
    Closed,
    Error {
        code: ErrorCode,
        coords: SourceCoords,
    },
}

#[derive(Debug, Clone)]
pub struct StringLexer {
    utf8: Utf8Decoder,
    esc_state: EscapeState,
    high_surrogate: Option<(u16, SourceCoords)>,
    decoded: String,
    decoded_escaped_len: usize,
    pub open_quote_coords: SourceCoords,
}

impl Default for StringLexer {
    fn default() -> Self {
        Self::new()
    }
}

impl StringLexer {
    pub fn new() -> Self {
        Self {
            utf8: Utf8Decoder::new(),
            esc_state: EscapeState::Normal,
            high_surrogate: None,
            decoded: String::new(),
            decoded_escaped_len: 0,
            open_quote_coords: SourceCoords::initial(),
        }
    }

    pub fn begin(&mut self, open_quote_coords: SourceCoords) {
        self.utf8.reset();
        self.esc_state = EscapeState::Normal;
        self.high_surrogate = None;
        self.decoded.clear();
        self.decoded_escaped_len = 0;
        self.open_quote_coords = open_quote_coords;
    }

    #[inline]
    pub fn decoded_str(&self) -> &str {
        &self.decoded
    }

    #[inline]
    pub fn decoded_len(&self) -> usize {
        self.decoded.len()
    }

    #[inline]
    pub const fn decoded_escaped_len(&self) -> usize {
        self.decoded_escaped_len
    }

    #[inline]
    pub fn pending_utf8_coords(&self) -> Option<SourceCoords> {
        self.utf8.pending_start_coords()
    }

    fn append_scalar(
        &mut self,
        ch: char,
        completion_coords: SourceCoords,
        max_string_bytes: usize,
    ) -> Result<(), (ErrorCode, SourceCoords)> {
        let ch_len = ch.len_utf8();
        if self.decoded.len() + ch_len > max_string_bytes {
            return Err((ErrorCode::MaxStringBytesExceeded, completion_coords));
        }
        self.decoded.push(ch);
        self.decoded_escaped_len += json_escaped_scalar_len(ch);
        Ok(())
    }

    fn flush_lone_high_surrogate(
        &mut self,
        trigger_coords: SourceCoords,
        surrogate_policy: SurrogatePolicy,
        max_string_bytes: usize,
    ) -> Result<(), (ErrorCode, SourceCoords)> {
        if let Some((_high, h_coords)) = self.high_surrogate.take() {
            match surrogate_policy {
                SurrogatePolicy::RejectLoneSurrogates => {
                    return Err((ErrorCode::LoneSurrogate, h_coords));
                }
                SurrogatePolicy::ReplaceWithFffd => {
                    self.append_scalar('\u{FFFD}', trigger_coords, max_string_bytes)?;
                }
            }
        }
        Ok(())
    }

    /// Processes one raw byte inside an open JSON string or object key, strictly enforcing
    /// lexical-first validation before buffered `high_surrogate` resolution.
    pub fn push_byte(
        &mut self,
        byte: u8,
        byte_coords: SourceCoords,
        surrogate_policy: SurrogatePolicy,
        max_string_bytes: usize,
    ) -> StringStep {
        match self.esc_state {
            EscapeState::Normal => {
                if self.utf8.pending_len() == 0 {
                    if byte <= 0x1F {
                        return StringStep::Error {
                            code: ErrorCode::UnescapedControlChar,
                            coords: byte_coords,
                        };
                    }
                    if byte == b'\\' {
                        self.esc_state = EscapeState::EscapeStart {
                            backslash_coords: byte_coords,
                        };
                        return StringStep::Incomplete;
                    }
                    if byte == b'"' {
                        if let Err((code, coords)) = self.flush_lone_high_surrogate(
                            byte_coords,
                            surrogate_policy,
                            max_string_bytes,
                        ) {
                            return StringStep::Error { code, coords };
                        }
                        return StringStep::Closed;
                    }
                }

                match self.utf8.push_byte(byte, byte_coords) {
                    Utf8Step::Incomplete => StringStep::Incomplete,
                    Utf8Step::Invalid { start_coords } => StringStep::Error {
                        code: ErrorCode::InvalidUtf8,
                        coords: start_coords,
                    },
                    Utf8Step::Scalar { ch, .. } => {
                        if let Err((code, coords)) = self.flush_lone_high_surrogate(
                            byte_coords,
                            surrogate_policy,
                            max_string_bytes,
                        ) {
                            return StringStep::Error { code, coords };
                        }
                        if let Err((code, coords)) =
                            self.append_scalar(ch, byte_coords, max_string_bytes)
                        {
                            return StringStep::Error { code, coords };
                        }
                        StringStep::Incomplete
                    }
                }
            }
            EscapeState::EscapeStart { backslash_coords } => {
                if byte == b'u' {
                    self.esc_state = EscapeState::HexEscape {
                        digits: 0,
                        acc: 0,
                        backslash_coords,
                    };
                    return StringStep::Incomplete;
                }
                let escaped_ch = match byte {
                    b'"' => '"',
                    b'\\' => '\\',
                    b'/' => '/',
                    b'b' => '\x08',
                    b'f' => '\x0C',
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    _ => {
                        return StringStep::Error {
                            code: ErrorCode::InvalidEscape,
                            coords: backslash_coords,
                        };
                    }
                };
                self.esc_state = EscapeState::Normal;
                if let Err((code, coords)) =
                    self.flush_lone_high_surrogate(byte_coords, surrogate_policy, max_string_bytes)
                {
                    return StringStep::Error { code, coords };
                }
                if let Err((code, coords)) =
                    self.append_scalar(escaped_ch, byte_coords, max_string_bytes)
                {
                    return StringStep::Error { code, coords };
                }
                StringStep::Incomplete
            }
            EscapeState::HexEscape {
                digits,
                acc,
                backslash_coords,
            } => {
                let nibble = match byte {
                    b'0'..=b'9' => (byte - b'0') as u16,
                    b'a'..=b'f' => (byte - b'a' + 10) as u16,
                    b'A'..=b'F' => (byte - b'A' + 10) as u16,
                    _ => {
                        return StringStep::Error {
                            code: ErrorCode::InvalidUnicodeEscape,
                            coords: byte_coords,
                        };
                    }
                };
                let next_acc = (acc << 4) | nibble;
                let next_digits = digits + 1;
                if next_digits < 4 {
                    self.esc_state = EscapeState::HexEscape {
                        digits: next_digits,
                        acc: next_acc,
                        backslash_coords,
                    };
                    return StringStep::Incomplete;
                }

                self.esc_state = EscapeState::Normal;
                let code_unit = next_acc;

                if let Some((high, h_coords)) = self.high_surrogate.take() {
                    if (0xDC00..=0xDFFF).contains(&code_unit) {
                        let combined = 0x10000u32
                            + (((high - 0xD800) as u32) << 10)
                            + ((code_unit - 0xDC00) as u32);
                        let ch = char::from_u32(combined).expect("valid surrogate pair scalar");
                        if let Err((code, coords)) =
                            self.append_scalar(ch, byte_coords, max_string_bytes)
                        {
                            return StringStep::Error { code, coords };
                        }
                        return StringStep::Incomplete;
                    }

                    // Not a low surrogate: handle buffered high surrogate first.
                    match surrogate_policy {
                        SurrogatePolicy::RejectLoneSurrogates => {
                            return StringStep::Error {
                                code: ErrorCode::LoneSurrogate,
                                coords: h_coords,
                            };
                        }
                        SurrogatePolicy::ReplaceWithFffd => {
                            if let Err((code, coords)) =
                                self.append_scalar('\u{FFFD}', byte_coords, max_string_bytes)
                            {
                                return StringStep::Error { code, coords };
                            }
                        }
                    }
                }

                // Now process `code_unit` with `high_surrogate == None`:
                if (0xD800..=0xDBFF).contains(&code_unit) {
                    self.high_surrogate = Some((code_unit, backslash_coords));
                    StringStep::Incomplete
                } else if (0xDC00..=0xDFFF).contains(&code_unit) {
                    match surrogate_policy {
                        SurrogatePolicy::RejectLoneSurrogates => StringStep::Error {
                            code: ErrorCode::LoneSurrogate,
                            coords: backslash_coords,
                        },
                        SurrogatePolicy::ReplaceWithFffd => {
                            if let Err((code, coords)) =
                                self.append_scalar('\u{FFFD}', byte_coords, max_string_bytes)
                            {
                                return StringStep::Error { code, coords };
                            }
                            StringStep::Incomplete
                        }
                    }
                } else {
                    let ch = char::from_u32(code_unit as u32).expect("valid BMP scalar");
                    if let Err((code, coords)) =
                        self.append_scalar(ch, byte_coords, max_string_bytes)
                    {
                        return StringStep::Error { code, coords };
                    }
                    StringStep::Incomplete
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NumDfaState {
    Minus,
    IntZero,
    IntDigits,
    FracStart,
    FracDigits,
    ExpStart,
    ExpSign,
    ExpDigits,
}

impl NumDfaState {
    #[inline]
    const fn is_accepting(self) -> bool {
        matches!(
            self,
            Self::IntZero | Self::IntDigits | Self::FracDigits | Self::ExpDigits
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NumberByteOutcome {
    Consumed,
    TerminatedByDelimiter,
    Error {
        code: ErrorCode,
        coords: SourceCoords,
    },
}

#[derive(Debug, Clone)]
pub struct NumberLexer {
    state: NumDfaState,
    buf: Vec<u8>,
    pub start_coords: SourceCoords,
}

impl Default for NumberLexer {
    fn default() -> Self {
        Self::new()
    }
}

impl NumberLexer {
    pub fn new() -> Self {
        Self {
            state: NumDfaState::IntZero,
            buf: Vec::new(),
            start_coords: SourceCoords::initial(),
        }
    }

    pub fn begin(
        &mut self,
        first_byte: u8,
        coords: SourceCoords,
        max_number_bytes: usize,
    ) -> Result<(), (ErrorCode, SourceCoords)> {
        let initial = match first_byte {
            b'-' => NumDfaState::Minus,
            b'0' => NumDfaState::IntZero,
            b'1'..=b'9' => NumDfaState::IntDigits,
            _ => unreachable!("NumberLexer::begin called with non-number start byte"),
        };
        if max_number_bytes == 0 {
            return Err((ErrorCode::MaxNumberBytesExceeded, coords));
        }
        self.state = initial;
        self.buf.clear();
        self.buf.push(first_byte);
        self.start_coords = coords;
        Ok(())
    }

    #[inline]
    pub const fn is_accepting(&self) -> bool {
        self.state.is_accepting()
    }

    #[inline]
    pub fn push_byte(
        &mut self,
        byte: u8,
        coords: SourceCoords,
        max_number_bytes: usize,
    ) -> NumberByteOutcome {
        let is_delim = matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | b',' | b']' | b'}');
        let next_state = match self.state {
            NumDfaState::Minus => match byte {
                b'0' => Some(NumDfaState::IntZero),
                b'1'..=b'9' => Some(NumDfaState::IntDigits),
                _ => None,
            },
            NumDfaState::IntZero => match byte {
                b'.' => Some(NumDfaState::FracStart),
                b'e' | b'E' => Some(NumDfaState::ExpStart),
                _ if is_delim => return NumberByteOutcome::TerminatedByDelimiter,
                _ => None,
            },
            NumDfaState::IntDigits => match byte {
                b'0'..=b'9' => Some(NumDfaState::IntDigits),
                b'.' => Some(NumDfaState::FracStart),
                b'e' | b'E' => Some(NumDfaState::ExpStart),
                _ if is_delim => return NumberByteOutcome::TerminatedByDelimiter,
                _ => None,
            },
            NumDfaState::FracStart => match byte {
                b'0'..=b'9' => Some(NumDfaState::FracDigits),
                _ => None,
            },
            NumDfaState::FracDigits => match byte {
                b'0'..=b'9' => Some(NumDfaState::FracDigits),
                b'e' | b'E' => Some(NumDfaState::ExpStart),
                _ if is_delim => return NumberByteOutcome::TerminatedByDelimiter,
                _ => None,
            },
            NumDfaState::ExpStart => match byte {
                b'+' | b'-' => Some(NumDfaState::ExpSign),
                b'0'..=b'9' => Some(NumDfaState::ExpDigits),
                _ => None,
            },
            NumDfaState::ExpSign => match byte {
                b'0'..=b'9' => Some(NumDfaState::ExpDigits),
                _ => None,
            },
            NumDfaState::ExpDigits => match byte {
                b'0'..=b'9' => Some(NumDfaState::ExpDigits),
                _ if is_delim => return NumberByteOutcome::TerminatedByDelimiter,
                _ => None,
            },
        };

        // Step 3: Lexical/grammar check BEFORE Step 4 MaxNumberBytesExceeded (`01` at cap 1 -> InvalidNumber@1)
        let Some(ns) = next_state else {
            return NumberByteOutcome::Error {
                code: ErrorCode::InvalidNumber,
                coords,
            };
        };

        // Step 4: Raw number token length cap
        if self.buf.len() + 1 > max_number_bytes {
            return NumberByteOutcome::Error {
                code: ErrorCode::MaxNumberBytesExceeded,
                coords,
            };
        }

        self.state = ns;
        self.buf.push(byte);
        NumberByteOutcome::Consumed
    }

    pub fn finalize(&self, mode: NumberMode) -> Result<JsonNumber, (ErrorCode, SourceCoords)> {
        let lexeme = std::str::from_utf8(&self.buf).expect("number buffer is pure ASCII");
        match mode {
            NumberMode::RawLexeme => Ok(JsonNumber::Raw(lexeme.into())),
            NumberMode::IJsonSafeInt => {
                let is_int_lexeme =
                    lexeme != "-0" && !lexeme.bytes().any(|b| matches!(b, b'.' | b'e' | b'E'));
                if is_int_lexeme {
                    const MAX_SAFE: i64 = 9_007_199_254_740_991;
                    const MIN_SAFE: i64 = -9_007_199_254_740_991;
                    let parsed = lexeme
                        .parse::<i64>()
                        .map_err(|_| (ErrorCode::NumberOutOfRange, self.start_coords))?;
                    if !(MIN_SAFE..=MAX_SAFE).contains(&parsed) {
                        return Err((ErrorCode::NumberOutOfRange, self.start_coords));
                    }
                    if parsed >= 0 {
                        Ok(JsonNumber::U64(parsed as u64))
                    } else {
                        Ok(JsonNumber::I64(parsed))
                    }
                } else {
                    let f = lexeme
                        .parse::<f64>()
                        .ok()
                        .filter(|v| v.is_finite())
                        .ok_or((ErrorCode::NumberOutOfRange, self.start_coords))?;
                    Ok(JsonNumber::F64(f))
                }
            }
            NumberMode::Ieee754AndInt64 => {
                let is_int_lexeme =
                    lexeme != "-0" && !lexeme.bytes().any(|b| matches!(b, b'.' | b'e' | b'E'));
                if is_int_lexeme {
                    if lexeme.starts_with('-') {
                        if let Ok(i) = lexeme.parse::<i64>() {
                            return Ok(JsonNumber::I64(i));
                        }
                    } else if let Ok(u) = lexeme.parse::<u64>() {
                        return Ok(JsonNumber::U64(u));
                    }
                }
                let f = lexeme
                    .parse::<f64>()
                    .ok()
                    .filter(|v| v.is_finite())
                    .ok_or((ErrorCode::NumberOutOfRange, self.start_coords))?;
                Ok(JsonNumber::F64(f))
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeywordKind {
    True,
    False,
    Null,
}

impl KeywordKind {
    #[inline]
    pub const fn target_bytes(self) -> &'static [u8] {
        match self {
            Self::True => b"true",
            Self::False => b"false",
            Self::Null => b"null",
        }
    }
}

#[inline]
pub const fn is_json_ws(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}
