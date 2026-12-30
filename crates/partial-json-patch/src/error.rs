//! Error codes, source coordinates, layer attribution, pre-error partial output,
//! and canonical JSON error serialization.

use core::fmt;

use crate::patch::{PatchOp, StreamEvent};
use crate::value::write_json_escaped_str;

/// 0-based UTF-8 byte offset and 1-based line / UTF-8 byte column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceCoords {
    pub byte_offset: u64,
    pub line: u64,
    pub column: u64,
}

impl SourceCoords {
    #[inline]
    pub const fn initial() -> Self {
        Self {
            byte_offset: 0,
            line: 1,
            column: 1,
        }
    }
}

/// Streaming byte coordinate tracker handling LF, bare CR, and split CRLF.
#[derive(Debug, Clone)]
pub struct LineTracker {
    coords: SourceCoords,
    saw_cr: bool,
}

impl Default for LineTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl LineTracker {
    pub const fn new() -> Self {
        Self {
            coords: SourceCoords::initial(),
            saw_cr: false,
        }
    }

    pub fn reset(&mut self) {
        self.coords = SourceCoords::initial();
        self.saw_cr = false;
    }

    #[inline]
    pub const fn current(&self) -> SourceCoords {
        self.coords
    }

    #[inline]
    pub const fn bytes_consumed(&self) -> u64 {
        self.coords.byte_offset
    }

    /// Returns the coordinates of `byte` *before* updating line/column state,
    /// then advances coordinates past `byte`.
    #[inline]
    pub fn advance(&mut self, byte: u8) -> SourceCoords {
        let at = self.coords;
        self.coords.byte_offset += 1;
        match byte {
            0x0D => {
                self.coords.line += 1;
                self.coords.column = 1;
                self.saw_cr = true;
            }
            0x0A => {
                if self.saw_cr {
                    self.saw_cr = false;
                    self.coords.column = 1;
                } else {
                    self.coords.line += 1;
                    self.coords.column = 1;
                }
            }
            _ => {
                self.saw_cr = false;
                self.coords.column += 1;
            }
        }
        at
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    AlreadyFailed,
    MaxInputBytesExceeded,
    MaxSseLineBytesExceeded,
    MaxSseEventBytesExceeded,
    InvalidUtf8,
    UnescapedControlChar,
    InvalidEscape,
    InvalidUnicodeEscape,
    LoneSurrogate,
    InvalidLiteral,
    InvalidNumber,
    TrailingComma,
    TrailingBytes,
    UnexpectedByte,
    UnexpectedEof,
    InvalidSseEnvelope,
    SsePointerTypeMismatch,
    SseEnvelopeIdentityError,
    MaxDepthExceeded,
    MaxObjectKeysExceeded,
    DuplicateObjectKey,
    MaxPointerBytesExceeded,
    MaxStringBytesExceeded,
    MaxNumberBytesExceeded,
    NumberOutOfRange,
    MaxEmittedBytesExceeded,
}

impl ErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AlreadyFailed => "AlreadyFailed",
            Self::MaxInputBytesExceeded => "MaxInputBytesExceeded",
            Self::MaxSseLineBytesExceeded => "MaxSseLineBytesExceeded",
            Self::MaxSseEventBytesExceeded => "MaxSseEventBytesExceeded",
            Self::InvalidUtf8 => "InvalidUtf8",
            Self::UnescapedControlChar => "UnescapedControlChar",
            Self::InvalidEscape => "InvalidEscape",
            Self::InvalidUnicodeEscape => "InvalidUnicodeEscape",
            Self::LoneSurrogate => "LoneSurrogate",
            Self::InvalidLiteral => "InvalidLiteral",
            Self::InvalidNumber => "InvalidNumber",
            Self::TrailingComma => "TrailingComma",
            Self::TrailingBytes => "TrailingBytes",
            Self::UnexpectedByte => "UnexpectedByte",
            Self::UnexpectedEof => "UnexpectedEof",
            Self::InvalidSseEnvelope => "InvalidSseEnvelope",
            Self::SsePointerTypeMismatch => "SsePointerTypeMismatch",
            Self::SseEnvelopeIdentityError => "SseEnvelopeIdentityError",
            Self::MaxDepthExceeded => "MaxDepthExceeded",
            Self::MaxObjectKeysExceeded => "MaxObjectKeysExceeded",
            Self::DuplicateObjectKey => "DuplicateObjectKey",
            Self::MaxPointerBytesExceeded => "MaxPointerBytesExceeded",
            Self::MaxStringBytesExceeded => "MaxStringBytesExceeded",
            Self::MaxNumberBytesExceeded => "MaxNumberBytesExceeded",
            Self::NumberOutOfRange => "NumberOutOfRange",
            Self::MaxEmittedBytesExceeded => "MaxEmittedBytesExceeded",
        }
    }

    pub const fn is_limit_error(self) -> bool {
        matches!(
            self,
            Self::MaxInputBytesExceeded
                | Self::MaxSseLineBytesExceeded
                | Self::MaxSseEventBytesExceeded
                | Self::MaxDepthExceeded
                | Self::MaxObjectKeysExceeded
                | Self::MaxPointerBytesExceeded
                | Self::MaxStringBytesExceeded
                | Self::MaxNumberBytesExceeded
                | Self::MaxEmittedBytesExceeded
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorLayer {
    RawJson,
    OuterStream,
    InnerJson {
        outer_event_index: u64,
        outer_event_offset: u64,
    },
}

impl ErrorLayer {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RawJson => "raw_json",
            Self::OuterStream => "outer_stream",
            Self::InnerJson { .. } => "inner_json",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct PartialOutput {
    pub partial_ops: Vec<PatchOp>,
    pub partial_events: Vec<StreamEvent>,
}

impl PartialOutput {
    pub fn is_empty(&self) -> bool {
        self.partial_ops.is_empty() && self.partial_events.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ParseError {
    pub code: ErrorCode,
    pub layer: ErrorLayer,
    pub byte_offset: u64,
    pub line: u64,
    pub column: u64,
    pub partial_output: PartialOutput,
}

impl ParseError {
    pub fn new(code: ErrorCode, layer: ErrorLayer, coords: SourceCoords) -> Self {
        Self {
            code,
            layer,
            byte_offset: coords.byte_offset,
            line: coords.line,
            column: coords.column,
            partial_output: PartialOutput::default(),
        }
    }

    pub fn with_partial_output(mut self, partial_output: PartialOutput) -> Self {
        self.partial_output = partial_output;
        self
    }

    pub fn write_diagnostic_json(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"{\"error_code\":");
        write_json_escaped_str(self.code.as_str(), out);
        out.extend_from_slice(b",\"layer\":");
        write_json_escaped_str(self.layer.as_str(), out);
        if let ErrorLayer::InnerJson {
            outer_event_index,
            outer_event_offset,
        } = self.layer
        {
            out.extend_from_slice(b",\"outer_event_index\":");
            out.extend_from_slice(outer_event_index.to_string().as_bytes());
            out.extend_from_slice(b",\"outer_event_offset\":");
            out.extend_from_slice(outer_event_offset.to_string().as_bytes());
        }
        out.extend_from_slice(b",\"byte_offset\":");
        out.extend_from_slice(self.byte_offset.to_string().as_bytes());
        out.extend_from_slice(b",\"line\":");
        out.extend_from_slice(self.line.to_string().as_bytes());
        out.extend_from_slice(b",\"column\":");
        out.extend_from_slice(self.column.to_string().as_bytes());
        out.push(b'}');
    }

    pub fn to_diagnostic_json(&self) -> String {
        let mut buf = Vec::with_capacity(128);
        self.write_diagnostic_json(&mut buf);
        String::from_utf8(buf).expect("diagnostic JSON is valid ASCII/UTF-8")
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} ({}) at byte {}, line {}, column {}",
            self.code.as_str(),
            self.layer.as_str(),
            self.byte_offset,
            self.line,
            self.column
        )
    }
}

impl std::error::Error for ParseError {}
