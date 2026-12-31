//! Exact RFC 3629 4-byte UTF-8 DFA.
//!
//! Preserves authored `U+FFFD` (`0xEF 0xBF 0xBD`) verbatim while rejecting
//! overlong encodings, CESU-8 surrogates (`0xED 0xA0..0xBF`), scalars above
//! `U+10FFFF`, stray continuation bytes, and truncated sequences at EOF.

use crate::error::SourceCoords;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Utf8Step {
    /// Need more continuation bytes to complete the current multi-byte scalar.
    Incomplete,
    /// Completed a valid Unicode scalar value starting at `start_coords`.
    Scalar {
        ch: char,
        start_coords: SourceCoords,
    },
    /// Invalid lead or continuation byte; error position is the sequence start.
    Invalid { start_coords: SourceCoords },
}

#[derive(Debug, Clone)]
pub struct Utf8Decoder {
    buf: [u8; 4],
    len: u8,
    expected: u8,
    start_coords: SourceCoords,
}

impl Default for Utf8Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Utf8Decoder {
    pub fn new() -> Self {
        Self {
            buf: [0; 4],
            len: 0,
            expected: 0,
            start_coords: SourceCoords::initial(),
        }
    }

    pub fn reset(&mut self) {
        self.buf = [0; 4];
        self.len = 0;
        self.expected = 0;
        self.start_coords = SourceCoords::initial();
    }

    #[inline]
    pub fn pending_len(&self) -> usize {
        self.len as usize
    }

    #[inline]
    pub fn pending_start_coords(&self) -> Option<SourceCoords> {
        if self.len > 0 {
            Some(self.start_coords)
        } else {
            None
        }
    }

    #[inline]
    pub fn push_byte(&mut self, byte: u8, byte_coords: SourceCoords) -> Utf8Step {
        if self.len == 0 {
            match byte {
                0x00..=0x7F => Utf8Step::Scalar {
                    ch: byte as char,
                    start_coords: byte_coords,
                },
                0xC2..=0xDF => {
                    self.buf[0] = byte;
                    self.len = 1;
                    self.expected = 2;
                    self.start_coords = byte_coords;
                    Utf8Step::Incomplete
                }
                0xE0..=0xEF => {
                    self.buf[0] = byte;
                    self.len = 1;
                    self.expected = 3;
                    self.start_coords = byte_coords;
                    Utf8Step::Incomplete
                }
                0xF0..=0xF4 => {
                    self.buf[0] = byte;
                    self.len = 1;
                    self.expected = 4;
                    self.start_coords = byte_coords;
                    Utf8Step::Incomplete
                }
                _ => Utf8Step::Invalid {
                    start_coords: byte_coords,
                },
            }
        } else {
            let valid_cont = if self.len == 1 {
                match self.buf[0] {
                    0xE0 => (0xA0..=0xBF).contains(&byte),
                    0xED => (0x80..=0x9F).contains(&byte),
                    0xF0 => (0x90..=0xBF).contains(&byte),
                    0xF4 => (0x80..=0x8F).contains(&byte),
                    _ => (0x80..=0xBF).contains(&byte),
                }
            } else {
                (0x80..=0xBF).contains(&byte)
            };

            if !valid_cont {
                let err_coords = self.start_coords;
                self.len = 0;
                self.expected = 0;
                return Utf8Step::Invalid {
                    start_coords: err_coords,
                };
            }

            self.buf[self.len as usize] = byte;
            self.len += 1;

            if self.len == self.expected {
                let start = self.start_coords;
                let code_point = match self.expected {
                    2 => (((self.buf[0] & 0x1F) as u32) << 6) | ((self.buf[1] & 0x3F) as u32),
                    3 => {
                        (((self.buf[0] & 0x0F) as u32) << 12)
                            | (((self.buf[1] & 0x3F) as u32) << 6)
                            | ((self.buf[2] & 0x3F) as u32)
                    }
                    4 => {
                        (((self.buf[0] & 0x07) as u32) << 18)
                            | (((self.buf[1] & 0x3F) as u32) << 12)
                            | (((self.buf[2] & 0x3F) as u32) << 6)
                            | ((self.buf[3] & 0x3F) as u32)
                    }
                    _ => unreachable!(),
                };
                self.len = 0;
                self.expected = 0;
                if let Some(ch) = char::from_u32(code_point) {
                    Utf8Step::Scalar {
                        ch,
                        start_coords: start,
                    }
                } else {
                    Utf8Step::Invalid {
                        start_coords: start,
                    }
                }
            } else {
                Utf8Step::Incomplete
            }
        }
    }
}

/// Pending unpaired UTF-16 high surrogate awaiting its trailing low surrogate across chunks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingUtf16High {
    pub unit: u16,
    pub coords: SourceCoords,
}

/// Incremental step returned by [`Utf16StreamDecoder::push_unit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Utf16Step {
    /// Buffered a high surrogate (`0xD800..=0xDBFF`) awaiting a trailing low surrogate.
    Incomplete,
    /// Decoded a valid Unicode scalar value (including verbatim authored `U+FFFD`).
    Scalar(char),
    /// Unpaired high or low surrogate; error position is the surrogate's start coordinates.
    Invalid { start_coords: SourceCoords },
}

/// Strict streaming UTF-16 code-unit decoder that reassembles surrogate pairs across
/// arbitrary chunk boundaries and fails closed on lone surrogates without inventing `U+FFFD`.
#[derive(Debug, Clone, Default)]
pub struct Utf16StreamDecoder {
    pending_high: Option<PendingUtf16High>,
}

impl Utf16StreamDecoder {
    pub const fn new() -> Self {
        Self { pending_high: None }
    }

    pub fn reset(&mut self) {
        self.pending_high = None;
    }

    #[inline]
    pub const fn pending_high(&self) -> Option<PendingUtf16High> {
        self.pending_high
    }

    #[inline]
    pub fn take_pending_high(&mut self) -> Option<PendingUtf16High> {
        self.pending_high.take()
    }

    /// Consumes one UTF-16 code unit at `current_coords`.
    #[inline]
    pub fn push_unit(&mut self, unit: u16, current_coords: SourceCoords) -> Utf16Step {
        if let Some(high) = self.pending_high.take() {
            if (0xDC00..=0xDFFF).contains(&unit) {
                let cp = 0x10000 + (((high.unit as u32 - 0xD800) << 10) | (unit as u32 - 0xDC00));
                let ch = char::from_u32(cp).expect("valid reassembled surrogate pair");
                return Utf16Step::Scalar(ch);
            }
            return Utf16Step::Invalid {
                start_coords: high.coords,
            };
        }

        if (0xD800..=0xDBFF).contains(&unit) {
            self.pending_high = Some(PendingUtf16High {
                unit,
                coords: current_coords,
            });
            return Utf16Step::Incomplete;
        }
        if (0xDC00..=0xDFFF).contains(&unit) {
            return Utf16Step::Invalid {
                start_coords: current_coords,
            };
        }
        let ch = char::from_u32(unit as u32).expect("non-surrogate BMP unit is valid char");
        Utf16Step::Scalar(ch)
    }
}
