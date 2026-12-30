//! Iterative container stack and RFC 6901 pointer length/string tracker.

use std::collections::HashSet;

use crate::error::SourceCoords;
use crate::patch::{
    append_rfc6901_key_segment, json_escaped_rfc6901_key_segment_len, rfc6901_key_segment_len,
};
use crate::value::{ascii_usize_len, write_usize_ascii_helper};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjState {
    ExpectKeyOrEnd,
    ExpectKeyAfterComma,
    ExpectColon,
    ExpectValue,
    AfterValue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArrState {
    ExpectValueOrEnd,
    ExpectValueAfterComma,
    AfterValue,
}

#[derive(Debug, Clone)]
pub enum FrameKind {
    Object {
        state: ObjState,
        member_count: usize,
        /// Keys parsed in this object (used to enforce `RejectDuplicate` in every `OutputMode`).
        parsed_keys: HashSet<Box<str>>,
        /// Keys for which an initial `PatchOp::Add` has been emitted in this object.
        seen_keys: HashSet<Box<str>>,
        active_key: Option<Box<str>>,
        active_key_open_coords: SourceCoords,
    },
    Array {
        state: ArrState,
        next_index: usize,
    },
}

#[derive(Debug, Clone)]
pub struct ContainerFrame {
    pub id: u64,
    pub base_rfc6901_len: usize,
    pub base_json_escaped_len: usize,
    pub base_buf_len: usize,
    pub kind: FrameKind,
}

/// Tracks escaped RFC 6901 pointer byte length in *every* `OutputMode`,
/// while allocating the backing path buffer only when patches are enabled.
#[derive(Debug, Clone)]
pub struct PointerTracker {
    rfc6901_len: usize,
    json_escaped_len: usize,
    materialize_buf: bool,
    buf: String,
}

impl PointerTracker {
    pub fn new(materialize_buf: bool) -> Self {
        Self {
            rfc6901_len: 0,
            json_escaped_len: 0,
            materialize_buf,
            buf: String::new(),
        }
    }

    pub fn reset(&mut self, materialize_buf: bool) {
        self.rfc6901_len = 0;
        self.json_escaped_len = 0;
        self.materialize_buf = materialize_buf;
        self.buf.clear();
    }

    #[inline]
    pub const fn rfc6901_len(&self) -> usize {
        self.rfc6901_len
    }

    #[inline]
    pub const fn json_escaped_len(&self) -> usize {
        self.json_escaped_len
    }

    #[inline]
    pub fn buf_len(&self) -> usize {
        self.buf.len()
    }

    #[inline]
    pub fn current_path(&self) -> &str {
        debug_assert!(self.materialize_buf);
        &self.buf
    }

    pub fn truncate_to(&mut self, base_rfc6901: usize, base_json_esc: usize, base_buf: usize) {
        self.rfc6901_len = base_rfc6901;
        self.json_escaped_len = base_json_esc;
        if self.materialize_buf {
            self.buf.truncate(base_buf);
        }
    }

    /// Computes candidate RFC 6901 length for `key` without mutating state.
    #[inline]
    pub fn candidate_key_len(&self, base_rfc6901: usize, key: &str) -> usize {
        base_rfc6901 + rfc6901_key_segment_len(key)
    }

    /// Computes candidate RFC 6901 length for array `index` without mutating state.
    #[inline]
    pub const fn candidate_index_len(&self, base_rfc6901: usize, index: usize) -> usize {
        base_rfc6901 + 1 + ascii_usize_len(index)
    }

    pub fn set_key_segment(
        &mut self,
        base_rfc6901: usize,
        base_json_esc: usize,
        base_buf: usize,
        key: &str,
    ) {
        self.truncate_to(base_rfc6901, base_json_esc, base_buf);
        self.rfc6901_len += rfc6901_key_segment_len(key);
        self.json_escaped_len += json_escaped_rfc6901_key_segment_len(key);
        if self.materialize_buf {
            append_rfc6901_key_segment(key, &mut self.buf);
            debug_assert_eq!(self.buf.len(), self.rfc6901_len);
        }
    }

    pub fn set_index_segment(
        &mut self,
        base_rfc6901: usize,
        base_json_esc: usize,
        base_buf: usize,
        index: usize,
    ) {
        self.truncate_to(base_rfc6901, base_json_esc, base_buf);
        let seg_len = 1 + ascii_usize_len(index);
        self.rfc6901_len += seg_len;
        self.json_escaped_len += seg_len;
        if self.materialize_buf {
            self.buf.push('/');
            let mut tmp = Vec::with_capacity(20);
            write_usize_ascii_helper(index, &mut tmp);
            self.buf
                .push_str(std::str::from_utf8(&tmp).expect("ASCII index digits"));
            debug_assert_eq!(self.buf.len(), self.rfc6901_len);
        }
    }
}
