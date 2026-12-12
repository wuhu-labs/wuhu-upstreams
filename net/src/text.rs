//! What crosses as bytes: borrowed slices, string lists, failures.

use std::io;

use bytes::{BufMut, Bytes, BytesMut};

use crate::op::{Outcome, WN_E_INVALID, WN_E_IO, WN_ERROR};

/// Why something failed, as a result reports it: a `wn_error`, its detail and a message.
#[derive(Clone, Debug)]
pub struct Failure {
    pub code: u32,
    pub value: u64,
    pub message: String,
}

impl Failure {
    pub fn new(code: u32, value: u64, message: impl Into<String>) -> Self {
        Failure {
            code,
            value,
            message: message.into(),
        }
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(WN_E_INVALID, 0, message)
    }

    /// A failed system call, with its errno.
    pub fn io(error: &io::Error) -> Self {
        Self::new(WN_E_IO, errno(error), error.to_string())
    }
}

pub fn errno(error: &io::Error) -> u64 {
    error.raw_os_error().map_or(0, |code| code as u64)
}

impl From<Failure> for Outcome {
    fn from(failure: Failure) -> Self {
        Outcome {
            status: WN_ERROR,
            code: failure.code,
            value: failure.value,
            handle: 0,
            buffer: Bytes::from(failure.message),
        }
    }
}

/// The bytes a caller passed as pointer and length.
///
/// # Safety
/// `pointer` is valid for `len` bytes for `'a`, or `len` is 0.
pub unsafe fn slice<'a>(pointer: *const u8, len: usize) -> &'a [u8] {
    if pointer.is_null() || len == 0 {
        return &[];
    }
    // SAFETY: the caller lends `len` readable bytes at `pointer` for the call.
    unsafe { std::slice::from_raw_parts(pointer, len) }
}

/// The struct behind an options pointer.
///
/// # Safety
/// `pointer` is NULL or valid for `'a`.
pub unsafe fn given<'a, T>(pointer: *const T) -> Result<&'a T, Failure> {
    // SAFETY: the caller lends the struct for the call.
    unsafe { pointer.as_ref() }.ok_or_else(|| Failure::invalid("options are NULL"))
}

pub fn utf8(bytes: &[u8]) -> Result<&str, Failure> {
    std::str::from_utf8(bytes).map_err(|_| Failure::invalid("text is not UTF-8"))
}

/// The strings of a string list; no bytes at all is the empty list.
pub fn strings(mut list: &[u8]) -> Result<Vec<&[u8]>, Failure> {
    fn number(list: &mut &[u8]) -> Result<usize, Failure> {
        let (head, rest) = list
            .split_first_chunk::<4>()
            .ok_or_else(|| Failure::invalid("string list is cut short"))?;
        *list = rest;
        Ok(u32::from_le_bytes(*head) as usize)
    }
    if list.is_empty() {
        return Ok(Vec::new());
    }
    let count = number(&mut list)?;
    // Every string takes four bytes at least, which bounds what a count may reserve.
    let mut strings = Vec::with_capacity(count.min(list.len() / 4));
    for _ in 0..count {
        let len = number(&mut list)?;
        let (string, rest) = list
            .split_at_checked(len)
            .ok_or_else(|| Failure::invalid("string list is cut short"))?;
        strings.push(string);
        list = rest;
    }
    if !list.is_empty() {
        return Err(Failure::invalid(
            "string list has bytes after its last string",
        ));
    }
    Ok(strings)
}

/// A string list being written.
pub struct StringList {
    buffer: BytesMut,
    count: u32,
}

impl StringList {
    pub fn with_capacity(bytes: usize) -> Self {
        let mut buffer = BytesMut::with_capacity(4 + bytes);
        buffer.put_u32_le(0);
        StringList { buffer, count: 0 }
    }

    pub fn push(&mut self, string: impl AsRef<[u8]>) -> &mut Self {
        let string = string.as_ref();
        self.buffer.put_u32_le(string.len() as u32);
        self.buffer.put_slice(string);
        self.count += 1;
        self
    }

    pub fn finish(mut self) -> Bytes {
        self.buffer[..4].copy_from_slice(&self.count.to_le_bytes());
        self.buffer.freeze()
    }
}

pub fn string_list<S: AsRef<[u8]>>(strings: impl IntoIterator<Item = S>) -> Bytes {
    let mut list = StringList::with_capacity(64);
    for string in strings {
        list.push(string);
    }
    list.finish()
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Failure {}
