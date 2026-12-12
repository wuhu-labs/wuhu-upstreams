//! The header as a C caller sees it, and the plumbing every test binary shares.
#![allow(dead_code)]

use std::ffi::c_void;

use wuhu_net as _;

pub const OK: u32 = 0;
pub const PENDING: u32 = 1;
pub const END: u32 = 2;
pub const CANCELLED: u32 = 3;
pub const ERROR: u32 = 4;

#[repr(C)]
pub struct WnBuffer {
    pub bytes: *const u8,
    pub len: usize,
    pub owner: [*mut c_void; 4],
}

#[repr(C)]
pub struct WnResult {
    pub status: u32,
    pub code: u32,
    pub value: u64,
    pub handle: *mut c_void,
    pub buffer: WnBuffer,
}

pub type Callback = unsafe extern "C" fn(*mut c_void, *const WnResult);

unsafe extern "C" {
    pub fn wn_abi() -> u32;
    pub fn wn_buffer_free(buffer: *mut WnBuffer);
    pub fn wn_cancel(handle: *mut c_void, slot: u32);
    pub fn wn_udp_connect(host: *const u8, host_len: usize, port: u16, out: *mut WnResult) -> u32;
}

/// A delivered result, its buffer copied out and released.
#[derive(Debug, Clone)]
pub struct Got {
    pub status: u32,
    pub code: u32,
    pub value: u64,
    pub handle: *mut c_void,
    pub bytes: Vec<u8>,
}

/// Takes a delivered result: copies its bytes and frees its buffer, exactly once.
///
/// # Safety
/// `result` is a result this library delivered whose buffer was not freed.
pub unsafe fn take(result: &mut WnResult) -> Got {
    let bytes =
        unsafe { std::slice::from_raw_parts(result.buffer.bytes, result.buffer.len) }.to_vec();
    unsafe { wn_buffer_free(&mut result.buffer) };
    Got {
        status: result.status,
        code: result.code,
        value: result.value,
        handle: result.handle,
        bytes,
    }
}
