//! Every function of the header that is not implemented yet: each answers `WN_E_OTHER`.
#![allow(unused_variables)]

use std::ffi::c_void;

use crate::op::{Outcome, WN_E_OTHER, wn_callback, wn_result, wn_status};

fn unimplemented(name: &str) -> Outcome {
    Outcome::error(WN_E_OTHER, 0, format!("{name} is not implemented"))
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_trust_new(
    kind: u32,
    roots_pem: *const u8,
    roots_pem_len: usize,
    out: *mut wn_result,
) -> wn_status {
    unsafe { unimplemented("wn_trust_new").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_trust_free(trust: *const c_void) {}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_client_new(config: *const c_void, out: *mut wn_result) -> wn_status {
    unsafe { unimplemented("wn_client_new").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_client_free(client: *const c_void) {}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_client_send(
    client: *const c_void,
    request: *const c_void,
    out: *mut wn_result,
) -> wn_status {
    unsafe { unimplemented("wn_client_send").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_exchange_write(
    exchange: *const c_void,
    bytes: *const u8,
    len: usize,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    unsafe { unimplemented("wn_exchange_write").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_exchange_finish(exchange: *const c_void) {}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_exchange_head(
    exchange: *const c_void,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    unsafe { unimplemented("wn_exchange_head").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_exchange_read(
    exchange: *const c_void,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    unsafe { unimplemented("wn_exchange_read").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_exchange_abort(exchange: *const c_void) {}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_exchange_free(exchange: *const c_void) {}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_websocket_connect(
    request: *const c_void,
    out: *mut wn_result,
) -> wn_status {
    unsafe { unimplemented("wn_websocket_connect").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_websocket_opened(
    websocket: *const c_void,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    unsafe { unimplemented("wn_websocket_opened").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_websocket_receive(
    websocket: *const c_void,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    unsafe { unimplemented("wn_websocket_receive").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_websocket_send(
    websocket: *const c_void,
    kind: u32,
    bytes: *const u8,
    len: usize,
    flags: u32,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    unsafe { unimplemented("wn_websocket_send").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_websocket_close(
    websocket: *const c_void,
    code: u16,
    reason: *const u8,
    reason_len: usize,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    unsafe { unimplemented("wn_websocket_close").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_websocket_abort(websocket: *const c_void) {}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_websocket_free(websocket: *const c_void) {}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_server_bind(config: *const c_void, out: *mut wn_result) -> wn_status {
    unsafe { unimplemented("wn_server_bind").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_server_set_tls(
    server: *const c_void,
    tls: *const u8,
    tls_len: usize,
    out: *mut wn_result,
) -> wn_status {
    unsafe { unimplemented("wn_server_set_tls").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_server_stop_accepting(
    server: *const c_void,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    unsafe { unimplemented("wn_server_stop_accepting").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_server_drain(server: *const c_void) {}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_server_close_connections(server: *const c_void) {}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_server_closed(
    server: *const c_void,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    unsafe { unimplemented("wn_server_closed").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_server_connections(server: *const c_void) -> u64 {
    0
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_server_free(server: *const c_void) {}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_request_read(
    request: *const c_void,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    unsafe { unimplemented("wn_request_read").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_request_respond(
    request: *const c_void,
    status: u16,
    head: *const u8,
    head_len: usize,
    body: *const u8,
    body_len: usize,
    out: *mut wn_result,
) -> wn_status {
    unsafe { unimplemented("wn_request_respond").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_request_respond_stream(
    request: *const c_void,
    status: u16,
    head: *const u8,
    head_len: usize,
    body_length: i64,
    out: *mut wn_result,
) -> wn_status {
    unsafe { unimplemented("wn_request_respond_stream").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_request_write(
    request: *const c_void,
    bytes: *const u8,
    len: usize,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    unsafe { unimplemented("wn_request_write").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_request_finish(request: *const c_void) {}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_request_upgrade(
    request: *const c_void,
    headers: *const u8,
    headers_len: usize,
    config: *const c_void,
    out: *mut wn_result,
) -> wn_status {
    unsafe { unimplemented("wn_request_upgrade").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_request_abort(request: *const c_void) {}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_request_free(request: *const c_void) {}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_stream_connect(
    options: *const c_void,
    out: *mut wn_result,
) -> wn_status {
    unsafe { unimplemented("wn_stream_connect").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_stream_opened(
    stream: *const c_void,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    unsafe { unimplemented("wn_stream_opened").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_stream_read(
    stream: *const c_void,
    max: usize,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    unsafe { unimplemented("wn_stream_read").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_stream_write(
    stream: *const c_void,
    bytes: *const u8,
    len: usize,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    unsafe { unimplemented("wn_stream_write").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_stream_finish(
    stream: *const c_void,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    unsafe { unimplemented("wn_stream_finish").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_stream_abort(stream: *const c_void) {}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_stream_free(stream: *const c_void) {}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_listener_bind(
    options: *const c_void,
    out: *mut wn_result,
) -> wn_status {
    unsafe { unimplemented("wn_listener_bind").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_listener_accept(
    listener: *const c_void,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    unsafe { unimplemented("wn_listener_accept").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_listener_abort(listener: *const c_void) {}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_listener_free(listener: *const c_void) {}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_udp_connect(
    host: *const u8,
    host_len: usize,
    port: u16,
    out: *mut wn_result,
) -> wn_status {
    unsafe { unimplemented("wn_udp_connect").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_udp_send(
    udp: *const c_void,
    bytes: *const u8,
    len: usize,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    unsafe { unimplemented("wn_udp_send").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_udp_receive(
    udp: *const c_void,
    max: usize,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    unsafe { unimplemented("wn_udp_receive").fill(out) }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_udp_abort(udp: *const c_void) {}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_udp_free(udp: *const c_void) {}
