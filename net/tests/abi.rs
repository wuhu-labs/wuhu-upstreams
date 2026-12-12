//! The revision and the shape of a result.

mod common;

use std::mem::MaybeUninit;

use common::*;

#[test]
fn the_library_answers_the_headers_revision() {
    assert_eq!(unsafe { wn_abi() }, 1);
}

#[test]
fn an_unimplemented_call_fills_its_result_with_an_error_and_a_message_to_free() {
    let mut out = MaybeUninit::<WnResult>::uninit();
    let status = unsafe { wn_udp_connect(b"127.0.0.1".as_ptr(), 9, 9, out.as_mut_ptr()) };
    let got = unsafe { take(out.assume_init_mut()) };
    assert_eq!((status, got.status, got.code), (ERROR, ERROR, 0));
    assert!(
        String::from_utf8(got.bytes)
            .unwrap()
            .contains("wn_udp_connect")
    );
}
