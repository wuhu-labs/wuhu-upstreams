//! The revision the library answers.

mod common;

use common::*;

#[test]
fn the_library_answers_the_headers_revision() {
    let header = include_str!("../include/wuhu_net.h");
    let declared = header
        .lines()
        .find_map(|line| line.strip_prefix("#define WN_ABI "))
        .unwrap();
    assert_eq!(unsafe { wn_abi() }.to_string(), declared.trim());
}
