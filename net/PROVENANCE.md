# net for Wuhu

`wuhu_net`, Wuhu's C ABI over [hyper](https://github.com/hyperium/hyper), [rustls](https://github.com/rustls/rustls) and [tungstenite](https://github.com/snapview/tungstenite-rs), a Rust crate in github.com/wuhu-labs/wuhu-upstreams. It is the HTTP client and server, WebSockets, byte streams, listeners and connected UDP under Wuhu's Swift packages, on Apple platforms, Linux and Windows.

- Upstream: the crates.io releases `Cargo.toml` names (`hyper` and `hyper-util` for HTTP/1.1 and HTTP/2, `rustls` with the `ring` provider and `tokio-rustls` for TLS, `rustls-platform-verifier` for the system's trust, `tokio` for the runtime), with every transitive crate at the version and checksum `Cargo.lock` records. Nothing is patched or forked. The lock follows loro-upstreams' `rust-ffi` lock for the crates the two share, since that is where this crate is linked.
- WebSockets: the session (framing, masking, fragments, UTF-8, the close handshake, limits and send accounting) is the crate's own, `src/websocket.rs`; `tungstenite` supplies the handshake's accept key and the frame header's codec, and, in the tests, the independent peer.
- License: hyper and tokio are MIT, rustls is Apache-2.0 OR ISC OR MIT, tungstenite is MIT OR Apache-2.0, ring is Apache-2.0 AND ISC; the crate here is first-party.
- Rust: the toolchain `rust-toolchain.toml` names, release profile with `panic = "unwind"` so no panic crosses the ABI.

## The ABI

`include/wuhu_net.h` is the whole contract, and says for each call what it answers; `WN_ABI` is its revision, which `wn_abi()` reports for the library. `include/module.modulemap` names the C module `CWuhuNet`. Every exported function is prefixed `wn_`.

## Tests

`cargo test` drives the library through the C ABI over real sockets on localhost (`tests/`), and its parts under a paused clock (`src/websocket/tests.rs`, `src/linger.rs`). `tests/conformance.rs` runs RFC 6455's rules in both roles against tungstenite's own client and server. `tests/autobahn.rs` holds the two testees of the Autobahn test suite, ignored in a normal run; `autobahn.sh` runs the suite against both and says what to expect.

## Builds

This repository ships no archive. `net/build.sh` tests and builds the crate to check it: `apple` runs `cargo test` on macOS, then builds arm64 `aarch64-apple-darwin`, `aarch64-apple-ios`, `aarch64-apple-ios-sim`, `aarch64-apple-visionos` and `aarch64-apple-visionos-sim`; `linux` runs `cargo test`, then builds `x86_64-unknown-linux-gnu`; `windows` runs `cargo test`, then builds `x86_64-pc-windows-msvc`. The archives Wuhu links are [wuhu-labs/loro-upstreams](https://github.com/wuhu-labs/loro-upstreams)' `rust-ffi` releases: one static library with Loro, `wuhu_iroh` and this crate at a commit its `Cargo.toml` pins, whose `wuhu_net.h` is checked byte-identical to `include/wuhu_net.h` at that commit; its musl build (for Swift's static Linux SDK, x86_64 and aarch64) is the only one for those targets.
