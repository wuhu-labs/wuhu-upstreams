# crypto for Wuhu

`wuhu_crypto`, Wuhu's C ABI over [ring](https://github.com/briansmith/ring), RustCrypto's [p256](https://github.com/RustCrypto/elliptic-curves) and [sha2](https://github.com/RustCrypto/hashes), and [rcgen](https://github.com/rustls/rcgen), a Rust crate in github.com/wuhu-labs/wuhu-upstreams. It is the SHA-256, HMAC-SHA256, Ed25519, ECDSA over P-256, random bytes and TLS identities under Wuhu's Swift packages, on Apple platforms, Linux and Windows, in place of swift-crypto and swift-certificates.

- Upstream: the crates.io releases `Cargo.toml` names, with every transitive crate at the version and checksum `Cargo.lock` records. Nothing is patched or forked. The lock follows loro-upstreams' `rust-ffi` lock for the crates the two share (`ring`, `rcgen`, `sha2`, `time`, `x509-parser`), since that is where this crate is linked.
- What does what: `ring` signs and verifies Ed25519, computes HMAC and reads the system's random generator. `p256` does ECDSA over P-256: ring signs only with a key whose public point it is handed, and Wuhu's stored keys are bare scalars. `sha2` supplies SHA-256's compression function; the block buffering and the padding are the crate's own (`src/sha256.rs`), so that a hash under way is a plain C value its caller copies and never frees. `rcgen` makes the certificates, as it does for iroh.
- License: ring is Apache-2.0 AND ISC, p256 and sha2 are Apache-2.0 OR MIT, rcgen is MIT OR Apache-2.0; the crate here is first-party.
- Rust: the toolchain `rust-toolchain.toml` names, release profile with `panic = "unwind"`; a call that panics ends the process rather than unwind into its caller.

## The ABI

`include/wuhu_crypto.h` is the whole contract, and says for each call what it answers; `WC_ABI` is its revision, which `wc_abi()` reports for the library. `include/module.modulemap` names the C module `CWuhuCrypto`. Every exported function is prefixed `wc_`.

## Tests

`cargo test` drives the library through the C ABI (`tests/abi.rs`) against published vectors: FIPS 180-4's SHA-256 examples, RFC 4231 (HMAC), RFC 8032 (Ed25519) and RFC 6979 A.2.5 (P-256, whose deterministic signature is compared byte for byte), and reads the certificates it makes back with `x509-parser`, which also checks each signature against its issuer's key. `src/sha256.rs` compares its own buffering and padding with ring's SHA-256 across every length and split around the block boundaries.

## Builds

This repository ships no archive. `crypto/build.sh` tests and builds the crate to check it: `apple` runs `cargo test` on macOS, then builds arm64 `aarch64-apple-darwin`, `aarch64-apple-ios`, `aarch64-apple-ios-sim`, `aarch64-apple-visionos` and `aarch64-apple-visionos-sim`; `linux` runs `cargo test`, then builds `x86_64-unknown-linux-gnu`; `windows` runs `cargo test`, then builds `x86_64-pc-windows-msvc`. The archives Wuhu links are [wuhu-labs/loro-upstreams](https://github.com/wuhu-labs/loro-upstreams)' `rust-ffi` releases: one static library with Loro, `wuhu_iroh`, `wuhu_net` and this crate at a commit its `Cargo.toml` pins, whose `wuhu_crypto.h` is checked byte-identical to `include/wuhu_crypto.h` at that commit.
