#!/bin/sh
# Tests Wuhu's C ABI over ring, p256, sha2 and rcgen (crypto/include/wuhu_crypto.h) and builds it
# as static archives, with the crate versions Cargo.lock pins and the toolchain rust-toolchain.toml
# pins, to check that it builds for every target Wuhu ships; it packages nothing. The archives
# Wuhu links come from github.com/wuhu-labs/loro-upstreams' rust-ffi, which builds this crate at
# a pinned commit.
#
#   crypto/build.sh apple     the tests on macOS, then arm64 macOS, iOS, visionOS and their simulators
#   crypto/build.sh linux     the tests, then native x86_64 Linux (glibc)
#   crypto/build.sh windows   the tests, then native x86_64 Windows (MSVC)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
kind=$1
cd "$here"

# build <rust target>: builds the archive of one target; prints the native libraries it needs.
build() {
  RUSTFLAGS="--print=native-static-libs" cargo build --locked --release --target "$1" --lib
}

case "$kind" in
apple)
  cargo test --locked --no-fail-fast
  # The floors of wuhu-rust-ffi; clang refuses a compile that finds two platforms' variables.
  for t in aarch64-apple-darwin:MACOSX_DEPLOYMENT_TARGET=15.0 aarch64-apple-ios:IPHONEOS_DEPLOYMENT_TARGET=18.0 \
    aarch64-apple-ios-sim:IPHONEOS_DEPLOYMENT_TARGET=18.0 aarch64-apple-visionos:XROS_DEPLOYMENT_TARGET=2.0 \
    aarch64-apple-visionos-sim:XROS_DEPLOYMENT_TARGET=2.0; do
    rustup target add "${t%%:*}"
    (export "${t#*:}" && build "${t%%:*}")
  done
  ;;
linux)
  [ "$(uname -m)" = x86_64 ] || { echo "linux builds x86_64 only" >&2; exit 2; }
  cargo test --locked --no-fail-fast
  build x86_64-unknown-linux-gnu
  ;;
windows)
  cargo test --locked --no-fail-fast
  build x86_64-pc-windows-msvc
  ;;
*)
  echo "usage: $0 apple|linux|windows" >&2
  exit 2
  ;;
esac
