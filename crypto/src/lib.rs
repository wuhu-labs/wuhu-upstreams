//! Wuhu's C ABI over ring, p256, sha2 and rcgen: the whole contract is `include/wuhu_crypto.h`.

mod ecdsa;
mod sha256;
mod tls;

use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    process::abort,
    slice,
};

use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
    signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey},
};

const WC_ABI: u32 = 1;

/// Runs one call of the ABI. Nothing here is meant to panic, and a call that did has no answer
/// its caller could trust: the process ends rather than unwind into C.
fn boundary<T>(call: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(call)).unwrap_or_else(|_| abort())
}

/// # Safety
/// `bytes` points to `len` readable bytes, or `len` is 0.
unsafe fn borrowed<'a>(bytes: *const u8, len: usize) -> &'a [u8] {
    if len == 0 {
        &[]
    } else {
        // SAFETY: the caller's contract.
        unsafe { slice::from_raw_parts(bytes, len) }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn wc_abi() -> u32 {
    WC_ABI
}

/// # Safety
/// `out` points to `len` writable bytes, or `len` is 0.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_random(out: *mut u8, len: usize) {
    if len == 0 {
        return;
    }
    // SAFETY: the caller's contract.
    let out = unsafe { slice::from_raw_parts_mut(out, len) };
    boundary(|| random(out))
}

pub(crate) fn random(out: &mut [u8]) {
    SystemRandom::new()
        .fill(out)
        .expect("the system's random generator answers");
}

/// # Safety
/// `key` and `bytes` point to as many readable bytes as their lengths say; `out` to 32 writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hmac_sha256(
    key: *const u8,
    key_len: usize,
    bytes: *const u8,
    len: usize,
    out: *mut [u8; 32],
) {
    // SAFETY: the caller's contract.
    let (key, bytes, out) = unsafe { (borrowed(key, key_len), borrowed(bytes, len), &mut *out) };
    boundary(|| {
        let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), bytes);
        out.copy_from_slice(tag.as_ref());
    })
}

fn ed25519(seed: &[u8; 32]) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(seed).expect("every 32-byte seed is an Ed25519 key")
}

/// # Safety
/// `seed` points to 32 readable bytes, `out` to 32 writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_ed25519_public_key(seed: *const [u8; 32], out: *mut [u8; 32]) {
    // SAFETY: the caller's contract.
    let (seed, out) = unsafe { (&*seed, &mut *out) };
    boundary(|| out.copy_from_slice(ed25519(seed).public_key().as_ref()))
}

/// # Safety
/// `seed` points to 32 readable bytes, `message` to `len`, `out` to 64 writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_ed25519_sign(
    seed: *const [u8; 32],
    message: *const u8,
    len: usize,
    out: *mut [u8; 64],
) {
    // SAFETY: the caller's contract.
    let (seed, message, out) = unsafe { (&*seed, borrowed(message, len), &mut *out) };
    boundary(|| out.copy_from_slice(ed25519(seed).sign(message).as_ref()))
}

/// # Safety
/// `public_key` points to 32 readable bytes, `message` to `len`, `signature` to 64.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_ed25519_verify(
    public_key: *const [u8; 32],
    message: *const u8,
    len: usize,
    signature: *const [u8; 64],
) -> bool {
    // SAFETY: the caller's contract.
    let (public_key, message, signature) =
        unsafe { (&*public_key, borrowed(message, len), &*signature) };
    boundary(|| {
        UnparsedPublicKey::new(&ED25519, public_key)
            .verify(message, signature)
            .is_ok()
    })
}
