//! ECDSA over P-256 with SHA-256, on bare scalars and uncompressed points.

use p256::{
    PublicKey, SecretKey,
    ecdsa::{
        Signature, SigningKey, VerifyingKey,
        signature::{Signer, Verifier},
    },
    elliptic_curve::sec1::ToSec1Point,
};

use crate::{borrowed, boundary, random};

fn secret(scalar: &[u8; 32]) -> Option<SecretKey> {
    SecretKey::from_slice(scalar).ok()
}

fn point(key: &PublicKey) -> [u8; 65] {
    key.to_sec1_point(false)
        .as_bytes()
        .try_into()
        .expect("an uncompressed P-256 point is 65 bytes")
}

/// The public key these bytes are, when they are an uncompressed point on the curve.
fn public(bytes: &[u8; 65]) -> Option<PublicKey> {
    if bytes[0] != 0x04 {
        return None;
    }
    PublicKey::from_sec1_bytes(bytes).ok()
}

/// # Safety
/// `out` points to 32 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_p256_generate(out: *mut [u8; 32]) {
    // SAFETY: the caller's contract.
    let out = unsafe { &mut *out };
    boundary(|| {
        // Rejection sampling: all but 2^-32 of 32-byte strings are scalars in [1, n-1].
        loop {
            let mut scalar = [0u8; 32];
            random(&mut scalar);
            if secret(&scalar).is_some() {
                *out = scalar;
                return;
            }
        }
    })
}

/// # Safety
/// `scalar` points to 32 readable bytes, `out` to 65 writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_p256_public_key(scalar: *const [u8; 32], out: *mut [u8; 65]) -> bool {
    // SAFETY: the caller's contract.
    let (scalar, out) = unsafe { (&*scalar, &mut *out) };
    boundary(|| {
        let Some(key) = secret(scalar) else {
            return false;
        };
        *out = point(&key.public_key());
        true
    })
}

/// # Safety
/// `point` points to 65 readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_p256_point_valid(point: *const [u8; 65]) -> bool {
    // SAFETY: the caller's contract.
    let point = unsafe { &*point };
    boundary(|| public(point).is_some())
}

/// # Safety
/// `scalar` points to 32 readable bytes, `message` to `len`, `out` to 64 writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_p256_sign(
    scalar: *const [u8; 32],
    message: *const u8,
    len: usize,
    out: *mut [u8; 64],
) -> bool {
    // SAFETY: the caller's contract.
    let (scalar, message, out) = unsafe { (&*scalar, borrowed(message, len), &mut *out) };
    boundary(|| {
        let Some(key) = secret(scalar) else {
            return false;
        };
        let signature: Signature = SigningKey::from(key).sign(message);
        out.copy_from_slice(&signature.to_bytes());
        true
    })
}

/// # Safety
/// `point` points to 65 readable bytes, `message` to `len`, `signature` to 64.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_p256_verify(
    point: *const [u8; 65],
    message: *const u8,
    len: usize,
    signature: *const [u8; 64],
) -> bool {
    // SAFETY: the caller's contract.
    let (point, message, signature) = unsafe { (&*point, borrowed(message, len), &*signature) };
    boundary(|| {
        let (Some(key), Ok(signature)) = (public(point), Signature::from_slice(signature)) else {
            return false;
        };
        VerifyingKey::from(key).verify(message, &signature).is_ok()
    })
}
