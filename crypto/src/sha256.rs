//! SHA-256 (FIPS 180-4) under a state that is a plain C value: the caller copies it to fork a
//! computation and releases nothing. The compression function is sha2's; the block buffering and
//! the padding are here.

use sha2::block_api::compress256;

use crate::{borrowed, boundary};

const INITIAL: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// `wc_sha256` of the header: the chaining value, the count of bytes fed, and the bytes of the
/// block under way, of which the first `len % 64` are set.
#[repr(C)]
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    len: u64,
    block: [u8; 64],
}

impl Sha256 {
    pub fn new() -> Self {
        Sha256 {
            state: INITIAL,
            len: 0,
            block: [0; 64],
        }
    }

    pub fn update(&mut self, mut bytes: &[u8]) {
        let held = (self.len % 64) as usize;
        self.len += bytes.len() as u64;
        if held > 0 {
            let taken = bytes.len().min(64 - held);
            self.block[held..held + taken].copy_from_slice(&bytes[..taken]);
            bytes = &bytes[taken..];
            if held + taken < 64 {
                return;
            }
            compress256(&mut self.state, &[self.block]);
        }
        let (blocks, rest) = bytes.as_chunks::<64>();
        compress256(&mut self.state, blocks);
        self.block[..rest.len()].copy_from_slice(rest);
    }

    pub fn digest(&self) -> [u8; 32] {
        let mut state = self.state;
        let held = (self.len % 64) as usize;
        let mut last = [[0u8; 64]; 2];
        last[0][..held].copy_from_slice(&self.block[..held]);
        last[0][held] = 0x80;
        // The length takes the last 8 bytes of a block: of this one when 0x80 left it room.
        let blocks = if held < 56 { 1 } else { 2 };
        last[blocks - 1][56..].copy_from_slice(&(self.len * 8).to_be_bytes());
        compress256(&mut state, &last[..blocks]);
        let mut out = [0u8; 32];
        for (word, bytes) in state.iter().zip(out.as_chunks_mut::<4>().0) {
            *bytes = word.to_be_bytes();
        }
        out
    }
}

/// # Safety
/// `hash` points to a writable `wc_sha256`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_sha256_init(hash: *mut Sha256) {
    // SAFETY: the caller's contract; nothing is read from what was there.
    unsafe { hash.write(Sha256::new()) }
}

/// # Safety
/// `hash` points to a `wc_sha256` that `wc_sha256_init` made, `bytes` to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_sha256_update(hash: *mut Sha256, bytes: *const u8, len: usize) {
    // SAFETY: the caller's contract.
    let (hash, bytes) = unsafe { (&mut *hash, borrowed(bytes, len)) };
    boundary(|| hash.update(bytes))
}

/// # Safety
/// `hash` points to a `wc_sha256` that `wc_sha256_init` made, `out` to 32 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_sha256_digest(hash: *const Sha256, out: *mut [u8; 32]) {
    // SAFETY: the caller's contract.
    let (hash, out) = unsafe { (&*hash, &mut *out) };
    boundary(|| *out = hash.digest())
}

/// # Safety
/// `bytes` points to `len` readable bytes, `out` to 32 writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_sha256_hash(bytes: *const u8, len: usize, out: *mut [u8; 32]) {
    // SAFETY: the caller's contract.
    let (bytes, out) = unsafe { (borrowed(bytes, len), &mut *out) };
    boundary(|| {
        let mut hash = Sha256::new();
        hash.update(bytes);
        *out = hash.digest();
    })
}

#[cfg(test)]
mod tests {
    use ring::digest::{SHA256, digest};

    use super::*;

    /// Every split of every length around the block boundaries agrees with ring's SHA-256.
    #[test]
    fn any_way_of_feeding_bytes_gives_rings_digest() {
        let bytes: Vec<u8> = (0..300u32).map(|n| (n * 31 + 7) as u8).collect();
        for len in 0..bytes.len() {
            let expected = digest(&SHA256, &bytes[..len]);
            for cut in [0, 1, 55, 56, 63, 64, 65, 119, 120, 128, 200] {
                let cut = cut.min(len);
                let mut hash = Sha256::new();
                hash.update(&bytes[..cut]);
                let forked = hash.clone();
                hash.update(&bytes[cut..len]);
                assert_eq!(hash.digest(), expected.as_ref(), "{len} bytes cut at {cut}");
                assert_eq!(
                    forked.digest(),
                    digest(&SHA256, &bytes[..cut]).as_ref(),
                    "the fork at {cut} of {len}"
                );
            }
        }
    }

    #[test]
    fn a_byte_at_a_time_is_the_same_digest() {
        let bytes = [0xabu8; 200];
        let mut hash = Sha256::new();
        for byte in bytes {
            hash.update(&[byte]);
            let _ = hash.digest();
        }
        assert_eq!(hash.digest(), digest(&SHA256, &bytes).as_ref());
    }
}
