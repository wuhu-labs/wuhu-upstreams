/* Wuhu's C ABI over ring, p256, sha2 and rcgen: SHA-256, HMAC-SHA256, Ed25519, ECDSA over P-256,
 * random bytes and TLS identities.
 *
 * Every function is synchronous, may be called from any thread and keeps nothing between calls:
 * all state is the caller's. Bytes passed in (pointer and length) are borrowed for the call; a
 * pointer may be NULL when its length is 0. Fixed-size inputs and outputs are exactly the size
 * their parameter names. No panic crosses this boundary. */
#ifndef WUHU_CRYPTO_H
#define WUHU_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The revision of this header; wc_abi() answers the library's. */
#define WC_ABI 1
uint32_t wc_abi(void);

#define WC_SHA256_LEN 32
#define WC_ED25519_SEED_LEN 32
#define WC_ED25519_PUBLIC_KEY_LEN 32
#define WC_ED25519_SIGNATURE_LEN 64
#define WC_P256_SCALAR_LEN 32
#define WC_P256_POINT_LEN 65
#define WC_P256_SIGNATURE_LEN 64

/* Fills `out` from the system's generator. */
void wc_random(uint8_t *out, size_t len);

/* A SHA-256 computation under way, a plain value: copying the struct forks the computation, and
 * nothing is released. Only wc_sha256_init makes a valid one. */
typedef struct wc_sha256 {
  uint32_t state[8];
  uint64_t len;
  uint8_t block[64];
} wc_sha256;

void wc_sha256_init(wc_sha256 *hash);
void wc_sha256_update(wc_sha256 *hash, const uint8_t *bytes, size_t len);
/* The digest of everything fed so far; `hash` is left as it was and may be fed more. */
void wc_sha256_digest(const wc_sha256 *hash, uint8_t out[WC_SHA256_LEN]);
/* init, one update and digest. */
void wc_sha256_hash(const uint8_t *bytes, size_t len, uint8_t out[WC_SHA256_LEN]);

/* RFC 2104 over SHA-256, with a key of any length. */
void wc_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *bytes, size_t len, uint8_t out[WC_SHA256_LEN]);

/* Ed25519 (RFC 8032). A private key is its 32-byte seed; every seed is valid. Signatures are
 * deterministic. Verification refuses an S that is not reduced and compares the recomputed R
 * with the signature's bytes; it does not refuse small-order keys. */
void wc_ed25519_public_key(const uint8_t seed[WC_ED25519_SEED_LEN], uint8_t out[WC_ED25519_PUBLIC_KEY_LEN]);
void wc_ed25519_sign(const uint8_t seed[WC_ED25519_SEED_LEN], const uint8_t *message, size_t len, uint8_t out[WC_ED25519_SIGNATURE_LEN]);
bool wc_ed25519_verify(const uint8_t public_key[WC_ED25519_PUBLIC_KEY_LEN], const uint8_t *message, size_t len, const uint8_t signature[WC_ED25519_SIGNATURE_LEN]);

/* ECDSA over P-256 with SHA-256 (FIPS 186-5); the functions hash the message. A private key is
 * its scalar, 32 bytes big-endian, in [1, n-1]. A public key is its uncompressed point (X9.63):
 * 0x04, X, Y. A signature is r then s, 32 bytes each, big-endian; signing is deterministic
 * (RFC 6979), and verification takes either s of a pair. */
void wc_p256_generate(uint8_t out[WC_P256_SCALAR_LEN]);
/* false, with `out` untouched, when the scalar is not a private key. */
bool wc_p256_public_key(const uint8_t scalar[WC_P256_SCALAR_LEN], uint8_t out[WC_P256_POINT_LEN]);
/* Whether these 65 bytes are an uncompressed point on the curve. */
bool wc_p256_point_valid(const uint8_t point[WC_P256_POINT_LEN]);
/* false, with `out` untouched, when the scalar is not a private key. */
bool wc_p256_sign(const uint8_t scalar[WC_P256_SCALAR_LEN], const uint8_t *message, size_t len, uint8_t out[WC_P256_SIGNATURE_LEN]);
/* false when the point is not a public key, r or s is out of range, or the signature is not
 * the message's. */
bool wc_p256_verify(const uint8_t point[WC_P256_POINT_LEN], const uint8_t *message, size_t len, const uint8_t signature[WC_P256_SIGNATURE_LEN]);

/* Borrowed bytes. */
typedef struct wc_slice {
  const uint8_t *bytes;
  size_t len;
} wc_slice;

/* Bytes the library allocated and the caller owns: released exactly once with wc_buffer_free. */
typedef struct wc_buffer {
  uint8_t *bytes;
  size_t len;
} wc_buffer;
void wc_buffer_free(wc_buffer buffer);

/* What a TLS identity is made for. */
typedef struct wc_tls_identity_request {
  /* The names the certificate is for, UTF-8: one that reads as an IPv4 or IPv6 address becomes
   * an iPAddress subject alternative name, any other a dNSName. The first is the subject's
   * common name; with no host that is "localhost" and there are no alternative names. */
  const wc_slice *hosts;
  size_t host_count;
  /* The validity, in seconds since the Unix epoch. */
  int64_t not_before;
  int64_t not_after;
  /* The issuer's certificate and private key, PEM, as an earlier call without an issuer
   * returned them; both empty for a self-signed certificate. */
  wc_slice issuer_certificate;
  wc_slice issuer_key;
} wc_tls_identity_request;

/* Generates a P-256 key and an X.509 v3 certificate for it, signed with ECDSA and SHA-256.
 * Without an issuer the certificate is a self-signed certificate authority that also names the
 * hosts: basicConstraints CA (critical), keyUsage digitalSignature and keyCertSign (critical),
 * extendedKeyUsage serverAuth. With one it is a leaf under the issuer's subject: basicConstraints
 * not a CA (critical), keyUsage digitalSignature (critical), extendedKeyUsage serverAuth.
 * On true, `certificate` is that one certificate, PEM, and `key` its private key, PKCS #8 PEM,
 * both with LF line ends on every system; the caller owns both. On false (a host that is not UTF-8 or not a name a certificate can hold,
 * a validity outside what X.509 can say, an issuer that does not parse) both are left alone. */
bool wc_tls_identity(const wc_tls_identity_request *request, wc_buffer *certificate, wc_buffer *key);

#ifdef __cplusplus
}
#endif

#endif
