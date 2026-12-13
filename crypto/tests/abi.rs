//! The library through its C ABI, against published vectors.

use std::{mem::MaybeUninit, ptr, slice};

use wuhu_crypto as _;
use x509_parser::{
    extensions::GeneralName,
    pem::parse_x509_pem,
    prelude::{FromDer, X509Certificate},
};

#[repr(C)]
#[derive(Clone, Copy)]
struct Sha256 {
    state: [u32; 8],
    len: u64,
    block: [u8; 64],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Slice {
    bytes: *const u8,
    len: usize,
}

impl Slice {
    fn of(text: &str) -> Self {
        Slice {
            bytes: text.as_ptr(),
            len: text.len(),
        }
    }
}

#[repr(C)]
struct Buffer {
    bytes: *mut u8,
    len: usize,
}

#[repr(C)]
struct Request {
    hosts: *const Slice,
    host_count: usize,
    not_before: i64,
    not_after: i64,
    issuer_certificate: Slice,
    issuer_key: Slice,
}

unsafe extern "C" {
    fn wc_abi() -> u32;
    fn wc_random(out: *mut u8, len: usize);
    fn wc_sha256_init(hash: *mut Sha256);
    fn wc_sha256_update(hash: *mut Sha256, bytes: *const u8, len: usize);
    fn wc_sha256_digest(hash: *const Sha256, out: *mut [u8; 32]);
    fn wc_sha256_hash(bytes: *const u8, len: usize, out: *mut [u8; 32]);
    fn wc_hmac_sha256(
        key: *const u8,
        key_len: usize,
        bytes: *const u8,
        len: usize,
        out: *mut [u8; 32],
    );
    fn wc_ed25519_public_key(seed: *const [u8; 32], out: *mut [u8; 32]);
    fn wc_ed25519_sign(seed: *const [u8; 32], message: *const u8, len: usize, out: *mut [u8; 64]);
    fn wc_ed25519_verify(
        public_key: *const [u8; 32],
        message: *const u8,
        len: usize,
        signature: *const [u8; 64],
    ) -> bool;
    fn wc_p256_generate(out: *mut [u8; 32]);
    fn wc_p256_public_key(scalar: *const [u8; 32], out: *mut [u8; 65]) -> bool;
    fn wc_p256_point_valid(point: *const [u8; 65]) -> bool;
    fn wc_p256_sign(
        scalar: *const [u8; 32],
        message: *const u8,
        len: usize,
        out: *mut [u8; 64],
    ) -> bool;
    fn wc_p256_verify(
        point: *const [u8; 65],
        message: *const u8,
        len: usize,
        signature: *const [u8; 64],
    ) -> bool;
    fn wc_buffer_free(buffer: Buffer);
    fn wc_tls_identity(request: *const Request, certificate: *mut Buffer, key: *mut Buffer)
    -> bool;
}

fn hex<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), N * 2);
    std::array::from_fn(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    unsafe { wc_sha256_hash(bytes.as_ptr(), bytes.len(), &mut out) };
    out
}

#[test]
fn the_library_answers_the_headers_revision() {
    let header = include_str!("../include/wuhu_crypto.h");
    let declared = header
        .lines()
        .find_map(|line| line.strip_prefix("#define WC_ABI "))
        .unwrap();
    assert_eq!(unsafe { wc_abi() }.to_string(), declared.trim());
}

#[test]
fn sha256_answers_the_standards_examples_whole_and_in_pieces() {
    let two_blocks = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    let cases: [(&[u8], &str); 3] = [
        (
            b"",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            b"abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            two_blocks,
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
    ];
    for (message, digest) in cases {
        assert_eq!(sha256(message), hex(digest));
        let mut hash = MaybeUninit::<Sha256>::uninit();
        let mut out = [0; 32];
        unsafe {
            wc_sha256_init(hash.as_mut_ptr());
            for byte in message {
                wc_sha256_update(hash.as_mut_ptr(), byte, 1);
            }
            wc_sha256_update(hash.as_mut_ptr(), ptr::null(), 0);
            wc_sha256_digest(hash.as_ptr(), &mut out);
        }
        assert_eq!(out, hex(digest));
    }
    // A copy of the struct is a fork: each goes its own way.
    let mut hash = MaybeUninit::<Sha256>::uninit();
    let (mut ab, mut abc) = ([0; 32], [0; 32]);
    unsafe {
        wc_sha256_init(hash.as_mut_ptr());
        wc_sha256_update(hash.as_mut_ptr(), b"ab".as_ptr(), 2);
        let mut fork = hash.assume_init();
        wc_sha256_update(&mut fork, b"c".as_ptr(), 1);
        wc_sha256_digest(hash.as_ptr(), &mut ab);
        wc_sha256_digest(&fork, &mut abc);
    }
    assert_eq!(ab, sha256(b"ab"));
    assert_eq!(abc, sha256(b"abc"));
}

#[test]
fn hmac_sha256_answers_rfc_4231() {
    let cases: [(&[u8], &[u8], &str); 2] = [
        (
            &[0x0b; 20],
            b"Hi There",
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        ),
        (
            b"Jefe",
            b"what do ya want for nothing?",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        ),
    ];
    for (key, message, tag) in cases {
        let mut out = [0; 32];
        unsafe {
            wc_hmac_sha256(
                key.as_ptr(),
                key.len(),
                message.as_ptr(),
                message.len(),
                &mut out,
            )
        };
        assert_eq!(out, hex(tag));
    }
}

#[test]
fn ed25519_answers_rfc_8032_and_refuses_anything_altered() {
    let cases: [(&str, &str, &[u8], &str); 2] = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            b"",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            &[0x72],
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
    ];
    for (seed, public_key, message, signature) in cases {
        let (seed, public_key, signature) = (hex(seed), hex(public_key), hex::<64>(signature));
        let (mut derived, mut signed) = ([0; 32], [0; 64]);
        unsafe {
            wc_ed25519_public_key(&seed, &mut derived);
            wc_ed25519_sign(&seed, message.as_ptr(), message.len(), &mut signed);
        }
        assert_eq!(derived, public_key);
        assert_eq!(signed, signature);
        let verify = |key: &[u8; 32], message: &[u8], signature: &[u8; 64]| unsafe {
            wc_ed25519_verify(key, message.as_ptr(), message.len(), signature)
        };
        assert!(verify(&public_key, message, &signature));
        assert!(!verify(&public_key, b"another message", &signature));
        let mut altered = signature;
        altered[40] ^= 1;
        assert!(!verify(&public_key, message, &altered));
        let mut other = public_key;
        other[0] ^= 1;
        assert!(!verify(&other, message, &signature));
    }
}

/// RFC 6979, A.2.5: the key, and its deterministic signature of "sample" under SHA-256.
const P256_SCALAR: &str = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721";
const P256_POINT: &str = "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299";
const P256_SIGNATURE: &str = "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8";
const P256_ORDER: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";

fn p256_verify(point: &[u8; 65], message: &[u8], signature: &[u8; 64]) -> bool {
    unsafe { wc_p256_verify(point, message.as_ptr(), message.len(), signature) }
}

#[test]
fn p256_answers_rfc_6979() {
    let (scalar, point, signature) = (
        hex(P256_SCALAR),
        hex::<65>(P256_POINT),
        hex::<64>(P256_SIGNATURE),
    );
    let (mut derived, mut signed) = ([0; 65], [0; 64]);
    unsafe {
        assert!(wc_p256_public_key(&scalar, &mut derived));
        assert!(wc_p256_sign(&scalar, b"sample".as_ptr(), 6, &mut signed));
    }
    assert_eq!(derived, point);
    assert_eq!(signed, signature);
    assert!(p256_verify(&point, b"sample", &signature));
    assert!(!p256_verify(&point, b"simple", &signature));
    let mut altered = signature;
    altered[10] ^= 1;
    assert!(!p256_verify(&point, b"sample", &altered));
}

#[test]
fn p256_verifies_either_s_of_a_pair() {
    let (point, mut signature) = (hex::<65>(P256_POINT), hex::<64>(P256_SIGNATURE));
    // s becomes n - s, by schoolbook subtraction.
    let order = hex::<32>(P256_ORDER);
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let difference = order[i] as i16 - signature[32 + i] as i16 - borrow;
        borrow = (difference < 0) as i16;
        signature[32 + i] = difference.rem_euclid(256) as u8;
    }
    assert_ne!(signature, hex::<64>(P256_SIGNATURE));
    assert!(p256_verify(&point, b"sample", &signature));
}

#[test]
fn p256_refuses_what_is_not_a_key_or_a_signature() {
    let (mut point, mut signature) = ([0xaa; 65], [0xbb; 64]);
    for scalar in [[0u8; 32], hex(P256_ORDER), [0xff; 32]] {
        unsafe {
            assert!(!wc_p256_public_key(&scalar, &mut point));
            assert!(!wc_p256_sign(&scalar, b"x".as_ptr(), 1, &mut signature));
        }
    }
    assert_eq!((point, signature), ([0xaa; 65], [0xbb; 64]), "untouched");

    let good = hex::<65>(P256_POINT);
    assert!(unsafe { wc_p256_point_valid(&good) });
    let mut off_curve = good;
    off_curve[64] ^= 1;
    // The same point compressed, padded to the size: not the uncompressed form.
    let mut compressed = [0u8; 65];
    compressed[0] = 0x02 | (good[64] & 1);
    compressed[1..33].copy_from_slice(&good[1..33]);
    let mut hybrid = good;
    hybrid[0] = 0x06 | (good[64] & 1);
    let signature = hex::<64>(P256_SIGNATURE);
    for bad in [off_curve, compressed, hybrid, [0u8; 65]] {
        assert!(!unsafe { wc_p256_point_valid(&bad) });
        assert!(!p256_verify(&bad, b"sample", &signature));
    }
    let mut zero_r = signature;
    zero_r[..32].fill(0);
    let mut order_s = signature;
    order_s[32..].copy_from_slice(&hex::<32>(P256_ORDER));
    for bad in [zero_r, order_s] {
        assert!(!p256_verify(&good, b"sample", &bad));
    }
}

#[test]
fn a_generated_p256_key_signs_what_its_point_verifies() {
    let (mut first, mut second) = ([0; 32], [0; 32]);
    let (mut point, mut signature) = ([0; 65], [0; 64]);
    unsafe {
        wc_p256_generate(&mut first);
        wc_p256_generate(&mut second);
        assert!(wc_p256_public_key(&first, &mut point));
        assert!(wc_p256_sign(&first, b"hello".as_ptr(), 5, &mut signature));
    }
    assert_ne!(first, second);
    assert!(p256_verify(&point, b"hello", &signature));
}

#[test]
fn random_fills_what_it_is_given() {
    let (mut first, mut second) = ([0u8; 64], [0u8; 64]);
    unsafe {
        wc_random(first.as_mut_ptr(), 64);
        wc_random(second.as_mut_ptr(), 64);
        wc_random(ptr::null_mut(), 0);
    }
    assert_ne!(first, second);
    assert_ne!(first, [0; 64]);
}

struct Identity {
    certificate: String,
    key: String,
}

const NOT_BEFORE: i64 = 1_800_000_000;
const NOT_AFTER: i64 = 1_831_536_000;

fn identity(hosts: &[&str], issuer: Option<&Identity>) -> Option<Identity> {
    let hosts: Vec<Slice> = hosts.iter().map(|host| Slice::of(host)).collect();
    let request = Request {
        hosts: hosts.as_ptr(),
        host_count: hosts.len(),
        not_before: NOT_BEFORE,
        not_after: NOT_AFTER,
        issuer_certificate: Slice::of(issuer.map_or("", |i| &i.certificate)),
        issuer_key: Slice::of(issuer.map_or("", |i| &i.key)),
    };
    let untouched = || Buffer {
        bytes: ptr::dangling_mut(),
        len: 7,
    };
    let (mut certificate, mut key) = (untouched(), untouched());
    if !unsafe { wc_tls_identity(&request, &mut certificate, &mut key) } {
        assert_eq!((certificate.len, key.len), (7, 7), "left alone");
        return None;
    }
    let text = |buffer: Buffer| {
        let text =
            String::from_utf8(unsafe { slice::from_raw_parts(buffer.bytes, buffer.len) }.to_vec())
                .unwrap();
        unsafe { wc_buffer_free(buffer) };
        text
    };
    Some(Identity {
        certificate: text(certificate),
        key: text(key),
    })
}

/// What the tests read of one PEM certificate.
struct Read {
    subject: String,
    issuer: String,
    validity: (i64, i64),
    authority: bool,
    constraints_critical: bool,
    signs_certificates: bool,
    signs: bool,
    usage_critical: bool,
    server_auth: bool,
    names: Vec<String>,
}

fn read(certificate_pem: &str, issuer_pem: Option<&str>) -> Read {
    let der = |pem: &str| parse_x509_pem(pem.as_bytes()).unwrap().1.contents;
    let certificate_der = der(certificate_pem);
    let (_, certificate) = X509Certificate::from_der(&certificate_der).unwrap();
    let issuer_der = issuer_pem.map(der);
    let issuer = issuer_der
        .as_ref()
        .map(|der| X509Certificate::from_der(der).unwrap().1);
    certificate
        .verify_signature(issuer.as_ref().map(|issuer| issuer.public_key()))
        .expect("signed by its issuer, or by itself");
    assert_eq!(certificate.version().0, 2, "v3");
    assert_eq!(
        certificate.signature_algorithm.algorithm.to_id_string(),
        "1.2.840.10045.4.3.2",
        "ecdsa-with-SHA256"
    );
    let constraints = certificate.basic_constraints().unwrap().unwrap();
    let usage = certificate.key_usage().unwrap().unwrap();
    let extended = certificate.extended_key_usage().unwrap().unwrap();
    let names = certificate
        .subject_alternative_name()
        .unwrap()
        .map(|names| {
            names
                .value
                .general_names
                .iter()
                .map(|name| match name {
                    GeneralName::DNSName(name) => format!("dns:{name}"),
                    GeneralName::IPAddress(bytes) => format!("ip:{bytes:?}"),
                    other => format!("{other:?}"),
                })
                .collect()
        })
        .unwrap_or_default();
    Read {
        subject: certificate.subject().to_string(),
        issuer: certificate.issuer().to_string(),
        validity: (
            certificate.validity().not_before.timestamp(),
            certificate.validity().not_after.timestamp(),
        ),
        authority: constraints.value.ca,
        constraints_critical: constraints.critical,
        signs_certificates: usage.value.key_cert_sign(),
        signs: usage.value.digital_signature(),
        usage_critical: usage.critical,
        server_auth: extended.value.server_auth && !extended.value.client_auth,
        names,
    }
}

#[test]
fn a_self_signed_identity_is_an_authority_that_names_its_hosts() {
    let made = identity(&["localhost", "127.0.0.1", "::1", "wuhu.local"], None).unwrap();
    assert!(made.key.starts_with("-----BEGIN PRIVATE KEY-----\n"));
    assert_eq!(made.certificate.matches("BEGIN CERTIFICATE").count(), 1);
    let read = read(&made.certificate, None);
    assert_eq!(read.subject, "CN=localhost");
    assert_eq!(read.issuer, "CN=localhost");
    assert_eq!(read.validity, (NOT_BEFORE, NOT_AFTER));
    assert!(read.authority && read.constraints_critical);
    assert!(read.signs && read.signs_certificates && read.usage_critical);
    assert!(read.server_auth);
    assert_eq!(
        read.names,
        [
            "dns:localhost",
            "ip:[127, 0, 0, 1]",
            "ip:[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]",
            "dns:wuhu.local",
        ]
    );
    assert_ne!(
        identity(&["localhost"], None).unwrap().key,
        made.key,
        "a fresh key each time"
    );
}

#[test]
fn an_issued_identity_is_a_leaf_under_its_issuers_subject() {
    let authority = identity(&["wuhu-test-ca"], None).unwrap();
    let leaf = identity(&["*.space.test", "10.0.0.7"], Some(&authority)).unwrap();
    assert_eq!(leaf.certificate.matches("BEGIN CERTIFICATE").count(), 1);
    let read = read(&leaf.certificate, Some(&authority.certificate));
    assert_eq!(read.subject, "CN=*.space.test");
    assert_eq!(read.issuer, "CN=wuhu-test-ca");
    assert_eq!(read.validity, (NOT_BEFORE, NOT_AFTER));
    assert!(!read.authority && read.constraints_critical);
    assert!(read.signs && !read.signs_certificates && read.usage_critical);
    assert!(read.server_auth);
    assert_eq!(read.names, ["dns:*.space.test", "ip:[10, 0, 0, 7]"]);
}

#[test]
fn an_identity_for_no_host_is_localhosts_without_names() {
    let made = identity(&[], None).unwrap();
    let read = read(&made.certificate, None);
    assert_eq!(read.subject, "CN=localhost");
    assert!(read.names.is_empty());
}

#[test]
fn an_identity_is_refused_for_what_a_certificate_cannot_say() {
    let authority = identity(&["wuhu-test-ca"], None).unwrap();
    let half = Identity {
        certificate: authority.certificate.clone(),
        key: String::new(),
    };
    assert!(identity(&["localhost"], Some(&half)).is_none());
    let garbled = Identity {
        certificate: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".into(),
        key: authority.key.clone(),
    };
    assert!(identity(&["localhost"], Some(&garbled)).is_none());
    assert!(
        identity(&["caf\u{e9}.test"], None).is_none(),
        "a dNSName is ASCII"
    );
    let not_utf8 = [0xffu8, 0xfe];
    let host = Slice {
        bytes: not_utf8.as_ptr(),
        len: 2,
    };
    let request = Request {
        hosts: &host,
        host_count: 1,
        not_before: NOT_BEFORE,
        not_after: NOT_AFTER,
        issuer_certificate: Slice::of(""),
        issuer_key: Slice::of(""),
    };
    let (mut certificate, mut key) = (MaybeUninit::uninit(), MaybeUninit::uninit());
    assert!(!unsafe { wc_tls_identity(&request, certificate.as_mut_ptr(), key.as_mut_ptr()) });
}
