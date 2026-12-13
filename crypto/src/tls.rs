//! TLS identities: a fresh P-256 key and its certificate, self-signed or under an issuer.

use std::{mem::ManuallyDrop, slice, str};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use time::OffsetDateTime;

use crate::{borrowed, boundary};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Slice {
    bytes: *const u8,
    len: usize,
}

impl Slice {
    /// # Safety
    /// The slice names `len` readable bytes that outlive `'a`, or `len` is 0.
    unsafe fn text<'a>(self) -> Option<&'a str> {
        // SAFETY: the caller's contract.
        str::from_utf8(unsafe { borrowed(self.bytes, self.len) }).ok()
    }
}

#[repr(C)]
pub struct Buffer {
    bytes: *mut u8,
    len: usize,
}

impl Buffer {
    fn owning(text: String) -> Self {
        let mut bytes = ManuallyDrop::new(text.into_bytes().into_boxed_slice());
        Buffer {
            bytes: bytes.as_mut_ptr(),
            len: bytes.len(),
        }
    }
}

/// # Safety
/// `buffer` is one this library returned, not freed before.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_buffer_free(buffer: Buffer) {
    if buffer.bytes.is_null() {
        return;
    }
    // SAFETY: `owning` made the pointer and length from a boxed slice, which this takes back.
    drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(buffer.bytes, buffer.len)) });
}

#[repr(C)]
pub struct Request {
    hosts: *const Slice,
    host_count: usize,
    not_before: i64,
    not_after: i64,
    issuer_certificate: Slice,
    issuer_key: Slice,
}

pub struct Identity {
    pub certificate: String,
    pub key: String,
}

pub struct Issuing<'a> {
    pub certificate: &'a str,
    pub key: &'a str,
}

pub fn identity(
    hosts: &[&str],
    not_before: i64,
    not_after: i64,
    issuer: Option<Issuing<'_>>,
) -> Option<Identity> {
    let names: Vec<String> = hosts.iter().map(|host| host.to_string()).collect();
    let mut params = CertificateParams::new(names).ok()?;
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(
        DnType::CommonName,
        hosts.first().copied().unwrap_or("localhost"),
    );
    params.not_before = OffsetDateTime::from_unix_timestamp(not_before).ok()?;
    params.not_after = OffsetDateTime::from_unix_timestamp(not_after).ok()?;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let key = KeyPair::generate().ok()?;
    let certificate = match issuer {
        None => {
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.key_usages = vec![
                KeyUsagePurpose::DigitalSignature,
                KeyUsagePurpose::KeyCertSign,
            ];
            params.self_signed(&key).ok()?
        }
        Some(issuer) => {
            params.is_ca = IsCa::ExplicitNoCa;
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            let issuer_key = KeyPair::from_pem(issuer.key).ok()?;
            let issuer = Issuer::from_ca_cert_pem(issuer.certificate, issuer_key).ok()?;
            params.signed_by(&key, &issuer).ok()?
        }
    };
    // rcgen ends PEM lines with CRLF on Windows; the ABI's are LF everywhere.
    Some(Identity {
        certificate: certificate.pem().replace("\r\n", "\n"),
        key: key.serialize_pem().replace("\r\n", "\n"),
    })
}

/// # Safety
/// `request` points to a request whose slices name readable bytes; `certificate` and `key` to
/// writable buffers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_tls_identity(
    request: *const Request,
    certificate: *mut Buffer,
    key: *mut Buffer,
) -> bool {
    // SAFETY: the caller's contract.
    let request = unsafe { &*request };
    boundary(|| {
        let slices = if request.host_count == 0 {
            &[]
        } else {
            // SAFETY: the caller's contract.
            unsafe { slice::from_raw_parts(request.hosts, request.host_count) }
        };
        // SAFETY: the caller's contract, for each slice.
        let texts = unsafe {
            (
                slices
                    .iter()
                    .map(|host| host.text())
                    .collect::<Option<Vec<&str>>>(),
                request.issuer_certificate.text(),
                request.issuer_key.text(),
            )
        };
        let (Some(hosts), Some(issuer_certificate), Some(issuer_key)) = texts else {
            return false;
        };
        let issuer = match (issuer_certificate.is_empty(), issuer_key.is_empty()) {
            (true, true) => None,
            (false, false) => Some(Issuing {
                certificate: issuer_certificate,
                key: issuer_key,
            }),
            _ => return false,
        };
        let Some(made) = identity(&hosts, request.not_before, request.not_after, issuer) else {
            return false;
        };
        // SAFETY: the caller's contract.
        unsafe {
            certificate.write(Buffer::owning(made.certificate));
            key.write(Buffer::owning(made.key));
        }
        true
    })
}
