//! TLS for clients: the provider, trusts, configurations and what a failed handshake means.

use std::{
    io,
    net::Ipv4Addr,
    sync::{Arc, OnceLock},
};

use rustls::{
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
};

use crate::{
    op::{
        Handle, Head, Outcome, WN_E_CERTIFICATE, WN_E_TLS, answer, into_raw, release, wn_result,
        wn_status,
    },
    text::{Failure, slice},
};

/// ring, handed to every builder: the process's default provider is not ours to read or set.
pub fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| Arc::new(rustls::crypto::ring::default_provider()))
        .clone()
}

pub const WN_TRUST_SYSTEM: u32 = 0;
pub const WN_TRUST_ROOTS: u32 = 1;
pub const WN_TRUST_SYSTEM_AND_ROOTS: u32 = 2;
pub const WN_TRUST_ANYONE: u32 = 3;

#[repr(C)]
pub struct Trust {
    head: Head,
    verifier: Arc<dyn ServerCertVerifier>,
    anyone: bool,
}

// SAFETY: `Trust` is `#[repr(C)]` and `head` is its first field.
unsafe impl Handle for Trust {
    fn head(&self) -> &Head {
        &self.head
    }
}

/// Accepts every certificate; the handshake's signature is still checked against it.
#[derive(Debug)]
struct Anyone(Arc<CryptoProvider>);

impl ServerCertVerifier for Anyone {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn tls(error: impl std::fmt::Display) -> Failure {
    Failure::new(WN_E_TLS, 0, error.to_string())
}

/// The platform's verifier, made once.
fn system() -> Result<Arc<dyn ServerCertVerifier>, Failure> {
    static SYSTEM: OnceLock<Arc<dyn ServerCertVerifier>> = OnceLock::new();
    if let Some(system) = SYSTEM.get() {
        return Ok(system.clone());
    }
    let verifier = rustls_platform_verifier::Verifier::new(provider()).map_err(tls)?;
    Ok(SYSTEM.get_or_init(|| Arc::new(verifier)).clone())
}

fn roots(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, Failure> {
    let roots = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| Failure::invalid(format!("roots: {e}")))?;
    if roots.is_empty() {
        return Err(Failure::invalid("roots: no PEM certificate"));
    }
    Ok(roots)
}

fn trust(kind: u32, pem: &[u8]) -> Result<Trust, Failure> {
    let verifier: Arc<dyn ServerCertVerifier> = match kind {
        WN_TRUST_SYSTEM => system()?,
        WN_TRUST_ROOTS => {
            let mut store = RootCertStore::empty();
            for root in roots(pem)? {
                store
                    .add(root)
                    .map_err(|e| Failure::invalid(format!("roots: {e}")))?;
            }
            WebPkiServerVerifier::builder_with_provider(Arc::new(store), provider())
                .build()
                .map_err(|e| Failure::invalid(format!("roots: {e}")))?
        }
        #[cfg(not(target_os = "android"))]
        WN_TRUST_SYSTEM_AND_ROOTS => Arc::new(
            rustls_platform_verifier::Verifier::new_with_extra_roots(roots(pem)?, provider())
                .map_err(|e| Failure::invalid(format!("roots: {e}")))?,
        ),
        // Android's verifier is the system's trust manager, which takes no roots from its caller.
        #[cfg(target_os = "android")]
        WN_TRUST_SYSTEM_AND_ROOTS => {
            roots(pem)?;
            return Err(Failure::invalid(
                "roots: Android's verifier takes none beside the system's",
            ));
        }
        WN_TRUST_ANYONE => Arc::new(Anyone(provider())),
        other => return Err(Failure::invalid(format!("{other} is not a wn_trust_kind"))),
    };
    Ok(Trust {
        head: Head::new(),
        verifier,
        anyone: kind == WN_TRUST_ANYONE,
    })
}

/// The verifier of a trust a caller passed, the system's for NULL, and whether it accepts
/// anyone.
///
/// # Safety
/// `trust` is NULL or a live `wn_trust`.
pub unsafe fn verifier(
    trust: *const Trust,
) -> Result<(Arc<dyn ServerCertVerifier>, bool), Failure> {
    // SAFETY: the caller keeps its trust alive across the call that passes it.
    match unsafe { trust.as_ref() } {
        Some(trust) => Ok((trust.verifier.clone(), trust.anyone)),
        None => Ok((system()?, false)),
    }
}

pub fn client_config(
    verifier: Arc<dyn ServerCertVerifier>,
    alpn: Vec<Vec<u8>>,
) -> Result<ClientConfig, Failure> {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(tls)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = alpn;
    Ok(config)
}

/// The name a handshake verifies and sends. No name is allowed only when anyone is trusted:
/// the address that stands in for it is never sent.
pub fn server_name(name: &str, anyone: bool) -> Result<ServerName<'static>, Failure> {
    if name.is_empty() {
        return if anyone {
            Ok(ServerName::IpAddress(Ipv4Addr::UNSPECIFIED.into()))
        } else {
            Err(Failure::invalid("TLS needs a server name to verify"))
        };
    }
    let bare = name
        .strip_prefix('[')
        .and_then(|n| n.strip_suffix(']'))
        .unwrap_or(name);
    ServerName::try_from(bare.to_owned())
        .map_err(|_| Failure::invalid(format!("{name} is not a server name")))
}

/// A failed handshake: the peer's certificate, or anything else.
pub fn handshake_failure(error: &io::Error) -> Failure {
    let rustls = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>());
    match rustls {
        Some(rustls::Error::InvalidCertificate(reason)) => {
            Failure::new(WN_E_CERTIFICATE, 0, format!("certificate: {reason:?}"))
        }
        Some(other) => tls(format!("TLS handshake: {other}")),
        None => tls(format!("TLS handshake: {error}")),
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_trust_new(
    kind: u32,
    roots_pem: *const u8,
    roots_pem_len: usize,
    out: *mut wn_result,
) -> wn_status {
    let pem = unsafe { slice(roots_pem, roots_pem_len) };
    unsafe {
        answer(out, || match trust(kind, pem) {
            Ok(trust) => Outcome::handle(into_raw(Arc::new(trust)), Default::default()),
            Err(failure) => failure.into(),
        })
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_trust_free(trust: *const Trust) {
    if !trust.is_null() {
        drop(unsafe { release(trust) });
    }
}
