//! An embedded iroh relay whose admission is the caller's.

use std::{
    ffi::{CString, c_char, c_void},
    net::SocketAddr,
    ptr,
    sync::Arc,
};

use iroh::PublicKey;
use iroh_relay::server::{
    Access, AccessControl, CertConfig, ClientRequest, ConnectionId, RelayConfig, RelayService,
    Server, ServerConfig, TlsConfig,
};
use tokio::sync::{Mutex, oneshot};

use crate::op::{Outcome, RunOnce, detach, guard, handle, key, spawn, text, wi_callback};

type OnConnect =
    unsafe extern "C" fn(*mut c_void, *const u8, u64, *const c_char, *mut wi_admission);

/// One client's admission, which the caller decides with `wi_admission_complete`.
#[allow(non_camel_case_types)]
pub struct wi_admission(oneshot::Sender<bool>);

#[repr(C)]
#[allow(non_camel_case_types)]
pub struct wi_relay_access {
    context: *mut c_void,
    on_connect: Option<OnConnect>,
    on_abandon: Option<unsafe extern "C" fn(*mut c_void, u64)>,
    on_disconnect: Option<unsafe extern "C" fn(*mut c_void, *const u8, u64)>,
    release: Option<unsafe extern "C" fn(*mut c_void)>,
}

/// The upgrade gate: `check` judges a relay request's bearer token (null when it has none)
/// before the server answers the request; false refuses it with 401. A null `check` admits
/// every request.
#[repr(C)]
#[allow(non_camel_case_types)]
pub struct wi_relay_upgrade {
    context: *mut c_void,
    check: Option<unsafe extern "C" fn(*mut c_void, *const c_char) -> bool>,
    release: Option<unsafe extern "C" fn(*mut c_void)>,
}

#[derive(Debug)]
struct CallerUpgrade {
    context: usize,
    check: Option<unsafe extern "C" fn(*mut c_void, *const c_char) -> bool>,
    release: Option<unsafe extern "C" fn(*mut c_void)>,
}

impl Drop for CallerUpgrade {
    fn drop(&mut self) {
        if let Some(release) = self.release {
            unsafe { release(self.context as *mut c_void) };
        }
    }
}

#[derive(Debug)]
pub(crate) struct CallerAccess {
    context: usize,
    on_connect: Option<OnConnect>,
    on_abandon: Option<unsafe extern "C" fn(*mut c_void, u64)>,
    on_disconnect: Option<unsafe extern "C" fn(*mut c_void, *const u8, u64)>,
    release: Option<unsafe extern "C" fn(*mut c_void)>,
    upgrade: Option<CallerUpgrade>,
}

impl CallerAccess {
    pub(crate) fn new(access: wi_relay_access) -> Self {
        CallerAccess {
            context: access.context as usize,
            on_connect: access.on_connect,
            on_abandon: access.on_abandon,
            on_disconnect: access.on_disconnect,
            release: access.release,
            upgrade: None,
        }
    }

    fn with_upgrade(mut self, upgrade: wi_relay_upgrade) -> Self {
        self.upgrade = Some(CallerUpgrade {
            context: upgrade.context as usize,
            check: upgrade.check,
            release: upgrade.release,
        });
        self
    }
}

impl Drop for CallerAccess {
    fn drop(&mut self) {
        if let Some(release) = self.release {
            unsafe { release(self.context as *mut c_void) };
        }
    }
}

fn connection_number(id: ConnectionId) -> u64 {
    id.to_string()
        .parse()
        .expect("ConnectionId displays its number")
}

/// A decision `on_connect` still waits for, abandoned if the wait is dropped before it arrives.
struct Waiting<'a> {
    access: &'a CallerAccess,
    number: u64,
    decided: bool,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        if let (false, Some(on_abandon)) = (self.decided, self.access.on_abandon) {
            unsafe { on_abandon(self.access.context as *mut c_void, self.number) };
        }
    }
}

impl AccessControl for CallerAccess {
    async fn on_connect(&self, request: &ClientRequest) -> Access {
        let Some(on_connect) = self.on_connect else {
            return Access::Allow;
        };
        let key = *request.endpoint_id().as_bytes();
        let number = connection_number(request.connection_id());
        // A token with a NUL in it cannot be handed over as C text; it is no token.
        let token = request
            .auth_token()
            .and_then(|token| CString::new(token).ok());
        let token = token.as_ref().map_or(ptr::null(), |token| token.as_ptr());
        let (decided, decision) = oneshot::channel();
        let admission = Box::into_raw(Box::new(wi_admission(decided)));
        let mut waiting = Waiting {
            access: self,
            number,
            decided: false,
        };
        unsafe {
            on_connect(
                self.context as *mut c_void,
                key.as_ptr(),
                number,
                token,
                admission,
            )
        };
        let admit = decision.await;
        waiting.decided = true;
        match admit {
            Ok(true) => Access::Allow,
            _ => Access::Deny { reason: None },
        }
    }

    fn on_upgrade(&self, bearer: Option<&str>) -> Access {
        let Some(upgrade) = &self.upgrade else {
            return Access::Allow;
        };
        let Some(check) = upgrade.check else {
            return Access::Allow;
        };
        // As in `on_connect`: a token with a NUL in it is no token.
        let token = bearer.and_then(|token| CString::new(token).ok());
        let token = token.as_ref().map_or(ptr::null(), |token| token.as_ptr());
        if unsafe { check(upgrade.context as *mut c_void, token) } {
            Access::Allow
        } else {
            Access::Deny { reason: None }
        }
    }

    fn on_disconnect(&self, endpoint_id: PublicKey, connection_id: ConnectionId) {
        if let Some(on_disconnect) = self.on_disconnect {
            let key = *endpoint_id.as_bytes();
            let number = connection_number(connection_id);
            unsafe { on_disconnect(self.context as *mut c_void, key.as_ptr(), number) };
        }
    }
}

#[allow(non_camel_case_types)]
pub struct wi_relay {
    server: Arc<Mutex<Option<Server>>>,
    shutdown: RunOnce<Result<(), String>>,
    service: RelayService,
    metrics: Arc<iroh_relay::server::Metrics>,
    address: Option<SocketAddr>,
}

impl Drop for wi_relay {
    fn drop(&mut self) {
        let server = self.server.clone();
        detach(async move {
            if let Some(server) = server.lock().await.take() {
                let _ = server.shutdown().await;
            }
        });
    }
}

fn tls(address: SocketAddr, cert: &str, key: &str) -> Result<TlsConfig, String> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let chain = CertificateDer::pem_slice_iter(cert.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("certificate chain: {e}"))?;
    if chain.is_empty() {
        return Err("certificate chain: no certificate".into());
    }
    let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).map_err(|e| format!("key: {e}"))?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|e| e.to_string())?;
    Ok(TlsConfig::new(
        address,
        CertConfig::Manual {
            server_config: config,
        },
    ))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wi_relay_spawn(
    address: *const c_char,
    cert_chain_pem: *const c_char,
    key_pem: *const c_char,
    access: wi_relay_access,
    upgrade: wi_relay_upgrade,
    callback: wi_callback,
    context: *mut c_void,
) -> u64 {
    let access = CallerAccess::new(access).with_upgrade(upgrade);
    let address = unsafe { text(address) };
    let pem = unsafe { (text(cert_chain_pem), text(key_pem)) };
    spawn(callback, context, async move {
        let address: SocketAddr = match address.as_deref().map(str::parse) {
            Some(Ok(address)) => address,
            Some(Err(e)) => {
                return Outcome::Error(format!("address {}: {e}", address.unwrap_or_default()));
            }
            None => return Outcome::Error("no address".into()),
        };
        let mut relay = match pem {
            (None, None) => RelayConfig::new(address),
            (Some(cert), Some(key)) => {
                // iroh serves only its captive-portal check on the plain listener once TLS is on.
                let mut relay = RelayConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)));
                match tls(address, &cert, &key) {
                    Ok(config) => relay.tls = Some(config),
                    Err(e) => return Outcome::Error(e),
                }
                relay
            }
            _ => {
                return Outcome::Error(
                    "a certificate chain needs its key, and a key its chain".into(),
                );
            }
        };
        relay.access = Arc::new(access);
        let tls = relay.tls.is_some();
        let mut config = ServerConfig::default();
        config.relay = Some(relay);
        match Server::spawn(config).await {
            Ok(server) => {
                let service = server
                    .relay_service()
                    .expect("a relay server has a relay service")
                    .clone();
                Outcome::Handle(handle(wi_relay {
                    metrics: server.metrics().server.clone(),
                    address: if tls {
                        server.https_addr()
                    } else {
                        server.http_addr()
                    },
                    service,
                    server: Arc::new(Mutex::new(Some(server))),
                    shutdown: RunOnce::new(),
                }))
            }
            Err(e) => Outcome::error(e),
        }
    })
}

/// Whether `wi_relay_spawn` takes `address` as its address to listen on, an IP address and a
/// port; it can still fail to bind it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wi_relay_address_valid(address: *const c_char) -> bool {
    guard(false, || {
        unsafe { text(address) }.is_some_and(|address| address.parse::<SocketAddr>().is_ok())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wi_admission_complete(admission: *mut wi_admission, admit: bool) {
    guard((), || {
        let admission = unsafe { Box::from_raw(admission) };
        let _ = admission.0.send(admit);
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wi_relay_address(
    relay: *const wi_relay,
    out: *mut c_char,
    capacity: usize,
) -> usize {
    let relay = unsafe { &*relay };
    guard(0, || {
        let Some(address) = relay.address else {
            return 0;
        };
        let text = address.to_string();
        if text.len() + 1 > capacity {
            return 0;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(text.as_ptr() as *const c_char, out, text.len());
            *out.add(text.len()) = 0;
        }
        text.len()
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wi_relay_traffic(
    relay: *const wi_relay,
    sent: *mut u64,
    received: *mut u64,
) {
    let relay = unsafe { &*relay };
    guard((), || unsafe {
        *sent = relay.metrics.bytes_sent.get();
        *received = relay.metrics.bytes_recv.get();
    })
}

#[cfg(feature = "test-hooks")]
pub unsafe fn pongs_sent(relay: *const c_void) -> u64 {
    let relay = unsafe { &*(relay as *const wi_relay) };
    relay.metrics.sent_pong.get()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wi_relay_disconnect(
    relay: *const wi_relay,
    public_key: *const u8,
) -> bool {
    let relay = unsafe { &*relay };
    let key = unsafe { key(public_key) };
    guard(false, || {
        let Ok(key) = PublicKey::from_bytes(&key) else {
            return false;
        };
        relay.service.clients().disconnect(key, None)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wi_relay_shutdown(
    relay: *const wi_relay,
    callback: wi_callback,
    context: *mut c_void,
) -> u64 {
    let this = unsafe { &*relay };
    let server = this.server.clone();
    let shutdown = this
        .shutdown
        .run(Err("panic in wuhu_iroh".into()), || async move {
            let Some(server) = server.lock().await.take() else {
                return Ok(());
            };
            server.shutdown().await.map_err(|e| e.to_string())
        });
    spawn(callback, context, async move {
        match shutdown.await {
            Ok(()) => Outcome::Ok,
            Err(e) => Outcome::Error(e),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wi_relay_free(relay: *mut wi_relay) {
    guard((), || drop(unsafe { Box::from_raw(relay) }))
}
