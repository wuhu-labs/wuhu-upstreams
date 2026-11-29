//! An iroh relay without a listener: the caller terminates each client's WebSocket and hands its
//! binary frames in and out of a session.

use std::{
    collections::HashMap,
    ffi::{c_char, c_void},
    future::Future,
    pin::Pin,
    ptr,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use futures_util::{Sink, Stream};
use http::{HeaderValue, header::AUTHORIZATION};
use iroh::PublicKey;
use iroh_relay::{
    ExportKeyingMaterial, KeyCache,
    defaults::DEFAULT_KEY_CACHE_CAPACITY,
    http::{CLIENT_AUTH_HEADER, ProtocolVersion},
    protos::{handshake, streams::StreamError},
    server::{
        Access, ClientRequest, DynAccessControl, Metrics, OnDisconnectGuard, client::Config,
        clients::Clients, streams::RelayedStream,
    },
};
use tokio::sync::{Notify, mpsc, watch};
use tokio_util::sync::{CancellationToken, PollSender, WaitForCancellationFutureOwned};

use crate::{
    op::{Outcome, RunOnce, guard, key, runtime, spawn, text, wi_callback},
    relay::{CallerAccess, wi_relay_access},
};

/// The embedded relay's: iroh-relay's ESTABLISH_TIMEOUT.
const ESTABLISH_TIMEOUT: Duration = Duration::from_secs(30);
const WRITE_TIMEOUT: &str = "the client took no frame for 2 s while the relay had one to send";
/// As long as the relay waits for a client to take a frame: iroh-relay's SERVER_WRITE_TIMEOUT.
const REFUSAL_TIMEOUT: Duration = Duration::from_secs(2);
const REFUSAL_HELD: &str =
    "the caller pulled no frame for 2 s after it took the refusal, so it may never have gone out";
const ENDED: &str =
    "the relay ended the session: a frame it could not read, or no answer to its ping";
/// Unread frames a session holds each way.
const INBOUND_FRAMES: usize = 4;
const OUTBOUND_FRAMES: usize = 4;

#[derive(Clone, Debug)]
enum Ending {
    ClientClosed,
    Refused,
    Disconnected,
    Shutdown,
    Failed(String),
}

impl Ending {
    fn outcome(&self) -> Outcome {
        let (code, text) = match self {
            Ending::ClientClosed => (0, "the client closed the session"),
            Ending::Refused => (1, "admission refused the client"),
            Ending::Disconnected => (2, "the hub disconnected the client"),
            Ending::Shutdown => (3, "the hub shut down"),
            Ending::Failed(why) => return Outcome::ClosedWith(4, why.clone()),
        };
        Outcome::ClosedWith(code, text.into())
    }

    fn message(&self) -> String {
        match self.outcome() {
            Outcome::ClosedWith(_, text) => text,
            _ => unreachable!(),
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

struct Session {
    /// Why the session ends, once something decided it: the first reason wins.
    reason: Mutex<Option<Ending>>,
    /// Published once, when the session has ended.
    ended: watch::Sender<Option<Ending>>,
    closed: CancellationToken,
    stalled: AtomicBool,
    /// Set once the refusal is queued for the caller to pull.
    refusing: AtomicBool,
    /// Notified by a pull that starts once the refusal was queued and finds nothing queued: the
    /// caller took the refusal and came back, so its write of it returned.
    refusal_out: Notify,
    inbound: mpsc::Sender<Bytes>,
    outbound: tokio::sync::Mutex<mpsc::Receiver<Bytes>>,
}

impl Session {
    fn mark(&self, ending: Ending) {
        lock(&self.reason).get_or_insert(ending);
    }

    async fn ending(&self) -> Ending {
        let mut ended = self.ended.subscribe();
        let ending = ended
            .wait_for(Option::is_some)
            .await
            .expect("the session holds its sender");
        ending.clone().expect("waited for an ending")
    }
}

#[derive(Default)]
struct Registry {
    shut: bool,
    next: u64,
    /// Every session not ended yet, with its client's key once admitted.
    sessions: HashMap<u64, (Option<PublicKey>, Arc<Session>)>,
}

struct Hub {
    access: Arc<dyn DynAccessControl>,
    clients: Clients,
    key_cache: KeyCache,
    metrics: Arc<Metrics>,
    registry: Arc<Mutex<Registry>>,
    shutdown: CancellationToken,
    finished: RunOnce<()>,
    /// How long a session has, from its accept, to finish the relay handshake and admission.
    establish_timeout: Mutex<Duration>,
    #[cfg(feature = "test-hooks")]
    while_disconnecting: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Hub {
    async fn shut_down(self: Arc<Self>) {
        let sessions: Vec<Arc<Session>> = {
            let mut registry = lock(&self.registry);
            registry.shut = true;
            registry
                .sessions
                .values()
                .map(|(_, session)| {
                    session.mark(Ending::Shutdown);
                    session.clone()
                })
                .collect()
        };
        self.shutdown.cancel();
        self.clients.shutdown().await;
        for session in sessions {
            session.ending().await;
        }
    }
}

/// One session's side of the relay connection: the frames the caller pushes come out of its
/// stream, and what the relay writes waits in a bounded queue until the caller pulls it.
struct HubIo {
    id: u64,
    session: Arc<Session>,
    registry: Arc<Mutex<Registry>>,
    inbound: mpsc::Receiver<Bytes>,
    outbound: PollSender<Bytes>,
    read_closed: Pin<Box<WaitForCancellationFutureOwned>>,
    write_closed: Pin<Box<WaitForCancellationFutureOwned>>,
    finished: bool,
}

impl Drop for HubIo {
    fn drop(&mut self) {
        lock(&self.registry).sessions.remove(&self.id);
        let ending = lock(&self.session.reason).clone().unwrap_or_else(|| {
            Ending::Failed(if self.session.stalled.load(Ordering::Relaxed) {
                WRITE_TIMEOUT.into()
            } else {
                ENDED.into()
            })
        });
        self.session.ended.send_replace(Some(ending));
    }
}

impl Stream for HubIo {
    type Item = Result<Bytes, StreamError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.finished || self.read_closed.as_mut().poll(cx).is_ready() {
            self.finished = true;
            self.session.mark(Ending::ClientClosed);
            return Poll::Ready(None);
        }
        self.inbound.poll_recv(cx).map(|frame| frame.map(Ok))
    }
}

impl Sink<Bytes> for HubIo {
    type Error = StreamError;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        if self.write_closed.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(Ending::ClientClosed.message().into()));
        }
        match self.outbound.poll_reserve(cx) {
            Poll::Ready(result) => {
                self.session.stalled.store(false, Ordering::Relaxed);
                Poll::Ready(result.map_err(|_| Ending::ClientClosed.message().into()))
            }
            Poll::Pending => {
                self.session.stalled.store(true, Ordering::Relaxed);
                Poll::Pending
            }
        }
    }

    fn start_send(mut self: Pin<&mut Self>, frame: Bytes) -> Result<(), Self::Error> {
        self.outbound
            .send_item(frame)
            .map_err(|_| Ending::ClientClosed.message().into())
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.outbound.close();
        Poll::Ready(Ok(()))
    }
}

/// The hub sees no TLS session, so a client's keying-material proof never verifies and the
/// handshake falls back to its challenge.
impl ExportKeyingMaterial for HubIo {
    fn export_keying_material<T: AsMut<[u8]>>(
        &self,
        _: T,
        _: &[u8],
        _: Option<&[u8]>,
    ) -> Option<T> {
        None
    }
}

async fn admit(
    hub: &Hub,
    io: &mut HubIo,
    version: ProtocolVersion,
    client_auth: Option<HeaderValue>,
    request: http::request::Parts,
) -> Result<OnDisconnectGuard, Ending> {
    let authentication = handshake::serverside(io, client_auth)
        .await
        .map_err(|e| Ending::Failed(format!("relay handshake: {e:#}")))?;
    let request = ClientRequest::new(authentication.client_key, version, request);
    match hub.access.on_connect(&request).await {
        Access::Allow => {
            let guard = OnDisconnectGuard::for_access_control(hub.access.clone(), &request);
            authentication
                .authorize_if(Access::Allow, io)
                .await
                .map_err(|e| Ending::Failed(format!("relay handshake: {e:#}")))?;
            Ok(guard)
        }
        denied => {
            let _ = authentication.authorize_if(denied, io).await;
            // Refused once the caller's next pull says the refusal went out; a caller whose write
            // of it holds ends failed, so it aborts its transport.
            io.session.refusing.store(true, Ordering::SeqCst);
            match tokio::time::timeout(REFUSAL_TIMEOUT, io.session.refusal_out.notified()).await {
                Ok(()) => Err(Ending::Refused),
                Err(_) => Err(Ending::Failed(REFUSAL_HELD.into())),
            }
        }
    }
}

async fn serve(
    hub: Arc<Hub>,
    mut io: HubIo,
    version: ProtocolVersion,
    client_auth: Option<HeaderValue>,
    request: http::request::Parts,
) {
    let closed = io.session.closed.clone();
    let shutdown = hub.shutdown.clone();
    let deadline = *lock(&hub.establish_timeout);
    let admitted = tokio::select! {
        admitted = admit(&hub, &mut io, version, client_auth, request) => admitted,
        () = closed.cancelled() => Err(Ending::ClientClosed),
        () = shutdown.cancelled() => Err(Ending::Shutdown),
        () = tokio::time::sleep(deadline) => Err(Ending::Failed(format!(
            "the client finished no relay handshake and admission within {deadline:?}"
        ))),
    };
    let guard = match admitted {
        Ok(guard) => guard,
        Err(ending) => return io.session.mark(ending),
    };
    let registry = hub.registry.clone();
    let mut entries = lock(&registry);
    if entries.shut {
        drop(entries);
        return io.session.mark(Ending::Shutdown);
    }
    if let Some((key, _)) = entries.sessions.get_mut(&io.id) {
        *key = Some(guard.endpoint_id());
    }
    let stream = RelayedStream::new(io, hub.key_cache.clone());
    hub.clients
        .register(Config::new(guard, stream, version), hub.metrics.clone());
}

#[allow(non_camel_case_types)]
pub struct wi_hub(Arc<Hub>);

#[allow(non_camel_case_types)]
pub struct wi_hub_session(Arc<Session>);

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wi_hub_new(access: wi_relay_access) -> *mut wi_hub {
    let access = CallerAccess::new(access);
    guard(ptr::null_mut(), || {
        Box::into_raw(Box::new(wi_hub(Arc::new(Hub {
            access: Arc::new(access),
            clients: Clients::default(),
            key_cache: KeyCache::new(DEFAULT_KEY_CACHE_CAPACITY),
            metrics: Arc::new(Metrics::default()),
            registry: Default::default(),
            shutdown: CancellationToken::new(),
            finished: RunOnce::new(),
            establish_timeout: Mutex::new(ESTABLISH_TIMEOUT),
            #[cfg(feature = "test-hooks")]
            while_disconnecting: Mutex::new(None),
        }))))
    })
}

fn request(
    client_auth: Option<String>,
    authorization: Option<String>,
    query: Option<String>,
) -> Result<(Option<HeaderValue>, http::request::Parts), String> {
    let client_auth = client_auth
        .map(|value| HeaderValue::try_from(value).map_err(|e| format!("{CLIENT_AUTH_HEADER}: {e}")))
        .transpose()?;
    let mut builder = http::Request::builder().uri(match query {
        Some(query) => format!("/relay?{query}"),
        None => "/relay".into(),
    });
    if let Some(authorization) = authorization {
        builder = builder.header(AUTHORIZATION, authorization);
    }
    let request = builder.body(()).map_err(|e| format!("request: {e}"))?;
    Ok((client_auth, request.into_parts().0))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wi_hub_accept(
    hub: *const wi_hub,
    version: u32,
    client_auth: *const c_char,
    authorization: *const c_char,
    query: *const c_char,
) -> *mut wi_hub_session {
    let hub = unsafe { &*hub }.0.clone();
    let texts = unsafe { (text(client_auth), text(authorization), text(query)) };
    guard(ptr::null_mut(), || {
        let version = match version {
            1 => ProtocolVersion::V1,
            2 => ProtocolVersion::V2,
            _ => return ptr::null_mut(),
        };
        let (inbound, inbound_frames) = mpsc::channel(INBOUND_FRAMES);
        let (outbound_frames, outbound) = mpsc::channel(OUTBOUND_FRAMES);
        let closed = CancellationToken::new();
        let session = Arc::new(Session {
            reason: Mutex::new(None),
            ended: watch::Sender::new(None),
            closed: closed.clone(),
            stalled: AtomicBool::new(false),
            refusing: AtomicBool::new(false),
            refusal_out: Notify::new(),
            inbound,
            outbound: tokio::sync::Mutex::new(outbound),
        });
        let (id, shut) = {
            let mut registry = lock(&hub.registry);
            let id = registry.next;
            registry.next += 1;
            registry.sessions.insert(id, (None, session.clone()));
            (id, registry.shut)
        };
        let io = HubIo {
            id,
            session: session.clone(),
            registry: hub.registry.clone(),
            inbound: inbound_frames,
            outbound: PollSender::new(outbound_frames),
            read_closed: Box::pin(closed.clone().cancelled_owned()),
            write_closed: Box::pin(closed.cancelled_owned()),
            finished: false,
        };
        let started = if shut {
            Err(Ending::Shutdown)
        } else {
            let (client_auth, authorization, query) = texts;
            request(client_auth, authorization, query)
                .and_then(|request| runtime().map(|runtime| (runtime, request)))
                .map_err(Ending::Failed)
        };
        match started {
            Ok((runtime, (client_auth, request))) => {
                runtime.spawn(serve(hub, io, version, client_auth, request));
            }
            Err(ending) => session.mark(ending),
        }
        Box::into_raw(Box::new(wi_hub_session(session)))
    })
}

/// A frame for the client, the caller's until `wi_bytes_free`.
#[allow(non_camel_case_types)]
pub struct wi_bytes(Bytes);

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wi_bytes_data(bytes: *const wi_bytes, len: *mut usize) -> *const u8 {
    let bytes = &unsafe { &*bytes }.0;
    unsafe { *len = bytes.len() };
    bytes.as_ptr()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wi_bytes_free(bytes: *mut wi_bytes) {
    guard((), || drop(unsafe { Box::from_raw(bytes) }))
}

fn handed(frame: Bytes) -> *mut wi_bytes {
    Box::into_raw(Box::new(wi_bytes(frame)))
}

unsafe fn frame(bytes: *const u8, len: usize) -> Bytes {
    if len == 0 {
        Bytes::new()
    } else {
        Bytes::copy_from_slice(unsafe { std::slice::from_raw_parts(bytes, len) })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wi_hub_session_try_push(
    session: *const wi_hub_session,
    bytes: *const u8,
    len: usize,
) -> bool {
    let session = &unsafe { &*session }.0;
    guard(false, || {
        if session.closed.is_cancelled() {
            return false;
        }
        match session.inbound.try_reserve() {
            Ok(permit) => {
                permit.send(unsafe { frame(bytes, len) });
                true
            }
            Err(_) => false,
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wi_hub_session_push(
    session: *const wi_hub_session,
    bytes: *const u8,
    len: usize,
    callback: wi_callback,
    context: *mut c_void,
) -> u64 {
    let session = unsafe { &*session }.0.clone();
    let frame = unsafe { frame(bytes, len) };
    spawn(callback, context, async move {
        let taken = tokio::select! {
            biased;
            () = session.closed.cancelled() => false,
            sent = session.inbound.send(frame) => sent.is_ok(),
        };
        if taken {
            Outcome::Ok
        } else {
            Outcome::Closed(session.ending().await.message())
        }
    })
}

/// A pull that finds nothing queued after the refusal was: the caller's write of it returned.
fn pulled_nothing(session: &Session) {
    if session.refusing.load(Ordering::SeqCst) {
        session.refusal_out.notify_one();
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wi_hub_session_try_pull(session: *const wi_hub_session) -> *mut wi_bytes {
    let session = &unsafe { &*session }.0;
    guard(ptr::null_mut(), || {
        if session.closed.is_cancelled() {
            return ptr::null_mut();
        }
        let Ok(mut outbound) = session.outbound.try_lock() else {
            return ptr::null_mut();
        };
        match outbound.try_recv() {
            Ok(frame) => handed(frame),
            Err(_) => {
                pulled_nothing(session);
                ptr::null_mut()
            }
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wi_hub_session_pull(
    session: *const wi_hub_session,
    callback: wi_callback,
    context: *mut c_void,
) -> u64 {
    let session = unsafe { &*session }.0.clone();
    spawn(callback, context, async move {
        let mut outbound = session.outbound.lock().await;
        if outbound.is_empty() {
            pulled_nothing(&session);
        }
        tokio::select! {
            biased;
            () = session.closed.cancelled() => Outcome::Finished,
            frame = outbound.recv() => match frame {
                Some(frame) => Outcome::Handle(handed(frame) as usize),
                None => Outcome::Finished,
            },
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wi_hub_session_close(session: *const wi_hub_session) {
    let session = unsafe { &*session };
    guard((), || {
        session.0.mark(Ending::ClientClosed);
        session.0.closed.cancel();
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wi_hub_session_ended(
    session: *const wi_hub_session,
    callback: wi_callback,
    context: *mut c_void,
) -> u64 {
    let session = unsafe { &*session }.0.clone();
    spawn(callback, context, async move {
        session.ending().await.outcome()
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wi_hub_session_free(session: *mut wi_hub_session) {
    guard((), || {
        let session = unsafe { Box::from_raw(session) };
        session.0.mark(Ending::ClientClosed);
        session.0.closed.cancel();
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wi_hub_disconnect(hub: *const wi_hub, public_key: *const u8) -> bool {
    let hub = unsafe { &*hub };
    let key = unsafe { key(public_key) };
    guard(false, || {
        let Ok(key) = PublicKey::from_bytes(&key) else {
            return false;
        };
        // A session's key is set under this lock as it registers, so the sessions ended here are
        // exactly the ones marked: one admitted after it keeps running.
        let mut found = false;
        for (client, session) in lock(&hub.0.registry).sessions.values() {
            if *client == Some(key) {
                session.mark(Ending::Disconnected);
                session.closed.cancel();
                found = true;
            }
        }
        #[cfg(feature = "test-hooks")]
        if let Some(hook) = lock(&hub.0.while_disconnecting).take() {
            hook();
        }
        found
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wi_hub_shutdown(
    hub: *const wi_hub,
    callback: wi_callback,
    context: *mut c_void,
) -> u64 {
    let hub = unsafe { &*hub }.0.clone();
    let finished = hub.finished.run((), || hub.clone().shut_down());
    spawn(callback, context, async move {
        finished.await;
        Outcome::Ok
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wi_hub_free(hub: *mut wi_hub) {
    guard((), || {
        let hub = unsafe { Box::from_raw(hub) };
        drop(hub.0.finished.run((), || hub.0.clone().shut_down()));
    })
}

#[cfg(feature = "test-hooks")]
pub unsafe fn while_disconnecting(hub: *const c_void, hook: Box<dyn FnOnce() + Send>) {
    let hub = unsafe { &*(hub as *const wi_hub) };
    *lock(&hub.0.while_disconnecting) = Some(hook);
}

#[cfg(feature = "test-hooks")]
pub unsafe fn set_establish_timeout(hub: *const c_void, timeout: Duration) {
    let hub = unsafe { &*(hub as *const wi_hub) };
    *lock(&hub.0.establish_timeout) = timeout;
}
