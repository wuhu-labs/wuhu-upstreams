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
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use futures_util::{FutureExt, Sink, Stream};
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

/// A frame the relay wrote for the client.
struct Outgoing {
    frame: Bytes,
    /// The refusal, the session's last frame.
    refusal: bool,
}

/// The caller's pulls, numbered from 1 as they start, and the frames they took.
#[derive(Default)]
struct Pulls {
    started: u64,
    taken: u64,
    /// The pull that took the last frame taken.
    taken_by: u64,
    /// Which frame, counting every one the relay wrote, is the refusal, once admission queued it.
    refusal: Option<u64>,
}

impl Pulls {
    /// The refusal went out: a pull took it, returned, and the caller pulled again, so its write of
    /// the refusal returned. The refusal is the last frame, so the last one taken once taken.
    fn refusal_out(&self) -> bool {
        self.refusal
            .is_some_and(|n| self.taken >= n && self.started > self.taken_by)
    }
}

struct Session {
    /// Why the session ends, once something decided it: the first reason wins.
    reason: Mutex<Option<Ending>>,
    /// Published once, when the session has ended.
    ended: watch::Sender<Option<Ending>>,
    closed: CancellationToken,
    stalled: AtomicBool,
    /// Frames the relay wrote into `outbound`.
    written: AtomicU64,
    /// Held only to read and update its counts.
    pulls: Mutex<Pulls>,
    /// Notified once `Pulls::refusal_out`.
    refusal_out: Notify,
    inbound: mpsc::Sender<Bytes>,
    outbound: tokio::sync::Mutex<mpsc::Receiver<Outgoing>>,
    #[cfg(feature = "test-hooks")]
    hooks: SessionHooks,
}

#[cfg(feature = "test-hooks")]
#[derive(Default)]
struct SessionHooks {
    /// Pushes and pulls that waited.
    waited: [std::sync::atomic::AtomicUsize; 2],
    /// Frames handed out and not freed yet.
    frames_out: Arc<std::sync::atomic::AtomicUsize>,
    /// Run once as the relay writes its refusal, before it is queued.
    as_refusal_writes: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Run once the end is published, before the relay's side of the session is dropped.
    after_ending: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Run once by a pull without waiting that found the queue empty, before it returns.
    after_empty_pull: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Run once the refusal is queued and recorded, before its timer starts.
    before_refusal_timer: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

#[cfg(feature = "test-hooks")]
fn run_once(hook: &Mutex<Option<Box<dyn FnOnce() + Send>>>) {
    // Taken in its own statement: the slot's lock is released before the hook runs, so a hook
    // that arms the slot again does not deadlock.
    let hook = lock(hook).take();
    if let Some(hook) = hook {
        hook();
    }
}

impl Session {
    fn mark(&self, ending: Ending) {
        lock(&self.reason).get_or_insert(ending);
    }

    /// A pull starts: its number. It acknowledges a refusal that went out.
    fn pull_starts(&self) -> u64 {
        let (pull, out) = {
            let mut pulls = lock(&self.pulls);
            pulls.started += 1;
            (pulls.started, pulls.refusal_out())
        };
        if out {
            self.refusal_out.notify_one();
        }
        pull
    }

    /// Pull `by` takes `outgoing` from the queue and hands it to the caller.
    fn hand(&self, by: u64, outgoing: Outgoing) -> *mut wi_bytes {
        let mut pulls = lock(&self.pulls);
        pulls.taken += 1;
        pulls.taken_by = by;
        drop(pulls);
        #[cfg(feature = "test-hooks")]
        self.hooks.frames_out.fetch_add(1, Ordering::SeqCst);
        Box::into_raw(Box::new(wi_bytes {
            frame: outgoing.frame,
            refusal: outgoing.refusal,
            #[cfg(feature = "test-hooks")]
            out: self.hooks.frames_out.clone(),
        }))
    }

    /// Admission queued the refusal as frame `n`. Its pull may have been taken already, and the
    /// caller may have pulled again since.
    fn refusal_queued(&self, n: u64) {
        let out = {
            let mut pulls = lock(&self.pulls);
            pulls.refusal = Some(n);
            pulls.refusal_out()
        };
        if out {
            self.refusal_out.notify_one();
        }
    }

    /// `work`, noting for the tests (the `test-hooks` feature) whether it waited: way 0 a push, 1
    /// a pull.
    #[cfg(feature = "test-hooks")]
    fn noting_wait<F: Future>(
        self: &Arc<Self>,
        way: usize,
        work: F,
    ) -> impl Future<Output = F::Output> {
        let session = self.clone();
        let mut work = Box::pin(work);
        let mut noted = false;
        std::future::poll_fn(move |cx| {
            let poll = work.as_mut().poll(cx);
            if poll.is_pending() && !noted {
                noted = true;
                session.hooks.waited[way].fetch_add(1, Ordering::SeqCst);
            }
            poll
        })
    }

    #[cfg(not(feature = "test-hooks"))]
    fn noting_wait<F: Future>(self: &Arc<Self>, _: usize, work: F) -> F {
        work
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
    /// The relay's write timeout for later sessions, iroh-relay's 2 s when `None`.
    #[cfg(feature = "test-hooks")]
    write_timeout: Mutex<Option<Duration>>,
    #[cfg(feature = "test-hooks")]
    while_refusing: Mutex<Option<Box<dyn FnOnce() + Send>>>,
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
    outbound: PollSender<Outgoing>,
    read_closed: Pin<Box<WaitForCancellationFutureOwned>>,
    write_closed: Pin<Box<WaitForCancellationFutureOwned>>,
    finished: bool,
    /// Set as admission writes its refusal.
    refusing: bool,
}

impl Drop for HubIo {
    fn drop(&mut self) {
        // Before the end is published, so that a push the caller starts once it sees the end is
        // refused, not taken for a relay that is gone.
        self.inbound.close();
        lock(&self.registry).sessions.remove(&self.id);
        let ending = lock(&self.session.reason).clone().unwrap_or_else(|| {
            Ending::Failed(if self.session.stalled.load(Ordering::Relaxed) {
                WRITE_TIMEOUT.into()
            } else {
                ENDED.into()
            })
        });
        self.session.ended.send_replace(Some(ending));
        #[cfg(feature = "test-hooks")]
        run_once(&self.session.hooks.after_ending);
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
        let refusal = self.refusing;
        #[cfg(feature = "test-hooks")]
        if refusal {
            run_once(&self.session.hooks.as_refusal_writes);
        }
        self.outbound
            .send_item(Outgoing { frame, refusal })
            .map_err(|_| StreamError::from(Ending::ClientClosed.message()))?;
        self.session.written.fetch_add(1, Ordering::SeqCst);
        Ok(())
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
            io.refusing = true;
            let written = io.session.written.load(Ordering::SeqCst);
            let _ = authentication.authorize_if(denied, io).await;
            let refusal = io.session.written.load(Ordering::SeqCst);
            if refusal == written {
                return Err(Ending::ClientClosed);
            }
            #[cfg(feature = "test-hooks")]
            if let Some(hook) = lock(&hub.while_refusing).take() {
                hook();
            }
            // Refused once the caller's next pull says the refusal went out; a caller whose write
            // of it holds ends failed, so it aborts its transport.
            io.session.refusal_queued(refusal);
            #[cfg(feature = "test-hooks")]
            run_once(&io.session.hooks.before_refusal_timer);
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
    #[allow(unused_mut)]
    let mut config = Config::new(guard, stream, version);
    #[cfg(feature = "test-hooks")]
    hub.configure(&mut config);
    hub.clients.register(config, hub.metrics.clone());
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
            #[cfg(feature = "test-hooks")]
            write_timeout: Mutex::new(None),
            #[cfg(feature = "test-hooks")]
            while_refusing: Mutex::new(None),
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
            written: AtomicU64::new(0),
            pulls: Mutex::default(),
            refusal_out: Notify::new(),
            inbound,
            outbound: tokio::sync::Mutex::new(outbound),
            #[cfg(feature = "test-hooks")]
            hooks: SessionHooks::default(),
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
            refusing: false,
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
pub struct wi_bytes {
    frame: Bytes,
    refusal: bool,
    #[cfg(feature = "test-hooks")]
    out: Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(feature = "test-hooks")]
impl Drop for wi_bytes {
    fn drop(&mut self) {
        self.out.fetch_sub(1, Ordering::SeqCst);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wi_bytes_data(bytes: *const wi_bytes, len: *mut usize) -> *const u8 {
    let bytes = &unsafe { &*bytes }.frame;
    unsafe { *len = bytes.len() };
    bytes.as_ptr()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wi_bytes_is_refusal(bytes: *const wi_bytes) -> bool {
    unsafe { &*bytes }.refusal
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wi_bytes_free(bytes: *mut wi_bytes) {
    guard((), || drop(unsafe { Box::from_raw(bytes) }))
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
        let send = session.noting_wait(0, session.inbound.send(frame));
        let taken = tokio::select! {
            biased;
            () = session.closed.cancelled() => false,
            sent = send => sent.is_ok(),
        };
        if taken {
            Outcome::Ok
        } else {
            Outcome::Closed(session.ending().await.message())
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wi_hub_session_try_pull(session: *const wi_hub_session) -> *mut wi_bytes {
    let session = &unsafe { &*session }.0;
    guard(ptr::null_mut(), || {
        let pull = session.pull_starts();
        if session.closed.is_cancelled() {
            return ptr::null_mut();
        }
        let Ok(mut outbound) = session.outbound.try_lock() else {
            return ptr::null_mut();
        };
        // One poll, not `try_recv`: a frame whose send is still being published leaves the poll
        // pending, where `try_recv` parks the thread until it is.
        match tokio::task::unconstrained(outbound.recv()).now_or_never() {
            Some(Some(outgoing)) => session.hand(pull, outgoing),
            _ => {
                #[cfg(feature = "test-hooks")]
                run_once(&session.hooks.after_empty_pull);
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
    if callback.is_none() {
        return spawn(None, context, async {
            Outcome::Error("no callback".into())
        });
    }
    let pull = session.pull_starts();
    spawn(callback, context, async move {
        let mut outbound = session.outbound.lock().await;
        let next = session.noting_wait(1, outbound.recv());
        tokio::select! {
            biased;
            () = session.closed.cancelled() => Outcome::Finished,
            outgoing = next => match outgoing {
                Some(outgoing) => Outcome::Handle(session.hand(pull, outgoing) as usize),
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
impl Hub {
    fn configure<S>(&self, config: &mut Config<S>) {
        if let Some(timeout) = *lock(&self.write_timeout) {
            config.write_timeout = timeout;
        }
    }
}

#[cfg(feature = "test-hooks")]
pub unsafe fn set_write_timeout(hub: *const c_void, timeout: Duration) {
    let hub = unsafe { &*(hub as *const wi_hub) };
    *lock(&hub.0.write_timeout) = Some(timeout);
}

#[cfg(feature = "test-hooks")]
pub unsafe fn set_establish_timeout(hub: *const c_void, timeout: Duration) {
    let hub = unsafe { &*(hub as *const wi_hub) };
    *lock(&hub.0.establish_timeout) = timeout;
}

#[cfg(feature = "test-hooks")]
pub unsafe fn while_refusing(hub: *const c_void, hook: Box<dyn FnOnce() + Send>) {
    let hub = unsafe { &*(hub as *const wi_hub) };
    *lock(&hub.0.while_refusing) = Some(hook);
}

#[cfg(feature = "test-hooks")]
pub unsafe fn as_refusal_writes(session: *const c_void, hook: Box<dyn FnOnce() + Send>) {
    let session = &unsafe { &*(session as *const wi_hub_session) }.0;
    *lock(&session.hooks.as_refusal_writes) = Some(hook);
}

#[cfg(feature = "test-hooks")]
pub unsafe fn after_empty_pull(session: *const c_void, hook: Box<dyn FnOnce() + Send>) {
    let session = &unsafe { &*(session as *const wi_hub_session) }.0;
    *lock(&session.hooks.after_empty_pull) = Some(hook);
}

#[cfg(feature = "test-hooks")]
pub unsafe fn before_refusal_timer(session: *const c_void, hook: Box<dyn FnOnce() + Send>) {
    let session = &unsafe { &*(session as *const wi_hub_session) }.0;
    *lock(&session.hooks.before_refusal_timer) = Some(hook);
}

#[cfg(feature = "test-hooks")]
pub unsafe fn after_session_ends(session: *const c_void, hook: Box<dyn FnOnce() + Send>) {
    let session = &unsafe { &*(session as *const wi_hub_session) }.0;
    *lock(&session.hooks.after_ending) = Some(hook);
}

/// What the tests (the `test-hooks` feature) see of a session.
#[cfg(feature = "test-hooks")]
pub struct HubSessionProbe {
    /// Pushes and pulls of the ABI that waited.
    pub waited: [usize; 2],
    /// The relay waits to write its next frame: the session holds as many unpulled as it takes.
    pub stalled: bool,
    /// Frames the relay wrote that no pull took yet, and those pulls took.
    pub unpulled: u64,
    pub taken: u64,
    /// Pulls started, without waiting or not.
    pub started: u64,
    /// Which frame is the refusal, once admission queued it and noted which.
    pub refusal: Option<u64>,
    /// Frames handed out and not freed yet, live past the session.
    pub frames_out: Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(feature = "test-hooks")]
pub unsafe fn probe_hub_session(session: *const c_void) -> HubSessionProbe {
    let session = &unsafe { &*(session as *const wi_hub_session) }.0;
    let (started, taken, refusal) = {
        let pulls = lock(&session.pulls);
        (pulls.started, pulls.taken, pulls.refusal)
    };
    HubSessionProbe {
        waited: session
            .hooks
            .waited
            .each_ref()
            .map(|n| n.load(Ordering::SeqCst)),
        stalled: session.stalled.load(Ordering::SeqCst),
        unpulled: session.written.load(Ordering::SeqCst).saturating_sub(taken),
        taken,
        started,
        refusal,
        frames_out: session.hooks.frames_out.clone(),
    }
}
