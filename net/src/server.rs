//! The HTTP server: `wn_server_*` and `wn_request_*`.

use std::{
    cell::RefCell,
    collections::HashMap,
    ffi::{c_int, c_void},
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc, Condvar, Mutex, Weak,
        atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::{HeaderValue, Method, Response, StatusCode, Version, header};
use http_body::{Body as _, Frame, SizeHint};
use hyper::{
    body::Incoming,
    ext::ReasonPhrase,
    server::conn::{http1, http2},
    service::service_fn,
    upgrade::OnUpgrade,
};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{Notify, oneshot},
    task::AbortHandle,
    time::Instant,
};
use tokio_rustls::{TlsAcceptor, TlsStream};

use crate::{
    connect::{Io, timeout},
    http::{Patience, head_list, header_map, hyper_failure, version_text},
    io::{Listen, Listening, Transport, adopt, listen},
    op::{
        Handle, Head, Outcome, WN_E_BODY_TOO_LARGE, WN_E_CLOSED, WN_E_READ_TIMEOUT, WN_IN, WN_OUT,
        answer, borrow, guard, into_raw, lock, release, run, run_with, runtime, wn_buffer,
        wn_callback, wn_result, wn_status,
    },
    pipe::{Aborted, Body, Pipe},
    text::{Failure, given, slice, string_list, strings, utf8},
    tls::provider,
};

const WN_SERVER_ACCEPTED: u32 = 1;
const WN_SERVER_CONNECTION_ERROR: u32 = 2;
const WN_SERVER_CONNECTION_CLOSED: u32 = 3;

// `wn_buffer` goes by value: its `owner` is a `Bytes` where the header says `void *[4]`, the
// same size and alignment (asserted beside the type), and a struct that large is passed in
// memory whatever its fields are.
#[allow(improper_ctypes_definitions)]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct wn_server_callbacks {
    context: *mut c_void,
    on_request: Option<
        unsafe extern "C" fn(*mut c_void, *const Request, u64, wn_buffer, bool) -> *mut c_void,
    >,
    on_cancelled: Option<unsafe extern "C" fn(*mut c_void)>,
    on_event: Option<unsafe extern "C" fn(*mut c_void, u32, u64, *const u8, usize)>,
}

// SAFETY: the header has the callbacks run on any runtime thread with the context given, so
// the caller promised both may cross threads.
unsafe impl Send for wn_server_callbacks {}
unsafe impl Sync for wn_server_callbacks {}

#[repr(C)]
pub struct wn_server_config {
    host: *const u8,
    host_len: usize,
    port: u16,
    unix_path: *const u8,
    unix_path_len: usize,
    listening_socket: c_int,
    reuse_port: bool,
    tls: *const u8,
    tls_len: usize,
    max_head_bytes: u32,
    max_headers: u32,
    max_body_bytes: u64,
    keep_alive_idle_timeout_ms: u32,
    read_inactivity_timeout_ms: u32,
    callbacks: wn_server_callbacks,
}

/// The configuration's bounds; 0 and `None` bound nothing.
struct Limits {
    max_head_bytes: u32,
    max_headers: u32,
    max_body_bytes: u64,
    idle: Option<Duration>,
    read: Option<Duration>,
}

// ---- TLS identities -----------------------------------------------------------------------

struct Identities {
    default: Arc<CertifiedKey>,
    /// Parent names and the identity for a name one label under each.
    parents: Vec<(String, Arc<CertifiedKey>)>,
}

fn certified(chain: &[u8], key: &[u8]) -> Result<Arc<CertifiedKey>, Failure> {
    let chain = CertificateDer::pem_slice_iter(chain)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| Failure::invalid(format!("certificate chain: {e}")))?;
    if chain.is_empty() {
        return Err(Failure::invalid("certificate chain: no PEM certificate"));
    }
    let key = PrivateKeyDer::from_pem_slice(key)
        .map_err(|e| Failure::invalid(format!("private key: {e}")))?;
    let key = provider()
        .key_provider
        .load_private_key(key)
        .map_err(|e| Failure::invalid(format!("private key: {e}")))?;
    let certified = CertifiedKey::new(chain, key);
    match certified.keys_match() {
        // A key that cannot tell its public half is taken on trust.
        Ok(()) | Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::Unknown)) => {}
        Err(e) => return Err(Failure::invalid(format!("identity: {e}"))),
    }
    Ok(Arc::new(certified))
}

fn identities(list: &[u8]) -> Result<Identities, Failure> {
    let strings = strings(list)?;
    if strings.len() < 2 || (strings.len() - 2) % 3 != 0 {
        return Err(Failure::invalid(
            "tls is a chain and a key, then parent name, chain, key triples",
        ));
    }
    let default = certified(strings[0], strings[1])?;
    let parents = strings[2..]
        .as_chunks::<3>()
        .0
        .iter()
        .map(|triple| {
            let parent = utf8(triple[0])?.trim_end_matches('.').to_ascii_lowercase();
            Ok((parent, certified(triple[1], triple[2])?))
        })
        .collect::<Result<_, Failure>>()?;
    Ok(Identities { default, parents })
}

#[derive(Debug)]
struct Resolver(Arc<ArcSwap<Identities>>);

impl std::fmt::Debug for Identities {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.parents.iter().map(|(parent, _)| parent))
            .finish()
    }
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let identities = self.0.load();
        // Exactly one label under a parent: the label has no dot, the rest is the parent.
        let under = hello
            .server_name()
            .and_then(|name| name.trim_end_matches('.').split_once('.'))
            .filter(|(label, _)| !label.is_empty())
            .and_then(|(_, parent)| {
                identities
                    .parents
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case(parent))
            });
        Some(match under {
            Some((_, identity)) => identity.clone(),
            None => identities.default.clone(),
        })
    }
}

struct Tls {
    acceptor: TlsAcceptor,
    identities: Arc<ArcSwap<Identities>>,
}

fn tls(list: &[u8]) -> Result<Tls, Failure> {
    let identities = Arc::new(ArcSwap::from_pointee(identities(list)?));
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| Failure::invalid(e.to_string()))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Resolver(identities.clone())));
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Tls {
        acceptor: TlsAcceptor::from(Arc::new(config)),
        identities,
    })
}

// ---- The server and its connections -------------------------------------------------------

const RUN: u8 = 0;
const DRAIN: u8 = 1;
const CLOSE: u8 = 2;

/// What the server asks of one connection: finish and close, or close now.
pub struct Control {
    level: AtomicU8,
    changed: Notify,
    /// Closes the transport of a connection a WebSocket took over.
    upgraded: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl Control {
    fn raise(&self, level: u8) {
        self.level.fetch_max(level, Ordering::SeqCst);
        self.changed.notify_one();
        if level == CLOSE {
            let close = lock(&self.upgraded).clone();
            if let Some(close) = close {
                close();
            }
        }
    }

    /// Names what closes the transport of the connection a WebSocket took over; it runs at
    /// once when the server already asked for that.
    pub fn upgraded(&self, close: Arc<dyn Fn() + Send + Sync>) {
        *lock(&self.upgraded) = Some(close.clone());
        if self.level.load(Ordering::SeqCst) == CLOSE {
            close();
        }
    }

    /// The level once it is above `seen`.
    async fn above(&self, seen: u8) -> u8 {
        loop {
            let level = self.level.load(Ordering::SeqCst);
            if level > seen {
                return level;
            }
            self.changed.notified().await;
        }
    }
}

/// The server's callbacks and the right to run them. A free closes the gate and waits for the
/// calls in progress on other threads; one made from inside a callback does not wait for it.
struct Gate {
    state: Mutex<GateState>,
    idle: Condvar,
}

struct GateState {
    callbacks: Option<wn_server_callbacks>,
    running: usize,
}

thread_local! {
    /// The gates whose callbacks this thread is inside of, by address.
    static INSIDE: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
}

impl Gate {
    /// Runs `body` with the callbacks unless the server was freed.
    fn call<R>(&self, body: impl FnOnce(&wn_server_callbacks) -> R) -> Option<R> {
        let callbacks = {
            let mut state = lock(&self.state);
            let callbacks = state.callbacks?;
            state.running += 1;
            callbacks
        };
        let gate = self as *const Gate as usize;
        INSIDE.with(|inside| inside.borrow_mut().push(gate));
        let result = body(&callbacks);
        INSIDE.with(|inside| inside.borrow_mut().pop());
        lock(&self.state).running -= 1;
        self.idle.notify_all();
        Some(result)
    }

    fn close(&self) {
        let gate = self as *const Gate as usize;
        let own = INSIDE.with(|inside| inside.borrow().iter().filter(|g| **g == gate).count());
        let mut state = lock(&self.state);
        state.callbacks = None;
        while state.running > own {
            state = self.idle.wait(state).unwrap_or_else(|e| e.into_inner());
        }
    }
}

struct Registry {
    connections: HashMap<u64, Arc<Control>>,
    listening: bool,
    /// The pending `wn_server_closed`.
    closed: Option<Waker>,
}

struct Shared {
    callbacks: Gate,
    on_cancelled: Option<unsafe extern "C" fn(*mut c_void)>,
    tls: Option<Tls>,
    limits: Limits,
    listener: Mutex<Option<Listening>>,
    registry: Mutex<Registry>,
    connections: AtomicU64,
}

impl Shared {
    fn event(&self, kind: u32, connection: u64, text: &[u8]) {
        self.callbacks.call(|callbacks| {
            if let Some(on_event) = callbacks.on_event {
                // SAFETY: the configuration's callback and context, called while the server is
                // not freed; `text` is lent for the call.
                unsafe {
                    on_event(
                        callbacks.context,
                        kind,
                        connection,
                        text.as_ptr(),
                        text.len(),
                    )
                };
            }
        });
    }

    fn error(&self, connection: u64, message: impl AsRef<[u8]>) {
        self.event(
            WN_SERVER_CONNECTION_ERROR,
            connection,
            &string_list([message]),
        );
    }

    fn stop_accepting(&self) {
        // Dropping the listener closes the socket here and now.
        drop(lock(&self.listener).take());
        let mut registry = lock(&self.registry);
        registry.listening = false;
        if registry.connections.is_empty()
            && let Some(closed) = registry.closed.take()
        {
            closed.wake();
        }
    }

    fn signal(&self, level: u8) {
        let connections: Vec<_> = lock(&self.registry).connections.values().cloned().collect();
        for connection in connections {
            connection.raise(level);
        }
    }
}

/// A connection's place among the server's: held by its task and by the WebSocket that took
/// it over; the connection is closed when the last holder lets go.
pub struct Life {
    shared: Arc<Shared>,
    id: u64,
    pub control: Arc<Control>,
}

impl Drop for Life {
    fn drop(&mut self) {
        {
            let mut registry = lock(&self.shared.registry);
            registry.connections.remove(&self.id);
            if !registry.listening
                && registry.connections.is_empty()
                && let Some(closed) = registry.closed.take()
            {
                closed.wake();
            }
        }
        self.shared.event(WN_SERVER_CONNECTION_CLOSED, self.id, &[]);
    }
}

/// When a connection last read and whether a request is in progress: what its timeouts read.
struct Activity {
    epoch: Instant,
    /// Milliseconds after `epoch`.
    last_read: AtomicU64,
    /// When the last request ended, or the connection began.
    quiet_since: AtomicU64,
    /// Bytes arrived while no request was in progress: a head is on its way.
    head_begun: AtomicBool,
    requests: AtomicUsize,
    changed: Notify,
    /// How many times hyper flushed the stream, which it does once it has written all it had.
    flushes: AtomicU64,
    flush_awaited: AtomicBool,
    flush_waiters: Mutex<Vec<Waker>>,
    /// The task that runs the connection, which is the one that flushes.
    driver: Mutex<Option<Waker>>,
    /// When a byte was last written, in milliseconds after `epoch`; `NEVER` before the first.
    last_write: AtomicU64,
}

const NEVER: u64 = u64::MAX;

/// For how long a connection that ended by itself is read after it last wrote, and for how
/// long at most: see `linger`.
const LINGER_QUIET: Duration = Duration::from_secs(2);
const LINGER_LONGEST: Duration = Duration::from_secs(30);

impl Activity {
    fn driven(&self, cx: &Context<'_>) {
        let mut driver = lock(&self.driver);
        if !driver
            .as_ref()
            .is_some_and(|waker| waker.will_wake(cx.waker()))
        {
            *driver = Some(cx.waker().clone());
        }
    }

    /// The flush count now, having asked the connection for one more turn: every turn of
    /// hyper's ends with a flush, which comes back once all that was queued is written.
    fn flush_wanted(&self) -> u64 {
        let seen = self.flushes.load(Ordering::SeqCst);
        if let Some(driver) = &*lock(&self.driver) {
            driver.wake_by_ref();
        }
        seen
    }

    fn flushed(&self) {
        self.flushes.fetch_add(1, Ordering::SeqCst);
        if self.flush_awaited.swap(false, Ordering::SeqCst) {
            for waiter in lock(&self.flush_waiters).drain(..) {
                waiter.wake();
            }
        }
    }

    /// Ready once a flush came after the `seen`th.
    fn poll_flushed(&self, seen: u64, cx: &mut Context<'_>) -> Poll<()> {
        if self.flushes.load(Ordering::SeqCst) > seen {
            return Poll::Ready(());
        }
        lock(&self.flush_waiters).push(cx.waker().clone());
        self.flush_awaited.store(true, Ordering::SeqCst);
        if self.flushes.load(Ordering::SeqCst) > seen {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    fn now(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    fn wrote(&self, written: &Poll<io::Result<usize>>) {
        if let Poll::Ready(Ok(1..)) = written {
            self.last_write.store(self.now(), Ordering::Relaxed);
        }
    }

    /// Whether what was written last may still be on its way to the peer.
    fn wrote_lately(&self) -> bool {
        let last = self.last_write.load(Ordering::Relaxed);
        last != NEVER && self.now().saturating_sub(last) < LINGER_QUIET.as_millis() as u64
    }

    fn read(&self) {
        self.last_read.store(self.now(), Ordering::Relaxed);
        if self.requests.load(Ordering::SeqCst) == 0
            && !self.head_begun.swap(true, Ordering::SeqCst)
        {
            self.changed.notify_one();
        }
    }

    fn begin(self: &Arc<Self>) -> InProgress {
        self.requests.fetch_add(1, Ordering::SeqCst);
        self.head_begun.store(false, Ordering::SeqCst);
        self.changed.notify_one();
        InProgress(self.clone())
    }
}

/// A request in progress, from its head to the end of its response body.
struct InProgress(Arc<Activity>);

impl Drop for InProgress {
    fn drop(&mut self) {
        self.0.quiet_since.store(self.0.now(), Ordering::SeqCst);
        if self.0.requests.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.head_begun.store(false, Ordering::SeqCst);
        }
        self.0.changed.notify_one();
    }
}

enum Expired {
    /// Nothing in progress and silent for the keep-alive idle timeout.
    Idle,
    /// A request head stopped arriving for the read inactivity timeout.
    Head,
}

/// Ends when one of the connection's timeouts has passed.
async fn watch(activity: &Activity, limits: &Limits, h2: bool) -> Expired {
    loop {
        let changed = activity.changed.notified();
        let last_read = activity.last_read.load(Ordering::Relaxed);
        let deadline = if activity.requests.load(Ordering::SeqCst) > 0 {
            None
        } else if !h2 && activity.head_begun.load(Ordering::SeqCst) {
            limits.read.map(|limit| (last_read, limit, Expired::Head))
        } else {
            let quiet = last_read.max(activity.quiet_since.load(Ordering::SeqCst));
            limits.idle.map(|limit| (quiet, limit, Expired::Idle))
        };
        let Some((since, limit, expired)) = deadline else {
            changed.await;
            continue;
        };
        let at = activity.epoch + Duration::from_millis(since) + limit;
        if Instant::now() >= at {
            return expired;
        }
        // Either wakes the loop to look again: a read moves the deadline without a notice.
        tokio::select! {
            _ = changed => {}
            _ = tokio::time::sleep_until(at) => {}
        }
    }
}

/// Where a connection's stream is left by whoever had it last, hyper or the WebSocket that
/// took it over: its task closes it from here, with patience when that is called for. A TLS
/// stream nobody took still sends close_notify, if the socket takes it at once.
struct Left(Mutex<Option<Io>>);

impl Drop for Left {
    fn drop(&mut self) {
        if let Some(io) = &mut *lock(&self.0)
            && io.is_tls()
        {
            let mut cx = Context::from_waker(Waker::noop());
            let _ = Pin::new(io).poll_shutdown(&mut cx);
        }
    }
}

/// The connection's stream as hyper reads it: reads and writes are noted for the timeouts.
struct Tracked {
    /// There until the drop, which leaves it in `left`.
    io: Option<Io>,
    activity: Arc<Activity>,
    left: Arc<Left>,
}

impl Tracked {
    fn io(&mut self) -> Pin<&mut Io> {
        Pin::new(self.io.as_mut().expect("there until the drop"))
    }
}

impl AsyncRead for Tracked {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.activity.driven(cx);
        let before = buf.filled().len();
        let read = self.io().poll_read(cx, buf);
        if buf.filled().len() > before {
            self.activity.read();
        }
        read
    }
}

impl AsyncWrite for Tracked {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = self.io().poll_write(cx, buf);
        self.activity.wrote(&written);
        written
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let written = self.io().poll_write_vectored(cx, bufs);
        self.activity.wrote(&written);
        written
    }

    fn is_write_vectored(&self) -> bool {
        self.io.as_ref().is_some_and(Io::is_write_vectored)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.activity.driven(cx);
        let flushed = self.io().poll_flush(cx);
        if matches!(flushed, Poll::Ready(Ok(()))) {
            self.activity.flushed();
        }
        flushed
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.io().poll_shutdown(cx)
    }
}

impl Drop for Tracked {
    fn drop(&mut self) {
        *lock(&self.left.0) = self.io.take();
    }
}

/// What a request's service needs of its connection.
struct Connection {
    shared: Arc<Shared>,
    id: u64,
    life: Weak<Life>,
    control: Arc<Control>,
    activity: Arc<Activity>,
}

async fn accept(shared: Arc<Shared>) {
    loop {
        let accepted = std::future::poll_fn(|cx| match &*lock(&shared.listener) {
            Some(listening) => listening.poll_accept(cx).map(Some),
            None => Poll::Ready(None),
        })
        .await;
        match accepted {
            None => return,
            Some(Ok(transport)) => {
                tokio::spawn(connection(shared.clone(), transport));
            }
            Some(Err(error)) => {
                shared.error(0, format!("accept: {error}"));
                // Out of descriptors or memory: accepting again at once would only spin.
                if !matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::Interrupted
                ) {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
}

async fn connection(shared: Arc<Shared>, transport: Transport) {
    let id = shared.connections.fetch_add(1, Ordering::Relaxed) + 1;
    let control = Arc::new(Control {
        level: AtomicU8::new(RUN),
        changed: Notify::new(),
        upgraded: Mutex::new(None),
    });
    lock(&shared.registry)
        .connections
        .insert(id, control.clone());
    let life = Arc::new(Life {
        shared: shared.clone(),
        id,
        control: control.clone(),
    });
    let (local, remote) = transport.addresses();
    shared.event(WN_SERVER_ACCEPTED, id, &string_list([local, remote]));
    if let Transport::Tcp(stream) = &transport {
        let _ = stream.set_nodelay(true);
    }
    let io = match &shared.tls {
        None => Io::Plain(transport),
        Some(tls) => {
            let handshake = async {
                let handshake = tls.acceptor.accept(transport);
                match shared.limits.read {
                    Some(limit) => tokio::time::timeout(limit, handshake)
                        .await
                        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())),
                    None => handshake.await,
                }
            };
            let handshake = tokio::select! {
                handshake = handshake => handshake,
                // Asked to drain or to close with no request yet: closed.
                _ = control.above(RUN) => return,
            };
            match handshake {
                Ok(stream) => Io::Tls(Box::new(TlsStream::Server(stream))),
                Err(error) => {
                    shared.error(id, format!("TLS handshake: {error}"));
                    return;
                }
            }
        }
    };
    let h2 = io.alpn() == b"h2";
    let activity = Arc::new(Activity {
        epoch: Instant::now(),
        last_read: AtomicU64::new(0),
        quiet_since: AtomicU64::new(0),
        head_begun: AtomicBool::new(false),
        requests: AtomicUsize::new(0),
        changed: Notify::new(),
        flushes: AtomicU64::new(0),
        flush_awaited: AtomicBool::new(false),
        flush_waiters: Mutex::new(Vec::new()),
        driver: Mutex::new(None),
        last_write: AtomicU64::new(NEVER),
    });
    let left = Arc::new(Left(Mutex::new(None)));
    let connection = Arc::new(Connection {
        shared: shared.clone(),
        id,
        life: Arc::downgrade(&life),
        control,
        activity: activity.clone(),
    });
    let io = TokioIo::new(Tracked {
        io: Some(io),
        activity: activity.clone(),
        left: left.clone(),
    });
    let service = service_fn({
        let connection = connection.clone();
        move |request| serve(connection.clone(), request)
    });
    let limits = &shared.limits;
    let ended = if h2 {
        let mut builder = http2::Builder::new(TokioExecutor::new());
        builder.timer(TokioTimer::new());
        if limits.max_head_bytes != 0 {
            builder.max_header_list_size(limits.max_head_bytes);
        }
        let serving = builder.serve_connection(io, service);
        drive(
            serving,
            |serving| serving.graceful_shutdown(),
            &connection,
            true,
        )
        .await
    } else {
        let mut builder = http1::Builder::new();
        // The head's timeout is the read inactivity timeout, kept by `watch`.
        builder.timer(TokioTimer::new()).header_read_timeout(None);
        if limits.max_head_bytes != 0 {
            builder.max_header_size(limits.max_head_bytes as usize);
        }
        if limits.max_headers != 0 {
            builder.max_headers(limits.max_headers as usize);
        }
        let serving = builder.serve_connection(io, service).with_upgrades();
        drive(
            serving,
            |serving| serving.graceful_shutdown(),
            &connection,
            false,
        )
        .await
    };
    if let Some(message) = ended.failure {
        shared.error(id, message);
    }
    let stream = lock(&left.0).take();
    if let Some(stream) = stream
        && ended.by_itself
        && activity.wrote_lately()
    {
        linger(stream, &connection.control).await;
    }
    drop(life);
}

/// Closes the stream of a connection that ended by itself. A socket closed with bytes unread,
/// or sent more before all it wrote was acknowledged, resets its connection, and the peer loses
/// the end of what was written: an HTTP/2 peer goes on sending WINDOW_UPDATEs while it takes a
/// response in. So the write side is shut and the socket read until the peer closes it too,
/// says nothing for `LINGER_QUIET`, or the server closes its connections.
async fn linger(mut stream: Io, control: &Control) {
    let lingering = async {
        let _ = stream.shutdown().await;
        let mut unread = [0u8; 4096];
        while let Ok(Ok(1..)) = tokio::time::timeout(LINGER_QUIET, stream.read(&mut unread)).await {
        }
    };
    tokio::select! {
        _ = tokio::time::timeout(LINGER_LONGEST, lingering) => {}
        _ = control.above(DRAIN) => {}
    }
}

/// How a connection ended.
struct Ended {
    failure: Option<String>,
    /// hyper ended it, as opposed to the server's closing it or a timeout's.
    by_itself: bool,
}

/// Whether a connection ended because a request was aborted or its response failed by its
/// handler: an end the caller asked for.
fn asked_for(error: &hyper::Error) -> bool {
    let mut cause = std::error::Error::source(error);
    while let Some(inner) = cause {
        if inner.is::<Aborted>() {
            return true;
        }
        cause = inner.source();
    }
    false
}

/// Runs a hyper connection to its end under the server's signals and the timeouts.
async fn drive<C>(
    serving: C,
    graceful: impl Fn(Pin<&mut C>),
    connection: &Connection,
    h2: bool,
) -> Ended
where
    C: Future<Output = Result<(), hyper::Error>>,
{
    tokio::pin!(serving);
    let limits = &connection.shared.limits;
    let timed = limits.idle.is_some() || limits.read.is_some();
    let mut seen = RUN;
    let mut closing = false;
    loop {
        tokio::select! {
            ended = serving.as_mut() => {
                let failure = match ended {
                    Err(error) if !asked_for(&error) => Some(hyper_failure(&error).message),
                    _ => None,
                };
                return Ended { failure, by_itself: true };
            }
            level = connection.control.above(seen) => {
                if level == CLOSE {
                    return Ended { failure: None, by_itself: false };
                }
                seen = level;
                closing = true;
                graceful(serving.as_mut());
            }
            expired = watch(&connection.activity, limits, h2), if timed && !closing => match expired {
                Expired::Idle => {
                    closing = true;
                    graceful(serving.as_mut());
                }
                Expired::Head => {
                    let limit = limits.read.unwrap_or_default().as_millis();
                    let failure = Some(format!("no byte of a request head for {limit} ms"));
                    return Ended { failure, by_itself: false };
                }
            },
        }
    }
}

// ---- Requests -----------------------------------------------------------------------------

enum Answer {
    Unanswered(oneshot::Sender<Result<Response<ResponseBody>, Aborted>>),
    Streaming(Arc<Pipe>),
    /// A whole response was queued, or a streamed one finished.
    Complete,
    Aborted,
}

/// What `on_cancelled` needs: the context `on_request` returned and whether it may still run.
struct Fate {
    context: usize,
    /// Cancelled, completed, aborted or freed: `on_cancelled` does not run (again).
    settled: bool,
}

enum Ending {
    Ended,
    Failed(Failure),
}

struct Reading {
    body: Option<Incoming>,
    received: u64,
    /// How the body ended, which every later read answers again.
    ending: Option<Ending>,
    patience: Patience,
}

/// A WebSocket handshake waiting for its answer.
pub struct Handshake {
    pub upgrade: OnUpgrade,
    pub key: HeaderValue,
}

#[repr(C)]
pub struct Request {
    head: Head,
    answer: Mutex<Answer>,
    fate: Mutex<Fate>,
    on_cancelled: Option<unsafe extern "C" fn(*mut c_void)>,
    reading: Mutex<Reading>,
    max_body_bytes: u64,
    h2: bool,
    pub handshake: Mutex<Option<Handshake>>,
    pub life: Weak<Life>,
    control: Arc<Control>,
}

// SAFETY: `Request` is `#[repr(C)]` and `head` is its first field.
unsafe impl Handle for Request {
    fn head(&self) -> &Head {
        &self.head
    }
}

impl Request {
    /// The peer went away before the response was complete: `on_cancelled`, at most once and
    /// never after a free, which waits here for a call in progress.
    fn cancelled(&self) {
        let mut fate = lock(&self.fate);
        if fate.settled {
            return;
        }
        fate.settled = true;
        if let Some(on_cancelled) = self.on_cancelled {
            // SAFETY: the configuration's callback with the context `on_request` returned for
            // this request, which was not freed: the free takes this lock first.
            unsafe { on_cancelled(fate.context as *mut c_void) };
        }
    }

    fn settle(&self) {
        lock(&self.fate).settled = true;
    }

    /// Hands the response to the service; `Err` when it was answered or the peer is gone.
    pub fn respond(
        &self,
        response: Response<Body>,
        streaming: Option<Arc<Pipe>>,
    ) -> Result<(), Outcome> {
        let mut answer = lock(&self.answer);
        let Answer::Unanswered(_) = &*answer else {
            return Err(Outcome::state("the request was answered"));
        };
        let next = match &streaming {
            Some(pipe) => Answer::Streaming(pipe.clone()),
            None => Answer::Complete,
        };
        let Answer::Unanswered(service) = std::mem::replace(&mut *answer, next) else {
            unreachable!("matched above")
        };
        if streaming.is_none() {
            self.settle();
        }
        service
            .send(Ok(response.map(ResponseBody::new)))
            .map_err(|_| Outcome::error(WN_E_CLOSED, 0, "the peer is gone"))
    }

    /// Ends the request: its abort, which does nothing after a complete response, or
    /// (`freed`) its free.
    fn end(&self, freed: bool) {
        let mut answer = lock(&self.answer);
        if !freed && matches!(*answer, Answer::Complete) {
            return;
        }
        self.settle();
        if freed {
            self.head.free();
        } else {
            self.head.abort();
        }
        match std::mem::replace(&mut *answer, Answer::Aborted) {
            Answer::Unanswered(service) => {
                let _ = service.send(Err(Aborted));
            }
            Answer::Streaming(pipe) => pipe.abort(),
            Answer::Complete => *answer = Answer::Complete,
            Answer::Aborted => {}
        }
        drop(answer);
        lock(&self.reading).body = None;
    }

    fn poll_read(&self, in_place: bool, armed: &mut bool, cx: &mut Context<'_>) -> Poll<Outcome> {
        let mut reading = lock(&self.reading);
        loop {
            match &reading.ending {
                Some(Ending::Ended) => return Poll::Ready(Outcome::end()),
                Some(Ending::Failed(failure)) => return Poll::Ready(failure.clone().into()),
                None => {}
            }
            let Some(body) = &mut reading.body else {
                return Poll::Ready(Outcome::state("the request was aborted"));
            };
            let ending = match Pin::new(body).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(data) if data.is_empty() => continue,
                    Ok(data) => {
                        reading.received += data.len() as u64;
                        if self.max_body_bytes == 0 || reading.received <= self.max_body_bytes {
                            return Poll::Ready(Outcome::bytes(data));
                        }
                        Ending::Failed(Failure::new(
                            WN_E_BODY_TOO_LARGE,
                            self.max_body_bytes,
                            format!(
                                "the request body is larger than {} bytes",
                                self.max_body_bytes
                            ),
                        ))
                    }
                    // Trailers are not passed on.
                    Err(_) => continue,
                },
                Poll::Ready(Some(Err(error))) => {
                    let failure = hyper_failure(&error);
                    // hyper keeps an HTTP/1.1 connection whose request body broke off, to
                    // write the response; its peer is gone, which the request is to be told.
                    if !self.h2 && failure.code == WN_E_CLOSED {
                        self.control.raise(CLOSE);
                    }
                    Ending::Failed(failure)
                }
                Poll::Ready(None) => Ending::Ended,
                Poll::Pending => {
                    if in_place || reading.patience.poll_expired(armed, cx).is_pending() {
                        return Poll::Pending;
                    }
                    self.control.raise(CLOSE);
                    let limit = reading.patience.limit().unwrap_or_default().as_millis();
                    Ending::Failed(Failure::new(
                        WN_E_READ_TIMEOUT,
                        0,
                        format!("no byte of the request body for {limit} ms"),
                    ))
                }
            };
            reading.body = None;
            reading.ending = Some(ending);
        }
    }
}

/// A response body as hyper sends it, with what its end means for the request.
pub struct ResponseBody {
    body: Body,
    /// The request of a streamed body: dropped before its writer finished, the peer is gone.
    request: Option<Arc<Request>>,
    in_progress: Option<InProgress>,
    /// The flush count when a failed body had nothing more to give.
    failed_at: Option<u64>,
}

impl ResponseBody {
    fn new(body: Body) -> Self {
        ResponseBody {
            body,
            request: None,
            in_progress: None,
            failed_at: None,
        }
    }
}

impl http_body::Body for ResponseBody {
    type Data = Bytes;
    type Error = Aborted;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Aborted>>> {
        let polled = Pin::new(&mut self.body).poll_frame(cx);
        let failed = matches!(&self.body, Body::Stream { pipe, .. } if pipe.failed());
        if let (Poll::Ready(Some(Err(_))), true, Some(in_progress)) =
            (&polled, failed, &self.in_progress)
        {
            // hyper drops what it has not written when the body fails, so a body its writer
            // failed says so only after a flush that began after its last chunk was taken.
            let activity = in_progress.0.clone();
            let seen = *self
                .failed_at
                .get_or_insert_with(|| activity.flush_wanted());
            std::task::ready!(activity.poll_flushed(seen, cx));
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

impl Drop for ResponseBody {
    fn drop(&mut self) {
        let unfinished = matches!(&self.body, Body::Stream { pipe, .. } if !pipe.ended())
            && !self.body.is_end_stream();
        // The body goes first: a write made from `on_cancelled` on already finds the peer gone.
        self.body = Body::Empty;
        if let (true, Some(request)) = (unfinished, &self.request) {
            request.cancelled();
        }
    }
}

/// Calls `on_cancelled` when the service is dropped before its answer came.
struct Unanswered(Option<Arc<Request>>);

impl Drop for Unanswered {
    fn drop(&mut self) {
        if let Some(request) = self.0.take() {
            request.cancelled();
        }
    }
}

fn refusal(status: StatusCode, in_progress: InProgress) -> Response<ResponseBody> {
    let mut body = ResponseBody::new(Body::Empty);
    body.in_progress = Some(in_progress);
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    response
}

/// Whether the request asks for a WebSocket over HTTP/1.1, as RFC 6455 section 4.2.1 has it.
fn handshake(request: &mut http::Request<Incoming>) -> Option<Handshake> {
    let headers = request.headers();
    let says = |name, token: &str| {
        headers.get_all(name).iter().any(|value| {
            value
                .to_str()
                .is_ok_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
        })
    };
    let websocket = request.version() == Version::HTTP_11
        && request.method() == Method::GET
        && says(header::UPGRADE, "websocket")
        && says(header::CONNECTION, "upgrade")
        && says(header::SEC_WEBSOCKET_VERSION, "13");
    if !websocket {
        return None;
    }
    let key = headers.get(header::SEC_WEBSOCKET_KEY)?.clone();
    Some(Handshake {
        upgrade: hyper::upgrade::on(request),
        key,
    })
}

async fn serve(
    connection: Arc<Connection>,
    mut request: http::Request<Incoming>,
) -> Result<Response<ResponseBody>, Aborted> {
    let in_progress = connection.activity.begin();
    let limits = &connection.shared.limits;
    if limits.max_headers != 0 && request.headers().len() > limits.max_headers as usize {
        return Ok(refusal(
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            in_progress,
        ));
    }
    let declared = request.body().size_hint().upper();
    if limits.max_body_bytes != 0 && declared.is_some_and(|length| length > limits.max_body_bytes) {
        return Ok(refusal(StatusCode::PAYLOAD_TOO_LARGE, in_progress));
    }
    let handshake = handshake(&mut request);
    let (parts, body) = request.into_parts();
    let h2 = parts.version == Version::HTTP_2;
    let target = match (h2, parts.uri.path_and_query()) {
        (true, Some(path)) => path.as_str().to_owned(),
        _ => parts.uri.to_string(),
    };
    let host = match (
        h2 && !parts.headers.contains_key(header::HOST),
        parts.uri.authority(),
    ) {
        (true, Some(authority)) => Some(authority.as_str().as_bytes()),
        _ => None,
    };
    let head = head_list(
        &[
            parts.method.as_str().as_bytes(),
            target.as_bytes(),
            version_text(parts.version).as_bytes(),
        ],
        host,
        &parts.headers,
    );
    let has_body = !body.is_end_stream();
    let (answer, answered) = oneshot::channel();
    let handle = Arc::new(Request {
        head: Head::new(),
        answer: Mutex::new(Answer::Unanswered(answer)),
        fate: Mutex::new(Fate {
            context: 0,
            settled: false,
        }),
        on_cancelled: connection.shared.on_cancelled,
        reading: Mutex::new(Reading {
            body: Some(body),
            received: 0,
            ending: None,
            patience: Patience::new(limits.read),
        }),
        max_body_bytes: limits.max_body_bytes,
        h2,
        handshake: Mutex::new(handshake),
        life: connection.life.clone(),
        control: connection.control.clone(),
    });
    let context = connection.shared.callbacks.call(|callbacks| {
        let on_request = callbacks.on_request.expect("checked at bind");
        let request = into_raw(handle.clone());
        // SAFETY: the configuration's callback and context, called while the server is not
        // freed. The request and the head are the callee's from here.
        unsafe {
            on_request(
                callbacks.context,
                request,
                connection.id,
                wn_buffer::new(head),
                has_body,
            )
        }
    });
    let Some(context) = context else {
        return Ok(refusal(StatusCode::SERVICE_UNAVAILABLE, in_progress));
    };
    // Through this function's own reference: the callee may have freed its one already.
    lock(&handle.fate).context = context as usize;
    let mut unanswered = Unanswered(Some(handle.clone()));
    let answer = answered.await;
    unanswered.0 = None;
    match answer {
        Ok(Ok(mut response)) => {
            let body = response.body_mut();
            body.in_progress = Some(in_progress);
            if matches!(body.body, Body::Stream { .. }) {
                body.request = Some(handle);
            }
            Ok(response)
        }
        Ok(Err(aborted)) => Err(aborted),
        Err(_) => Err(Aborted),
    }
}

/// The status, reason phrase and headers of an answer.
fn response_head(status: u16, head: &[u8]) -> Result<Response<()>, Failure> {
    let strings = strings(head)?;
    let (reason, headers) = match strings.split_first() {
        Some((reason, headers)) => (*reason, headers),
        None => (&[][..], &[][..]),
    };
    let status = StatusCode::from_u16(status)
        .ok()
        .filter(|status| !status.is_informational())
        .ok_or_else(|| Failure::invalid(format!("{status} is not a status to answer with")))?;
    let mut response = Response::new(());
    *response.status_mut() = status;
    *response.headers_mut() = header_map(headers)?;
    if !reason.is_empty() {
        let reason = ReasonPhrase::try_from(reason)
            .map_err(|_| Failure::invalid("the reason phrase is not valid"))?;
        response.extensions_mut().insert(reason);
    }
    Ok(response)
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_request_read(
    request: *const Request,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    let request = unsafe { borrow(request) };
    let owner = request.clone();
    let (mut in_place, mut armed) = (true, false);
    unsafe {
        run(&owner, WN_IN, out, context, callback, move |cx| {
            let polled = request.poll_read(in_place, &mut armed, cx);
            in_place = false;
            polled
        })
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_request_respond(
    request: *const Request,
    status: u16,
    head: *const u8,
    head_len: usize,
    body: *const u8,
    body_len: usize,
    out: *mut wn_result,
) -> wn_status {
    unsafe {
        answer(out, || {
            let response = match response_head(status, slice(head, head_len)) {
                Ok(response) => response,
                Err(failure) => return failure.into(),
            };
            let body = Body::full(Bytes::copy_from_slice(slice(body, body_len)));
            match (&*request).respond(response.map(|()| body), None) {
                Ok(()) => Outcome::ok(),
                Err(refused) => refused,
            }
        })
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_request_respond_stream(
    request: *const Request,
    status: u16,
    head: *const u8,
    head_len: usize,
    body_length: i64,
    out: *mut wn_result,
) -> wn_status {
    unsafe {
        answer(out, || {
            let response = match response_head(status, slice(head, head_len)) {
                Ok(response) => response,
                Err(failure) => return failure.into(),
            };
            let (body, pipe) = Body::stream(body_length);
            match (&*request).respond(response.map(|()| body), Some(pipe)) {
                Ok(()) => Outcome::ok(),
                Err(refused) => refused,
            }
        })
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_request_write(
    request: *const Request,
    bytes: *const u8,
    len: usize,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    let request = unsafe { borrow(request) };
    let bytes = unsafe { slice(bytes, len) };
    let pipe = match &*lock(&request.answer) {
        Answer::Streaming(pipe) => pipe.clone(),
        Answer::Aborted => {
            return unsafe { Outcome::state("the request was aborted").fill(out) };
        }
        _ => {
            let unanswered = Outcome::state("the request has no streamed response to write");
            return unsafe { unanswered.fill(out) };
        }
    };
    unsafe {
        run_with(
            &request,
            WN_OUT,
            out,
            context,
            callback,
            (),
            |_, cx| pipe.poll_write(cx, || Bytes::copy_from_slice(bytes)),
            |_| {
                let mut chunk = Some(Bytes::copy_from_slice(bytes));
                let pipe = pipe.clone();
                move |cx: &mut Context<'_>| {
                    pipe.poll_write(cx, || chunk.take().expect("written once"))
                }
            },
        )
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_request_finish(request: *const Request) {
    guard((), || {
        let request = unsafe { &*request };
        let mut answer = lock(&request.answer);
        if let Answer::Streaming(pipe) = &*answer {
            request.settle();
            pipe.finish();
            *answer = Answer::Complete;
        }
    })
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_request_fail(request: *const Request) {
    guard((), || {
        let request = unsafe { &*request };
        let mut answer = lock(&request.answer);
        if let Answer::Streaming(pipe) = &*answer {
            request.settle();
            pipe.fail();
            *answer = Answer::Complete;
        }
    })
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_request_abort(request: *const Request) {
    guard((), || unsafe { &*request }.end(false))
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_request_free(request: *const Request) {
    guard((), || unsafe { release(request) }.end(true))
}

// ---- The server handle --------------------------------------------------------------------

#[repr(C)]
pub struct Server {
    head: Head,
    shared: Arc<Shared>,
    accepting: Mutex<Option<AbortHandle>>,
}

// SAFETY: `Server` is `#[repr(C)]` and `head` is its first field.
unsafe impl Handle for Server {
    fn head(&self) -> &Head {
        &self.head
    }
}

impl Server {
    fn stop_accepting(&self) {
        self.shared.stop_accepting();
        // Its listener gone, the task would only wait for a wake that never comes.
        if let Some(accepting) = lock(&self.accepting).take() {
            accepting.abort();
        }
    }
}

/// # Safety
/// As `wn_server_bind`.
unsafe fn bind(
    config: *const wn_server_config,
    adopted: Option<socket2::Socket>,
) -> Result<(Arc<Server>, String), Failure> {
    let config = unsafe { given(config) }?;
    if config.callbacks.on_request.is_none() {
        return Err(Failure::invalid("a server needs on_request"));
    }
    let tls_list = unsafe { slice(config.tls, config.tls_len) };
    let tls = if tls_list.is_empty() {
        None
    } else {
        Some(tls(tls_list)?)
    };
    let listening = listen(Listen {
        host: unsafe { slice(config.host, config.host_len) },
        port: config.port,
        unix_path: unsafe { slice(config.unix_path, config.unix_path_len) },
        adopted,
        reuse_port: config.reuse_port,
    })?;
    let address = listening.address();
    let shared = Arc::new(Shared {
        callbacks: Gate {
            state: Mutex::new(GateState {
                callbacks: Some(config.callbacks),
                running: 0,
            }),
            idle: Condvar::new(),
        },
        on_cancelled: config.callbacks.on_cancelled,
        tls,
        limits: Limits {
            max_head_bytes: config.max_head_bytes,
            max_headers: config.max_headers,
            max_body_bytes: config.max_body_bytes,
            idle: timeout(config.keep_alive_idle_timeout_ms),
            read: timeout(config.read_inactivity_timeout_ms),
        },
        listener: Mutex::new(Some(listening)),
        registry: Mutex::new(Registry {
            connections: HashMap::new(),
            listening: true,
            closed: None,
        }),
        connections: AtomicU64::new(0),
    });
    let accepting =
        runtime().map_err(|_| Failure::new(crate::op::WN_E_RUNTIME, 0, "no runtime"))?;
    let accepting = accepting.spawn(accept(shared.clone())).abort_handle();
    let server = Arc::new(Server {
        head: Head::new(),
        shared,
        accepting: Mutex::new(Some(accepting)),
    });
    Ok((server, address))
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_server_bind(
    config: *const wn_server_config,
    out: *mut wn_result,
) -> wn_status {
    // Taken before anything can fail: the descriptor is closed wherever the call ends.
    let adopted = unsafe {
        config
            .as_ref()
            .and_then(|config| adopt(config.listening_socket))
    };
    unsafe {
        answer(out, || match bind(config, adopted) {
            Ok((server, address)) => Outcome::handle(into_raw(server), Bytes::from(address)),
            Err(failure) => failure.into(),
        })
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_server_set_tls(
    server: *const Server,
    tls: *const u8,
    tls_len: usize,
    out: *mut wn_result,
) -> wn_status {
    unsafe {
        answer(out, || {
            let Some(tls_now) = &(&*server).shared.tls else {
                return Outcome::state("the server serves plain HTTP");
            };
            match identities(slice(tls, tls_len)) {
                Ok(identities) => {
                    tls_now.identities.store(Arc::new(identities));
                    Outcome::ok()
                }
                Err(failure) => failure.into(),
            }
        })
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_server_stop_accepting(
    server: *const Server,
    out: *mut wn_result,
    _context: *mut c_void,
    _callback: wn_callback,
) -> wn_status {
    // The socket closes in place, so the answer is always at hand.
    unsafe {
        answer(out, || {
            (&*server).stop_accepting();
            Outcome::ok()
        })
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_server_drain(server: *const Server) {
    guard((), || unsafe { &*server }.shared.signal(DRAIN))
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_server_close_connections(server: *const Server) {
    guard((), || unsafe { &*server }.shared.signal(CLOSE))
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_server_closed(
    server: *const Server,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    let server = unsafe { borrow(server) };
    let owner = server.clone();
    unsafe {
        run(&owner, WN_IN, out, context, callback, move |cx| {
            let mut registry = lock(&server.shared.registry);
            if !registry.listening && registry.connections.is_empty() {
                return Poll::Ready(Outcome::ok());
            }
            registry.closed = Some(cx.waker().clone());
            Poll::Pending
        })
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_server_connections(server: *const Server) -> u64 {
    guard(0, || {
        lock(&unsafe { &*server }.shared.registry).connections.len() as u64
    })
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_server_free(server: *const Server) {
    guard((), || {
        let server = unsafe { release(server) };
        server.head.free();
        server.stop_accepting();
        server.shared.signal(CLOSE);
        // Waits for callbacks in progress on other threads; none starts afterwards.
        server.shared.callbacks.close();
    })
}
