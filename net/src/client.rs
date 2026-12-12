//! The HTTP client: hyper-util's connection pool over this crate's connections, and the
//! exchanges made on it.
#![allow(non_camel_case_types)]

use std::{
    collections::HashMap,
    error::Error,
    ffi::{OsStr, c_void},
    fmt::Write as _,
    future::Future,
    net::{IpAddr, SocketAddr},
    os::unix::ffi::OsStrExt,
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
    time::Duration,
};

use bytes::Bytes;
use http::{
    HeaderValue, Method, Request, Response, Uri, Version,
    header::HOST,
    uri::{PathAndQuery, Scheme},
};
use http_body::Body as _;
use hyper::{body::Incoming, ext::ReasonPhrase};
use hyper_util::{
    client::legacy::{
        self,
        connect::{Connected, Connection},
    },
    rt::{TokioExecutor, TokioIo, TokioTimer},
};
use rustls::ClientConfig;
use tokio::{
    io::AsyncWrite,
    sync::oneshot,
    task::AbortHandle,
    time::{Instant, Sleep, sleep},
};

use crate::{
    connect::{Dial, Io, Target, dial, timeout},
    http::{Patience, head_list, header_map, hyper_failure},
    op::{
        Handle, Head, Outcome, WN_E_DEADLINE, WN_E_OTHER, WN_E_READ_TIMEOUT, WN_IN, WN_OUT, answer,
        borrow, guard, into_raw, lock, release, run, run_with, wn_callback, wn_result, wn_status,
    },
    pipe::{Body, Pipe},
    text::{Failure, given, slice, strings, utf8},
    tls::{Trust, client_config, server_name, verifier},
};

#[repr(C)]
pub struct wn_client_config {
    trust: *const Trust,
    connect_timeout_ms: u32,
    pool_idle_timeout_ms: u32,
    pool_max_idle_per_origin: u32,
    http2_keepalive_interval_ms: u32,
    http2_keepalive_timeout_ms: u32,
    http1_only: bool,
    pinned: *const u8,
    pinned_len: usize,
}

pub const WN_BODY_NONE: u32 = 0;
pub const WN_BODY_BYTES: u32 = 1;
pub const WN_BODY_STREAM: u32 = 2;

#[repr(C)]
pub struct wn_request_options {
    head: *const u8,
    head_len: usize,
    unix_path: *const u8,
    unix_path_len: usize,
    head_timeout_ms: u32,
    read_timeout_ms: u32,
    body_kind: u32,
    body: *const u8,
    body_len: usize,
    body_length: i64,
}

// ---- Connections --------------------------------------------------------------------------

/// The scheme of the URI the pool sees for a request sent to a Unix socket; its host is the
/// socket's path in hex, so each socket is an origin of its own.
const UNIX: &str = "unix";

fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).ok())
        .collect()
}

struct Dialing {
    tls: Arc<ClientConfig>,
    anyone: bool,
    timeout: Option<Duration>,
    pinned: HashMap<String, IpAddr>,
    /// The HTTP/2 keep-alive interval.
    keep_alive: Option<Duration>,
}

impl Dialing {
    fn dial(&self, uri: &Uri) -> Result<Dial, Failure> {
        let host = uri.host().unwrap_or_default();
        let scheme = uri.scheme_str().unwrap_or_default();
        if scheme == UNIX {
            let path = unhex(host).ok_or_else(|| Failure::invalid("not a socket path"))?;
            return Ok(Dial {
                target: Target::Unix(PathBuf::from(OsStr::from_bytes(&path))),
                timeout: self.timeout,
                no_delay: false,
                tls: None,
            });
        }
        let secure = scheme == "https";
        let port = uri.port_u16().unwrap_or(if secure { 443 } else { 80 });
        let target = match self.pinned.get(&host.to_ascii_lowercase()) {
            Some(address) => Target::Address(SocketAddr::new(*address, port)),
            None => Target::Host(host.to_owned(), port),
        };
        let tls = match secure {
            true => Some((server_name(host, self.anyone)?, self.tls.clone())),
            false => None,
        };
        Ok(Dial {
            target,
            timeout: self.timeout,
            no_delay: true,
            tls,
        })
    }
}

/// What the pool connects with.
#[derive(Clone)]
struct Connector(Arc<Dialing>);

impl tower_service::Service<Uri> for Connector {
    type Response = Link;
    type Error = Failure;
    type Future = Pin<Box<dyn Future<Output = Result<Link, Failure>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Failure>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let dialing = self.0.clone();
        Box::pin(async move {
            let io = dial(dialing.dial(&uri)?).await?;
            let nudge = dialing
                .keep_alive
                .filter(|_| io.alpn() == b"h2")
                .map(|interval| (interval, Box::pin(sleep(interval))));
            Ok(Link {
                io: TokioIo::new(io),
                nudge,
            })
        })
    }
}

/// One of the pool's connections.
struct Link {
    io: TokioIo<Io>,
    /// The keep-alive interval of an HTTP/2 connection and a timer that runs the connection's
    /// task once more, that long after its last write. hyper arms the keep-alive only when the
    /// task runs while a stream is open, and the task can run between a request's HEADERS being
    /// queued and its stream being counted (`ClientTask::poll` sends the request before it
    /// clones the ping recorder that `Ponger::is_idle` counts); a peer that then says nothing
    /// never runs the task again, and the request it never answers is never pinged for.
    nudge: Option<(Duration, Pin<Box<Sleep>>)>,
}

impl Link {
    fn wrote(&mut self, cx: &mut Context<'_>, written: &Poll<std::io::Result<usize>>) {
        if let (Some((interval, timer)), Poll::Ready(Ok(1..))) = (&mut self.nudge, written) {
            timer.as_mut().reset(Instant::now() + *interval);
            // Polled for its waker: writes are made by the connection's task.
            let _ = timer.as_mut().poll(cx);
        }
    }
}

impl Connection for Link {
    fn connected(&self) -> Connected {
        let connected = Connected::new();
        if self.io.inner().alpn() == b"h2" {
            connected.negotiated_h2()
        } else {
            connected
        }
    }
}

impl hyper::rt::Read for Link {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl hyper::rt::Write for Link {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let written = Pin::new(&mut self.io).poll_write(cx, buf);
        self.wrote(cx, &written);
        written
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let written = Pin::new(&mut self.io).poll_write_vectored(cx, bufs);
        self.wrote(cx, &written);
        written
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        // close_notify, when the socket takes it at once: the peer then reads an end, not an
        // unclean close.
        if self.io.inner().is_tls() {
            let mut cx = Context::from_waker(Waker::noop());
            let _ = Pin::new(self.io.inner_mut()).poll_shutdown(&mut cx);
        }
    }
}

// ---- The client ---------------------------------------------------------------------------

#[repr(C)]
pub struct Client {
    head: Head,
    pool: legacy::Client<Connector, Body>,
}

// SAFETY: `Client` is `#[repr(C)]` and `head` is its first field.
unsafe impl Handle for Client {
    fn head(&self) -> &Head {
        &self.head
    }
}

/// # Safety
/// As `wn_client_new`.
unsafe fn client(config: *const wn_client_config) -> Result<Client, Failure> {
    let config = unsafe { given(config) }?;
    let (verifier, anyone) = unsafe { verifier(config.trust) }?;
    let mut alpn = vec![b"http/1.1".to_vec()];
    if !config.http1_only {
        alpn.insert(0, b"h2".to_vec());
    }
    let pinned_list = strings(unsafe { slice(config.pinned, config.pinned_len) })?;
    if pinned_list.len() % 2 != 0 {
        return Err(Failure::invalid("pinned: a host without an address"));
    }
    let mut pinned = HashMap::new();
    for pair in pinned_list.as_chunks::<2>().0 {
        let (host, address) = (utf8(pair[0])?, utf8(pair[1])?);
        let address: IpAddr = address
            .parse()
            .map_err(|_| Failure::invalid(format!("pinned: {address} is not an IP address")))?;
        pinned.insert(host.to_ascii_lowercase(), address);
    }
    let connector = Connector(Arc::new(Dialing {
        tls: Arc::new(client_config(verifier, alpn)?),
        anyone,
        timeout: timeout(config.connect_timeout_ms),
        pinned,
        keep_alive: timeout(config.http2_keepalive_interval_ms),
    }));
    let mut builder = legacy::Client::builder(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        .pool_timer(TokioTimer::new());
    match timeout(config.pool_idle_timeout_ms) {
        Some(idle) => builder
            .pool_idle_timeout(idle)
            .pool_max_idle_per_host(config.pool_max_idle_per_origin as usize),
        None => builder.pool_max_idle_per_host(0),
    };
    if let Some(interval) = timeout(config.http2_keepalive_interval_ms) {
        builder.http2_keep_alive_interval(interval);
        if let Some(limit) = timeout(config.http2_keepalive_timeout_ms) {
            builder.http2_keep_alive_timeout(limit);
        }
    }
    Ok(Client {
        head: Head::new(),
        pool: builder.build(connector),
    })
}

/// Why the pool could not answer: what the connection attempt failed with, what hyper did, or
/// the pool's own refusal.
fn pool_failure(error: &legacy::Error) -> Failure {
    let mut cause: Option<&(dyn Error + 'static)> = error.source();
    while let Some(inner) = cause {
        if let Some(failure) = inner.downcast_ref::<Failure>() {
            return failure.clone();
        }
        if let Some(hyper) = inner.downcast_ref::<hyper::Error>() {
            return hyper_failure(hyper);
        }
        cause = inner.source();
    }
    let message = match error.source() {
        Some(cause) => format!("{error}: {cause}"),
        None => error.to_string(),
    };
    Failure::new(WN_E_OTHER, 0, message)
}

// ---- Exchanges ----------------------------------------------------------------------------

enum Phase {
    /// The request's task has the head, or will.
    Head(oneshot::Receiver<Result<Response<Incoming>, Failure>>),
    Body(Incoming),
    /// The body was read to its end.
    Ended,
    Failed(Failure),
    Aborted,
}

struct Reading {
    phase: Phase,
    patience: Patience,
}

#[repr(C)]
pub struct Exchange {
    head: Head,
    /// The request's task, which ends when the head arrived.
    sending: AbortHandle,
    /// The request body, when it is streamed.
    pipe: Option<Arc<Pipe>>,
    reading: Mutex<Reading>,
}

// SAFETY: `Exchange` is `#[repr(C)]` and `head` is its first field.
unsafe impl Handle for Exchange {
    fn head(&self) -> &Head {
        &self.head
    }
}

fn version_number(version: Version) -> u64 {
    match version {
        Version::HTTP_09 => 9,
        Version::HTTP_10 => 10,
        Version::HTTP_11 => 11,
        Version::HTTP_2 => 20,
        _ => 30,
    }
}

impl Exchange {
    /// Ends the exchange under `reading`: what hyper holds for it is dropped, which closes an
    /// HTTP/1.1 connection in use and resets an HTTP/2 stream still open.
    fn stop(&self, reading: &mut Reading, phase: Phase) {
        reading.phase = phase;
        self.sending.abort();
        if let Some(pipe) = &self.pipe {
            pipe.abort();
        }
    }

    fn end(&self, freed: bool) {
        if freed {
            self.head.free();
        } else {
            self.head.abort();
        }
        self.stop(&mut lock(&self.reading), Phase::Aborted);
    }

    /// Pending, unless the wait of this operation has lasted the read timeout.
    fn wait(
        &self,
        reading: &mut Reading,
        in_place: bool,
        armed: &mut bool,
        cx: &mut Context<'_>,
    ) -> Poll<Outcome> {
        if in_place || reading.patience.poll_expired(armed, cx).is_pending() {
            return Poll::Pending;
        }
        let limit = reading.patience.limit().unwrap_or_default();
        let failure = Failure::new(
            WN_E_READ_TIMEOUT,
            0,
            format!("nothing of the response within {} ms", limit.as_millis()),
        );
        self.stop(reading, Phase::Failed(failure.clone()));
        Poll::Ready(failure.into())
    }

    fn poll_head(&self, in_place: bool, armed: &mut bool, cx: &mut Context<'_>) -> Poll<Outcome> {
        let mut reading = lock(&self.reading);
        let arrived = match &mut reading.phase {
            Phase::Head(receiver) => match Pin::new(receiver).poll(cx) {
                Poll::Ready(Ok(arrived)) => arrived,
                Poll::Ready(Err(_)) => Err(Failure::new(
                    WN_E_OTHER,
                    0,
                    "the request ended without an answer",
                )),
                Poll::Pending => return self.wait(&mut reading, in_place, armed, cx),
            },
            Phase::Body(_) | Phase::Ended => {
                return Poll::Ready(Outcome::state("the response head was taken already"));
            }
            Phase::Failed(failure) => return Poll::Ready(failure.clone().into()),
            Phase::Aborted => return Poll::Ready(Outcome::state("the exchange was aborted")),
        };
        let response = match arrived {
            Ok(response) => response,
            Err(failure) => {
                self.stop(&mut reading, Phase::Failed(failure.clone()));
                return Poll::Ready(failure.into());
            }
        };
        let (head, body) = response.into_parts();
        reading.phase = Phase::Body(body);
        let reason: &[u8] = match head.extensions.get::<ReasonPhrase>() {
            Some(reason) => reason.as_bytes(),
            None if head.version == Version::HTTP_2 => b"",
            None => head
                .status
                .canonical_reason()
                .unwrap_or_default()
                .as_bytes(),
        };
        Poll::Ready(Outcome {
            code: head.status.as_u16().into(),
            value: version_number(head.version),
            ..Outcome::bytes(head_list(&[reason], None, &head.headers))
        })
    }

    fn poll_read(&self, in_place: bool, armed: &mut bool, cx: &mut Context<'_>) -> Poll<Outcome> {
        let mut reading = lock(&self.reading);
        loop {
            let body = match &mut reading.phase {
                Phase::Body(body) => body,
                Phase::Head(_) => {
                    return Poll::Ready(Outcome::state("the response head was not taken yet"));
                }
                Phase::Ended => return Poll::Ready(Outcome::end()),
                Phase::Failed(failure) => return Poll::Ready(failure.clone().into()),
                Phase::Aborted => return Poll::Ready(Outcome::state("the exchange was aborted")),
            };
            match Pin::new(body).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(data) if !data.is_empty() => return Poll::Ready(Outcome::bytes(data)),
                    // Trailers are not passed on.
                    _ => continue,
                },
                Poll::Ready(Some(Err(error))) => {
                    let failure = hyper_failure(&error);
                    self.stop(&mut reading, Phase::Failed(failure.clone()));
                    return Poll::Ready(failure.into());
                }
                Poll::Ready(None) => {
                    reading.phase = Phase::Ended;
                    return Poll::Ready(Outcome::end());
                }
                Poll::Pending => return self.wait(&mut reading, in_place, armed, cx),
            }
        }
    }
}

/// The request `options` describe and, for a streamed body, the pipe it is written through.
///
/// # Safety
/// As `wn_client_send`.
unsafe fn request(
    options: &wn_request_options,
) -> Result<(Request<Body>, Option<Arc<Pipe>>), Failure> {
    let head = strings(unsafe { slice(options.head, options.head_len) })?;
    let [method, url, headers @ ..] = &head[..] else {
        return Err(Failure::invalid(
            "a request head is a method, a URL and headers",
        ));
    };
    let method = Method::from_bytes(method)
        .map_err(|_| Failure::invalid("the method is not an HTTP method"))?;
    let url = Uri::try_from(*url).map_err(|e| Failure::invalid(format!("the URL: {e}")))?;
    let secure = match url.scheme() {
        Some(scheme) if *scheme == Scheme::HTTP => false,
        Some(scheme) if *scheme == Scheme::HTTPS => true,
        _ => {
            return Err(Failure::invalid(
                "the URL is not an absolute http or https URL",
            ));
        }
    };
    let Some(authority) = url.authority().filter(|a| !a.host().is_empty()) else {
        return Err(Failure::invalid("the URL has no host"));
    };
    let mut headers = header_map(headers)?;
    let unix_path = unsafe { slice(options.unix_path, options.unix_path_len) };
    let uri = if unix_path.is_empty() {
        url.clone()
    } else {
        if secure {
            return Err(Failure::invalid("a request to a Unix socket is plain http"));
        }
        if !headers.contains_key(HOST) {
            let host = authority.as_str().rsplit('@').next().unwrap_or_default();
            let host = HeaderValue::from_str(host)
                .map_err(|_| Failure::invalid("the URL's host is not a header value"))?;
            headers.insert(HOST, host);
        }
        let target = url
            .path_and_query()
            .cloned()
            .unwrap_or_else(|| PathAndQuery::from_static("/"));
        Uri::builder()
            .scheme(UNIX)
            .authority(hex(unix_path))
            .path_and_query(target)
            .build()
            .map_err(|e| Failure::invalid(format!("the Unix socket path: {e}")))?
    };
    let (body, pipe) = match options.body_kind {
        WN_BODY_NONE => (Body::Empty, None),
        WN_BODY_BYTES => {
            let bytes = unsafe { slice(options.body, options.body_len) };
            (Body::full(Bytes::copy_from_slice(bytes)), None)
        }
        WN_BODY_STREAM => {
            let (body, pipe) = Body::stream(options.body_length);
            (body, Some(pipe))
        }
        other => return Err(Failure::invalid(format!("{other} is not a wn_body_kind"))),
    };
    let mut request = Request::new(body);
    *request.method_mut() = method;
    *request.uri_mut() = uri;
    *request.headers_mut() = headers;
    Ok((request, pipe))
}

/// # Safety
/// As `wn_client_send`.
unsafe fn send(client: &Client, options: *const wn_request_options) -> Result<Exchange, Failure> {
    let options = unsafe { given(options) }?;
    let (request, pipe) = unsafe { request(options) }?;
    let answering = client.pool.request(request);
    let limit = timeout(options.head_timeout_ms);
    let (sender, receiver) = oneshot::channel();
    let sending = tokio::spawn(async move {
        let answered = match limit {
            Some(limit) => tokio::time::timeout(limit, answering).await.map_err(|_| {
                Failure::new(
                    WN_E_DEADLINE,
                    0,
                    format!("no response head within {} ms", limit.as_millis()),
                )
            }),
            None => Ok(answering.await),
        };
        let answered = answered.and_then(|answered| answered.map_err(|e| pool_failure(&e)));
        // Without a receiver the exchange is over and the response is dropped with it.
        let _ = sender.send(answered);
    });
    Ok(Exchange {
        head: Head::new(),
        sending: sending.abort_handle(),
        pipe,
        reading: Mutex::new(Reading {
            phase: Phase::Head(receiver),
            patience: Patience::new(timeout(options.read_timeout_ms)),
        }),
    })
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_client_new(
    config: *const wn_client_config,
    out: *mut wn_result,
) -> wn_status {
    unsafe {
        answer(out, || match client(config) {
            Ok(client) => Outcome::handle(into_raw(Arc::new(client)), Bytes::new()),
            Err(failure) => failure.into(),
        })
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_client_free(client: *const Client) {
    if !client.is_null() {
        guard((), || drop(unsafe { release(client) }))
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_client_send(
    client: *const Client,
    request: *const wn_request_options,
    out: *mut wn_result,
) -> wn_status {
    unsafe {
        answer(out, || match send(&*client, request) {
            Ok(exchange) => Outcome::handle(into_raw(Arc::new(exchange)), Bytes::new()),
            Err(failure) => failure.into(),
        })
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_exchange_write(
    exchange: *const Exchange,
    bytes: *const u8,
    len: usize,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    let exchange = unsafe { borrow(exchange) };
    let bytes = unsafe { slice(bytes, len) };
    let Some(pipe) = exchange.pipe.clone() else {
        return unsafe { Outcome::state("the request has no streamed body to write").fill(out) };
    };
    unsafe {
        run_with(
            &exchange,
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
pub unsafe extern "C" fn wn_exchange_finish(exchange: *const Exchange) {
    guard((), || {
        if let Some(pipe) = &unsafe { &*exchange }.pipe {
            pipe.finish();
        }
    })
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_exchange_head(
    exchange: *const Exchange,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    let exchange = unsafe { borrow(exchange) };
    let owner = exchange.clone();
    let (mut in_place, mut armed) = (true, false);
    unsafe {
        run(&owner, WN_IN, out, context, callback, move |cx| {
            let polled = exchange.poll_head(in_place, &mut armed, cx);
            in_place = false;
            polled
        })
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_exchange_read(
    exchange: *const Exchange,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    let exchange = unsafe { borrow(exchange) };
    let owner = exchange.clone();
    let (mut in_place, mut armed) = (true, false);
    unsafe {
        run(&owner, WN_IN, out, context, callback, move |cx| {
            let polled = exchange.poll_read(in_place, &mut armed, cx);
            in_place = false;
            polled
        })
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_exchange_abort(exchange: *const Exchange) {
    guard((), || unsafe { &*exchange }.end(false))
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_exchange_free(exchange: *const Exchange) {
    guard((), || unsafe { release(exchange) }.end(true))
}
