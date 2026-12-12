//! Byte streams and listeners: `wn_stream_*` and `wn_listener_*`.

use std::{
    ffi::{c_int, c_void},
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use bytes::{BufMut, Bytes, BytesMut};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::oneshot,
    task::AbortHandle,
};

use crate::{
    connect::{Dial, Io, Target, dial, timeout},
    io::{Listen, Listening, Transport, adopt, connected, listen, unix_path},
    op::{
        Handle, Head, Outcome, WN_E_UNCLEAN_CLOSE, WN_IN, WN_OUT, answer, borrow, into_raw, lock,
        release, run, run_with, runtime, wn_callback, wn_result, wn_status,
    },
    text::{Failure, given, slice, string_list, strings, utf8},
    tls::{Trust, client_config, server_name, verifier},
};

/// The most one read asks the socket for. A read offers all the caller allows up to this: one
/// that leaves bytes waiting makes more system calls, and makes some kernels stall the sender.
const MOST: usize = 1024 * 1024;
/// A read that filled less than one part in this many of the room it offered is copied out of
/// the allocation, which the next read then has whole; a fuller one takes its part of the
/// allocation with it, and whoever keeps it keeps at most this many times its bytes.
const SPARSE: usize = 8;

enum Socket {
    Connecting,
    Open(Io),
    /// Aborted, or the connection failed.
    Closed,
}

enum Opening {
    Waiting(oneshot::Receiver<Result<Bytes, Failure>>),
    /// The answer `wn_stream_opened` gave and gives again.
    Done(Result<Bytes, Failure>),
}

struct Reader {
    buffer: BytesMut,
    ended: bool,
}

#[repr(C)]
pub struct Stream {
    head: Head,
    socket: Mutex<Socket>,
    opening: Mutex<Opening>,
    reader: Mutex<Reader>,
    /// Whether the write side was finished.
    finished: Mutex<bool>,
    connecting: Mutex<Option<AbortHandle>>,
}

// SAFETY: `Stream` is `#[repr(C)]` and `head` is its first field.
unsafe impl Handle for Stream {
    fn head(&self) -> &Head {
        &self.head
    }
}

impl Stream {
    fn new(socket: Socket, opening: Opening) -> Arc<Self> {
        Arc::new(Stream {
            head: Head::new(),
            socket: Mutex::new(socket),
            opening: Mutex::new(opening),
            reader: Mutex::new(Reader {
                buffer: BytesMut::new(),
                ended: false,
            }),
            finished: Mutex::new(false),
            connecting: Mutex::new(None),
        })
    }

    /// An open stream, as an accept hands it over.
    pub fn open(io: Io) -> Arc<Self> {
        let info = info(&io);
        Self::new(Socket::Open(io), Opening::Done(Ok(info)))
    }

    /// Ends the stream: its abort, or (`freed`) its free.
    fn end(&self, freed: bool) {
        if freed {
            self.head.free()
        } else {
            self.head.abort()
        }
        if let Some(connecting) = lock(&self.connecting).take() {
            connecting.abort();
        }
        *lock(&self.socket) = Socket::Closed;
    }

    /// Runs `body` on the open socket; what the stream answers when it is not open otherwise.
    fn with_socket(&self, body: impl FnOnce(&mut Io) -> Poll<Outcome>) -> Poll<Outcome> {
        match &mut *lock(&self.socket) {
            Socket::Open(io) => body(io),
            Socket::Connecting => Poll::Ready(Outcome::state("the stream is not open yet")),
            Socket::Closed => Poll::Ready(Outcome::state("the stream is closed")),
        }
    }

    fn poll_opened(&self, cx: &mut Context<'_>) -> Poll<Outcome> {
        let mut opening = lock(&self.opening);
        if let Opening::Waiting(receiver) = &mut *opening {
            let result = match Pin::new(receiver).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(result)) => result,
                // The connecting task went without an answer: the stream was aborted.
                Poll::Ready(Err(_)) => return Poll::Ready(Outcome::state("the stream is closed")),
            };
            *opening = Opening::Done(result);
        }
        match &*opening {
            Opening::Done(Ok(info)) => Poll::Ready(Outcome::bytes(info.clone())),
            Opening::Done(Err(failure)) => Poll::Ready(failure.clone().into()),
            Opening::Waiting(_) => unreachable!("answered above"),
        }
    }

    fn poll_read(&self, max: usize, cx: &mut Context<'_>) -> Poll<Outcome> {
        let mut reader = lock(&self.reader);
        if reader.ended {
            return Poll::Ready(Outcome::end());
        }
        self.with_socket(|io| {
            let reader = &mut *reader;
            let limit = max.min(MOST);
            // The allocation again, once nobody holds a part of it; another one otherwise.
            reader.buffer.reserve(limit);
            let room = reader.buffer.spare_capacity_mut();
            let mut chunk = ReadBuf::uninit(&mut room[..limit]);
            match Pin::new(&mut *io).poll_read(cx, &mut chunk) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(())) => {
                    let read = chunk.filled().len();
                    if read == 0 {
                        reader.ended = true;
                        return Poll::Ready(Outcome::end());
                    }
                    if read < limit / SPARSE {
                        let copied = Bytes::copy_from_slice(chunk.filled());
                        return Poll::Ready(Outcome::bytes(copied));
                    }
                    // SAFETY: `poll_read` initialised the first `read` bytes of the buffer's
                    // spare capacity, which is where `chunk` points.
                    unsafe { reader.buffer.advance_mut(read) };
                    Poll::Ready(Outcome::bytes(reader.buffer.split().freeze()))
                }
                Poll::Ready(Err(error)) => Poll::Ready(read_failure(&error, io.is_tls()).into()),
            }
        })
    }

    /// Writes `bytes` from `*written` on and flushes, counting what the socket took.
    fn poll_write(&self, bytes: &[u8], written: &mut usize, cx: &mut Context<'_>) -> Poll<Outcome> {
        if *lock(&self.finished) {
            return Poll::Ready(Outcome::state("the stream's write side is finished"));
        }
        self.with_socket(|io| {
            let mut io = Pin::new(io);
            while *written < bytes.len() {
                match io.as_mut().poll_write(cx, &bytes[*written..]) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Failure::io(&io::ErrorKind::WriteZero.into()).into());
                    }
                    Poll::Ready(Ok(taken)) => *written += taken,
                    Poll::Ready(Err(error)) => return Poll::Ready(Failure::io(&error).into()),
                }
            }
            // TLS holds records back until a flush; a plain socket has nothing to flush.
            match io.poll_flush(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(())) => Poll::Ready(Outcome::ok()),
                Poll::Ready(Err(error)) => Poll::Ready(Failure::io(&error).into()),
            }
        })
    }

    fn poll_finish(&self, cx: &mut Context<'_>) -> Poll<Outcome> {
        let done = self.with_socket(|io| match Pin::new(io).poll_shutdown(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Outcome::ok()),
            // The peer is already gone: there is nobody left to tell.
            Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::NotConnected => {
                Poll::Ready(Outcome::ok())
            }
            Poll::Ready(Err(error)) => Poll::Ready(Failure::io(&error).into()),
        });
        if done.is_ready() {
            *lock(&self.finished) = true;
        }
        done
    }
}

/// A TLS peer that closes without close_notify is its own error; everything else is the
/// system call's.
fn read_failure(error: &io::Error, tls: bool) -> Failure {
    if tls && error.kind() == io::ErrorKind::UnexpectedEof {
        return Failure::new(
            WN_E_UNCLEAN_CLOSE,
            0,
            "the TLS peer closed without close_notify",
        );
    }
    Failure::io(error)
}

/// The local address, the remote address and the ALPN protocol agreed.
fn info(io: &Io) -> Bytes {
    let (local, remote) = io.transport().addresses();
    string_list([local.as_bytes(), remote.as_bytes(), io.alpn()])
}

#[repr(C)]
pub struct wn_connect_options {
    host: *const u8,
    host_len: usize,
    port: u16,
    unix_path: *const u8,
    unix_path_len: usize,
    connected_socket: c_int,
    connect_timeout_ms: u32,
    no_delay: bool,
    tls: bool,
    server_name: *const u8,
    server_name_len: usize,
    trust: *const Trust,
    alpn: *const u8,
    alpn_len: usize,
}

/// # Safety
/// As `wn_stream_connect`.
unsafe fn connect_options(
    options: *const wn_connect_options,
    adopted: Option<socket2::Socket>,
) -> Result<Dial, Failure> {
    let options = unsafe { given(options) }?;
    let host = unsafe { slice(options.host, options.host_len) };
    let path = unsafe { slice(options.unix_path, options.unix_path_len) };
    let target = match (host.is_empty(), path.is_empty(), adopted) {
        (false, true, None) => Target::Host(utf8(host)?.to_owned(), options.port),
        (true, false, None) => Target::Unix(unix_path(path)?.to_owned()),
        (true, true, Some(socket)) => Target::Connected(connected(socket)?),
        _ => {
            return Err(Failure::invalid(
                "exactly one of host, unix_path and connected_socket says where to connect",
            ));
        }
    };
    let tls = if options.tls {
        let (verifier, anyone) = unsafe { verifier(options.trust) }?;
        let name = utf8(unsafe { slice(options.server_name, options.server_name_len) })?;
        let alpn = strings(unsafe { slice(options.alpn, options.alpn_len) })?;
        let config = client_config(verifier, alpn.into_iter().map(<[u8]>::to_vec).collect())?;
        Some((server_name(name, anyone)?, Arc::new(config)))
    } else {
        None
    };
    Ok(Dial {
        target,
        timeout: timeout(options.connect_timeout_ms),
        no_delay: options.no_delay,
        tls,
    })
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_stream_connect(
    options: *const wn_connect_options,
    out: *mut wn_result,
) -> wn_status {
    // Taken before anything can fail: the descriptor is closed wherever the call ends.
    let adopted = unsafe { options.as_ref().and_then(|o| adopt(o.connected_socket)) };
    unsafe {
        answer(out, || {
            let options = match connect_options(options, adopted) {
                Ok(options) => options,
                Err(failure) => return failure.into(),
            };
            let runtime = match runtime() {
                Ok(runtime) => runtime,
                Err(e) => return e,
            };
            let (opened, opening) = oneshot::channel();
            let stream = Stream::new(Socket::Connecting, Opening::Waiting(opening));
            let task = runtime.spawn({
                let stream = stream.clone();
                async move {
                    let result = dial(options).await.map(|io| {
                        let info = info(&io);
                        let mut socket = lock(&stream.socket);
                        // An abort meanwhile closed the stream for good.
                        if matches!(*socket, Socket::Connecting) {
                            *socket = Socket::Open(io);
                        }
                        info
                    });
                    if result.is_err() {
                        *lock(&stream.socket) = Socket::Closed;
                    }
                    let _ = opened.send(result);
                }
            });
            *lock(&stream.connecting) = Some(task.abort_handle());
            Outcome::handle(into_raw(stream), Bytes::new())
        })
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_stream_opened(
    stream: *const Stream,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    let stream = unsafe { borrow(stream) };
    let owner = stream.clone();
    unsafe {
        run(&owner, WN_IN, out, context, callback, move |cx| {
            stream.poll_opened(cx)
        })
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_stream_read(
    stream: *const Stream,
    max: usize,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    if max == 0 {
        return unsafe { Outcome::invalid("a read of at most 0 bytes").fill(out) };
    }
    let stream = unsafe { borrow(stream) };
    let owner = stream.clone();
    unsafe {
        run(&owner, WN_IN, out, context, callback, move |cx| {
            stream.poll_read(max, cx)
        })
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_stream_write(
    stream: *const Stream,
    bytes: *const u8,
    len: usize,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    if callback.is_none() {
        let probe = Outcome::invalid("wn_stream_write cannot be probed: it needs a callback");
        return unsafe { probe.fill(out) };
    }
    let stream = unsafe { borrow(stream) };
    let bytes = unsafe { slice(bytes, len) };
    unsafe {
        run_with(
            &stream,
            WN_OUT,
            out,
            context,
            callback,
            0usize,
            |written, cx| stream.poll_write(bytes, written, cx),
            |written| {
                // The one copy: what the socket did not take at once.
                let rest = Bytes::copy_from_slice(&bytes[written..]);
                let stream = stream.clone();
                let mut written = 0;
                move |cx: &mut Context<'_>| stream.poll_write(&rest, &mut written, cx)
            },
        )
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_stream_finish(
    stream: *const Stream,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    let stream = unsafe { borrow(stream) };
    let owner = stream.clone();
    unsafe {
        run(&owner, WN_OUT, out, context, callback, move |cx| {
            stream.poll_finish(cx)
        })
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_stream_abort(stream: *const Stream) {
    crate::op::guard((), || unsafe { &*stream }.end(false))
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_stream_free(stream: *const Stream) {
    crate::op::guard((), || unsafe { release(stream) }.end(true))
}

#[repr(C)]
pub struct Listener {
    head: Head,
    socket: Mutex<Option<Listening>>,
    no_delay: bool,
}

// SAFETY: `Listener` is `#[repr(C)]` and `head` is its first field.
unsafe impl Handle for Listener {
    fn head(&self) -> &Head {
        &self.head
    }
}

impl Listener {
    fn end(&self, freed: bool) {
        if freed {
            self.head.free()
        } else {
            self.head.abort()
        }
        lock(&self.socket).take();
    }

    fn poll_accept(&self, cx: &mut Context<'_>) -> Poll<Outcome> {
        let socket = lock(&self.socket);
        let Some(listening) = &*socket else {
            return Poll::Ready(Outcome::state("the listener is closed"));
        };
        let transport = match listening.poll_accept(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(transport)) => transport,
            Poll::Ready(Err(error)) => return Poll::Ready(Failure::io(&error).into()),
        };
        if let (true, Transport::Tcp(stream)) = (self.no_delay, &transport) {
            // Best effort: the connection may be gone already, which its first read reports.
            let _ = stream.set_nodelay(true);
        }
        let (local, remote) = transport.addresses();
        let stream = Stream::open(Io::Plain(transport));
        Poll::Ready(Outcome::handle(
            into_raw(stream),
            string_list([local, remote]),
        ))
    }
}

#[repr(C)]
pub struct wn_listen_options {
    host: *const u8,
    host_len: usize,
    port: u16,
    unix_path: *const u8,
    unix_path_len: usize,
    listening_socket: c_int,
    reuse_port: bool,
    no_delay: bool,
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_listener_bind(
    options: *const wn_listen_options,
    out: *mut wn_result,
) -> wn_status {
    // Taken before anything can fail: the descriptor is closed wherever the call ends.
    let adopted = unsafe { options.as_ref().and_then(|o| adopt(o.listening_socket)) };
    unsafe {
        answer(out, || {
            let bound = given(options).and_then(|options| {
                let listening = listen(Listen {
                    host: slice(options.host, options.host_len),
                    port: options.port,
                    unix_path: slice(options.unix_path, options.unix_path_len),
                    adopted,
                    reuse_port: options.reuse_port,
                })?;
                Ok((listening, options.no_delay))
            });
            match bound {
                Ok((listening, no_delay)) => {
                    let address = Bytes::from(listening.address());
                    let listener = Arc::new(Listener {
                        head: Head::new(),
                        socket: Mutex::new(Some(listening)),
                        no_delay,
                    });
                    Outcome::handle(into_raw(listener), address)
                }
                Err(failure) => failure.into(),
            }
        })
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_listener_accept(
    listener: *const Listener,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    let listener = unsafe { borrow(listener) };
    let owner = listener.clone();
    unsafe {
        run(&owner, WN_IN, out, context, callback, move |cx| {
            listener.poll_accept(cx)
        })
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_listener_abort(listener: *const Listener) {
    crate::op::guard((), || unsafe { &*listener }.end(false))
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_listener_free(listener: *const Listener) {
    crate::op::guard((), || unsafe { release(listener) }.end(true))
}
