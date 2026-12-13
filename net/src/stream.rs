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
    io::{AsyncBufRead, AsyncRead, AsyncWrite, ReadBuf},
    sync::oneshot,
    task::AbortHandle,
};
use tokio_rustls::TlsStream;

use crate::{
    connect::{Dial, Io, Target, dial, timeout, unix_target},
    io::{Listen, Listening, Transport, adopt, connected, listen},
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

// Room for `MOST` bytes is made when a read has found the socket readable, never for a read
// that waits: a thousand idle streams with a read each hold nothing for it. A stream keeps the
// allocation from read to read while every read was sparse (so less than `MOST / SPARSE` of it
// was ever written to), and gives it up at the first read that has to wait once a part of it
// went out with a read.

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
    /// Empty between reads.
    buffer: BytesMut,
    /// Whether a part of the buffer's allocation went out with a read.
    lent: bool,
    ended: bool,
    /// What ended a read under TLS after bytes, which were its answer: the next read's answer.
    failed: Option<Failure>,
}

impl Reader {
    fn release(&mut self) {
        self.buffer = BytesMut::new();
        self.lent = false;
    }

    /// The read has to wait.
    fn waits(&mut self) -> Poll<Outcome> {
        if self.lent {
            self.release();
        }
        Poll::Pending
    }

    fn ends(&mut self) -> Poll<Outcome> {
        self.ended = true;
        self.release();
        Poll::Ready(Outcome::end())
    }

    /// The bytes a read put in the buffer, as its answer.
    fn taken(&mut self, limit: usize) -> Poll<Outcome> {
        if self.buffer.len() < limit / SPARSE {
            let copied = Bytes::copy_from_slice(&self.buffer);
            self.buffer.clear();
            return Poll::Ready(Outcome::bytes(copied));
        }
        self.lent = true;
        Poll::Ready(Outcome::bytes(self.buffer.split().freeze()))
    }

    /// One read of a socket.
    fn poll_plain(
        &mut self,
        transport: &mut Transport,
        limit: usize,
        cx: &mut Context<'_>,
    ) -> Poll<Outcome> {
        // Tokio's read asks the same before its system call: nothing is found later for it.
        // An error here is the read's to tell.
        if transport.poll_read_ready(cx).is_pending() {
            return self.waits();
        }
        // The allocation again, once nobody holds a part of it; another one otherwise.
        self.buffer.reserve(limit);
        let room = self.buffer.spare_capacity_mut();
        let mut chunk = ReadBuf::uninit(&mut room[..limit]);
        match Pin::new(transport).poll_read(cx, &mut chunk) {
            // It was readable when a read before this one emptied it.
            Poll::Pending => {
                self.release();
                Poll::Pending
            }
            Poll::Ready(Ok(())) => {
                let read = chunk.filled().len();
                if read == 0 {
                    return self.ends();
                }
                // SAFETY: `poll_read` initialised the first `read` bytes of the buffer's
                // spare capacity, which is where `chunk` points.
                unsafe { self.buffer.advance_mut(read) };
                self.taken(limit)
            }
            Poll::Ready(Err(error)) => Poll::Ready(read_failure(&error, false).into()),
        }
    }

    /// The plaintext that waits, and what more of it the socket has at once. The stream's own
    /// `poll_read` would do the same into room made before any of it is known to wait.
    fn poll_tls(
        &mut self,
        stream: &mut TlsStream<Transport>,
        limit: usize,
        cx: &mut Context<'_>,
    ) -> Poll<Outcome> {
        let mut stream = Pin::new(stream);
        while self.buffer.len() < limit {
            let waiting = match stream.as_mut().poll_fill_buf(cx) {
                Poll::Ready(Ok(waiting)) if !waiting.is_empty() => waiting,
                Poll::Pending if self.buffer.is_empty() => return self.waits(),
                Poll::Ready(Ok(_)) if self.buffer.is_empty() => return self.ends(),
                Poll::Ready(Err(error)) if self.buffer.is_empty() => {
                    return Poll::Ready(read_failure(&error, true).into());
                }
                // After bytes, which are this read's answer: the end and the failure are the
                // next read's.
                Poll::Pending => break,
                Poll::Ready(Ok(_)) => {
                    self.ended = true;
                    break;
                }
                Poll::Ready(Err(error)) => {
                    self.failed = Some(read_failure(&error, true));
                    break;
                }
            };
            let room = limit - self.buffer.len();
            self.buffer.reserve(room);
            let taken = waiting.len().min(room);
            self.buffer.extend_from_slice(&waiting[..taken]);
            stream.as_mut().consume(taken);
        }
        self.taken(limit)
    }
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
                lent: false,
                ended: false,
                failed: None,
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
            if let Some(failure) = reader.failed.take() {
                return Poll::Ready(failure.into());
            }
            let limit = max.min(MOST);
            match io {
                Io::Plain(transport) => reader.poll_plain(transport, limit, cx),
                Io::Tls(stream) => reader.poll_tls(stream, limit, cx),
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
        (true, false, None) => unix_target(path)?,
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
        if self.no_delay {
            // Best effort: the connection may be gone already, which its first read reports.
            transport.send_at_once();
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

#[cfg(test)]
mod tests {
    use std::future::poll_fn;

    use tokio::{
        io::AsyncWriteExt,
        net::{TcpListener, TcpStream},
    };

    use super::*;

    fn room(stream: &Stream) -> usize {
        lock(&stream.reader).buffer.capacity()
    }

    /// A read that finds nothing.
    async fn waits(stream: &Stream) {
        let waiting = poll_fn(|cx| Poll::Ready(stream.poll_read(MOST, cx).is_pending()));
        assert!(waiting.await);
    }

    async fn read(stream: &Stream, max: usize) -> Bytes {
        poll_fn(|cx| stream.poll_read(max, cx)).await.buffer
    }

    #[tokio::test]
    async fn room_is_made_once_bytes_wait_and_kept_only_while_reads_are_small() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ours = TcpStream::connect(listener.local_addr().unwrap());
        let (ours, theirs) = tokio::join!(ours, listener.accept());
        let mut theirs = theirs.unwrap().0;
        let stream = Stream::open(Io::Plain(Transport::Tcp(ours.unwrap())));
        waits(&stream).await;
        assert_eq!(room(&stream), 0, "a read that waits has made none");

        theirs.write_all(b"little").await.unwrap();
        assert_eq!(read(&stream, MOST).await, &b"little"[..]);
        waits(&stream).await;
        // Tokio knows that a short read emptied a Unix socket. On Windows the next read is
        // what finds out, with room it then gives up.
        #[cfg(unix)]
        assert!(room(&stream) >= MOST, "kept after a small read");

        // Half of what the read offers: it takes its part of the allocation with it.
        theirs.write_all(&[7; 4096]).await.unwrap();
        assert_eq!(read(&stream, 8192).await.len(), 4096);
        assert!(room(&stream) > 0);
        waits(&stream).await;
        assert_eq!(room(&stream), 0, "given up at the wait after a large read");
    }
}
