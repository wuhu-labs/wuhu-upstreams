//! Sockets: the two stream transports, listening sockets and addresses as text.

use std::{
    ffi::c_int,
    io,
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    os::fd::{AsFd, AsRawFd, FromRawFd, RawFd},
    path::Path,
    pin::Pin,
    task::{Context, Poll},
};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream, UnixListener, UnixStream},
};

use crate::{
    linger::{Lingered, unacknowledged},
    op::WN_E_RESOLVE,
    text::{Failure, utf8},
};

/// A connected TCP or Unix stream socket.
pub enum Transport {
    Tcp(TcpStream),
    Unix(UnixStream),
}

impl Transport {
    /// The local and the remote address.
    pub fn addresses(&self) -> (String, String) {
        match self {
            Transport::Tcp(stream) => (
                stream
                    .local_addr()
                    .map(|a| a.to_string())
                    .unwrap_or_default(),
                stream
                    .peer_addr()
                    .map(|a| a.to_string())
                    .unwrap_or_default(),
            ),
            Transport::Unix(stream) => (
                stream
                    .local_addr()
                    .map(|a| unix_text(a.as_pathname()))
                    .unwrap_or_default(),
                stream
                    .peer_addr()
                    .map(|a| unix_text(a.as_pathname()))
                    .unwrap_or_default(),
            ),
        }
    }
}

impl Transport {
    pub fn descriptor(&self) -> RawFd {
        match self {
            Transport::Tcp(stream) => stream.as_raw_fd(),
            Transport::Unix(stream) => stream.as_raw_fd(),
        }
    }
}

impl Lingered for Transport {
    fn unacknowledged(&self) -> Option<usize> {
        unacknowledged(match self {
            Transport::Tcp(stream) => stream.as_fd(),
            Transport::Unix(stream) => stream.as_fd(),
        })
    }
}

fn unix_text(path: Option<&Path>) -> String {
    format!(
        "unix:{}",
        path.map(|p| p.to_string_lossy()).unwrap_or_default()
    )
}

macro_rules! each {
    ($self:ident, $stream:ident => $body:expr) => {
        match $self.get_mut() {
            Transport::Tcp($stream) => $body,
            Transport::Unix($stream) => $body,
        }
    };
}

impl Transport {
    /// Whether the socket is readable as far as the runtime knows; the task is woken when it
    /// is, as by a read that has to wait.
    pub fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Transport::Tcp(stream) => stream.poll_read_ready(cx),
            Transport::Unix(stream) => stream.poll_read_ready(cx),
        }
    }
}

impl AsyncRead for Transport {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        each!(self, stream => Pin::new(stream).poll_read(cx, buf))
    }
}

impl AsyncWrite for Transport {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        each!(self, stream => Pin::new(stream).poll_write(cx, buf))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        each!(self, stream => Pin::new(stream).poll_write_vectored(cx, bufs))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        each!(self, stream => Pin::new(stream).poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        each!(self, stream => Pin::new(stream).poll_shutdown(cx))
    }
}

/// A listening TCP or Unix socket.
pub enum Listening {
    Tcp(TcpListener),
    Unix(UnixListener),
}

impl Listening {
    pub fn poll_accept(&self, cx: &mut Context<'_>) -> Poll<io::Result<Transport>> {
        match self {
            Listening::Tcp(listener) => listener
                .poll_accept(cx)
                .map_ok(|(stream, _)| Transport::Tcp(stream)),
            Listening::Unix(listener) => listener
                .poll_accept(cx)
                .map_ok(|(stream, _)| Transport::Unix(stream)),
        }
    }

    pub fn address(&self) -> String {
        match self {
            Listening::Tcp(listener) => listener
                .local_addr()
                .map(|a| a.to_string())
                .unwrap_or_default(),
            Listening::Unix(listener) => listener
                .local_addr()
                .map(|a| unix_text(a.as_pathname()))
                .unwrap_or_default(),
        }
    }
}

/// Where a listener or a server listens: the fields both configurations share.
pub struct Listen<'a> {
    pub host: &'a [u8],
    pub port: u16,
    pub unix_path: &'a [u8],
    pub adopted: Option<Socket>,
    pub reuse_port: bool,
}

/// The descriptor a caller handed over, if it did: the library's from here on, so closed
/// wherever the call fails.
///
/// # Safety
/// A `descriptor` that is not negative is an open descriptor nobody else closes.
pub unsafe fn adopt(descriptor: c_int) -> Option<Socket> {
    // SAFETY: the caller's contract, which is the header's.
    (descriptor >= 0).then(|| unsafe { Socket::from_raw_fd(descriptor) })
}

/// The stream a descriptor is that its caller connected.
pub fn connected(socket: Socket) -> Result<Transport, Failure> {
    let unconnected = || Failure::invalid("connected_socket is not a connected stream socket");
    if !socket.r#type().is_ok_and(|kind| kind == Type::STREAM) || socket.peer_addr().is_err() {
        return Err(unconnected());
    }
    let local = socket.local_addr().map_err(|_| unconnected())?;
    socket.set_nonblocking(true).map_err(|e| Failure::io(&e))?;
    if local.is_unix() {
        UnixStream::from_std(socket.into()).map(Transport::Unix)
    } else if local.as_socket().is_some() {
        TcpStream::from_std(socket.into()).map(Transport::Tcp)
    } else {
        return Err(unconnected());
    }
    .map_err(|e| Failure::io(&e))
}

const BACKLOG: c_int = 1024;

/// Binds and listens, or adopts the descriptor; inside the runtime's context.
pub fn listen(spec: Listen<'_>) -> Result<Listening, Failure> {
    let given = [
        !spec.host.is_empty(),
        !spec.unix_path.is_empty(),
        spec.adopted.is_some(),
    ];
    if given.iter().filter(|given| **given).count() != 1 {
        return Err(Failure::invalid(
            "exactly one of host, unix_path and listening_socket says where to listen",
        ));
    }
    if let Some(socket) = spec.adopted {
        socket.set_nonblocking(true).map_err(|e| Failure::io(&e))?;
        let unix = socket.local_addr().map_err(|e| Failure::io(&e))?.is_unix();
        return if unix {
            UnixListener::from_std(socket.into()).map(Listening::Unix)
        } else {
            TcpListener::from_std(socket.into()).map(Listening::Tcp)
        }
        .map_err(|e| Failure::io(&e));
    }
    if !spec.unix_path.is_empty() {
        let path = unix_path(spec.unix_path)?;
        let bound = (|| {
            let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
            socket.set_nonblocking(true)?;
            socket.bind(&SockAddr::unix(path)?)?;
            socket.listen(BACKLOG)?;
            UnixListener::from_std(socket.into())
        })();
        return bound.map(Listening::Unix).map_err(|e| Failure::io(&e));
    }
    let address = match ip(spec.host) {
        Ok(ip) => SocketAddr::new(ip, spec.port),
        // A name: looked up here and now, as the header says, and bound at its first address.
        Err(_) => {
            let host = utf8(spec.host)?;
            (host, spec.port)
                .to_socket_addrs()
                .map_err(|e| Failure::new(WN_E_RESOLVE, 0, format!("resolve {host}: {e}")))?
                .next()
                .ok_or_else(|| {
                    Failure::new(WN_E_RESOLVE, 0, format!("resolve {host}: no address"))
                })?
        }
    };
    let bound = (|| {
        let socket = Socket::new(
            Domain::for_address(address),
            Type::STREAM,
            Some(Protocol::TCP),
        )?;
        socket.set_nonblocking(true)?;
        socket.set_reuse_address(true)?;
        if spec.reuse_port {
            socket.set_reuse_port(true)?;
        }
        socket.bind(&address.into())?;
        socket.listen(BACKLOG)?;
        TcpListener::from_std(socket.into())
    })();
    bound.map(Listening::Tcp).map_err(|e| Failure::io(&e))
}

pub fn ip(host: &[u8]) -> Result<IpAddr, Failure> {
    let host = utf8(host)?;
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    bare.parse()
        .map_err(|_| Failure::invalid(format!("{host} is not an IP address")))
}

pub fn unix_path(path: &[u8]) -> Result<&Path, Failure> {
    use std::os::unix::ffi::OsStrExt;
    if path.contains(&0) {
        return Err(Failure::invalid("a Unix socket path holds a NUL"));
    }
    Ok(Path::new(std::ffi::OsStr::from_bytes(path)))
}
