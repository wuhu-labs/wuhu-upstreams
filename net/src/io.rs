//! Sockets: the two stream transports, listening sockets and addresses as text.

#[cfg(windows)]
use std::os::windows::io::{AsRawSocket, FromRawSocket};
use std::{
    ffi::c_int,
    io,
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    path::PathBuf,
    pin::Pin,
    task::{Context, Poll},
};
#[cfg(unix)]
use std::{
    os::fd::{AsRawFd, FromRawFd},
    path::Path,
};

#[cfg(unix)]
use socket2::SockAddr;
use socket2::{Domain, Protocol, Socket, Type};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
};

use crate::{
    linger::{Lingered, unacknowledged},
    op::WN_E_RESOLVE,
    text::{Failure, utf8},
};

/// The system's name for an open socket: a descriptor, or on Windows a SOCKET.
#[cfg(unix)]
pub type RawSocket = std::os::fd::RawFd;
#[cfg(windows)]
pub type RawSocket = std::os::windows::io::RawSocket;

/// A connected TCP or Unix stream socket.
pub enum Transport {
    Tcp(TcpStream),
    #[cfg(unix)]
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
            #[cfg(unix)]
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
    /// Turns Nagle's algorithm off, where there is one.
    pub fn send_at_once(&self) {
        match self {
            Transport::Tcp(stream) => {
                let _ = stream.set_nodelay(true);
            }
            #[cfg(unix)]
            Transport::Unix(_) => {}
        }
    }

    pub fn socket(&self) -> RawSocket {
        match self {
            #[cfg(unix)]
            Transport::Tcp(stream) => stream.as_raw_fd(),
            #[cfg(windows)]
            Transport::Tcp(stream) => stream.as_raw_socket(),
            #[cfg(unix)]
            Transport::Unix(stream) => stream.as_raw_fd(),
        }
    }
}

impl Lingered for Transport {
    fn unacknowledged(&self) -> Option<usize> {
        // SAFETY: the socket is this transport's own, open while it is borrowed.
        unsafe { unacknowledged(self.socket()) }
    }
}

#[cfg(unix)]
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
            #[cfg(unix)]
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
            #[cfg(unix)]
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
    #[cfg(unix)]
    Unix(UnixListener),
}

impl Listening {
    pub fn poll_accept(&self, cx: &mut Context<'_>) -> Poll<io::Result<Transport>> {
        match self {
            Listening::Tcp(listener) => listener
                .poll_accept(cx)
                .map_ok(|(stream, _)| Transport::Tcp(stream)),
            #[cfg(unix)]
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
            #[cfg(unix)]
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
/// A `descriptor` that is not negative is an open socket nobody else closes.
pub unsafe fn adopt(descriptor: c_int) -> Option<Socket> {
    // SAFETY: the caller's contract, which is the header's.
    #[cfg(unix)]
    return (descriptor >= 0).then(|| unsafe { Socket::from_raw_fd(descriptor) });
    // SAFETY: as above; a SOCKET's value fits 32 bits, which is how it came in an int.
    #[cfg(windows)]
    return (descriptor >= 0).then(|| unsafe { Socket::from_raw_socket(descriptor as _) });
}

/// The stream a descriptor is that its caller connected.
pub fn connected(socket: Socket) -> Result<Transport, Failure> {
    let unconnected = || Failure::invalid("connected_socket is not a connected stream socket");
    if !socket.r#type().is_ok_and(|kind| kind == Type::STREAM) || socket.peer_addr().is_err() {
        return Err(unconnected());
    }
    let local = socket.local_addr().map_err(|_| unconnected())?;
    socket.set_nonblocking(true).map_err(|e| Failure::io(&e))?;
    #[cfg(unix)]
    if local.is_unix() {
        return UnixStream::from_std(socket.into())
            .map(Transport::Unix)
            .map_err(|e| Failure::io(&e));
    }
    if local.as_socket().is_none() {
        return Err(unconnected());
    }
    TcpStream::from_std(socket.into())
        .map(Transport::Tcp)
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
        #[cfg(unix)]
        if socket.local_addr().map_err(|e| Failure::io(&e))?.is_unix() {
            return UnixListener::from_std(socket.into())
                .map(Listening::Unix)
                .map_err(|e| Failure::io(&e));
        }
        return TcpListener::from_std(socket.into())
            .map(Listening::Tcp)
            .map_err(|e| Failure::io(&e));
    }
    if !spec.unix_path.is_empty() {
        return listen_unix(unix_path(spec.unix_path)?);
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
        // Windows' SO_REUSEADDR lets a second socket take a port in use; without it a
        // listener's port is free again as soon as the listener closes.
        #[cfg(unix)]
        socket.set_reuse_address(true)?;
        if spec.reuse_port {
            #[cfg(unix)]
            socket.set_reuse_port(true)?;
            #[cfg(windows)]
            return Err(io::ErrorKind::Unsupported.into());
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

/// The path of a Unix socket; on Windows there is none to name.
pub fn unix_path(path: &[u8]) -> Result<PathBuf, Failure> {
    if path.contains(&0) {
        return Err(Failure::invalid("a Unix socket path holds a NUL"));
    }
    #[cfg(unix)]
    return Ok(std::os::unix::ffi::OsStrExt::from_bytes(path))
        .map(|path: &std::ffi::OsStr| PathBuf::from(path));
    #[cfg(windows)]
    return Err(Failure::invalid(
        "Unix sockets are not available on Windows",
    ));
}

#[cfg(unix)]
fn listen_unix(path: PathBuf) -> Result<Listening, Failure> {
    let bound = (|| {
        let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
        socket.set_nonblocking(true)?;
        socket.bind(&SockAddr::unix(path)?)?;
        socket.listen(BACKLOG)?;
        UnixListener::from_std(socket.into())
    })();
    bound.map(Listening::Unix).map_err(|e| Failure::io(&e))
}

/// Never reached: `unix_path` refuses every path on Windows.
#[cfg(windows)]
fn listen_unix(_: PathBuf) -> Result<Listening, Failure> {
    Err(Failure::invalid(
        "Unix sockets are not available on Windows",
    ))
}
