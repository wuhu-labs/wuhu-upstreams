//! Outgoing connections: resolve, connect, TLS, under one timeout.

use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use rustls::{ClientConfig, pki_types::ServerName};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};
use tokio_rustls::{TlsConnector, TlsStream};

use crate::{
    io::{Transport, unix_path},
    op::{WN_E_CONNECT, WN_E_CONNECT_TIMEOUT, WN_E_RESOLVE},
    text::{Failure, errno},
    tls::handshake_failure,
};

/// A connected stream, plain or under TLS (either side's).
pub enum Io {
    Plain(Transport),
    Tls(Box<TlsStream<Transport>>),
}

impl Io {
    pub fn transport(&self) -> &Transport {
        match self {
            Io::Plain(transport) => transport,
            Io::Tls(stream) => stream.get_ref().0,
        }
    }

    /// The socket under it; what TLS still had to say or to hear is given up.
    pub fn into_transport(self) -> Transport {
        match self {
            Io::Plain(transport) => transport,
            Io::Tls(stream) => match *stream {
                TlsStream::Client(stream) => stream.into_inner().0,
                TlsStream::Server(stream) => stream.into_inner().0,
            },
        }
    }

    pub fn is_tls(&self) -> bool {
        matches!(self, Io::Tls(_))
    }

    /// The ALPN protocol the handshake agreed on; empty for none.
    pub fn alpn(&self) -> &[u8] {
        match self {
            Io::Plain(_) => &[],
            Io::Tls(stream) => stream.get_ref().1.alpn_protocol().unwrap_or_default(),
        }
    }
}

macro_rules! each {
    ($self:ident, $stream:ident => $body:expr) => {
        match $self.get_mut() {
            Io::Plain($stream) => $body,
            Io::Tls($stream) => $body,
        }
    };
}

impl AsyncRead for Io {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        each!(self, stream => Pin::new(stream).poll_read(cx, buf))
    }
}

impl AsyncWrite for Io {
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
        match self {
            Io::Plain(stream) => stream.is_write_vectored(),
            Io::Tls(stream) => stream.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        each!(self, stream => Pin::new(stream).poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        each!(self, stream => Pin::new(stream).poll_shutdown(cx))
    }
}

pub enum Target {
    /// A name to resolve, or an IP literal.
    Host(String, u16),
    Address(SocketAddr),
    #[cfg(unix)]
    Unix(std::path::PathBuf),
    /// A stream the caller connected itself.
    Connected(Transport),
}

pub struct Dial {
    pub target: Target,
    /// Bounds resolving, connecting and the handshake together.
    pub timeout: Option<Duration>,
    pub no_delay: bool,
    pub tls: Option<(ServerName<'static>, Arc<ClientConfig>)>,
}

/// The Unix socket at `path`.
pub fn unix_target(path: &[u8]) -> Result<Target, Failure> {
    let path = unix_path(path)?;
    #[cfg(unix)]
    return Ok(Target::Unix(path));
    #[cfg(windows)]
    {
        let _ = path;
        unreachable!("unix_path refuses every path on Windows")
    }
}

pub fn timeout(ms: u32) -> Option<Duration> {
    (ms != 0).then(|| Duration::from_millis(ms.into()))
}

pub async fn dial(dial: Dial) -> Result<Io, Failure> {
    let timeout = dial.timeout;
    let connecting = connect(dial);
    match timeout {
        Some(timeout) => tokio::time::timeout(timeout, connecting)
            .await
            .unwrap_or_else(|_| {
                Err(Failure::new(
                    WN_E_CONNECT_TIMEOUT,
                    0,
                    format!("no connection within {} ms", timeout.as_millis()),
                ))
            }),
        None => connecting.await,
    }
}

fn refused(error: &io::Error) -> Failure {
    Failure::new(WN_E_CONNECT, errno(error), format!("connect: {error}"))
}

async fn connect(dial: Dial) -> Result<Io, Failure> {
    let transport = match dial.target {
        Target::Connected(transport) => transport,
        #[cfg(unix)]
        Target::Unix(path) => Transport::Unix(
            tokio::net::UnixStream::connect(path)
                .await
                .map_err(|e| refused(&e))?,
        ),
        Target::Address(address) => tcp(&[address], dial.no_delay).await?,
        Target::Host(host, port) => {
            let host = host.as_str();
            let bare = host
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .unwrap_or(host);
            let addresses: Vec<SocketAddr> = match bare.parse() {
                Ok(ip) => vec![SocketAddr::new(ip, port)],
                Err(_) => tokio::net::lookup_host((bare, port))
                    .await
                    .map_err(|e| Failure::new(WN_E_RESOLVE, 0, format!("resolve {host}: {e}")))?
                    .collect(),
            };
            if addresses.is_empty() {
                return Err(Failure::new(
                    WN_E_RESOLVE,
                    0,
                    format!("resolve {host}: no address"),
                ));
            }
            tcp(&addresses, dial.no_delay).await?
        }
    };
    let Some((name, config)) = dial.tls else {
        return Ok(Io::Plain(transport));
    };
    let stream = TlsConnector::from(config)
        .connect(name, transport)
        .await
        .map_err(|e| handshake_failure(&e))?;
    Ok(Io::Tls(Box::new(TlsStream::Client(stream))))
}

/// How long an address is tried alone before the next one starts beside it (RFC 8305's
/// connection attempt delay). Windows answers a refused loopback connection only after two
/// seconds, and "localhost" names ::1 first there.
const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// The first address that connects; they start in order, each when the one before it failed
/// or has been trying for `ATTEMPT_DELAY`. The last failure when none connects.
async fn tcp(addresses: &[SocketAddr], no_delay: bool) -> Result<Transport, Failure> {
    let mut attempts = tokio::task::JoinSet::new();
    let mut rest = addresses.iter().copied();
    let mut last = None;
    loop {
        match rest.next() {
            Some(address) => drop(attempts.spawn(TcpStream::connect(address))),
            None if attempts.is_empty() => break,
            None => {}
        }
        let alone = tokio::time::sleep(ATTEMPT_DELAY);
        tokio::pin!(alone);
        loop {
            tokio::select! {
                Some(attempt) = attempts.join_next() => match attempt.expect("a connect does not panic") {
                    Ok(stream) => {
                        if no_delay {
                            stream.set_nodelay(true).map_err(|e| Failure::io(&e))?;
                        }
                        return Ok(Transport::Tcp(stream));
                    }
                    Err(error) => {
                        last = Some(error);
                        if attempts.is_empty() || rest.len() > 0 {
                            break;
                        }
                    }
                },
                () = &mut alone, if rest.len() > 0 => break,
            }
        }
    }
    Err(refused(&last.expect("at least one address")))
}
