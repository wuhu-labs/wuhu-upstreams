//! Connected UDP: `wn_udp_*`.

use std::{
    ffi::c_void,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use bytes::{BufMut, Bytes, BytesMut};
use tokio::{io::ReadBuf, net::UdpSocket};

use crate::{
    io::ip,
    op::{
        Handle, Head, Outcome, WN_IN, WN_OUT, answer, borrow, guard, into_raw, lock, release, run,
        run_with, wn_callback, wn_result, wn_status,
    },
    text::{Failure, slice},
};

/// The largest datagram UDP carries.
const DATAGRAM: usize = 65535;

#[repr(C)]
pub struct Udp {
    head: Head,
    socket: Mutex<Option<UdpSocket>>,
    /// The allocation received datagrams are carved from.
    buffer: Mutex<BytesMut>,
}

// SAFETY: `Udp` is `#[repr(C)]` and `head` is its first field.
unsafe impl Handle for Udp {
    fn head(&self) -> &Head {
        &self.head
    }
}

impl Udp {
    fn end(&self, freed: bool) {
        if freed {
            self.head.free()
        } else {
            self.head.abort()
        }
        lock(&self.socket).take();
    }

    fn poll_send(&self, bytes: &[u8], cx: &mut Context<'_>) -> Poll<Outcome> {
        let socket = lock(&self.socket);
        let Some(socket) = &*socket else {
            return Poll::Ready(Outcome::state("the socket is closed"));
        };
        match socket.poll_send(cx, bytes) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(_)) => Poll::Ready(Outcome::ok()),
            Poll::Ready(Err(error)) => Poll::Ready(Failure::io(&error).into()),
        }
    }

    fn poll_receive(&self, max: usize, cx: &mut Context<'_>) -> Poll<Outcome> {
        let socket = lock(&self.socket);
        let Some(socket) = &*socket else {
            return Poll::Ready(Outcome::state("the socket is closed"));
        };
        let mut buffer = lock(&self.buffer);
        // Room for any datagram, whatever the caller takes of it: Windows refuses to receive
        // one into less than its size, where other systems cut it.
        buffer.reserve(DATAGRAM);
        let mut datagram = ReadBuf::uninit(&mut buffer.spare_capacity_mut()[..DATAGRAM]);
        match socket.poll_recv(cx, &mut datagram) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                let received = datagram.filled().len().min(max);
                // SAFETY: `poll_recv` initialised the first `received` bytes of the buffer's
                // spare capacity, which is where `datagram` points.
                unsafe { buffer.advance_mut(received) };
                Poll::Ready(Outcome::bytes(buffer.split().freeze()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Failure::io(&error).into()),
        }
    }
}

fn connect(host: &[u8], port: u16) -> Result<(UdpSocket, String), Failure> {
    let peer = SocketAddr::new(ip(host)?, port);
    let local: SocketAddr = match peer {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let connected = (|| {
        let socket = std::net::UdpSocket::bind(local)?;
        socket.connect(peer)?;
        socket.set_nonblocking(true)?;
        let address = socket.local_addr()?.to_string();
        Ok((UdpSocket::from_std(socket)?, address))
    })();
    connected.map_err(|e: std::io::Error| Failure::io(&e))
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_udp_connect(
    host: *const u8,
    host_len: usize,
    port: u16,
    out: *mut wn_result,
) -> wn_status {
    let host = unsafe { slice(host, host_len) };
    unsafe {
        answer(out, || match connect(host, port) {
            Ok((socket, address)) => {
                let udp = Arc::new(Udp {
                    head: Head::new(),
                    socket: Mutex::new(Some(socket)),
                    buffer: Mutex::new(BytesMut::new()),
                });
                Outcome::handle(into_raw(udp), Bytes::from(address))
            }
            Err(failure) => failure.into(),
        })
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_udp_send(
    udp: *const Udp,
    bytes: *const u8,
    len: usize,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    let udp = unsafe { borrow(udp) };
    let bytes = unsafe { slice(bytes, len) };
    unsafe {
        run_with(
            &udp,
            WN_OUT,
            out,
            context,
            callback,
            (),
            |_, cx| udp.poll_send(bytes, cx),
            |_| {
                let datagram = Bytes::copy_from_slice(bytes);
                let udp = udp.clone();
                move |cx: &mut Context<'_>| udp.poll_send(&datagram, cx)
            },
        )
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_udp_receive(
    udp: *const Udp,
    max: usize,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    let udp = unsafe { borrow(udp) };
    let owner = udp.clone();
    unsafe {
        run(&owner, WN_IN, out, context, callback, move |cx| {
            udp.poll_receive(max, cx)
        })
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_udp_abort(udp: *const Udp) {
    guard((), || unsafe { &*udp }.end(false))
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_udp_free(udp: *const Udp) {
    guard((), || unsafe { release(udp) }.end(true))
}
