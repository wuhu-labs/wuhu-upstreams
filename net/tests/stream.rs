//! Byte streams, listeners and UDP over real sockets.

mod common;

use std::{
    io::{Read, Write},
    net::{TcpListener, UdpSocket},
    os::fd::IntoRawFd,
    sync::Arc,
    time::Duration,
};

use common::*;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

#[test]
fn a_stream_connects_writes_reads_and_half_closes() {
    let (listener, port) = tcp_listener();
    let accepting = accept(listener);
    assert!(accepting.pending(), "nobody connected yet");
    let client = connecting(&ConnectOptions::tcp(b"127.0.0.1", port));
    let info = opened(client).ok().strings();
    let accepted = accepting.wait().ok();
    let server = accepted.handle;
    assert_eq!(info.len(), 3, "local, remote and ALPN");
    assert_eq!(info[1], format!("127.0.0.1:{port}"));
    assert_eq!(info[2], "", "no ALPN without TLS");
    assert_eq!(
        accepted.strings(),
        [info[1].clone(), info[0].clone()],
        "the accept's addresses mirror the connect's"
    );
    assert_eq!(opened(client).ok().strings(), info, "opened answers again");
    assert_eq!(
        opened(server).ok().strings()[0],
        info[1],
        "an accepted stream is open"
    );

    write(client, b"hello").wait().ok();
    assert_eq!(read_exactly(server, 5), b"hello");
    finish(client).ok();
    assert_eq!(
        read(server, 16).wait().status,
        END,
        "the peer finished writing"
    );
    assert_eq!(
        read(server, 16).wait().status,
        END,
        "and the end is read again"
    );
    assert_eq!(
        write(client, b"more").wait().error(E_STATE).value,
        0,
        "no write after finish"
    );

    write(server, b"still here").wait().ok();
    finish(server).ok();
    assert_eq!(
        read_to_end(client),
        b"still here",
        "reads go on after the own finish"
    );
    unsafe {
        wn_stream_free(client);
        wn_stream_free(server);
        wn_listener_free(listener);
    }
}

#[test]
fn a_refused_connection_is_a_connect_error_with_its_errno() {
    let (_refusing, port) = refusing_port();
    let stream = connecting(&ConnectOptions::tcp(b"127.0.0.1", port));
    let refused = opened(stream).error(E_CONNECT);
    assert_eq!(
        refused.value,
        libc::ECONNREFUSED as u64,
        "{}",
        refused.describe()
    );
    assert_eq!(
        opened(stream).error(E_CONNECT).value,
        refused.value,
        "opened answers again"
    );
    read(stream, 1).wait().error(E_STATE);
    write(stream, b"x").wait().error(E_STATE);
    unsafe { wn_stream_free(stream) };
}

#[test]
fn a_name_that_does_not_resolve_is_a_resolve_error() {
    let stream = connecting(&ConnectOptions::tcp(b"nothing.invalid", 80));
    opened(stream).error(E_RESOLVE);
    unsafe { wn_stream_free(stream) };
}

#[test]
fn a_handshake_nobody_answers_ends_at_the_connect_timeout() {
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let anyone = trust(TRUST_ANYONE, "");
    let mut options = ConnectOptions::tcp(b"127.0.0.1", silent.local_addr().unwrap().port())
        .tls(b"", anyone, b"");
    options.connect_timeout_ms = 50;
    let stream = connecting(&options);
    opened(stream).error(E_CONNECT_TIMEOUT);
    unsafe {
        wn_stream_free(stream);
        wn_trust_free(anyone);
    }
}

#[test]
fn connect_options_are_checked_before_anything_starts() {
    let both = ConnectOptions {
        unix_path: b"/x".as_ptr(),
        unix_path_len: 2,
        ..ConnectOptions::tcp(b"127.0.0.1", 1)
    };
    now(|out| unsafe { wn_stream_connect(&both, out) }).error(E_INVALID);
    now(|out| unsafe { wn_stream_connect(&ConnectOptions::tcp(b"", 1), out) }).error(E_INVALID);
    let roots = trust(TRUST_ROOTS, &identity(&["localhost"]).0);
    let nameless = ConnectOptions::tcp(b"127.0.0.1", 1).tls(b"", roots, b"");
    now(|out| unsafe { wn_stream_connect(&nameless, out) }).error(E_INVALID);
    let alpn =
        ConnectOptions::tcp(b"127.0.0.1", 1).tls(b"localhost", roots, b"\x01\0\0\0\x09\0\0\0h2");
    now(|out| unsafe { wn_stream_connect(&alpn, out) }).error(E_INVALID);
    unsafe { wn_trust_free(roots) };
}

#[test]
fn a_peer_that_resets_ends_the_read_with_the_system_error() {
    let peer = TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = connect(peer.local_addr().unwrap().port());
    let (accepted, _) = peer.accept().unwrap();
    let pending = read(stream, 16);
    socket2::SockRef::from(&accepted)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(accepted);
    let reset = pending.wait().error(E_IO);
    assert_eq!(reset.value, libc::ECONNRESET as u64, "{}", reset.describe());
    unsafe { wn_stream_free(stream) };
}

#[test]
fn unix_sockets_listen_connect_and_name_their_path() {
    let path = socket_path("stream");
    let path_bytes = path.to_str().unwrap().as_bytes();
    let (listener, address) = listener(ListenOptions::unix(path_bytes));
    assert_eq!(address, format!("unix:{}", path.display()));
    let taken =
        now(|out| unsafe { wn_listener_bind(&ListenOptions::unix(path_bytes), out) }).error(E_IO);
    assert_eq!(
        taken.value,
        libc::EADDRINUSE as u64,
        "the path must not exist"
    );

    let accepting = accept(listener);
    let client = connecting(&ConnectOptions::unix(path_bytes));
    let info = opened(client).ok().strings();
    assert_eq!(info[1], address, "the remote address is the path");
    let server = accepting.wait().ok();
    assert_eq!(server.strings()[0], address);
    write(client, b"over unix").wait().ok();
    assert_eq!(read_exactly(server.handle, 9), b"over unix");
    unsafe {
        wn_stream_free(client);
        wn_stream_free(server.handle);
        wn_listener_free(listener);
    }
    assert!(path.exists(), "closing unlinks nothing");
    std::fs::remove_file(path).unwrap();
}

#[test]
fn a_listener_adopts_a_listening_socket() {
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    let (listener, address) = listener(ListenOptions::adopted(socket.into_raw_fd()));
    assert_eq!(address, format!("127.0.0.1:{port}"));
    let accepting = accept(listener);
    let client = connect(port);
    let server = accepting.wait().ok().handle;
    unsafe {
        wn_stream_free(client);
        wn_stream_free(server);
        wn_listener_free(listener);
    }
}

#[test]
fn two_listeners_share_a_port_only_with_reuse_port() {
    let shared = ListenOptions {
        reuse_port: true,
        ..ListenOptions::tcp("127.0.0.1", 0)
    };
    let (first, address) = listener(shared);
    let port = port_of(&address);
    let again = ListenOptions {
        reuse_port: true,
        ..ListenOptions::tcp("127.0.0.1", port)
    };
    let (second, _) = listener(again);
    let alone = now(|out| unsafe { wn_listener_bind(&ListenOptions::tcp("127.0.0.1", port), out) })
        .error(E_IO);
    assert_eq!(alone.value, libc::EADDRINUSE as u64);
    let nowhere = ListenOptions {
        host_len: 0,
        ..ListenOptions::tcp("", 0)
    };
    now(|out| unsafe { wn_listener_bind(&nowhere, out) }).error(E_INVALID);
    unsafe {
        wn_listener_free(first);
        wn_listener_free(second);
    }
}

#[test]
fn an_aborted_listener_cancels_its_accept_and_closes_its_port() {
    let (listener, port) = tcp_listener();
    let accepting = accept(listener);
    unsafe { wn_listener_abort(listener) };
    accepting.wait().error(E_STATE);
    accept(listener).wait().error(E_STATE);
    let stream = connecting(&ConnectOptions::tcp(b"127.0.0.1", port));
    opened(stream).error(E_CONNECT);
    unsafe {
        wn_stream_free(stream);
        wn_listener_free(listener);
    }
}

/// A blocking TLS server for one connection: it reads `expect` bytes, answers `reply`, then
/// closes with or without close_notify.
fn tls_peer(
    chain: &str,
    key: &str,
    expect: usize,
    reply: &'static [u8],
    close_notify: bool,
) -> (u16, std::thread::JoinHandle<Option<Vec<u8>>>) {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            CertificateDer::pem_slice_iter(chain.as_bytes())
                .map(Result::unwrap)
                .collect(),
            PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
        )
        .unwrap();
    config.alpn_protocols = vec![b"second".to_vec(), b"first".to_vec()];
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let thread = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        let connection = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        let mut tls = rustls::StreamOwned::new(connection, socket);
        let mut request = vec![0; expect];
        tls.read_exact(&mut request).ok()?;
        tls.write_all(reply).unwrap();
        tls.flush().unwrap();
        if close_notify {
            tls.conn.send_close_notify();
            // The client may have closed already.
            let _ = tls.conn.complete_io(&mut tls.sock);
        }
        let agreed = tls.conn.alpn_protocol().map(<[u8]>::to_vec);
        // Until the client finished, so the socket closes with nothing unread: a FIN, no reset.
        let _ = std::io::copy(&mut tls.sock, &mut std::io::sink());
        agreed
    });
    (port, thread)
}

#[test]
fn tls_agrees_alpn_and_tells_a_clean_close_from_an_unclean_one() {
    let (chain, key) = identity(&["localhost"]);
    let roots = trust(TRUST_ROOTS, &chain);
    for clean in [true, false] {
        let (port, peer) = tls_peer(&chain, &key, 4, b"pong", clean);
        let alpn = list(&["first", "second"]);
        let stream =
            connecting(&ConnectOptions::tcp(b"127.0.0.1", port).tls(b"localhost", roots, &alpn));
        let info = opened(stream).ok().strings();
        assert_eq!(
            info[2], "second",
            "the server's preference among what was offered"
        );
        write(stream, b"ping").wait().ok();
        assert_eq!(read_exactly(stream, 4), b"pong");
        if clean {
            assert_eq!(
                read(stream, 16).wait().status,
                END,
                "close_notify ends the stream"
            );
        }
        // The peer keeps its socket until ours finished; then it closes, without close_notify
        // when it sent none before.
        finish(stream).ok();
        assert_eq!(peer.join().unwrap().as_deref(), Some(b"second".as_slice()));
        if !clean {
            read(stream, 16).wait().error(E_UNCLEAN_CLOSE);
        }
        unsafe { wn_stream_free(stream) };
    }
    unsafe { wn_trust_free(roots) };
}

#[test]
fn what_a_tls_peer_sent_before_it_closed_is_read_before_its_close() {
    let (chain, key) = identity(&["localhost"]);
    let roots = trust(TRUST_ROOTS, &chain);
    for clean in [true, false] {
        let (port, peer) = tls_peer(&chain, &key, 4, b"pong", clean);
        let alpn = list(&["first", "second"]);
        let stream =
            connecting(&ConnectOptions::tcp(b"127.0.0.1", port).tls(b"localhost", roots, &alpn));
        opened(stream).ok();
        write(stream, b"ping").wait().ok();
        finish(stream).ok();
        // The peer closes once ours finished: its reply and its close then wait together.
        peer.join().unwrap();
        assert_eq!(read(stream, 16).wait().ok().bytes, b"pong");
        let after = read(stream, 16).wait();
        if clean {
            assert_eq!(after.status, END);
        } else {
            after.error(E_UNCLEAN_CLOSE);
        }
        unsafe { wn_stream_free(stream) };
    }
    unsafe { wn_trust_free(roots) };
}

#[test]
fn a_certificate_is_checked_against_the_trust_and_the_name() {
    let (chain, key) = identity(&["localhost"]);
    let roots = trust(TRUST_ROOTS, &chain);
    let anyone = trust(TRUST_ANYONE, "");
    let strangers = trust(TRUST_ROOTS, &identity(&["localhost"]).0);
    let attempt = |name: &[u8], trust: Handle| {
        let (port, peer) = tls_peer(&chain, &key, 1, b"", true);
        let stream = connecting(&ConnectOptions::tcp(b"127.0.0.1", port).tls(name, trust, b""));
        let opened = opened(stream);
        if opened.status == OK {
            write(stream, b"x").wait().ok();
        }
        unsafe { wn_stream_free(stream) };
        peer.join().unwrap();
        opened
    };
    attempt(b"localhost", roots).ok();
    attempt(b"other.example", roots).error(E_CERTIFICATE);
    attempt(b"localhost", strangers).error(E_CERTIFICATE);
    attempt(b"localhost", Handle::NULL).error(E_CERTIFICATE);
    attempt(b"other.example", anyone).ok();
    assert_eq!(
        attempt(b"", anyone).ok().strings()[2],
        "",
        "no name, no ALPN offered"
    );
    now(|out| unsafe { wn_trust_new(TRUST_ROOTS, b"junk".as_ptr(), 4, out) }).error(E_INVALID);
    now(|out| unsafe { wn_trust_new(9, std::ptr::null(), 0, out) }).error(E_INVALID);
    unsafe {
        wn_trust_free(roots);
        wn_trust_free(anyone);
        wn_trust_free(strangers);
    }
}

#[test]
fn a_tls_handshake_with_a_peer_that_speaks_no_tls_is_a_tls_error() {
    let peer = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = peer.local_addr().unwrap().port();
    let thread = std::thread::spawn(move || {
        let (mut socket, _) = peer.accept().unwrap();
        socket
            .write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            .unwrap();
    });
    let anyone = trust(TRUST_ANYONE, "");
    let stream = connecting(&ConnectOptions::tcp(b"127.0.0.1", port).tls(b"", anyone, b""));
    opened(stream).error(E_TLS);
    thread.join().unwrap();
    unsafe {
        wn_stream_free(stream);
        wn_trust_free(anyone);
    }
}

#[test]
fn udp_sends_and_receives_datagrams_truncated_to_what_was_asked() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let connected = now(|out| unsafe {
        wn_udp_connect(
            b"127.0.0.1".as_ptr(),
            9,
            peer.local_addr().unwrap().port(),
            out,
        )
    })
    .ok();
    let udp = connected.handle;
    let local = connected.text();
    assert!(
        local.starts_with("0.0.0.0:") || local.starts_with("127.0.0.1:"),
        "{local}"
    );

    assert!(
        probe(|out, cx, cb| unsafe { wn_udp_receive(udp, 64, out, cx, cb) }).is_none(),
        "nothing arrived yet"
    );
    let receiving = start(|out, cx, cb| unsafe { wn_udp_receive(udp, 64, out, cx, cb) });
    call(|out, cx, cb| unsafe { wn_udp_send(udp, b"ping".as_ptr(), 4, out, cx, cb) }).ok();
    let mut datagram = [0; 16];
    let (len, from) = peer.recv_from(&mut datagram).unwrap();
    assert_eq!(&datagram[..len], b"ping");
    assert_eq!(from.port(), port_of(&local));
    peer.send_to(b"pong", from).unwrap();
    assert_eq!(receiving.wait().ok().bytes, b"pong");

    peer.send_to(b"truncated", from).unwrap();
    peer.send_to(b"", from).unwrap();
    assert_eq!(
        call(|out, cx, cb| unsafe { wn_udp_receive(udp, 5, out, cx, cb) })
            .ok()
            .bytes,
        b"trunc"
    );
    assert_eq!(
        call(|out, cx, cb| unsafe { wn_udp_receive(udp, 5, out, cx, cb) })
            .ok()
            .bytes,
        b"",
        "an empty datagram"
    );

    let receiving = start(|out, cx, cb| unsafe { wn_udp_receive(udp, 64, out, cx, cb) });
    unsafe { wn_udp_abort(udp) };
    receiving.wait().error(E_STATE);
    call(|out, cx, cb| unsafe { wn_udp_send(udp, b"x".as_ptr(), 1, out, cx, cb) }).error(E_STATE);
    unsafe { wn_udp_free(udp) };
    now(|out| unsafe { wn_udp_connect(b"localhost".as_ptr(), 9, 1, out) }).error(E_INVALID);
}

#[test]
fn a_listener_binds_a_name_at_its_first_address() {
    let (listener, address) = listener(ListenOptions::tcp("localhost", 0));
    let port = port_of(&address);
    assert!(
        address == format!("127.0.0.1:{port}") || address == format!("[::1]:{port}"),
        "{address}"
    );
    let accepting = accept(listener);
    let host = address.rsplit_once(':').unwrap().0;
    let stream = connecting(&ConnectOptions::tcp(host.as_bytes(), port));
    opened(stream).ok();
    let accepted = accepting.wait().ok().handle;
    now(|out| unsafe { wn_listener_bind(&ListenOptions::tcp("nothing.invalid", 0), out) })
        .error(E_RESOLVE);
    unsafe {
        wn_stream_free(stream);
        wn_stream_free(accepted);
        wn_listener_free(listener);
    }
}

#[test]
fn a_stream_adopts_a_socket_its_caller_connected() {
    // TCP, with a socket option of the caller's.
    let (listener, port) = tcp_listener();
    let socket = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    socket.set_ttl(42).unwrap();
    let local = socket.local_addr().unwrap().to_string();
    let client = connecting(&ConnectOptions::connected(socket.into_raw_fd()));
    let info = opened(client).ok().strings();
    assert_eq!(info, [local, format!("127.0.0.1:{port}"), String::new()]);
    let server = accept(listener).wait().ok().handle;
    write(client, b"over an adopted socket").wait().ok();
    assert_eq!(read_exactly(server, 22), b"over an adopted socket");
    write(server, b"and back").wait().ok();
    assert_eq!(read_exactly(client, 8), b"and back");
    unsafe {
        wn_stream_free(client);
        wn_stream_free(server);
        wn_listener_free(listener);
    }

    // A Unix socket.
    let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
    let client = connecting(&ConnectOptions::connected(ours.into_raw_fd()));
    opened(client).ok();
    (&theirs).write_all(b"unix").unwrap();
    assert_eq!(read_exactly(client, 4), b"unix");
    unsafe { wn_stream_free(client) };

    // TLS runs over it, and the connect timeout bounds the handshake.
    let (chain, key) = identity(&["localhost"]);
    let roots = trust(TRUST_ROOTS, &chain);
    let (port, peer) = tls_peer(&chain, &key, 4, b"pong", true);
    let socket = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    let client =
        connecting(&ConnectOptions::connected(socket.into_raw_fd()).tls(b"localhost", roots, b""));
    opened(client).ok();
    write(client, b"ping").wait().ok();
    assert_eq!(read_exactly(client, 4), b"pong");
    unsafe { wn_stream_free(client) };
    peer.join().unwrap();
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let socket = std::net::TcpStream::connect(silent.local_addr().unwrap()).unwrap();
    let mut options = ConnectOptions::connected(socket.into_raw_fd()).tls(b"localhost", roots, b"");
    options.connect_timeout_ms = 50;
    let client = connecting(&options);
    opened(client).error(E_CONNECT_TIMEOUT);
    unsafe {
        wn_stream_free(client);
        wn_trust_free(roots);
    }
}

/// On Linux, where a Unix socket holds this much for a reader that has not come yet (macOS's
/// holds 8 KiB).
#[cfg(target_os = "linux")]
#[test]
fn a_read_takes_all_that_waits_up_to_what_was_asked() {
    let (ours, mut theirs) = std::os::unix::net::UnixStream::pair().unwrap();
    let stream = connecting(&ConnectOptions::connected(ours.into_raw_fd()));
    opened(stream).ok();
    let sent = vec![7u8; 100 * 1024];
    theirs.write_all(&sent).unwrap();
    assert_eq!(read(stream, 1 << 20).wait().ok().bytes.len(), sent.len());
    theirs.write_all(&sent).unwrap();
    assert_eq!(read(stream, 60_000).wait().ok().bytes.len(), 60_000);
    assert_eq!(
        read(stream, usize::MAX).wait().ok().bytes.len(),
        sent.len() - 60_000
    );
    theirs.write_all(b"little").unwrap();
    assert_eq!(read(stream, 1 << 20).wait().ok().bytes, b"little");
    unsafe { wn_stream_free(stream) };
}

/// A pair of connected sockets: the descriptor to hand over, and the other end with a bound
/// on its reads (set now: macOS refuses the option on a socket whose peer left).
fn handed_over() -> (std::os::fd::RawFd, std::os::unix::net::UnixStream) {
    let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
    theirs
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    (ours.into_raw_fd(), theirs)
}

/// Whether the other end of `theirs` was closed: a read ends at once.
fn closed_by_its_owner(mut theirs: std::os::unix::net::UnixStream) -> bool {
    matches!(theirs.read(&mut [0; 1]), Ok(0))
}

#[test]
fn a_descriptor_handed_over_is_closed_when_the_call_fails() {
    // Not connected, not a stream, or beside another way to say where: refused, and closed.
    let unconnected = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None);
    let options = ConnectOptions::connected(unconnected.unwrap().into_raw_fd());
    now(|out| unsafe { wn_stream_connect(&options, out) }).error(E_INVALID);
    let datagram = UdpSocket::bind("127.0.0.1:0").unwrap();
    datagram.connect("127.0.0.1:9").unwrap();
    let options = ConnectOptions::connected(datagram.into_raw_fd());
    now(|out| unsafe { wn_stream_connect(&options, out) }).error(E_INVALID);

    let (ours, theirs) = handed_over();
    let both = ConnectOptions {
        connected_socket: ours,
        ..ConnectOptions::tcp(b"127.0.0.1", 1)
    };
    now(|out| unsafe { wn_stream_connect(&both, out) }).error(E_INVALID);
    assert!(closed_by_its_owner(theirs));

    let (ours, theirs) = handed_over();
    let roots = trust(TRUST_ROOTS, &identity(&["localhost"]).0);
    let nameless = ConnectOptions::connected(ours).tls(b"", roots, b"");
    now(|out| unsafe { wn_stream_connect(&nameless, out) }).error(E_INVALID);
    assert!(closed_by_its_owner(theirs));
    unsafe { wn_trust_free(roots) };

    // The listener's rule is the same: here the descriptor comes beside a host.
    let (ours, theirs) = handed_over();
    let both = ListenOptions {
        listening_socket: ours,
        ..ListenOptions::tcp("127.0.0.1", 0)
    };
    now(|out| unsafe { wn_listener_bind(&both, out) }).error(E_INVALID);
    assert!(closed_by_its_owner(theirs));

    // -1 is none, 0 is a descriptor like any other: beside a host it is refused.
    let none = ConnectOptions {
        connected_socket: -1,
        ..ConnectOptions::unix(b"")
    };
    now(|out| unsafe { wn_stream_connect(&none, out) }).error(E_INVALID);
}
