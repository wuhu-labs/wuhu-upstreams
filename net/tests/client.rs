//! The HTTP client against this crate's own server, over TCP, TLS and Unix sockets.

mod common;

use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::Arc,
    time::{Duration, Instant},
};

use common::*;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

fn plain() -> (TestServer, Handle) {
    (
        serve(ServerConfig::local()),
        ClientConfig::new(Handle::NULL).client(),
    )
}

fn url(server: &TestServer, target: &str) -> String {
    format!("http://127.0.0.1:{}{target}", server.port)
}

/// Whether a later exchange comes on `connection`. The pool takes a connection back a moment
/// after its last byte was read, so the very next exchange may still open another.
fn reused(client: Handle, server: &TestServer, url: &str, connection: u64) -> bool {
    (0..20).any(|_| round_trip(client, server, url) == connection)
}

#[test]
fn a_request_crosses_and_its_response_comes_back_whole() {
    let (server, client) = plain();
    let exchange = Ask::new(
        "GET",
        &url(&server, "/a/b?c=d"),
        &["x-one", "1", "X-One", "2"],
    )
    .send(client);
    let request = server.request();
    assert!(
        probe(|out, cx, cb| unsafe { wn_exchange_head(exchange.0, out, cx, cb) }).is_none(),
        "no head before the server answered"
    );
    assert_eq!(request.head[..3], ["GET", "/a/b?c=d", "HTTP/1.1"]);
    assert_eq!(
        request.head[3..],
        [
            "x-one",
            "1",
            "x-one",
            "2",
            "host",
            &format!("127.0.0.1:{}", server.port)
        ]
    );
    assert!(!request.has_body);
    exchange.read().wait().error(E_STATE);

    let head = list(&[
        "Fine By Me",
        "content-type",
        "text/plain",
        "x-two",
        "a",
        "x-two",
        "b",
    ]);
    now(|out| unsafe {
        wn_request_respond(
            request.request,
            200,
            head.as_ptr(),
            head.len(),
            b"hello".as_ptr(),
            5,
            out,
        )
    })
    .ok();
    request.free();
    let answered = exchange.answered();
    assert_eq!(
        (answered.status, answered.version, answered.reason.as_str()),
        (200, 11, "Fine By Me")
    );
    assert_eq!(answered.header("content-type"), Some("text/plain"));
    assert_eq!(answered.header("content-length"), Some("5"));
    let twos: Vec<&str> = answered
        .headers
        .chunks(2)
        .filter(|pair| pair[0] == "x-two")
        .map(|pair| pair[1].as_str())
        .collect();
    assert_eq!(twos, ["a", "b"]);
    exchange.head().wait().error(E_STATE);
    assert_eq!(exchange.body(), b"hello");
    exchange.read().wait().status(END);
    exchange.free();

    assert!(
        reused(client, &server, &url(&server, "/again"), request.connection),
        "an exchange read to its end gives its connection back"
    );
    unsafe { wn_client_free(client) };
    server.event(CONNECTION_CLOSED);
    server.free();
}

#[test]
fn a_standard_reason_phrase_and_an_empty_body_cross() {
    let (server, client) = plain();
    let exchange = Ask::new("HEAD", &url(&server, "/"), &[]).send(client);
    let request = server.request();
    request.respond(404, &["content-length", "12"], b"").ok();
    request.free();
    let answered = exchange.answered();
    assert_eq!(
        (answered.status, answered.reason.as_str()),
        (404, "Not Found")
    );
    assert_eq!(answered.header("content-length"), Some("12"));
    exchange.read().wait().status(END);
    exchange.free();
    unsafe { wn_client_free(client) };
    server.free();
}

#[test]
fn a_request_body_goes_whole_or_streamed_and_is_framed_by_what_is_known() {
    let (server, client) = plain();
    let target = url(&server, "/upload");

    let exchange = Ask::new("POST", &target, &[]).body(b"hello").send(client);
    let request = server.request();
    assert!(request.has_body);
    assert_eq!(request.header("content-length"), Some("5"));
    assert_eq!(request.body(), b"hello");
    request.respond(200, &[], b"").ok();
    request.free();
    exchange.write(b"x").wait().error(E_STATE);
    exchange.finish();
    assert_eq!(exchange.answered().status, 200);
    exchange.free();

    let exchange = Ask::new("PUT", &target, &[]).stream(6).send(client);
    exchange.write(b"abc").wait().ok();
    let request = server.request();
    assert_eq!(request.header("content-length"), Some("6"));
    assert_eq!(request.header("transfer-encoding"), None);
    exchange.write(b"def").wait().ok();
    exchange.finish();
    assert_eq!(request.body(), b"abcdef");
    request.respond(200, &[], b"").ok();
    request.free();
    assert_eq!(exchange.answered().status, 200);
    exchange.free();

    let exchange = Ask::new("POST", &target, &[]).stream(-1).send(client);
    let request = server.request();
    assert_eq!(request.header("content-length"), None);
    assert_eq!(request.header("transfer-encoding"), Some("chunked"));
    exchange.write(b"one").wait().ok();
    assert_eq!(request.read().wait().ok().bytes, b"one");
    exchange.write(b"").wait().ok();
    exchange.write(b"two").wait().ok();
    exchange.finish();
    exchange.write(b"late").wait().error(E_STATE);
    assert_eq!(request.body(), b"two");
    request.respond(200, &[], b"").ok();
    request.free();
    assert_eq!(exchange.answered().status, 200);
    exchange.free();

    unsafe { wn_client_free(client) };
    server.free();
}

#[test]
fn https_speaks_http2_by_alpn_and_http1_when_told() {
    let (server, roots) = secure();
    let client = ClientConfig::new(roots).client();
    let exchange = Ask::new("POST", &secure_url(&server, "/p?q"), &["x-a", "b"])
        .body(b"ping")
        .send(client);
    let request = server.request();
    assert_eq!(request.head[..3], ["POST", "/p?q", "HTTP/2.0"]);
    assert_eq!(
        request.header("host"),
        Some(format!("localhost:{}", server.port).as_str()),
        "the authority arrives as a host header"
    );
    assert_eq!(request.header("x-a"), Some("b"));
    assert_eq!(request.body(), b"ping");
    request.respond(200, &["x-c", "d"], b"pong").ok();
    request.free();
    let answered = exchange.answered();
    assert_eq!(
        (answered.status, answered.version, answered.reason.as_str()),
        (200, 20, "")
    );
    assert_eq!(answered.header("x-c"), Some("d"));
    assert_eq!(exchange.body(), b"pong");
    exchange.free();
    // One connection carries every exchange of the origin.
    for _ in 0..3 {
        assert_eq!(
            round_trip(client, &server, &secure_url(&server, "/")),
            request.connection
        );
    }

    let old = ClientConfig {
        http1_only: true,
        ..ClientConfig::new(roots)
    }
    .client();
    let exchange = Ask::get(&secure_url(&server, "/old")).send(old);
    let request = server.request();
    assert_eq!(request.head[..3], ["GET", "/old", "HTTP/1.1"]);
    request.respond(200, &[], b"").ok();
    request.free();
    let answered = exchange.answered();
    assert_eq!(
        (answered.status, answered.version, answered.reason.as_str()),
        (200, 11, "OK")
    );
    exchange.free();

    unsafe {
        wn_client_free(client);
        wn_client_free(old);
        wn_trust_free(roots);
    }
    server.free();
}

#[test]
fn a_certificate_is_checked_against_the_trust_and_the_urls_name() {
    let (server, roots) = secure();
    let by_address = format!("https://127.0.0.1:{}/", server.port);

    let strangers = trust(TRUST_ROOTS, &identity(&["localhost"]).0);
    let client = ClientConfig::new(strangers).client();
    let exchange = Ask::get(&secure_url(&server, "/")).send(client);
    exchange.head().wait().error(E_CERTIFICATE);
    exchange.head().wait().error(E_CERTIFICATE);
    exchange.free();
    unsafe { wn_client_free(client) };

    let client = ClientConfig::new(roots).client();
    let exchange = Ask::get(&by_address).send(client);
    exchange.head().wait().error(E_CERTIFICATE);
    exchange.free();
    unsafe { wn_client_free(client) };

    let anyone = trust(TRUST_ANYONE, "");
    let client = ClientConfig::new(anyone).client();
    round_trip(client, &server, &by_address);
    assert!(server.no_request());
    unsafe {
        wn_client_free(client);
        wn_trust_free(anyone);
        wn_trust_free(strangers);
        wn_trust_free(roots);
    }
    server.free();
}

#[cfg(unix)]
#[test]
fn a_request_goes_to_a_unix_socket_with_the_urls_host_and_target() {
    let path = socket_path("client");
    let path_bytes = path.to_str().unwrap().as_bytes().to_vec().leak();
    let server = serve(ServerConfig {
        host_len: 0,
        unix_path: path_bytes.as_ptr(),
        unix_path_len: path_bytes.len(),
        ..ServerConfig::local()
    });
    let client = ClientConfig::new(Handle::NULL).client();
    let exchange = Ask::get("http://example.test:81/x?y")
        .unix(path_bytes)
        .send(client);
    let request = server.request();
    assert_eq!(request.head[..3], ["GET", "/x?y", "HTTP/1.1"]);
    assert_eq!(request.header("host"), Some("example.test:81"));
    request.respond(200, &[], b"unix").ok();
    request.free();
    assert_eq!(exchange.answered().status, 200);
    assert_eq!(exchange.body(), b"unix");
    exchange.free();

    let given = Ask::new("GET", "http://example.test", &["Host", "other.test"]).unix(path_bytes);
    let exchange = given.send(client);
    let request = server.request();
    assert_eq!(request.head[..3], ["GET", "/", "HTTP/1.1"]);
    assert_eq!(request.header("host"), Some("other.test"));
    request.respond(204, &[], b"").ok();
    request.free();
    assert_eq!(exchange.answered().status, 204);
    exchange.free();

    Ask::get("https://example.test/")
        .unix(path_bytes)
        .try_send(client)
        .error(E_INVALID);
    let nowhere = Ask::get("http://example.test/")
        .unix(b"/nonexistent/wn.sock")
        .send(client);
    let refused = nowhere.head().wait().error(E_CONNECT);
    assert_eq!(refused.value, libc::ENOENT as u64);
    nowhere.free();

    unsafe { wn_client_free(client) };
    server.free();
    std::fs::remove_file(path).unwrap();
}

#[test]
fn a_pinned_host_goes_to_its_address_under_its_own_name() {
    let (chain, key) = identity(&["pinned.test"]);
    let server = serve(ServerConfig::local().tls(identities(&[&chain, &key])));
    let roots = trust(TRUST_ROOTS, &chain);
    let target = format!("https://pinned.test:{}/", server.port);

    let client = ClientConfig::new(roots)
        .pinned(&["Pinned.Test", "127.0.0.1"])
        .client();
    let exchange = Ask::get(&target).send(client);
    let request = server.request();
    assert_eq!(
        request.header("host"),
        Some(format!("pinned.test:{}", server.port).as_str())
    );
    request.respond(200, &[], b"").ok();
    request.free();
    assert_eq!(exchange.answered().status, 200);
    exchange.free();
    // Whatever the case of either spelling.
    let shouted = format!("https://PINNED.Test:{}/", server.port);
    let exchange = Ask::get(&shouted).send(client);
    let request = server.request();
    request.respond(204, &[], b"").ok();
    request.free();
    assert_eq!(exchange.answered().status, 204);
    exchange.free();
    unsafe { wn_client_free(client) };

    let client = ClientConfig::new(roots).client();
    let unresolved = Ask::get("http://nothing.invalid/").send(client);
    unresolved.head().wait().error(E_RESOLVE);
    unresolved.free();
    unsafe { wn_client_free(client) };

    for pairs in [&["pinned.test"][..], &["pinned.test", "localhost"]] {
        let config = ClientConfig::new(roots).pinned(pairs);
        now(|out| unsafe { wn_client_new(&config, out) }).error(E_INVALID);
    }
    unsafe { wn_trust_free(roots) };
    server.free();
}

#[test]
fn a_head_the_library_cannot_send_starts_nothing() {
    let (server, client) = plain();
    let good = url(&server, "/");
    for ask in [
        Ask::new("GET", "/relative", &[]),
        Ask::new("GET", "ftp://127.0.0.1/", &[]),
        Ask::new("GET", "http:///nohost", &[]),
        Ask::new("GET", "http://exa mple.test/", &[]),
        Ask::new("G ET", &good, &[]),
        Ask::new("GET", &good, &["bad name", "x"]),
        Ask::new("GET", &good, &["name", "line\nbreak"]),
        Ask::new("GET", &good, &["name"]),
        Ask {
            head: list(&["GET"]),
            ..Ask::default()
        },
        Ask {
            head: vec![1, 2, 3],
            ..Ask::default()
        },
    ] {
        let refused = ask.try_send(client).error(E_INVALID);
        assert_eq!(refused.handle, Handle::NULL);
    }
    let options = RequestOptions {
        head: std::ptr::null(),
        head_len: 0,
        unix_path: std::ptr::null(),
        unix_path_len: 0,
        head_timeout_ms: 0,
        read_timeout_ms: 0,
        body_kind: 7,
        body: std::ptr::null(),
        body_len: 0,
        body_length: 0,
    };
    now(|out| unsafe { wn_client_send(client, &options, out) }).error(E_INVALID);
    now(|out| unsafe { wn_client_send(client, std::ptr::null(), out) }).error(E_INVALID);
    now(|out| unsafe { wn_client_new(std::ptr::null(), out) }).error(E_INVALID);
    assert!(server.no_request());
    assert_eq!(server.connections(), 0);
    unsafe { wn_client_free(client) };
    server.free();
}

/// An upload nobody reads stalls, and goes on when the server reads.
fn upload_stalls(server: TestServer, client: Handle, target: &str) {
    let exchange = Ask::new("POST", target, &[]).stream(-1).send(client);
    let request = server.request();
    let chunk = vec![b'u'; 256 * 1024];
    let mut written = 0usize;
    // hyper takes a chunk whenever its own buffer has room, so a write that is pending for a
    // moment proves nothing: the stall is the write that stays pending while nobody reads.
    let stalled = loop {
        let writing = exchange.write(&chunk);
        written += chunk.len();
        if writing.wait_for(Duration::from_millis(100)).is_none() {
            break writing;
        }
        writing.wait().ok();
        assert!(written < (1 << 30), "the connection never pushed back");
    };
    exchange.write(b"x").wait().error(E_BUSY);
    let mut read = 0;
    while read < written {
        let got = request.read().wait().ok();
        assert!(got.bytes.iter().all(|byte| *byte == b'u'));
        read += got.bytes.len();
    }
    stalled.wait().ok();
    exchange.finish();
    request.read().wait().status(END);
    request.respond(200, &[], b"").ok();
    request.free();
    assert_eq!(exchange.answered().status, 200);
    exchange.free();
    unsafe { wn_client_free(client) };
    server.free();
}

/// A download nobody reads stalls the server's writes, and goes on when the client reads.
fn download_stalls(server: TestServer, client: Handle, target: &str) {
    let exchange = Ask::get(target).send(client);
    let request = server.request();
    request.respond_stream(200, &[], -1).ok();
    exchange.answered();
    let chunk = vec![b'd'; 256 * 1024];
    let mut written = 0usize;
    let stalled = loop {
        let writing = request.write(&chunk);
        written += chunk.len();
        if writing.wait_for(Duration::from_millis(100)).is_none() {
            break writing;
        }
        writing.wait().ok();
        assert!(written < (1 << 30), "the connection never pushed back");
    };
    let mut read = 0;
    while read < written {
        let got = exchange.read().wait().ok();
        assert!(got.bytes.iter().all(|byte| *byte == b'd'));
        read += got.bytes.len();
    }
    stalled.wait().ok();
    request.finish();
    request.free();
    exchange.read().wait().status(END);
    exchange.free();
    unsafe { wn_client_free(client) };
    server.free();
}

#[test]
fn a_streamed_upload_stalls_until_the_server_reads() {
    let (server, client) = plain();
    let target = url(&server, "/");
    upload_stalls(server, client, &target);
    let (server, roots) = secure();
    let target = secure_url(&server, "/");
    upload_stalls(server, ClientConfig::new(roots).client(), &target);
}

#[test]
fn a_download_stalls_the_server_until_the_client_reads() {
    let (server, client) = plain();
    let target = url(&server, "/");
    download_stalls(server, client, &target);
    let (server, roots) = secure();
    let target = secure_url(&server, "/");
    download_stalls(server, ClientConfig::new(roots).client(), &target);
}

#[test]
fn a_head_that_does_not_come_ends_the_exchange_at_the_head_timeout() {
    let (server, client) = plain();
    let started = Instant::now();
    let exchange = Ask::get(&url(&server, "/")).timeouts(100, 0).send(client);
    let request = server.request();
    exchange.head().wait().error(E_DEADLINE);
    assert!(started.elapsed() >= Duration::from_millis(100));
    server.cancelled(request.number);
    exchange.head().wait().error(E_DEADLINE);
    exchange.read().wait().error(E_DEADLINE);
    request.free();
    exchange.free();

    // The body is not bounded by it.
    let exchange = Ask::get(&url(&server, "/")).timeouts(100, 0).send(client);
    let request = server.request();
    request.respond_stream(200, &[], -1).ok();
    exchange.answered();
    let reading = exchange.read();
    assert!(reading.wait_for(Duration::from_millis(300)).is_none());
    request.write(b"late").wait().ok();
    assert_eq!(reading.wait().ok().bytes, b"late");
    request.finish();
    request.free();
    exchange.read().wait().status(END);
    exchange.free();

    unsafe { wn_client_free(client) };
    server.free();
}

#[test]
fn a_wait_for_the_response_is_bounded_by_the_read_timeout() {
    let (server, client) = plain();
    let exchange = Ask::get(&url(&server, "/")).timeouts(0, 100).send(client);
    let request = server.request();
    assert!(
        probe(|out, cx, cb| unsafe { wn_exchange_head(exchange.0, out, cx, cb) }).is_none(),
        "a probe waits for nothing"
    );
    let started = Instant::now();
    exchange.head().wait().error(E_READ_TIMEOUT);
    assert!(started.elapsed() >= Duration::from_millis(100));
    server.cancelled(request.number);
    exchange.head().wait().error(E_READ_TIMEOUT);
    request.free();
    exchange.free();

    let exchange = Ask::get(&url(&server, "/")).timeouts(0, 100).send(client);
    let request = server.request();
    request.respond_stream(200, &[], -1).ok();
    request.write(b"one").wait().ok();
    exchange.answered();
    assert_eq!(exchange.read().wait().ok().bytes, b"one");
    // Nothing is timed while no call is pending.
    std::thread::sleep(Duration::from_millis(300));
    request.write(b"two").wait().ok();
    assert_eq!(exchange.read().wait().ok().bytes, b"two");
    let started = Instant::now();
    exchange.read().wait().error(E_READ_TIMEOUT);
    assert!(started.elapsed() >= Duration::from_millis(100));
    server.cancelled(request.number);
    exchange.read().wait().error(E_READ_TIMEOUT);
    request.free();
    exchange.free();

    unsafe { wn_client_free(client) };
    server.free();
}

#[test]
fn a_connection_that_cannot_be_made_fails_the_head() {
    let (_refusing, port) = refusing_port();
    let client = ClientConfig::new(Handle::NULL).client();
    let exchange = Ask::new("POST", &format!("http://127.0.0.1:{port}/"), &[])
        .stream(-1)
        .send(client);
    let refused = exchange.head().wait().error(E_CONNECT);
    assert_eq!(refused.value, errno::REFUSED);
    exchange.write(b"x").wait().error(E_CLOSED);
    exchange.free();
    unsafe { wn_client_free(client) };

    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let anyone = trust(TRUST_ANYONE, "");
    let client = ClientConfig {
        connect_timeout_ms: 50,
        ..ClientConfig::new(anyone)
    }
    .client();
    let target = format!("https://127.0.0.1:{}/", silent.local_addr().unwrap().port());
    let exchange = Ask::get(&target).send(client);
    exchange.head().wait().error(E_CONNECT_TIMEOUT);
    exchange.free();
    unsafe {
        wn_client_free(client);
        wn_trust_free(anyone);
    }
}

#[test]
fn an_abort_ends_the_exchange_and_closes_its_http1_connection() {
    let (server, client) = plain();
    let exchange = Ask::new("POST", &url(&server, "/"), &[])
        .stream(-1)
        .send(client);
    let request = server.request();
    request.respond_stream(200, &[], -1).ok();
    request.write(b"one").wait().ok();
    exchange.answered();
    assert_eq!(exchange.read().wait().ok().bytes, b"one");
    let reading = exchange.read();
    // An HTTP/1.1 server learns that its peer left when it reads or writes.
    let uploaded = request.read();
    assert!(reading.pending() && uploaded.pending());
    exchange.abort();
    reading.wait().error(E_STATE);
    exchange.read().wait().error(E_STATE);
    exchange.head().wait().error(E_STATE);
    exchange.write(b"x").wait().error(E_STATE);
    exchange.abort();
    uploaded.wait().error(E_CLOSED);
    server.cancelled(request.number);
    server.event(CONNECTION_CLOSED);
    request.free();
    exchange.free();
    unsafe { wn_client_free(client) };
    server.free();
}

#[test]
fn an_abort_over_http2_resets_the_stream_and_keeps_the_connection() {
    let (server, roots) = secure();
    let client = ClientConfig::new(roots).client();
    let target = secure_url(&server, "/");

    // Before the head.
    let exchange = Ask::get(&target).send(client);
    let request = server.request();
    let heading = exchange.head();
    assert!(heading.pending());
    exchange.abort();
    heading.wait().error(E_STATE);
    server.cancelled(request.number);
    request.free();
    exchange.free();

    // Under a body in each direction.
    let exchange = Ask::new("POST", &target, &[]).stream(-1).send(client);
    let second = server.request();
    assert_eq!(second.connection, request.connection);
    second.respond_stream(200, &[], -1).ok();
    second.write(b"one").wait().ok();
    exchange.answered();
    assert_eq!(exchange.read().wait().ok().bytes, b"one");
    let reading = exchange.read();
    let uploaded = second.read();
    assert!(reading.pending() && uploaded.pending());
    exchange.abort();
    reading.wait().error(E_STATE);
    uploaded.wait().error(E_CLOSED);
    server.cancelled(second.number);
    second.free();
    exchange.free();

    assert_eq!(server.connections(), 1);
    assert_eq!(round_trip(client, &server, &target), request.connection);
    unsafe {
        wn_client_free(client);
        wn_trust_free(roots);
    }
    server.free();
}

#[test]
fn freeing_an_exchange_not_read_to_its_end_aborts_it() {
    let (server, client) = plain();
    let exchange = Ask::get(&url(&server, "/")).send(client);
    let request = server.request();
    let heading = exchange.head();
    assert!(heading.pending());
    exchange.free();
    heading.wait().status(CANCELLED);
    server.cancelled(request.number);
    request.free();
    let (closed, _) = server.event(CONNECTION_CLOSED);
    assert_eq!(closed, request.connection);

    let exchange = Ask::get(&url(&server, "/")).send(client);
    let request = server.request();
    request.respond_stream(200, &[], -1).ok();
    request.write(b"one").wait().ok();
    exchange.answered();
    assert_eq!(exchange.read().wait().ok().bytes, b"one");
    let reading = exchange.read();
    assert!(reading.pending());
    exchange.free();
    reading.wait().status(CANCELLED);
    server.cancelled(request.number);
    request.free();
    let (closed, _) = server.event(CONNECTION_CLOSED);
    assert_eq!(closed, request.connection);

    unsafe { wn_client_free(client) };
    server.free();
}

#[test]
fn a_cancelled_wait_loses_nothing_of_the_response() {
    let (server, client) = plain();
    let exchange = Ask::get(&url(&server, "/")).send(client);
    let request = server.request();
    let heading = exchange.head();
    assert!(heading.pending());
    unsafe { wn_cancel(exchange.0, IN) };
    heading.wait().status(CANCELLED);
    request.respond_stream(200, &["x-kept", "yes"], -1).ok();
    assert_eq!(exchange.answered().header("x-kept"), Some("yes"));

    let reading = exchange.read();
    assert!(reading.pending());
    unsafe { wn_cancel(exchange.0, IN) };
    reading.wait().status(CANCELLED);
    request.write(b"kept").wait().ok();
    request.finish();
    request.free();
    assert_eq!(exchange.body(), b"kept");
    exchange.free();
    unsafe { wn_client_free(client) };
    server.free();
}

#[test]
fn an_unused_connection_is_closed_at_the_pool_idle_timeout_or_at_once_without_one() {
    let server = serve(ServerConfig::local());
    let target = url(&server, "/");

    let client = ClientConfig {
        pool_idle_timeout_ms: 100,
        ..ClientConfig::new(Handle::NULL)
    }
    .client();
    let first = round_trip(client, &server, &target);
    let started = Instant::now();
    let (closed, _) = server.event(CONNECTION_CLOSED);
    assert_eq!(closed, first);
    assert!(started.elapsed() >= Duration::from_millis(50));
    assert_ne!(round_trip(client, &server, &target), first);
    unsafe { wn_client_free(client) };
    server.event(CONNECTION_CLOSED);

    for config in [
        ClientConfig {
            pool_idle_timeout_ms: 0,
            ..ClientConfig::new(Handle::NULL)
        },
        ClientConfig {
            pool_max_idle_per_origin: 0,
            ..ClientConfig::new(Handle::NULL)
        },
    ] {
        let client = config.client();
        let only = round_trip(client, &server, &target);
        let (closed, _) = server.event(CONNECTION_CLOSED);
        assert_eq!(closed, only);
        unsafe { wn_client_free(client) };
    }
    assert!(eventually(Duration::from_secs(10), || server.connections() == 0));
    server.free();
}

#[test]
fn a_freed_client_lets_an_exchange_in_flight_end() {
    let (server, client) = plain();
    let idle = round_trip(client, &server, &url(&server, "/idle"));
    let exchange = Ask::new("POST", &url(&server, "/busy"), &[])
        .stream(-1)
        .send(client);
    let request = server.request();
    unsafe { wn_client_free(client) };
    if request.connection != idle {
        let (closed, _) = server.event(CONNECTION_CLOSED);
        assert_eq!(closed, idle, "the idle connection closes with the client");
    }
    exchange.write(b"still").wait().ok();
    exchange.finish();
    assert_eq!(request.body(), b"still");
    request.respond(200, &[], b"here").ok();
    request.free();
    assert_eq!(exchange.answered().status, 200);
    assert_eq!(exchange.body(), b"here");
    exchange.free();
    let (closed, _) = server.event(CONNECTION_CLOSED);
    assert_eq!(closed, request.connection);
    server.free();
}

/// A TLS peer that agrees on h2, sends its SETTINGS and then only reads: it acknowledges no
/// PING.
fn silent_http2_peer(chain: &str, key: &str) -> u16 {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            CertificateDer::pem_slice_iter(chain.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
            PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
        )
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        let connection = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        let mut tls = rustls::StreamOwned::new(connection, socket);
        // An empty SETTINGS frame.
        tls.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).unwrap();
        tls.flush().unwrap();
        let mut sink = [0u8; 4096];
        while tls.read(&mut sink).is_ok_and(|read| read > 0) {}
    });
    port
}

#[test]
fn an_http2_connection_that_acknowledges_no_ping_is_closed() {
    let (chain, key) = identity(&["localhost"]);
    let port = silent_http2_peer(&chain, &key);
    let roots = trust(TRUST_ROOTS, &chain);
    let client = ClientConfig {
        http2_keepalive_interval_ms: 100,
        http2_keepalive_timeout_ms: 100,
        ..ClientConfig::new(roots)
    }
    .pinned(&["localhost", "127.0.0.1"])
    .client();
    let started = Instant::now();
    let exchange = Ask::get(&format!("https://localhost:{port}/")).send(client);
    exchange.head().wait().error(E_CLOSED);
    assert!(started.elapsed() >= Duration::from_millis(200));
    exchange.free();
    unsafe {
        wn_client_free(client);
        wn_trust_free(roots);
    }
}
