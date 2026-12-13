//! WebSockets between this crate's client and its server.

mod common;

use std::{
    ffi::c_void,
    io::{Read, Write},
    net::TcpListener,
    sync::mpsc,
    time::Duration,
};

use common::*;

/// A client's socket and the server's, opened over a plain connection.
fn pair_over(
    server: &TestServer,
    client: WebSocketConfig,
    served: WebSocketConfig,
) -> (Socket, Socket) {
    let mut dialing = Dialing::new(&format!("ws://127.0.0.1:{}/socket", server.port), &[]);
    dialing.config = client;
    let ours = dialing.connect();
    let request = server.request();
    let theirs = request.upgrade(&[], served);
    request.free();
    ours.opened().wait().ok();
    theirs.opened().wait().ok();
    (ours, theirs)
}

fn sockets() -> (TestServer, Socket, Socket) {
    let server = serve(ServerConfig::local());
    let (ours, theirs) = pair_over(&server, WebSocketConfig::roomy(), WebSocketConfig::roomy());
    (server, ours, theirs)
}

#[test]
fn a_handshake_opens_both_ends_and_messages_cross_both_ways() {
    let server = serve(ServerConfig::local());
    let url = format!("ws://127.0.0.1:{}/chat?room=1", server.port);
    let ours = Dialing::new(&url, &["sec-websocket-protocol", "a, b", "x-token", "t"]).connect();
    let opening = ours.opened();
    let request = server.request();
    assert_eq!(request.head[..3], ["GET", "/chat?room=1", "HTTP/1.1"]);
    assert_eq!(
        request.header("host"),
        Some(format!("127.0.0.1:{}", server.port).as_str())
    );
    assert_eq!(request.header("upgrade"), Some("websocket"));
    assert_eq!(request.header("sec-websocket-version"), Some("13"));
    assert_eq!(request.header("sec-websocket-protocol"), Some("a, b"));
    assert_eq!(request.header("x-token"), Some("t"));
    assert!(request.header("sec-websocket-key").is_some());
    assert!(opening.unanswered(), "not open before the server answered");

    let theirs = request.upgrade(&["sec-websocket-protocol", "b"], WebSocketConfig::roomy());
    request
        .try_upgrade(&[], WebSocketConfig::roomy())
        .error(E_STATE);
    request.respond(200, &[], b"").error(E_STATE);
    request.free();
    let opened = opening.wait().ok();
    let headers = opened.strings();
    let protocol = headers
        .chunks(2)
        .find(|pair| pair[0] == "sec-websocket-protocol");
    assert_eq!(protocol.map(|pair| pair[1].as_str()), Some("b"));
    assert_eq!(theirs.opened().wait().ok().strings(), [""; 0]);
    assert_eq!(
        ours.opened().wait().ok().strings(),
        headers,
        "asked again, answered again"
    );
    assert_eq!(server.connections(), 1);

    ours.send(TEXT, "héllo".as_bytes()).wait().ok();
    assert_eq!(theirs.message(), (TEXT, "héllo".as_bytes().to_vec()));
    theirs.send(BINARY, &[0, 159, 255]).wait().ok();
    assert_eq!(ours.message(), (BINARY, vec![0, 159, 255]));
    ours.send(BINARY, b"").wait().ok();
    assert_eq!(theirs.message(), (BINARY, Vec::new()));
    let large: Vec<u8> = (0..3_000_000u32).map(|n| (n % 251) as u8).collect();
    let sending = ours.send(BINARY, &large);
    assert_eq!(theirs.message(), (BINARY, large.clone()));
    sending.wait().ok();
    let sending = theirs.send(BINARY, &large);
    assert_eq!(ours.message(), (BINARY, large));
    sending.wait().ok();

    // The close handshake, begun by the client.
    let waiting = theirs.receive();
    let closing = ours.close(1000, "bye");
    let ended = waiting.wait().status(END);
    assert_eq!((ended.code, ended.text().as_str()), (1000, "bye"));
    closing.wait().ok();
    let ended = ours.receive().wait().status(END);
    assert_eq!(
        (ended.code, ended.text().as_str()),
        (1000, ""),
        "the answer has the same code"
    );
    ours.send(TEXT, b"late").wait().error(E_STATE);
    theirs.send(TEXT, b"late").wait().error(E_STATE);
    ours.close(1000, "").wait().ok();
    theirs.close(1000, "").wait().ok();
    assert_eq!(
        theirs.receive().wait().status(END).code,
        1000,
        "kept for every later receive"
    );
    server.event(CONNECTION_CLOSED);
    assert_eq!(server.connections(), 0);
    ours.free();
    theirs.free();
    server.free();
}

fn closed_cleanly(server: &TestServer) {
    server.event(CONNECTION_CLOSED);
    let errors = server.events();
    assert!(
        errors.iter().all(|event| event.0 != CONNECTION_ERROR),
        "{errors:?}"
    );
}

#[test]
fn a_secure_websocket_runs_over_tls_and_a_certificate_nobody_trusts_fails_the_opening() {
    let (server, trust) = secure();
    let url = format!("wss://localhost:{}/secure", server.port);
    let mut dialing = Dialing::new(&url, &[]);
    dialing.trust = trust;
    let ours = dialing.connect();
    let request = server.request();
    assert_eq!(request.head[..3], ["GET", "/secure", "HTTP/1.1"]);
    let theirs = request.upgrade(&[], WebSocketConfig::roomy());
    request.free();
    ours.opened().wait().ok();
    ours.send(TEXT, b"over tls").wait().ok();
    assert_eq!(theirs.message(), (TEXT, b"over tls".to_vec()));
    let large = vec![7u8; 1 << 20];
    let sending = theirs.send(BINARY, &large);
    assert_eq!(ours.message(), (BINARY, large));
    sending.wait().ok();
    let hearing = theirs.receive();
    ours.close(1000, "").wait().ok();
    assert_eq!(hearing.wait().status(END).code, 1000);
    closed_cleanly(&server);
    ours.free();
    theirs.free();

    // The same server through the system's trust, which does not know its certificate.
    let stranger = Dialing::new(&url, &[]).connect();
    stranger.opened().wait().error(E_CERTIFICATE);
    stranger.send(TEXT, b"x").wait().error(E_STATE);
    stranger.close(1000, "").wait().error(E_STATE);
    stranger.receive().wait().error(E_STATE);
    stranger.free();
    unsafe { wn_trust_free(trust) };
    server.free();
}

#[cfg(unix)]
#[test]
fn a_websocket_goes_to_a_unix_socket_with_the_urls_host() {
    let path = socket_path("websocket");
    let path_bytes = path.to_str().unwrap().as_bytes().to_vec().leak();
    let server = serve(ServerConfig {
        host_len: 0,
        unix_path: path_bytes.as_ptr(),
        unix_path_len: path_bytes.len(),
        ..ServerConfig::local()
    });
    let mut dialing = Dialing::new("ws://example.test:81/over/unix?x=1", &[]);
    dialing.unix_path = path_bytes.to_vec();
    let ours = dialing.connect();
    let request = server.request();
    assert_eq!(request.head[..3], ["GET", "/over/unix?x=1", "HTTP/1.1"]);
    assert_eq!(request.header("host"), Some("example.test:81"));
    let theirs = request.upgrade(&[], WebSocketConfig::roomy());
    request.free();
    ours.opened().wait().ok();
    theirs.send(TEXT, b"unix").wait().ok();
    assert_eq!(ours.message(), (TEXT, b"unix".to_vec()));
    ours.free();
    theirs.free();
    server.free();

    let mut secure = Dialing::new("wss://example.test/", &[]);
    secure.unix_path = path_bytes.to_vec();
    secure.try_connect().error(E_INVALID);
    Dialing::new("ftp://example.test/", &[])
        .try_connect()
        .error(E_INVALID);
    Dialing::new("ws:///nowhere", &[])
        .try_connect()
        .error(E_INVALID);
    Dialing::new("ws://example.test/", &["bad name", "v"])
        .try_connect()
        .error(E_INVALID);
}

#[test]
fn a_refusal_carries_its_status_reason_headers_and_the_start_of_its_body() {
    let server = serve(ServerConfig::local());
    let url = format!("ws://127.0.0.1:{}/members", server.port);
    let mut dialing = Dialing::new(&url, &[]);
    dialing.refusal_body_bytes = 7;
    let ours = dialing.connect();
    let opening = ours.opened();
    let request = server.request();
    request
        .respond(403, &["x-why", "not a member"], b"go away, all of you")
        .ok();
    request.free();
    let refused = opening.wait().error(E_UPGRADE_REFUSED);
    assert_eq!(refused.value, 403);
    let strings = refused.strings();
    assert_eq!(strings.first().map(String::as_str), Some("Forbidden"));
    assert_eq!(strings.last().map(String::as_str), Some("go away"));
    assert_eq!(strings.len() % 2, 0, "a reason, pairs and a body");
    let why = strings[1..strings.len() - 1]
        .chunks(2)
        .find(|pair| pair[0] == "x-why");
    assert_eq!(why.map(|pair| pair[1].as_str()), Some("not a member"));
    assert_eq!(
        ours.opened().wait().error(E_UPGRADE_REFUSED).value,
        403,
        "asked again, answered again"
    );
    ours.send(TEXT, b"x").wait().error(E_STATE);
    ours.close(1000, "").wait().error(E_STATE);
    ours.receive().wait().error(E_STATE);
    ours.free();

    // No body is kept when none is asked for.
    dialing.refusal_body_bytes = 0;
    let ours = dialing.connect();
    let request = server.request();
    request.respond(404, &[], b"nothing here").ok();
    request.free();
    let refused = ours.opened().wait().error(E_UPGRADE_REFUSED);
    assert_eq!(refused.value, 404);
    let strings = refused.strings();
    assert_eq!(strings.first().map(String::as_str), Some("Not Found"));
    assert_eq!(strings.last().map(String::as_str), Some(""));
    ours.free();
    server.free();
}

#[test]
fn an_opening_fails_when_nobody_listens_answers_in_time_or_answers_a_websocket() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let url = format!("ws://127.0.0.1:{port}/");

    // The listener takes the connection and says nothing.
    let mut dialing = Dialing::new(&url, &[]);
    dialing.connect_timeout_ms = 100;
    let ours = dialing.connect();
    ours.opened().wait().error(E_CONNECT_TIMEOUT);
    ours.free();

    // It answers 101 with an accept key that is not the request's.
    let ours = Dialing::new(&url, &[]).connect();
    let (_silent, _) = listener.accept().unwrap();
    let (mut stream, _) = listener.accept().unwrap();
    let mut asked = Vec::new();
    while !asked.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8];
        stream.read_exact(&mut byte).unwrap();
        asked.push(byte[0]);
    }
    stream
        .write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
              Sec-WebSocket-Accept: bm90IHRoZSBrZXk=\r\n\r\n",
        )
        .unwrap();
    ours.opened().wait().error(E_PROTOCOL);
    ours.free();

    let (_refusing, port) = refusing_port();
    let ours = Dialing::new(&format!("ws://127.0.0.1:{port}/"), &[]).connect();
    ours.opened().wait().error(E_CONNECT);
    ours.free();
}

#[test]
fn only_a_handshake_can_be_upgraded() {
    let server = serve(ServerConfig::local());
    let mut wire = Wire::connect(server.port);
    wire.send("GET /plain HTTP/1.1\r\nHost: x\r\n\r\n");
    let request = server.request();
    request
        .try_upgrade(&[], WebSocketConfig::roomy())
        .error(E_STATE);
    request.respond(200, &[], b"plain").ok();
    request.free();
    assert_eq!(wire.response().unwrap().body, b"plain");

    // A handshake of another version is not this protocol's.
    wire.send(
        "GET /old HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 8\r\n\r\n",
    );
    let request = server.request();
    request
        .try_upgrade(&[], WebSocketConfig::roomy())
        .error(E_STATE);
    request
        .respond(426, &["sec-websocket-version", "13"], b"")
        .ok();
    request.free();
    assert_eq!(wire.response().unwrap().status(), 426);

    // The handshake itself, as RFC 6455 writes it.
    wire.send(
        "GET /chat HTTP/1.1\r\nHost: x\r\nUpgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    );
    let request = server.request();
    request
        .try_upgrade(&["bad name", "v"], WebSocketConfig::roomy())
        .error(E_INVALID);
    let theirs = request.upgrade(&[], WebSocketConfig::roomy());
    request.free();
    let answer = wire.head().unwrap();
    assert_eq!(answer.status(), 101);
    assert_eq!(
        answer.header("sec-websocket-accept"),
        Some("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
    );
    assert!(
        answer
            .header("upgrade")
            .is_some_and(|upgrade| upgrade.eq_ignore_ascii_case("websocket"))
    );
    theirs.opened().wait().ok();
    theirs.free();
    assert!(wire.ended());
    server.free();
}

#[test]
fn an_abort_closes_the_transport_without_a_close_frame() {
    let (server, ours, theirs) = sockets();
    let waiting = ours.receive();
    let hearing = theirs.receive();
    ours.abort();
    waiting.wait().error(E_STATE);
    hearing.wait().error(E_CLOSED);
    ours.send(TEXT, b"x").wait().error(E_STATE);
    ours.close(1000, "").wait().error(E_STATE);
    ours.receive().wait().error(E_STATE);
    ours.opened().wait().error(E_STATE);
    theirs.receive().wait().error(E_CLOSED);
    theirs.send(TEXT, b"x").wait().error(E_CLOSED);
    theirs.close(1000, "").wait().ok();
    closed_cleanly(&server);
    assert_eq!(server.connections(), 0);
    ours.free();
    theirs.free();

    // The server's end aborts.
    let (ours, theirs) = pair_over(&server, WebSocketConfig::roomy(), WebSocketConfig::roomy());
    let waiting = ours.receive();
    theirs.abort();
    waiting.wait().error(E_CLOSED);
    closed_cleanly(&server);
    ours.free();
    theirs.free();
    server.free();
}

#[test]
fn closing_a_servers_connections_closes_its_websockets() {
    let (server, ours, theirs) = sockets();
    let (second, served) = pair_over(&server, WebSocketConfig::roomy(), WebSocketConfig::roomy());
    assert_eq!(server.connections(), 2);
    let hearing = [theirs.receive(), served.receive()];
    let waiting = [ours.receive(), second.receive()];
    unsafe { wn_server_close_connections(server.server) };
    for receive in hearing.into_iter().chain(waiting) {
        receive.wait().error(E_CLOSED);
    }
    theirs.send(TEXT, b"x").wait().error(E_CLOSED);
    theirs.close(1000, "").wait().ok();
    server.event(CONNECTION_CLOSED);
    closed_cleanly(&server);
    assert!(eventually(Duration::from_secs(10), || server.connections() == 0));
    for socket in [ours, theirs, second, served] {
        socket.free();
    }

    // A handshake answered after the server closed its connections is closed as it opens.
    let late = Dialing::new(&format!("ws://127.0.0.1:{}/late", server.port), &[]).connect();
    let request = server.request();
    unsafe { wn_server_close_connections(server.server) };
    if let Some(socket) = Some(request.try_upgrade(&[], WebSocketConfig::roomy()))
        .filter(|answer| answer.status == OK)
        .map(|answer| Socket(answer.handle))
    {
        socket.receive().wait().status(ERROR);
        socket.free();
    }
    request.free();
    late.receive().wait().status(ERROR);
    late.free();
    server.free();
}

#[test]
fn a_message_or_frame_too_large_is_refused_with_1009_and_the_close_runs_by_itself() {
    let server = serve(ServerConfig::local());
    for (which, limits) in [
        (
            1,
            WebSocketConfig {
                max_message_bytes: 1000,
                ..WebSocketConfig::roomy()
            },
        ),
        (
            0,
            WebSocketConfig {
                max_frame_bytes: 1000,
                ..WebSocketConfig::roomy()
            },
        ),
    ] {
        let (ours, theirs) = pair_over(&server, WebSocketConfig::roomy(), limits);
        ours.send(BINARY, &[1; 1000]).wait().ok();
        assert_eq!(theirs.message(), (BINARY, vec![1; 1000]));
        ours.send(BINARY, &[2; 1001]).wait().ok();
        ours.send(BINARY, &[3; 10]).wait().ok();
        let refused = theirs.receive().wait().error(E_MESSAGE_TOO_LARGE);
        assert_eq!(refused.value, which);
        let ended = ours.receive().wait().status(END);
        assert_eq!((ended.code, ended.text().as_str()), (1009, ""));
        assert_eq!(
            theirs.receive().wait().error(E_MESSAGE_TOO_LARGE).value,
            which,
            "every later receive says it again"
        );
        theirs.send(TEXT, b"x").wait().error(E_STATE);
        // The caller only frees: the close frames cross and the transport closes without it.
        closed_cleanly(&server);
        theirs.close(1000, "").wait().ok();
        ours.close(1000, "").wait().ok();
        ours.free();
        theirs.free();
    }
    server.free();
}

#[test]
fn sends_past_the_send_buffer_wait_for_the_transport_and_a_cancel_ends_only_the_waits() {
    let server = serve(ServerConfig::local());
    let tight = WebSocketConfig {
        send_buffer_bytes: 64 * 1024,
        ..WebSocketConfig::roomy()
    };
    let (ours, theirs) = pair_over(&server, tight, WebSocketConfig::roomy());
    // Nobody receives at the other end yet.
    let small = ours.send(BINARY, &[9; 1000]);
    assert!(!small.pending(), "within the buffer: at once");
    small.wait().ok();
    let message = |n: u8| vec![n; 8 << 20];
    let waits: Vec<Op> = (0..4).map(|n| ours.send(BINARY, &message(n))).collect();
    assert!(waits.iter().all(Op::pending));
    let probed = probe(|out, cx, cb| unsafe {
        wn_websocket_send(ours.0, BINARY, [8u8; 5].as_ptr(), 5, 0, out, cx, cb)
    });
    assert!(probed.is_none(), "a send that would wait is not made");
    // 32 MiB do not fit into a loopback connection nobody reads.
    assert!(waits[3].wait_for(Duration::from_millis(100)).is_none());
    unsafe { wn_cancel(ours.0, OUT) };
    for wait in waits {
        let answer = wait.wait();
        assert!(
            answer.status == CANCELLED || answer.status == OK,
            "{}",
            answer.describe()
        );
    }
    // The messages whose waits ended stay queued, in order, behind them the next ones.
    let last = ours.send_with(TEXT, b"written", SEND_UNTIL_WRITTEN);
    assert!(last.pending());
    assert_eq!(theirs.message(), (BINARY, vec![9; 1000]));
    for n in 0..4 {
        let (kind, payload) = theirs.message();
        assert_eq!(kind, BINARY);
        assert!(payload == message(n), "message {n} arrived whole");
    }
    assert_eq!(theirs.message(), (TEXT, b"written".to_vec()));
    last.wait().ok();
    ours.free();
    theirs.free();
    server.free();
}

#[test]
fn what_cannot_be_sent_is_refused_and_changes_nothing() {
    let (server, ours, theirs) = sockets();
    let invalid = |op: Op| {
        assert!(!op.pending());
        op.wait().error(E_INVALID);
    };
    invalid(ours.send(TEXT, &[0xff, 0xfe]));
    invalid(ours.send(TEXT, &"é".as_bytes()[..1]));
    invalid(ours.send(PING, &[0; 126]));
    invalid(ours.send(PONG, &[0; 126]));
    for kind in [0, 3, 8, 11, 256 + TEXT, u32::MAX] {
        invalid(ours.send(kind, b"x"));
    }
    for code in [1, 999, 1004, 1005, 1006, 1015, 1016, 2999, 5000, u16::MAX] {
        invalid(ours.close(code, ""));
    }
    invalid(ours.close(1000, &"r".repeat(124)));
    invalid(ours.close(0, "a reason without a code"));
    invalid(start(|out, cx, cb| unsafe {
        wn_websocket_close(ours.0, 1000, [0xffu8].as_ptr(), 1, out, cx, cb)
    }));
    // A close that would wait is not begun without a callback.
    let probed = probe(|out, cx, cb| unsafe {
        wn_websocket_close(ours.0, 1000, std::ptr::null(), 0, out, cx, cb)
    });
    assert!(probed.is_none());

    // A second receive beside a pending one is refused; a cancelled one loses nothing.
    let waiting = ours.receive();
    assert!(waiting.pending());
    ours.receive().wait().error(E_BUSY);
    unsafe { wn_cancel(ours.0, IN) };
    waiting.wait().status(CANCELLED);

    ours.send(PING, &[1; 125]).wait().ok();
    ours.send(PONG, b"unasked").wait().ok();
    ours.send(TEXT, b"still open").wait().ok();
    assert_eq!(theirs.message(), (TEXT, b"still open".to_vec()));
    theirs.send(TEXT, b"heard").wait().ok();
    assert_eq!(
        ours.message(),
        (TEXT, b"heard".to_vec()),
        "the pong was not delivered"
    );
    let hearing = theirs.receive();
    ours.close(4999, &"r".repeat(123)).wait().ok();
    let ended = hearing.wait().status(END);
    assert_eq!((ended.code, ended.text()), (4999, "r".repeat(123)));
    let probed = probe(|out, cx, cb| unsafe {
        wn_websocket_close(ours.0, 1000, std::ptr::null(), 0, out, cx, cb)
    });
    assert_eq!(probed.map(|got| got.status), Some(OK), "closed: at once");
    closed_cleanly(&server);
    ours.free();
    theirs.free();
    server.free();
}

#[test]
fn sends_and_a_close_made_before_the_handshake_ended_follow_it() {
    let server = serve(ServerConfig::local());
    let ours = Dialing::new(&format!("ws://127.0.0.1:{}/early", server.port), &[]).connect();
    let early = ours.send(TEXT, b"early");
    assert!(!early.pending());
    early.wait().ok();
    let closing = ours.close(1000, "done");
    let request = server.request();
    assert!(closing.unanswered());
    let theirs = request.upgrade(&[], WebSocketConfig::roomy());
    request.free();
    assert_eq!(theirs.message(), (TEXT, b"early".to_vec()));
    let ended = theirs.receive().wait().status(END);
    assert_eq!((ended.code, ended.text().as_str()), (1000, "done"));
    closing.wait().ok();
    closed_cleanly(&server);
    ours.free();
    theirs.free();
    server.free();
}

#[test]
fn the_peers_close_frame_ends_the_receive_and_is_answered_by_the_library() {
    let (server, ours, theirs) = sockets();
    let waiting = ours.receive();
    let closing = theirs.close(4000, "go");
    let ended = waiting.wait().status(END);
    assert_eq!((ended.code, ended.text().as_str()), (4000, "go"));
    closing.wait().ok();
    closed_cleanly(&server);
    ours.send(TEXT, b"late").wait().error(E_STATE);
    ours.close(1000, "").wait().ok();
    let ended = theirs.receive().wait().status(END);
    assert_eq!((ended.code, ended.text().as_str()), (4000, ""));
    ours.free();
    theirs.free();

    // A close frame without a code is answered with one without a code, which reads as 1005.
    let (ours, theirs) = pair_over(&server, WebSocketConfig::roomy(), WebSocketConfig::roomy());
    let waiting = theirs.receive();
    let closing = ours.close(0, "");
    let ended = waiting.wait().status(END);
    assert_eq!((ended.code, ended.text().as_str()), (1005, ""));
    closing.wait().ok();
    assert_eq!(ours.receive().wait().status(END).code, 1005);
    closed_cleanly(&server);
    ours.free();
    theirs.free();
    server.free();
}

#[test]
fn a_close_given_up_waiting_for_ends_with_code_0_and_a_freed_one_goes_on() {
    let server = serve(ServerConfig::local());
    let hasty = WebSocketConfig {
        close_timeout_ms: 50,
        ..WebSocketConfig::roomy()
    };
    // The other end does not receive, so its close frame never comes.
    let (ours, theirs) = pair_over(&server, hasty, WebSocketConfig::roomy());
    ours.close(1000, "").wait().ok();
    let ended = ours.receive().wait().status(END);
    assert_eq!((ended.code, ended.text().as_str()), (0, ""));
    let ended = theirs.receive().wait().status(END);
    assert_eq!(
        ended.code, 1000,
        "the frame was written before the time ran out"
    );
    closed_cleanly(&server);
    ours.free();
    theirs.free();

    // Freed while its close waits: the wait ends, the close goes on.
    let (ours, theirs) = pair_over(&server, WebSocketConfig::roomy(), WebSocketConfig::roomy());
    let hearing = theirs.receive();
    ours.send(TEXT, b"last").wait().ok();
    let closing = ours.close(1001, "away");
    ours.free();
    closing.wait().status(CANCELLED);
    assert_eq!(hearing.wait().ok().bytes, b"last");
    let ended = theirs.receive().wait().status(END);
    assert_eq!((ended.code, ended.text().as_str()), (1001, "away"));
    closed_cleanly(&server);
    theirs.free();

    // Freed without a close: the transport closes without a close frame.
    let (ours, theirs) = pair_over(&server, WebSocketConfig::roomy(), WebSocketConfig::roomy());
    let waiting = ours.receive();
    ours.free();
    waiting.wait().status(CANCELLED);
    theirs.receive().wait().error(E_CLOSED);
    closed_cleanly(&server);
    theirs.free();
    server.free();
}

struct FreeInside {
    socket: Handle,
    done: mpsc::Sender<u32>,
}

unsafe extern "C" fn free_inside(context: *mut c_void, result: *const WnResult) {
    let inside = unsafe { Box::from_raw(context as *mut FreeInside) };
    let got = unsafe { take(*result) };
    unsafe { wn_websocket_free(inside.socket) };
    inside.done.send(got.status).unwrap();
}

#[test]
fn a_websocket_can_be_freed_inside_its_close_callback() {
    let server = serve(ServerConfig::local());
    for _ in 0..20 {
        let (ours, theirs) = pair_over(&server, WebSocketConfig::roomy(), WebSocketConfig::roomy());
        let hearing = theirs.receive();
        let (done, closed) = mpsc::channel();
        let inside = Box::into_raw(Box::new(FreeInside {
            socket: ours.0,
            done,
        }));
        let mut out = std::mem::MaybeUninit::<WnResult>::uninit();
        let status = unsafe {
            wn_websocket_close(
                ours.0,
                1000,
                std::ptr::null(),
                0,
                out.as_mut_ptr(),
                inside.cast(),
                Some(free_inside),
            )
        };
        assert_eq!(status, PENDING, "the peer's close frame has to come first");
        assert_eq!(closed.recv_timeout(Duration::from_secs(10)), Ok(OK));
        assert_eq!(hearing.wait().status(END).code, 1000);
        closed_cleanly(&server);
        theirs.free();
    }
    server.free();
}
