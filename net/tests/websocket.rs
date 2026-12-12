//! WebSockets between this crate's client and its server.

mod common;

use std::{net::TcpListener, time::Duration};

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
