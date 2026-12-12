//! The HTTP server over real sockets, seen from the wire: HTTP/1.1 written and read by hand.

mod common;

use std::{
    ffi::c_void,
    io::{Read, Write},
    net::Shutdown,
    os::fd::IntoRawFd,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use common::*;

fn stop(server: &TestServer) {
    now(|out| unsafe { wn_server_stop_accepting(server.server, out, std::ptr::null_mut(), None) })
        .ok();
}

#[test]
fn a_request_crosses_as_one_head_and_is_answered_whole() {
    let server = serve(ServerConfig::local());
    let mut wire = Wire::connect(server.port);
    let (connection, addresses) = server.event(ACCEPTED);
    assert_eq!(
        addresses[0], server.address,
        "the local address, then the remote one"
    );
    assert_eq!(server.connections(), 1);

    wire.send("GET /a/b?c=d HTTP/1.1\r\nHost: example.test\r\nX-One: 1\r\nx-one: 2\r\n\r\n");
    let request = server.request();
    assert_eq!(request.connection, connection);
    assert_eq!(request.head[..3], ["GET", "/a/b?c=d", "HTTP/1.1"]);
    assert_eq!(
        request.head[3..],
        ["host", "example.test", "x-one", "1", "x-one", "2"]
    );
    assert!(!request.has_body);
    assert_eq!(
        request.read().wait().status,
        END,
        "no body is an empty body"
    );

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
    let response = wire.response().unwrap();
    assert_eq!(response.status_line, "HTTP/1.1 200 Fine By Me");
    assert_eq!(
        response.header("content-length"),
        Some("5"),
        "the library frames the body"
    );
    assert_eq!(response.header("content-type"), Some("text/plain"));
    assert_eq!(
        response
            .headers
            .iter()
            .filter(|(name, _)| name == "x-two")
            .count(),
        2
    );
    assert_eq!(response.body, b"hello");
    request.respond(200, &[], b"").error(E_STATE);
    request.write(b"x").wait().error(E_STATE);
    request.free();

    wire.send("GET /again HTTP/1.1\r\nHost: example.test\r\n\r\n");
    let again = server.request();
    assert_eq!(again.connection, connection, "the connection is kept alive");
    again.respond(204, &[], b"").ok();
    assert_eq!(
        wire.response().unwrap().status_line,
        "HTTP/1.1 204 No Content"
    );
    again.free();

    drop(wire);
    assert_eq!(server.event(CONNECTION_CLOSED).0, connection);
    assert!(eventually(Duration::from_secs(5), || server.connections() == 0));
    assert_eq!(
        server.cancellations(request.number),
        0,
        "a complete response is never cancelled"
    );
    server.free();
}

#[test]
fn a_request_body_is_read_chunk_by_chunk_and_only_as_asked() {
    let server = serve(ServerConfig::local());
    let mut wire = Wire::connect(server.port);
    wire.send("POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 11\r\n\r\nhello");
    let request = server.request();
    assert!(request.has_body);
    assert_eq!(request.read().wait().ok().bytes, b"hello");
    assert!(
        probe(|out, cx, cb| unsafe { wn_request_read(request.request, out, cx, cb) }).is_none()
    );
    let pending = request.read();
    assert!(pending.pending());
    request.read().wait().error(E_BUSY);
    wire.send(" world");
    assert_eq!(pending.wait().ok().bytes, b" world");
    assert_eq!(request.read().wait().status, END);
    assert_eq!(request.read().wait().status, END, "the end is read again");
    request.respond(200, &[], b"").ok();
    wire.response().unwrap();
    request.free();

    wire.send("POST /chunked HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n");
    let chunked = server.request();
    assert!(chunked.has_body);
    assert_eq!(chunked.body(), b"abcde");
    chunked.respond(200, &[], b"ok").ok();
    assert_eq!(wire.response().unwrap().body, b"ok");
    chunked.free();
    server.free();
}

#[test]
fn a_cancelled_body_read_keeps_what_arrives_for_the_next_one() {
    let server = serve(ServerConfig::local());
    let mut wire = Wire::connect(server.port);
    wire.send("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\n");
    let request = server.request();
    let pending = request.read();
    unsafe { wn_cancel(request.request, IN) };
    assert_eq!(pending.wait().status, CANCELLED);
    wire.send("body");
    assert_eq!(request.body(), b"body");
    request.respond(200, &[], b"").ok();
    wire.response().unwrap();
    request.free();
    server.free();
}

#[test]
fn a_streamed_response_is_chunked_or_framed_by_its_declared_length() {
    let server = serve(ServerConfig::local());
    let mut wire = Wire::connect(server.port);
    wire.send("GET /stream HTTP/1.1\r\nHost: x\r\n\r\n");
    let request = server.request();
    request
        .respond_stream(200, &["content-type", "text/event-stream"], -1)
        .ok();
    request.respond_stream(200, &[], -1).error(E_STATE);
    let head = wire.head().unwrap();
    assert_eq!(head.header("transfer-encoding"), Some("chunked"));
    request.write(b"one").wait().ok();
    assert_eq!(
        wire.chunk().unwrap(),
        b"one",
        "a chunk goes out before the next is written"
    );
    request.write(b"").wait().ok();
    request.write(b"two").wait().ok();
    assert_eq!(wire.chunk().unwrap(), b"two");
    request.finish();
    assert_eq!(wire.chunk().unwrap(), b"", "the body's end");
    request.write(b"late").wait().error(E_STATE);
    request.free();

    wire.send("GET /sized HTTP/1.1\r\nHost: x\r\n\r\n");
    let sized = server.request();
    sized.respond_stream(200, &[], 6).ok();
    sized.write(b"abc").wait().ok();
    sized.write(b"def").wait().ok();
    sized.finish();
    let response = wire.response().unwrap();
    assert_eq!(response.header("content-length"), Some("6"));
    assert_eq!(response.body, b"abcdef");
    sized.free();
    assert_eq!(
        server.cancellations(request.number) + server.cancellations(sized.number),
        0
    );
    server.free();
}

#[test]
fn a_streamed_response_stalls_until_the_peer_reads() {
    let server = serve(ServerConfig::local());
    let mut wire = Wire::connect(server.port);
    wire.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    let request = server.request();
    request.respond_stream(200, &[], -1).ok();
    let chunk = vec![b'z'; 256 * 1024];
    let mut written = 0usize;
    // hyper takes a chunk whenever its own buffer has room, so a write that is pending for a
    // moment proves nothing: the stall is the write that stays pending while nobody reads.
    let stalled = loop {
        let writing = request.write(&chunk);
        written += chunk.len();
        if writing.wait_for(Duration::from_millis(100)).is_none() {
            break writing;
        }
        writing.wait().ok();
        assert!(written < (1 << 30), "the connection never pushed back");
    };
    request.write(b"x").wait().error(E_BUSY);
    wire.head().unwrap();
    let mut read = 0;
    while read < written {
        read += wire.chunk().unwrap().len();
    }
    stalled.wait().ok();
    request.finish();
    assert_eq!(wire.chunk().unwrap(), b"");
    request.free();
    server.free();
}

#[test]
fn responses_without_a_body_carry_none() {
    let server = serve(ServerConfig::local());
    let mut wire = Wire::connect(server.port);
    wire.send("HEAD /x HTTP/1.1\r\nHost: x\r\n\r\n");
    let head = server.request();
    assert_eq!(head.head[0], "HEAD");
    head.respond(200, &["content-length", "5"], b"hello").ok();
    let response = wire.head().unwrap();
    assert_eq!(response.header("content-length"), Some("5"));
    head.free();
    wire.send("GET /y HTTP/1.1\r\nHost: x\r\n\r\n");
    let not_modified = server.request();
    not_modified
        .respond(304, &["etag", "\"e\""], b"ignored")
        .ok();
    let response = wire.head().unwrap();
    assert_eq!(
        (response.status(), response.header("etag")),
        (304, Some("\"e\""))
    );
    not_modified.free();
    wire.send("GET /z HTTP/1.1\r\nHost: x\r\n\r\n");
    let after = server.request();
    after.respond(200, &[], b"ok").ok();
    assert_eq!(
        wire.response().unwrap().body,
        b"ok",
        "nothing of the bodies that were omitted is in the way"
    );
    after.free();
    server.free();
}

#[test]
fn an_answer_is_checked_before_it_is_queued() {
    let server = serve(ServerConfig::local());
    let mut wire = Wire::connect(server.port);
    wire.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    let request = server.request();
    request
        .respond(200, &["bad name", "x"], b"")
        .error(E_INVALID);
    request
        .respond(200, &["x-a", "line\nbreak"], b"")
        .error(E_INVALID);
    request.respond(200, &["odd"], b"").error(E_INVALID);
    request.respond(99, &[], b"").error(E_INVALID);
    request.respond(101, &[], b"").error(E_INVALID);
    request.respond(200, &[], b"fine").ok();
    assert_eq!(
        wire.response().unwrap().body,
        b"fine",
        "a refused answer leaves the request unanswered"
    );
    request.free();
    server.free();
}

#[test]
fn hyper_answers_a_broken_head_itself_and_no_request_arrives() {
    let server = serve(ServerConfig::local());
    let mut wire = Wire::connect(server.port);
    wire.send("NOT HTTP AT ALL\r\n\r\n");
    assert_eq!(wire.response().unwrap().status(), 400);
    assert!(wire.ended());
    let mut h2c = Wire::connect(server.port);
    h2c.send("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    assert_ne!(
        h2c.head().map(|head| head.status()),
        Some(200),
        "no HTTP/2 without TLS"
    );
    assert!(server.no_request());
    assert!(
        !server.event(CONNECTION_ERROR).1[0].is_empty(),
        "the broken request is reported"
    );
    server.free();
}

#[test]
fn a_head_past_its_limits_is_answered_431() {
    let server = serve(ServerConfig {
        max_head_bytes: 512,
        max_headers: 4,
        ..ServerConfig::local()
    });
    let mut wire = Wire::connect(server.port);
    wire.send(format!(
        "GET / HTTP/1.1\r\nHost: x\r\nX-Big: {}\r\n\r\n",
        "a".repeat(600)
    ));
    assert_eq!(wire.response().unwrap().status(), 431);
    assert!(wire.ended(), "and the connection closes");

    let mut wire = Wire::connect(server.port);
    wire.send("GET / HTTP/1.1\r\nHost: x\r\nA: 1\r\nB: 2\r\nC: 3\r\nD: 4\r\n\r\n");
    assert_eq!(
        wire.response().unwrap().status(),
        431,
        "five header fields where four are accepted"
    );

    let mut wire = Wire::connect(server.port);
    wire.send("GET / HTTP/1.1\r\nHost: x\r\nA: 1\r\nB: 2\r\nC: 3\r\n\r\n");
    let request = server.request();
    request.respond(200, &[], b"").ok();
    assert_eq!(
        wire.response().unwrap().status(),
        200,
        "a head within both limits is served"
    );
    request.free();
    assert!(server.no_request());
    server.free();
}

#[test]
fn a_body_past_its_limit_is_refused_when_declared_and_ends_the_read_when_streamed() {
    let server = serve(ServerConfig {
        max_body_bytes: 8,
        ..ServerConfig::local()
    });
    let mut wire = Wire::connect(server.port);
    wire.send("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 9\r\n\r\n");
    let refused = wire.response().unwrap();
    assert_eq!(
        refused.status(),
        413,
        "refused before any of the body is read"
    );
    assert!(server.no_request());

    let mut wire = Wire::connect(server.port);
    wire.send("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 8\r\n\r\n12345678");
    let exact = server.request();
    assert_eq!(exact.body(), b"12345678", "the limit itself is accepted");
    exact.respond(200, &[], b"").ok();
    wire.response().unwrap();
    exact.free();

    wire.send("POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nabcdef\r\n6\r\nghijkl\r\n0\r\n\r\n");
    let streamed = server.request();
    let mut read = Vec::new();
    let too_large = loop {
        let chunk = streamed.read().wait();
        if chunk.status != OK {
            break chunk;
        }
        read.extend(chunk.bytes);
    };
    assert_eq!(
        too_large.clone().error(E_BODY_TOO_LARGE).value,
        8,
        "{}",
        too_large.describe()
    );
    assert!(read.len() <= 8, "nothing past the limit is handed over");
    streamed.read().wait().error(E_BODY_TOO_LARGE);
    streamed.respond(413, &["connection", "close"], b"").ok();
    assert_eq!(wire.response().unwrap().status(), 413);
    streamed.free();
    server.free();
}

#[test]
fn a_silent_connection_is_closed_at_the_idle_timeout() {
    let server = serve(ServerConfig {
        keep_alive_idle_timeout_ms: 60,
        ..ServerConfig::local()
    });
    let mut never_spoke = Wire::connect(server.port);
    assert!(never_spoke.ended(), "closed without a request");

    let mut wire = Wire::connect(server.port);
    wire.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    let request = server.request();
    // Longer than the timeout: a request in progress is not idle.
    std::thread::sleep(Duration::from_millis(150));
    request.respond(200, &[], b"slow").ok();
    assert_eq!(wire.response().unwrap().body, b"slow");
    request.free();
    assert!(wire.ended(), "closed once idle again");
    server.free();
}

#[test]
fn a_head_or_a_body_that_stops_arriving_is_closed_at_the_read_timeout() {
    let server = serve(ServerConfig {
        read_inactivity_timeout_ms: 60,
        ..ServerConfig::local()
    });
    let mut idle = Wire::connect(server.port);
    let mut half_head = Wire::connect(server.port);
    half_head.send("GET / HTTP/1.1\r\nHost: x\r\n");
    assert!(half_head.ended(), "the head never completed");
    assert!(server.event(CONNECTION_ERROR).1[0].contains("60 ms"));

    let mut half_body = Wire::connect(server.port);
    half_body.send("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nhalf");
    let request = server.request();
    assert_eq!(request.read().wait().ok().bytes, b"half");
    // Nobody reads: the timeout is the pending read's, not the connection's.
    std::thread::sleep(Duration::from_millis(150));
    let timed_out = request.read().wait().error(E_READ_TIMEOUT);
    assert!(timed_out.text().contains("60 ms"));
    request.read().wait().error(E_READ_TIMEOUT);
    assert!(half_body.ended(), "and the connection is closed");
    request.free();

    idle.send("GET /late HTTP/1.1\r\nHost: x\r\n\r\n");
    let late = server.request();
    late.respond(200, &[], b"").ok();
    assert_eq!(
        idle.response().unwrap().status(),
        200,
        "an idle connection is not bounded by the read timeout"
    );
    late.free();
    server.free();
}

#[test]
fn a_peer_that_leaves_cancels_a_pending_handler_once() {
    let server = serve(ServerConfig::local());
    let mut wire = Wire::connect(server.port);
    wire.send("GET /slow HTTP/1.1\r\nHost: x\r\n\r\n");
    let request = server.request();
    drop(wire);
    server.cancelled(request.number);
    request.respond(200, &[], b"too late").error(E_CLOSED);
    request.free();
    server.event(CONNECTION_CLOSED);
    assert_eq!(server.cancellations(request.number), 1);
    server.free();
}

#[test]
fn a_peer_that_leaves_cancels_a_streaming_response_and_fails_its_writes() {
    let server = serve(ServerConfig::local());
    let mut wire = Wire::connect(server.port);
    wire.send("GET /events HTTP/1.1\r\nHost: x\r\n\r\n");
    let request = server.request();
    request.respond_stream(200, &[], -1).ok();
    request.write(b"first").wait().ok();
    wire.head().unwrap();
    assert_eq!(wire.chunk().unwrap(), b"first");
    drop(wire);
    server.cancelled(request.number);
    request.write(b"second").wait().error(E_CLOSED);
    request.finish();
    request.free();
    assert_eq!(server.cancellations(request.number), 1);
    server.free();
}

#[test]
fn an_abort_closes_the_connection_without_completing_the_response() {
    let server = serve(ServerConfig::local());
    let mut wire = Wire::connect(server.port);
    wire.send("POST /unanswered HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\n");
    let unanswered = server.request();
    let reading = unanswered.read();
    unsafe { wn_request_abort(unanswered.request) };
    assert!(
        wire.response().is_none(),
        "no response, the connection just ends"
    );
    reading.wait().error(E_STATE);
    assert_eq!(unanswered.respond(200, &[], b"").status, ERROR);
    unanswered.free();

    let mut wire = Wire::connect(server.port);
    wire.send("GET /midway HTTP/1.1\r\nHost: x\r\n\r\n");
    let midway = server.request();
    midway.respond_stream(200, &[], -1).ok();
    midway.write(b"part").wait().ok();
    wire.head().unwrap();
    assert_eq!(wire.chunk().unwrap(), b"part");
    unsafe { wn_request_abort(midway.request) };
    assert!(
        wire.chunk().is_none(),
        "the body ends without its last chunk"
    );
    midway.write(b"more").wait().error(E_STATE);
    midway.read().wait().error(E_STATE);
    midway.free();

    let mut wire = Wire::connect(server.port);
    wire.send("GET /freed HTTP/1.1\r\nHost: x\r\n\r\n");
    let freed = server.request();
    freed.free();
    assert!(
        wire.response().is_none(),
        "freeing an unanswered request aborts it"
    );

    let mut wire = Wire::connect(server.port);
    wire.send("GET /done HTTP/1.1\r\nHost: x\r\n\r\n");
    let done = server.request();
    done.respond(200, &[], b"whole").ok();
    unsafe { wn_request_abort(done.request) };
    assert_eq!(
        wire.response().unwrap().body,
        b"whole",
        "after a complete response an abort does nothing"
    );
    done.free();
    for request in [&unanswered, &midway, &freed, &done] {
        assert_eq!(
            server.cancellations(request.number),
            0,
            "the handler's own abort is not a cancellation"
        );
    }
    server.free();
}

fn megabytes(count: usize) -> Vec<u8> {
    (0..count << 20).map(|n| (n % 251) as u8).collect()
}

fn no_connection_failed(server: &TestServer) {
    let events = server.events();
    assert!(
        events.iter().all(|event| event.0 != CONNECTION_ERROR),
        "{events:?}"
    );
}

#[test]
fn a_drained_connection_closes_by_itself_once_its_response_was_written_whole() {
    let server = serve(ServerConfig::local());
    let body = megabytes(8);
    for (warmed, streamed) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut wire = Wire::connect(server.port);
        if warmed {
            // A connection kept alive, which served requests before.
            for _ in 0..2 {
                wire.send("GET /warm HTTP/1.1\r\nHost: x\r\n\r\n");
                let warm = server.request();
                warm.respond(200, &[], b"warm").ok();
                warm.free();
                assert_eq!(wire.response().unwrap().body, b"warm");
            }
        }
        wire.send("GET /large HTTP/1.1\r\nHost: x\r\n\r\n");
        let request = server.request();
        if streamed {
            request.respond_stream(200, &[], -1).ok();
            request.write(&body).wait().ok();
            request.finish();
        } else {
            request.respond(200, &[], &body).ok();
        }
        // Nothing of the response is written yet for all the caller knows.
        request.free();
        unsafe { wn_server_drain(server.server) };
        let response = wire.response().expect("the response, whole");
        assert!(
            response.body == body,
            "warmed {warmed}, streamed {streamed}"
        );
        assert!(wire.ended(), "then the connection closes by itself");
        drop(wire);
        let (closed, _) = server.event(CONNECTION_CLOSED);
        assert_eq!(closed, request.connection);
    }
    no_connection_failed(&server);
    assert_eq!(server.connections(), 0);
    server.free();
}

#[test]
fn a_drained_connection_whose_peer_stopped_reading_stays_open_until_it_is_closed() {
    let server = serve(ServerConfig::local());
    // More than a loopback connection holds unread.
    let body = megabytes(32);
    let mut wire = Wire::connect(server.port);
    wire.send("GET /large HTTP/1.1\r\nHost: x\r\n\r\n");
    let request = server.request();
    request.respond(200, &[], &body).ok();
    request.free();
    assert_eq!(wire.head().unwrap().status(), 200);
    let mut some = vec![0u8; 1 << 20];
    wire.stream.read_exact(&mut some).unwrap();
    unsafe { wn_server_drain(server.server) };
    assert!(
        !eventually(Duration::from_millis(300), || server.connections() == 0),
        "the response is not written whole: the connection stays"
    );
    assert_eq!(server.events_of(request.connection), [ACCEPTED]);
    unsafe { wn_server_close_connections(server.server) };
    let (closed, _) = server.event(CONNECTION_CLOSED);
    assert_eq!(closed, request.connection);
    let mut rest = Vec::new();
    let _ = wire.stream.read_to_end(&mut rest);
    assert!(rest.len() < body.len() - some.len(), "the response was cut");
    no_connection_failed(&server);
    server.free();
}

/// A connection whose response says `connection: close`, read whole by a peer that then holds
/// its socket open and says nothing; the moment the peer saw the server end its side.
fn closed_by_the_library(server: &TestServer) -> (Wire, Arrived, Instant) {
    let mut wire = Wire::connect(server.port);
    wire.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    let request = server.request();
    request.respond(200, &["connection", "close"], b"bye").ok();
    request.free();
    assert_eq!(wire.response().unwrap().body, b"bye");
    assert!(wire.ended(), "the write side is ended at once");
    (wire, request, Instant::now())
}

#[test]
fn a_connection_the_library_closes_waits_a_second_for_a_peer_that_neither_closes_nor_sends() {
    let server = serve(ServerConfig::local());
    // The peer acknowledged everything, as a peer that read it has.
    let (wire, request, ended) = closed_by_the_library(&server);
    assert_eq!(server.connections(), 1, "the descriptor is held");
    let (closed, _) = server.event(CONNECTION_CLOSED);
    let held = ended.elapsed();
    assert_eq!(closed, request.connection);
    assert!(
        held >= Duration::from_millis(900) && held < Duration::from_millis(1900),
        "one second: {held:?}"
    );
    drop(wire);

    // What the peer still sends is dropped, and the second begins again with it.
    let (mut wire, _, ended) = closed_by_the_library(&server);
    std::thread::sleep(Duration::from_millis(500));
    wire.send("GET /late HTTP/1.1\r\nHost: x\r\n\r\n");
    server.event(CONNECTION_CLOSED);
    let held = ended.elapsed();
    assert!(
        held >= Duration::from_millis(1400) && held < Duration::from_millis(2400),
        "{held:?}"
    );
    assert!(
        server.no_request(),
        "what it sent was not read as a request"
    );
    drop(wire);

    // The peer's end closes it at once, and so does the server closing its connections.
    let (wire, _, ended) = closed_by_the_library(&server);
    drop(wire);
    server.event(CONNECTION_CLOSED);
    assert!(ended.elapsed() < Duration::from_millis(800));
    let (wire, _, ended) = closed_by_the_library(&server);
    unsafe { wn_server_close_connections(server.server) };
    server.event(CONNECTION_CLOSED);
    assert!(ended.elapsed() < Duration::from_millis(800));
    drop(wire);

    // A failed body is the library's close and waits likewise; an abort closes at once.
    for fail in [true, false] {
        let mut wire = Wire::connect(server.port);
        wire.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        let request = server.request();
        request.respond_stream(200, &[], -1).ok();
        request.write(b"hello").wait().ok();
        match fail {
            true => request.fail(),
            false => request.abort(),
        }
        request.free();
        // An abort may come before anything was written; a failure comes behind the chunk.
        let read = wire.rest();
        assert!(!fail || read.ends_with(b"5\r\nhello\r\n"));
        let ended = Instant::now();
        server.event(CONNECTION_CLOSED);
        let held = ended.elapsed();
        match fail {
            true => assert!(
                held >= Duration::from_millis(900) && held < Duration::from_millis(1900),
                "{held:?}"
            ),
            false => assert!(held < Duration::from_millis(800), "{held:?}"),
        }
        drop(wire);
    }
    no_connection_failed(&server);
    server.free();
}

#[test]
fn drain_closes_idle_connections_now_and_busy_ones_after_their_response() {
    let server = serve(ServerConfig::local());
    let mut idle = Wire::connect(server.port);
    let mut busy = Wire::connect(server.port);
    let mut streaming = Wire::connect(server.port);
    idle.send("GET /warm HTTP/1.1\r\nHost: x\r\n\r\n");
    let warm = server.request();
    warm.respond(200, &[], b"").ok();
    idle.response().unwrap();
    warm.free();
    busy.send("GET /busy HTTP/1.1\r\nHost: x\r\n\r\n");
    let busy_request = server.request();
    streaming.send("GET /streaming HTTP/1.1\r\nHost: x\r\n\r\n");
    let streaming_request = server.request();
    streaming_request.respond_stream(200, &[], -1).ok();
    streaming_request.write(b"before").wait().ok();
    streaming.head().unwrap();
    assert_eq!(streaming.chunk().unwrap(), b"before");

    unsafe { wn_server_drain(server.server) };
    assert!(idle.ended(), "an idle connection closes now");
    busy_request.respond(200, &[], b"done").ok();
    let response = busy.response().unwrap();
    assert_eq!(response.body, b"done", "the request in progress finishes");
    assert!(busy.ended(), "and its connection closes after the response");
    streaming_request.write(b"after").wait().ok();
    assert_eq!(
        streaming.chunk().unwrap(),
        b"after",
        "a response still streaming is left alone"
    );
    streaming_request.finish();
    assert_eq!(streaming.chunk().unwrap(), b"");
    assert!(streaming.ended());
    busy_request.free();
    streaming_request.free();

    let mut later = Wire::connect(server.port);
    later.send("GET /later HTTP/1.1\r\nHost: x\r\n\r\n");
    let later_request = server.request();
    later_request.respond(200, &[], b"").ok();
    assert_eq!(
        later.response().unwrap().status(),
        200,
        "the listener still accepts after a drain"
    );
    later_request.free();
    server.free();
}

#[test]
fn close_connections_closes_every_connection_and_cancels_its_handlers() {
    let server = serve(ServerConfig::local());
    let mut idle = Wire::connect(server.port);
    let mut busy = Wire::connect(server.port);
    busy.send("GET /busy HTTP/1.1\r\nHost: x\r\n\r\n");
    let request = server.request();
    assert!(eventually(Duration::from_secs(5), || server.connections() == 2));
    unsafe { wn_server_close_connections(server.server) };
    assert!(idle.ended());
    assert!(busy.response().is_none());
    server.cancelled(request.number);
    assert!(eventually(Duration::from_secs(5), || server.connections() == 0));
    request.free();
    server.free();
}

#[test]
fn closed_completes_once_the_listener_and_every_connection_are_gone() {
    let server = serve(ServerConfig::local());
    let mut wire = Wire::connect(server.port);
    wire.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    let request = server.request();
    let closed = start(|out, cx, cb| unsafe { wn_server_closed(server.server, out, cx, cb) });
    assert!(closed.pending());
    start(|out, cx, cb| unsafe { wn_server_closed(server.server, out, cx, cb) })
        .wait()
        .error(E_BUSY);
    stop(&server);
    assert!(
        closed.wait_for(Duration::from_millis(30)).is_none(),
        "a connection is still open"
    );
    request.respond(200, &["connection", "close"], b"bye").ok();
    assert_eq!(wire.response().unwrap().body, b"bye");
    assert!(wire.ended());
    // The peer closes its end too, which the server waits for a while.
    drop(wire);
    closed.wait().ok();
    assert_eq!(server.connections(), 0);
    start(|out, cx, cb| unsafe { wn_server_closed(server.server, out, cx, cb) })
        .wait()
        .ok();
    request.free();
    server.free();
}

#[test]
fn a_port_is_free_for_the_next_server_as_soon_as_accepting_stopped() {
    let old = serve(ServerConfig::local());
    let mut kept = Wire::connect(old.port);
    kept.send("GET /old HTTP/1.1\r\nHost: x\r\n\r\n");
    let request = old.request();
    stop(&old);
    stop(&old);
    let new = serve(ServerConfig {
        port: old.port,
        ..ServerConfig::local()
    });
    let mut fresh = Wire::connect(new.port);
    fresh.send("GET /new HTTP/1.1\r\nHost: x\r\n\r\n");
    let fresh_request = new.request();
    assert_eq!(fresh_request.head[1], "/new");
    fresh_request.respond(200, &[], b"new").ok();
    assert_eq!(fresh.response().unwrap().body, b"new");
    request.respond(200, &[], b"old").ok();
    assert_eq!(
        kept.response().unwrap().body,
        b"old",
        "the connections there are go on"
    );
    request.free();
    fresh_request.free();
    old.free();
    new.free();
}

#[test]
fn two_servers_share_a_port_with_reuse_port_for_a_rollover() {
    let old = serve(ServerConfig {
        reuse_port: true,
        ..ServerConfig::local()
    });
    let new = serve(ServerConfig {
        reuse_port: true,
        port: old.port,
        ..ServerConfig::local()
    });
    stop(&old);
    for _ in 0..8 {
        let mut wire = Wire::connect(old.port);
        wire.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        let request = new.request();
        request.respond(200, &[], b"").ok();
        wire.response().unwrap();
        request.free();
    }
    assert!(
        old.no_request(),
        "every connection after the old listener closed is the new server's"
    );
    old.free();
    new.free();
}

#[test]
fn a_server_adopts_a_listening_socket_and_serves_a_unix_socket() {
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    let adopted = serve(ServerConfig {
        host_len: 0,
        listening_socket: socket.into_raw_fd(),
        ..ServerConfig::local()
    });
    assert_eq!(adopted.address, format!("127.0.0.1:{port}"));
    let mut wire = Wire::connect(port);
    wire.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    let request = adopted.request();
    request.respond(200, &[], b"adopted").ok();
    assert_eq!(wire.response().unwrap().body, b"adopted");
    request.free();
    adopted.free();

    let path = socket_path("server");
    let path_bytes = path.to_str().unwrap().as_bytes().to_vec().leak();
    let unix = serve(ServerConfig {
        host_len: 0,
        unix_path: path_bytes.as_ptr(),
        unix_path_len: path_bytes.len(),
        ..ServerConfig::local()
    });
    assert_eq!(unix.address, format!("unix:{}", path.display()));
    let mut wire = Wire::over(std::os::unix::net::UnixStream::connect(&path).unwrap());
    wire.send("GET /unix HTTP/1.1\r\nHost: x\r\n\r\n");
    let request = unix.request();
    request.respond(200, &[], b"unix").ok();
    assert_eq!(wire.response().unwrap().body, b"unix");
    request.free();
    unix.free();
    assert!(path.exists(), "nothing is unlinked");
    std::fs::remove_file(path).unwrap();

    let nowhere = ServerConfig {
        host_len: 0,
        ..ServerConfig::local()
    };
    now(|out| unsafe { wn_server_bind(&nowhere, out) }).error(E_INVALID);
    now(|out| unsafe { wn_server_bind(&ServerConfig::local(), out) }).error(E_INVALID);
}

#[test]
fn a_freed_server_calls_nothing_but_on_cancelled() {
    let server = serve(ServerConfig::local());
    let mut wire = Wire::connect(server.port);
    wire.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    let request = server.request();
    server.event(ACCEPTED);
    server.free();
    server.cancelled(request.number);
    assert!(wire.response().is_none(), "its connections are closed");
    assert!(
        std::net::TcpStream::connect(("127.0.0.1", server.port)).is_err(),
        "and it accepts no more"
    );
    assert_eq!(
        server.events_of(request.connection),
        [] as [u32; 0],
        "no event after the free"
    );
    request.free();
}

#[test]
fn pipelined_requests_are_served_in_order() {
    let server = serve(ServerConfig::local());
    let mut wire = Wire::connect(server.port);
    wire.send("GET /1 HTTP/1.1\r\nHost: x\r\n\r\nGET /2 HTTP/1.1\r\nHost: x\r\n\r\n");
    let first = server.request();
    assert_eq!(first.head[1], "/1");
    assert!(
        server.no_request(),
        "the second waits for the first's response"
    );
    first.respond(200, &[], b"1").ok();
    let second = server.request();
    second.respond(200, &[], b"2").ok();
    assert_eq!(wire.response().unwrap().body, b"1");
    assert_eq!(wire.response().unwrap().body, b"2");
    first.free();
    second.free();
    wire.stream.shutdown(Shutdown::Write).unwrap();
    wire.stream.flush().unwrap();
    assert!(wire.ended());
    server.free();
}

#[test]
fn a_request_may_be_answered_and_freed_before_on_request_returns() {
    static CANCELLED_CALLS: AtomicUsize = AtomicUsize::new(0);
    unsafe extern "C" fn answer_inside(
        _: *mut c_void,
        request: Handle,
        _: u64,
        mut head: WnBuffer,
        _: bool,
    ) -> *mut c_void {
        unsafe { wn_buffer_free(&mut head) };
        let reply = list(&["", "x-inside", "yes"]);
        now(|out| unsafe {
            wn_request_respond(
                request,
                200,
                reply.as_ptr(),
                reply.len(),
                b"early".as_ptr(),
                5,
                out,
            )
        })
        .ok();
        unsafe { wn_request_free(request) };
        // Nothing may come back for this context: the request is gone.
        std::ptr::dangling_mut::<c_void>()
    }
    unsafe extern "C" fn count_cancelled(_: *mut c_void) {
        CANCELLED_CALLS.fetch_add(1, Ordering::SeqCst);
    }
    let mut config = ServerConfig::local();
    config.callbacks.on_request = Some(answer_inside);
    config.callbacks.on_cancelled = Some(count_cancelled);
    let bound = now(|out| unsafe { wn_server_bind(&config, out) }).ok();
    let closed = start(|out, cx, cb| unsafe { wn_server_closed(bound.handle, out, cx, cb) });
    for _ in 0..50 {
        let mut wire = Wire::connect(port_of(&bound.text()));
        wire.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        let response = wire.response().unwrap();
        assert_eq!(
            (response.header("x-inside"), response.body.as_slice()),
            (Some("yes"), b"early".as_slice())
        );
    }
    now(|out| unsafe { wn_server_stop_accepting(bound.handle, out, std::ptr::null_mut(), None) })
        .ok();
    closed.wait().ok();
    assert_eq!(CANCELLED_CALLS.load(Ordering::SeqCst), 0);
    unsafe { wn_server_free(bound.handle) };
}

#[test]
fn a_server_may_be_freed_from_inside_its_own_callback() {
    static SERVER: Mutex<Option<Handle>> = Mutex::new(None);
    static FREED: AtomicUsize = AtomicUsize::new(0);
    unsafe extern "C" fn free_inside(_: *mut c_void, kind: u32, _: u64, _: *const u8, _: usize) {
        if kind == ACCEPTED
            && let Some(server) = SERVER.lock().unwrap().take()
        {
            unsafe { wn_server_free(server) };
            FREED.fetch_add(1, Ordering::SeqCst);
        }
    }
    unsafe extern "C" fn never(
        _: *mut c_void,
        _: Handle,
        _: u64,
        _: WnBuffer,
        _: bool,
    ) -> *mut c_void {
        unreachable!("the server is freed before any request")
    }
    let mut config = ServerConfig::local();
    config.callbacks.on_request = Some(never);
    config.callbacks.on_event = Some(free_inside);
    let bound = now(|out| unsafe { wn_server_bind(&config, out) }).ok();
    *SERVER.lock().unwrap() = Some(bound.handle);
    let mut wire = Wire::connect(port_of(&bound.text()));
    assert!(
        wire.ended(),
        "the free inside the callback closed the connection"
    );
    assert!(eventually(Duration::from_secs(5), || FREED
        .load(Ordering::SeqCst)
        == 1));
}

#[test]
fn a_failed_response_body_reaches_the_peer_as_far_as_it_was_written() {
    let server = serve(ServerConfig::local());
    let mut wire = Wire::connect(server.port);
    wire.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    let request = server.request();
    request.respond_stream(200, &[], -1).ok();
    request.write(b"hello").wait().ok();
    request.fail();
    request.write(b"late").wait().error(E_STATE);
    request.fail();
    request.abort();
    let head = wire.head().unwrap();
    assert_eq!(head.header("transfer-encoding"), Some("chunked"));
    assert_eq!(wire.chunk().unwrap(), b"hello");
    assert!(wire.ended(), "closed without the terminating chunk");
    drop(wire);
    request.free();
    assert!(eventually(Duration::from_secs(10), || server.connections() == 0));
    assert_eq!(server.cancellations(request.number), 0);

    // With a peer that reads nothing until the body failed: every chunk whose write completed
    // arrives, in order, and then the end.
    let mut wire = Wire::connect(server.port);
    wire.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    let request = server.request();
    request.respond_stream(200, &[], -1).ok();
    let chunk = vec![b'f'; 256 * 1024];
    let mut given = 0usize;
    let stalled = loop {
        let writing = request.write(&chunk);
        if writing.wait_for(Duration::from_millis(100)).is_none() {
            break writing;
        }
        writing.wait().ok();
        given += chunk.len();
        assert!(given < (1 << 30), "the connection never pushed back");
    };
    unsafe { wn_cancel(request.request, OUT) };
    stalled.wait().status(CANCELLED);
    request.fail();
    request.free();
    wire.head().unwrap();
    let mut read = 0;
    while let Some(chunk) = wire.chunk() {
        assert!(!chunk.is_empty(), "no terminating chunk");
        assert!(chunk.iter().all(|byte| *byte == b'f'));
        read += chunk.len();
    }
    assert_eq!(read, given);
    assert!(wire.ended());
    drop(wire);
    assert!(eventually(Duration::from_secs(10), || server.connections() == 0));

    // A body that failed before any chunk: the head, then the end.
    let mut wire = Wire::connect(server.port);
    wire.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    let request = server.request();
    request.respond_stream(200, &[], 5).ok();
    request.fail();
    request.free();
    assert_eq!(wire.head().unwrap().header("content-length"), Some("5"));
    assert!(wire.ended());
    drop(wire);

    assert!(eventually(Duration::from_secs(10), || server.connections() == 0));
    let kinds: Vec<u32> = server.events().iter().map(|event| event.0).collect();
    assert_eq!(
        kinds,
        [
            ACCEPTED,
            CONNECTION_CLOSED,
            ACCEPTED,
            CONNECTION_CLOSED,
            ACCEPTED,
            CONNECTION_CLOSED
        ],
        "{:?}",
        server.events()
    );
    server.free();
}

#[test]
fn a_descriptor_handed_to_a_server_is_closed_when_the_bind_fails() {
    for with_callbacks in [false, true] {
        let (ours, mut theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        // Beside a host, and (first) without on_request.
        let mut config = ServerConfig {
            listening_socket: ours.into_raw_fd(),
            ..ServerConfig::local()
        };
        if with_callbacks {
            unsafe extern "C" fn on_request(
                _: *mut c_void,
                _: Handle,
                _: u64,
                _: WnBuffer,
                _: bool,
            ) -> *mut c_void {
                std::ptr::null_mut()
            }
            config.callbacks.on_request = Some(on_request);
        }
        // Set before the other end closes: macOS refuses the option on a socket whose peer left.
        theirs
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        now(|out| unsafe { wn_server_bind(&config, out) }).error(E_INVALID);
        assert!(matches!(
            std::io::Read::read(&mut theirs, &mut [0; 1]),
            Ok(0)
        ));
    }
}
