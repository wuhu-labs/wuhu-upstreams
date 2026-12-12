//! What the server does over TLS and HTTP/2, seen by this crate's own client.

mod common;

use common::*;

fn set_tls(server: &TestServer, identities: &[u8]) -> Got {
    now(|out| unsafe {
        wn_server_set_tls(server.server, identities.as_ptr(), identities.len(), out)
    })
}

#[test]
fn identities_are_replaced_for_handshakes_from_now_on() {
    let (first_chain, first_key) = identity(&["localhost"]);
    let (second_chain, second_key) = identity(&["localhost"]);
    let server = serve(ServerConfig::local().tls(identities(&[&first_chain, &first_key])));
    let first = trust(TRUST_ROOTS, &first_chain);
    let second = trust(TRUST_ROOTS, &second_chain);
    let target = secure_url(&server, "/");

    let early = ClientConfig::new(first).client();
    let connection = round_trip(early, &server, &target);
    set_tls(&server, b"junk").error(E_INVALID);
    set_tls(&server, &list(&[&second_chain])).error(E_INVALID);
    set_tls(&server, &list(&[&second_chain, &first_key])).error(E_INVALID);
    set_tls(&server, &list(&[&second_chain, &second_key])).ok();
    assert_eq!(
        round_trip(early, &server, &target),
        connection,
        "the connection there is keeps its identity"
    );

    let late = ClientConfig::new(second).client();
    assert_ne!(round_trip(late, &server, &target), connection);
    let stale = ClientConfig::new(first).client();
    let exchange = Ask::get(&target).send(stale);
    exchange.head().wait().error(E_CERTIFICATE);
    exchange.free();

    let plain = serve(ServerConfig::local());
    set_tls(&plain, &list(&[&second_chain, &second_key])).error(E_STATE);
    plain.free();
    unsafe {
        for client in [early, late, stale] {
            wn_client_free(client);
        }
        wn_trust_free(first);
        wn_trust_free(second);
    }
    server.free();
}

#[test]
fn a_name_one_label_under_a_parent_name_gets_the_parents_identity() {
    let (default_chain, default_key) =
        identity(&["localhost", "tunnel.test", "a.b.tunnel.test", "other.test"]);
    let (parent_chain, parent_key) = identity(&["*.tunnel.test"]);
    let server = serve(ServerConfig::local().tls(identities(&[
        &default_chain,
        &default_key,
        "tunnel.test",
        &parent_chain,
        &parent_key,
    ])));
    let pins = [
        "a.tunnel.test",
        "127.0.0.1",
        "tunnel.test",
        "127.0.0.1",
        "a.b.tunnel.test",
        "127.0.0.1",
        "other.test",
        "127.0.0.1",
    ];
    let default = trust(TRUST_ROOTS, &default_chain);
    let parent = trust(TRUST_ROOTS, &parent_chain);
    let of_default = ClientConfig::new(default).pinned(&pins).client();
    let of_parent = ClientConfig::new(parent).pinned(&pins).client();
    let target = |name: &str| format!("https://{name}:{}/", server.port);

    round_trip(of_parent, &server, &target("a.tunnel.test"));
    let exchange = Ask::get(&target("a.tunnel.test")).send(of_default);
    exchange.head().wait().error(E_CERTIFICATE);
    exchange.free();
    // The parent name itself, a name two labels under it and any other get the default.
    for name in ["tunnel.test", "a.b.tunnel.test", "other.test"] {
        round_trip(of_default, &server, &target(name));
        let exchange = Ask::get(&target(name)).send(of_parent);
        exchange.head().wait().error(E_CERTIFICATE);
        exchange.free();
    }
    unsafe {
        wn_client_free(of_default);
        wn_client_free(of_parent);
        wn_trust_free(default);
        wn_trust_free(parent);
    }
    server.free();
}

fn megabytes(count: usize) -> Vec<u8> {
    (0..count << 20).map(|n| (n % 251) as u8).collect()
}

#[test]
fn a_drained_http2_connection_closes_by_itself_once_its_last_response_was_written_whole() {
    let (server, roots) = secure();
    let client = ClientConfig::new(roots).client();
    let target = secure_url(&server, "/");
    let body = megabytes(8);
    for streamed in [false, true] {
        let exchange = Ask::get(&target).send(client);
        let request = server.request();
        if streamed {
            request.respond_stream(200, &[], -1).ok();
            request.write(&body).wait().ok();
            request.finish();
        } else {
            request.respond(200, &[], &body).ok();
        }
        request.free();
        unsafe { wn_server_drain(server.server) };
        assert_eq!(exchange.answered().version, 20);
        assert!(exchange.body() == body, "streamed {streamed}");
        exchange.free();
        let (closed, _) = server.event(CONNECTION_CLOSED);
        assert_eq!(closed, request.connection);
    }

    // Beside a stream that goes on: the connection stays until that one is done.
    let streaming = Ask::get(&target).send(client);
    let kept = server.request();
    kept.respond_stream(200, &[], -1).ok();
    kept.write(b"one").wait().ok();
    assert_eq!(streaming.answered().version, 20);
    assert_eq!(streaming.read().wait().ok().bytes, b"one");
    let exchange = Ask::get(&target).send(client);
    let request = server.request();
    assert_eq!(request.connection, kept.connection);
    request.respond(200, &[], &body).ok();
    request.free();
    unsafe { wn_server_drain(server.server) };
    assert_eq!(exchange.answered().status, 200);
    assert!(exchange.body() == body);
    exchange.free();
    kept.write(b"two").wait().ok();
    assert_eq!(streaming.read().wait().ok().bytes, b"two");
    assert_eq!(server.connections(), 1);
    assert_eq!(server.events_of(kept.connection), [ACCEPTED]);
    kept.finish();
    kept.free();
    streaming.read().wait().status(END);
    streaming.free();
    let (closed, _) = server.event(CONNECTION_CLOSED);
    assert_eq!(closed, kept.connection);

    // The peer stops reading: the connection stays until it is closed.
    let large = megabytes(32);
    let exchange = Ask::get(&target).send(client);
    let request = server.request();
    request.respond(200, &[], &large).ok();
    request.free();
    assert_eq!(exchange.answered().status, 200);
    exchange.read().wait().ok();
    unsafe { wn_server_drain(server.server) };
    assert!(
        !eventually(std::time::Duration::from_millis(300), || {
            server.connections() == 0
        }),
        "the response is not written whole: the connection stays"
    );
    assert_eq!(server.events_of(request.connection), [ACCEPTED]);
    unsafe { wn_server_close_connections(server.server) };
    let (closed, _) = server.event(CONNECTION_CLOSED);
    assert_eq!(closed, request.connection);
    let mut read = 0;
    loop {
        let got = exchange.read().wait();
        if got.status != OK {
            assert_eq!(
                (got.status, got.code),
                (ERROR, E_CLOSED),
                "{}",
                got.describe()
            );
            break;
        }
        read += got.bytes.len();
    }
    assert!(read < large.len(), "the response was cut");
    exchange.free();
    let events = server.events();
    assert!(
        events.iter().all(|event| event.0 != CONNECTION_ERROR),
        "{events:?}"
    );
    unsafe {
        wn_client_free(client);
        wn_trust_free(roots);
    }
    server.free();
}

#[test]
fn drain_lets_an_http2_connection_finish_its_requests_and_then_closes_it() {
    let (server, roots) = secure();
    let client = ClientConfig::new(roots).client();
    let target = secure_url(&server, "/");
    let exchange = Ask::get(&target).send(client);
    let request = server.request();
    unsafe { wn_server_drain(server.server) };
    request.respond_stream(200, &[], -1).ok();
    assert_eq!(exchange.answered().version, 20);
    request.write(b"late").wait().ok();
    request.finish();
    request.free();
    assert_eq!(exchange.body(), b"late");
    exchange.free();
    let (closed, _) = server.event(CONNECTION_CLOSED);
    assert_eq!(closed, request.connection);
    // The server still accepts: the next exchange is on a new connection.
    assert_ne!(round_trip(client, &server, &target), request.connection);
    unsafe {
        wn_client_free(client);
        wn_trust_free(roots);
    }
    server.free();
}

/// The kinds of every event the server recorded, once it has no connection left.
#[track_caller]
fn kinds_when_quiet(server: &TestServer) -> Vec<u32> {
    assert!(eventually(std::time::Duration::from_secs(10), || {
        server.connections() == 0
    }));
    let events = server.events();
    let failures: Vec<_> = events.iter().filter(|e| e.0 == CONNECTION_ERROR).collect();
    assert!(failures.is_empty(), "{failures:?}");
    events.iter().map(|event| event.0).collect()
}

#[test]
fn an_end_the_caller_asked_for_raises_no_connection_error() {
    // Over HTTP/1.1 an abort and a failed body each close their connection.
    let server = serve(ServerConfig::local());
    let client = ClientConfig::new(Handle::NULL).client();
    let target = format!("http://127.0.0.1:{}/", server.port);
    for fail in [false, true] {
        for answered in [false, true] {
            let exchange = Ask::get(&target).send(client);
            let request = server.request();
            if answered {
                request.respond_stream(200, &[], -1).ok();
                request.write(b"hello").wait().ok();
                assert_eq!(exchange.answered().status, 200);
                assert_eq!(exchange.read().wait().ok().bytes, b"hello");
            }
            match fail {
                true => request.fail(),
                false => request.abort(),
            }
            // Freed unanswered, a request is aborted: a failure of a body never begun is none.
            request.free();
            let ended = match answered {
                true => exchange.read(),
                false => exchange.head(),
            };
            ended.wait().error(E_CLOSED);
            exchange.free();
        }
    }
    unsafe { wn_client_free(client) };
    let kinds = kinds_when_quiet(&server);
    assert_eq!(kinds.iter().filter(|kind| **kind == ACCEPTED).count(), 4);
    assert_eq!(kinds.len(), 8, "an accept and a close each");
    server.free();

    // Over HTTP/2 they reset the stream and the connection goes on.
    let (server, roots) = secure();
    let client = ClientConfig::new(roots).client();
    let target = secure_url(&server, "/");
    let mut connection = None;
    for fail in [false, true] {
        let exchange = Ask::get(&target).send(client);
        let request = server.request();
        assert_eq!(
            *connection.get_or_insert(request.connection),
            request.connection
        );
        request.respond_stream(200, &[], -1).ok();
        request.write(b"hello").wait().ok();
        assert_eq!(exchange.answered().version, 20);
        if fail {
            request.fail();
            assert_eq!(
                exchange.read().wait().ok().bytes,
                b"hello",
                "the chunk written before the failure arrives before the reset"
            );
        } else {
            assert_eq!(exchange.read().wait().ok().bytes, b"hello");
            request.abort();
        }
        exchange.read().wait().error(E_CLOSED);
        request.free();
        exchange.free();
    }
    assert_eq!(server.connections(), 1);

    // Connections closed under load, with requests of every kind in flight.
    let old = ClientConfig {
        http1_only: true,
        ..ClientConfig::new(roots)
    }
    .client();
    let mut exchanges = Vec::new();
    let mut requests = Vec::new();
    for at in 0..12 {
        let asked = Ask::new("POST", &target, &[]).stream(-1);
        let exchange = asked.send(if at % 2 == 0 { client } else { old });
        let request = server.request();
        if at % 3 != 0 {
            request.respond_stream(200, &[], -1).ok();
            request.write(&vec![b'x'; 100_000]).wait().ok();
        }
        if at % 4 == 0 {
            exchange.write(&vec![b'u'; 100_000]).wait().ok();
        }
        exchanges.push(exchange);
        requests.push(request);
    }
    unsafe { wn_server_close_connections(server.server) };
    let kinds = kinds_when_quiet(&server);
    assert_eq!(kinds.iter().filter(|kind| **kind == ACCEPTED).count(), 7);
    assert_eq!(kinds.len(), 14, "an accept and a close each");
    for request in &requests {
        server.cancelled(request.number);
        request.free();
    }
    for exchange in exchanges {
        exchange.free();
    }
    unsafe {
        wn_client_free(client);
        wn_client_free(old);
        wn_trust_free(roots);
    }
    server.free();
}
