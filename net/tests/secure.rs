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

#[test]
fn drain_lets_an_http2_connection_finish_its_requests_and_refuses_new_ones() {
    let (server, roots) = secure();
    let client = ClientConfig::new(roots).client();
    let target = secure_url(&server, "/");
    let exchange = Ask::get(&target).send(client);
    let request = server.request();
    unsafe { wn_server_drain(server.server) };
    request.respond_stream(200, &[], -1).ok();
    assert_eq!(exchange.answered().version, 20);
    // GOAWAY has arrived by now or will: either way a later exchange is on another connection.
    assert_ne!(round_trip(client, &server, &target), request.connection);
    request.write(b"late").wait().ok();
    request.finish();
    request.free();
    assert_eq!(exchange.body(), b"late");
    exchange.free();
    let (closed, _) = server.event(CONNECTION_CLOSED);
    assert_eq!(closed, request.connection);
    unsafe {
        wn_client_free(client);
        wn_trust_free(roots);
    }
    server.free();
}
