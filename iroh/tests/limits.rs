//! What a peer may hold on one connection: its streams and its unread bytes.

mod common;

use std::{
    ffi::{CString, c_void},
    sync::{Arc, mpsc},
    time::Duration,
};

use common::*;
use iroh::{
    Endpoint, EndpointAddr, PublicKey, RelayConfig, RelayMap, RelayMode, RelayUrl, SecretKey,
    endpoint::presets,
};

const STREAM: usize = 1_250_000;
const WINDOW: usize = 256 << 10;
const FINISHED: i32 = 1;

type Pair = [*mut c_void; 2];

fn streams(max_bidi_streams: u32) -> EndpointOptions {
    EndpointOptions {
        max_bidi_streams,
        receive_window: 0,
    }
}

fn windowed() -> EndpointOptions {
    EndpointOptions {
        max_bidi_streams: 100,
        receive_window: WINDOW as u64,
    }
}

fn open(connection: *mut c_void) -> mpsc::Receiver<Done> {
    call(|cb, cx| unsafe { wi_connection_open(connection, cb, cx) })
}

fn pair(done: Done) -> Pair {
    assert_eq!(done.status, 0, "{done:?}");
    done.handles.map(|handle| handle as *mut c_void)
}

/// Opens `count` streams on `connection`, each at once.
fn open_at_once(connection: *mut c_void, count: usize) -> Vec<Pair> {
    (0..count)
        .map(|index| {
            pair(
                open(connection)
                    .recv_timeout(Duration::from_secs(2))
                    .unwrap_or_else(|_| panic!("stream {} opens at once", index + 1)),
            )
        })
        .collect()
}

fn waits(opening: &mpsc::Receiver<Done>) -> bool {
    opening.recv_timeout(Duration::from_millis(500)).is_err()
}

fn free_pair([send, recv]: Pair) {
    unsafe {
        wi_send_free(send);
        wi_recv_free(recv);
    }
}

fn free((ours, theirs): (Pair, Pair)) {
    free_pair(ours);
    free_pair(theirs);
}

fn write(send: *mut c_void, bytes: &[u8]) -> mpsc::Receiver<Done> {
    call(|cb, cx| unsafe { wi_send_write(send, bytes.as_ptr(), bytes.len(), cb, cx) })
}

/// Reads `count` bytes of `recv`, at most `chunk` at a time.
fn read_exactly(recv: *mut c_void, count: usize, chunk: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    while bytes.len() < count {
        let read = ok(call(|cb, cx| unsafe {
            wi_recv_read(recv, chunk.min(count - bytes.len()), cb, cx)
        }));
        bytes.extend(read.bytes);
    }
    bytes
}

/// Ends a stream both ways, the peer's side read to its end and its finish acknowledged: the
/// stream is retired on the end that accepted it.
fn end(([send, recv], [peer_send, peer_recv]): (Pair, Pair)) {
    assert_eq!(unsafe { wi_send_finish(send) }, 0);
    assert_eq!(read_to_end(peer_recv), b"x");
    assert_eq!(unsafe { wi_send_finish(peer_send) }, 0);
    assert_eq!(read_to_end(recv), b"");
    let acknowledged = wait(call(|cb, cx| unsafe { wi_send_stopped(peer_send, cb, cx) }));
    assert_eq!(acknowledged.status, FINISHED, "{acknowledged:?}");
    free(([send, recv], [peer_send, peer_recv]));
}

#[test]
fn a_peer_opens_exactly_the_1024_streams_a_connection_is_bound_for() {
    let options = streams(1024);
    let link = Link::bound([41, 42], [Bind::With(&options), Bind::Plain]);
    let held = open_at_once(link.outgoing, 1024);
    assert!(waits(&open(link.outgoing)), "the 1025th stream waits");
    held.into_iter().for_each(free_pair);
}

#[test]
fn at_the_default_a_peer_waits_for_credit_until_more_than_an_eighth_of_its_100_streams_ended() {
    let link = Link::new([43, 44]);
    let mut held: Vec<_> = (0..100).map(|_| link.stream(b"x")).collect();
    let opening = open(link.outgoing);
    assert!(waits(&opening), "the 101st stream waits");
    let credit = || unsafe { wuhu_iroh::bidi_credit_frames_received(link.outgoing) };
    let before = credit();
    for _ in 0..12 {
        end(held.pop().unwrap());
    }
    // Credit the acceptor queued as it retired the twelfth leaves in a packet no later than one
    // it writes after: once that packet's byte is read, no credit is on its way.
    let (ours, theirs) = &held[0];
    ok(write(theirs[0], b"p"));
    assert_eq!(read_exactly(ours[1], 1, 1), b"p");
    assert_eq!(credit(), before, "no credit for streams while 12 ended");
    assert!(waits(&opening), "the 101st stream waits while 12 ended");
    end(held.pop().unwrap());
    assert!(
        eventually(Duration::from_secs(2), || credit() > before),
        "credit comes once 13 ended"
    );
    free_pair(pair(
        opening
            .recv_timeout(Duration::from_secs(2))
            .expect("the 101st stream opens once 13 ended"),
    ));
    held.into_iter().for_each(free);
}

#[test]
fn each_end_of_a_connection_gives_the_other_the_streams_it_was_bound_for() {
    let (server, client) = (streams(300), streams(200));
    let link = Link::bound([51, 52], [Bind::With(&server), Bind::With(&client)]);
    let dialled = open_at_once(link.outgoing, 300);
    assert!(waits(&open(link.outgoing)), "the dialler's 301st waits");
    let accepted = open_at_once(link.incoming, 200);
    assert!(waits(&open(link.incoming)), "the acceptor's 201st waits");
    dialled.into_iter().chain(accepted).for_each(free_pair);
}

#[test]
fn binding_with_null_options_binds_the_defaults() {
    let link = Link::bound([53, 54], [Bind::Null, Bind::Plain]);
    let held = open_at_once(link.outgoing, 100);
    assert!(waits(&open(link.outgoing)), "the 101st stream waits");
    held.into_iter().for_each(free_pair);
}

#[test]
fn a_sender_across_unread_streams_stops_at_the_window_until_a_read_gives_it_back() {
    const CHUNK: usize = 4 << 10;
    let options = windowed();
    let link = Link::bound([45, 46], [Bind::With(&options), Bind::Plain]);
    let streams: Vec<_> = (0..4).map(|_| link.stream(b"x")).collect();
    let chunk = vec![7u8; CHUNK];
    let mut sent = streams.len();
    let mut per_stream = [1usize; 4];
    let (index, writing) = 'writing: loop {
        for (index, ((ours, _), written)) in streams.iter().zip(&mut per_stream).enumerate() {
            let writing = write(ours[0], &chunk);
            match writing.recv_timeout(Duration::from_secs(1)) {
                Ok(done) => assert_eq!(done.status, 0, "{done:?}"),
                Err(_) => break 'writing (index, writing),
            }
            sent += CHUNK;
            *written += CHUNK;
            assert!(
                sent <= WINDOW,
                "{sent} bytes sent past a window of {WINDOW}"
            );
        }
    };
    assert!(
        sent > WINDOW - CHUNK,
        "the sender stopped at {sent} bytes, short of the window {WINDOW}"
    );
    assert!(
        per_stream.iter().all(|&bytes| bytes < STREAM),
        "every stream is far inside its own window: {per_stream:?}"
    );
    let mut stalled = vec![(index, writing)];
    for (other, (ours, _)) in streams.iter().enumerate().filter(|(i, _)| *i != index) {
        let writing = write(ours[0], &chunk);
        assert!(
            waits(&writing),
            "stream {other} writes past the connection window"
        );
        stalled.push((other, writing));
    }
    let read = read_exactly(streams[0].1[1], per_stream[0], 16 << 10);
    for (index, writing) in stalled {
        let done = writing
            .recv_timeout(Duration::from_secs(2))
            .unwrap_or_else(|_| panic!("a read lets stream {index}'s write go on"));
        assert_eq!(done.status, 0, "{done:?}");
        per_stream[index] += CHUNK;
    }
    per_stream[0] -= read.len();
    for ((ours, theirs), unread) in streams.into_iter().zip(per_stream) {
        assert_eq!(unsafe { wi_send_finish(ours[0]) }, 0);
        assert_eq!(read_to_end(theirs[1]).len(), unread);
        free((ours, theirs));
    }
}

#[test]
fn a_reply_larger_than_the_window_arrives_whole_as_it_is_read() {
    let options = windowed();
    let link = Link::bound([55, 56], [Bind::With(&options), Bind::Plain]);
    let ours = pair(wait(open(link.incoming)));
    ok(write(ours[0], b"q"));
    let theirs = pair(wait(call(|cb, cx| unsafe {
        wi_connection_accept(link.outgoing, cb, cx)
    })));
    assert_eq!(read_exactly(theirs[1], 1, 1), b"q");
    // Within the stream's own window and the sender's buffer: only the connection's window holds
    // the reply back, though this end opened the stream.
    let reply: Vec<u8> = (0..WINDOW + 1).map(|i| i as u8).collect();
    ok(write(theirs[0], &reply[..WINDOW]));
    let parked = || unsafe { wuhu_iroh::parked_writes(theirs[0]) };
    assert_eq!(parked(), 0, "the window's worth is taken without a wait");
    let writing = write(theirs[0], &reply[WINDOW..]);
    assert!(
        eventually(Duration::from_secs(2), || parked() > 0),
        "the byte past the window waits while nothing reads"
    );
    assert!(waits(&writing), "and stays unwritten");
    assert!(read_exactly(ours[1], reply.len(), 16 << 10) == reply);
    ok(writing);
    assert_eq!(unsafe { wi_send_finish(theirs[0]) }, 0);
    assert_eq!(read_to_end(ours[1]), b"");
    free((ours, theirs));
}

async fn raw_peer(url: &CString) -> (Endpoint, RelayUrl) {
    let relay_url: RelayUrl = url.to_str().unwrap().parse().unwrap();
    let mut config = RelayConfig::from(relay_url.clone());
    config.quic = None;
    let relays = RelayMap::empty();
    relays.insert(relay_url.clone(), Arc::new(config));
    let peer = Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::from_bytes(&[49; 32]))
        .relay_mode(RelayMode::Custom(relays))
        .clear_ip_transports()
        .bind()
        .await
        .unwrap();
    (peer, relay_url)
}

#[test]
fn a_peer_gets_no_credit_for_a_unidirectional_stream_so_none_holds_the_window() {
    let options = windowed();
    for (seed, how) in [(47, Bind::Plain), (48, Bind::With(&options))] {
        let (relay, url) = spawn_relay();
        let server = ok(bind_call(seed, &[(&url, None)], how)).handles[0] as *mut c_void;
        let mut key = [0u8; 32];
        unsafe { wi_endpoint_key(server, key.as_mut_ptr()) };
        let accepted = call(|cb, cx| unsafe { wi_endpoint_accept(server, cb, cx) });
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let (peer, relay_url) = raw_peer(&url).await;
            let server =
                EndpointAddr::new(PublicKey::from_bytes(&key).unwrap()).with_relay_url(relay_url);
            let connection = peer.connect(server, b"wuhu/test/0").await.unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(500), connection.open_uni())
                    .await
                    .is_err(),
                "a unidirectional stream waits for credit"
            );
            let (mut send, _recv) =
                tokio::time::timeout(Duration::from_secs(2), connection.open_bi())
                    .await
                    .expect("a bidirectional stream opens at once")
                    .unwrap();
            tokio::time::timeout(
                Duration::from_secs(2),
                send.write_all(&vec![7u8; WINDOW - (8 << 10)]),
            )
            .await
            .expect("a bidirectional stream writes nearly the whole window")
            .unwrap();
            connection.close(0u32.into(), b"");
            peer.close().await;
        });
        unsafe { wi_connection_free(ok(accepted).handles[0] as *mut c_void) };
        ok(call(|cb, cx| unsafe { wi_endpoint_close(server, cb, cx) }));
        unsafe {
            wi_endpoint_free(server);
            wi_relay_free(relay);
        }
    }
}

#[test]
fn binding_for_no_or_more_than_4096_bidirectional_streams_or_a_window_past_a_varint_is_an_error() {
    let (relay, url) = spawn_relay();
    for (max_bidi_streams, receive_window) in [(0, 0), (4097, 0), (100, 1 << 62)] {
        let options = EndpointOptions {
            max_bidi_streams,
            receive_window,
        };
        let bound = wait(bind_call(57, &[(&url, None)], Bind::With(&options)));
        assert_eq!(bound.status, 6, "{bound:?}");
    }
    let options = streams(4096);
    let bound = ok(bind_call(57, &[(&url, None)], Bind::With(&options))).handles[0] as *mut c_void;
    ok(call(|cb, cx| unsafe { wi_endpoint_close(bound, cb, cx) }));
    unsafe {
        wi_endpoint_free(bound);
        wi_relay_free(relay);
    }
}
