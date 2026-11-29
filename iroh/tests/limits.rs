//! What a peer may hold on one connection: its bidirectional streams and its unread bytes.

mod common;

use std::{ffi::c_void, sync::mpsc, time::Duration};

use common::*;

const STREAM: usize = 1_250_000;

fn open(link: &Link) -> mpsc::Receiver<Done> {
    call(|cb, cx| unsafe { wi_connection_open(link.outgoing, cb, cx) })
}

fn free(([send, recv], [peer_send, peer_recv]): ([*mut c_void; 2], [*mut c_void; 2])) {
    unsafe {
        wi_send_free(send);
        wi_recv_free(recv);
        wi_send_free(peer_send);
        wi_recv_free(peer_recv);
    }
}

#[test]
fn a_connection_bound_for_more_streams_opens_the_101st_while_100_are_held() {
    let options = EndpointOptions {
        max_bidi_streams: 1024,
        receive_window: 0,
    };
    let link = Link::serving([41, 42], Some(&options));
    let held: Vec<_> = (0..100).map(|_| link.stream(b"x")).collect();
    let opened = open(&link)
        .recv_timeout(Duration::from_secs(2))
        .expect("the 101st stream opens at once");
    assert_eq!(opened.status, 0, "{opened:?}");
    unsafe {
        wi_send_free(opened.handles[0] as *mut c_void);
        wi_recv_free(opened.handles[1] as *mut c_void);
    }
    held.into_iter().for_each(free);
}

#[test]
fn at_the_default_the_101st_stream_waits_until_an_eighth_of_the_100_ended() {
    let link = Link::new([43, 44]);
    let mut held: Vec<_> = (0..100).map(|_| link.stream(b"x")).collect();
    let opening = open(&link);
    assert!(
        opening.recv_timeout(Duration::from_millis(500)).is_err(),
        "the 101st stream waits for credit"
    );
    // The server hands out new stream credit only once more than an eighth of its limit came
    // free (noq's MAX_STREAMS batching): 13 of 100.
    for _ in 0..13 {
        let ([send, recv], [peer_send, peer_recv]) = held.pop().unwrap();
        assert_eq!(unsafe { wi_send_finish(send) }, 0);
        assert_eq!(read_to_end(peer_recv), b"x");
        assert_eq!(unsafe { wi_send_finish(peer_send) }, 0);
        assert_eq!(read_to_end(recv), b"");
        free(([send, recv], [peer_send, peer_recv]));
    }
    let opened = opening
        .recv_timeout(Duration::from_secs(2))
        .expect("the 101st stream opens once 13 of the 100 ended");
    assert_eq!(opened.status, 0, "{opened:?}");
    unsafe {
        wi_send_free(opened.handles[0] as *mut c_void);
        wi_recv_free(opened.handles[1] as *mut c_void);
    }
    held.into_iter().for_each(free);
}

#[test]
fn a_sender_across_unread_streams_stops_at_the_connection_window() {
    const WINDOW: usize = 256 << 10;
    const CHUNK: usize = 4 << 10;
    let options = EndpointOptions {
        max_bidi_streams: 100,
        receive_window: WINDOW as u64,
    };
    let link = Link::serving([45, 46], Some(&options));
    let streams: Vec<_> = (0..4).map(|_| link.stream(b"x")).collect();
    let chunk = vec![7u8; CHUNK];
    let write = |send: *mut c_void| {
        call(|cb, cx| unsafe { wi_send_write(send, chunk.as_ptr(), chunk.len(), cb, cx) })
    };
    let mut sent = streams.len();
    let mut per_stream = [0usize; 4];
    let blocked = 'writing: loop {
        for (index, ((ours, _), written)) in streams.iter().zip(&mut per_stream).enumerate() {
            let writing = write(ours[0]);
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
    let (index, writing) = blocked;
    // Every other stream stalls too; none is reset before all were tried, since a reset
    // stream's bytes go back to the window.
    let stalled: Vec<_> = streams
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != index)
        .map(|(other, (ours, _))| {
            let stalled = write(ours[0]);
            assert!(
                stalled.recv_timeout(Duration::from_millis(200)).is_err(),
                "stream {other} writes past the connection window"
            );
            (ours[0], stalled)
        })
        .chain([(streams[index].0[0], writing)])
        .collect();
    for (send, stalled) in stalled {
        unsafe { wi_send_reset(send, 0) };
        assert_eq!(wait(stalled).status, 2);
    }
    streams.into_iter().for_each(free);
}

#[test]
fn binding_for_no_bidirectional_streams_or_a_window_past_a_varint_is_an_error() {
    let (relay, url) = spawn_relay();
    for options in [
        EndpointOptions {
            max_bidi_streams: 0,
            receive_window: 0,
        },
        EndpointOptions {
            max_bidi_streams: 100,
            receive_window: 1 << 62,
        },
    ] {
        let bound = wait(bind_call(47, &[(&url, None)], Some(&options)));
        assert_eq!(bound.status, 6, "{bound:?}");
    }
    unsafe { wi_relay_free(relay) };
}
