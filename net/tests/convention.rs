//! The calling convention of the header's preamble, shown on byte streams: answers in place,
//! probes, callbacks exactly once, slots, cancel, abort, free, and buffers.

mod common;

use std::{ffi::c_void, mem::MaybeUninit, ptr, sync::mpsc, time::Duration};

use common::*;

fn free(streams: &[Handle]) {
    for stream in streams {
        unsafe { wn_stream_free(*stream) };
    }
}

#[test]
fn an_answer_at_hand_is_returned_in_place_and_never_delivered() {
    let (client, server) = pair();
    write(client, b"abc").wait().ok();
    // One byte through whichever path: the rest arrived with it.
    assert_eq!(read(server, 1).wait().ok().bytes, b"a");
    let probed = probe(|out, cx, cb| unsafe { wn_stream_read(server, 1, out, cx, cb) });
    assert_eq!(probed.expect("the byte is in the socket").ok().bytes, b"b");
    let with_callback = read(server, 1);
    assert!(
        !with_callback.pending(),
        "a callback is not used when the answer is at hand"
    );
    assert_eq!(
        with_callback.wait_for(Duration::ZERO).unwrap().ok().bytes,
        b"c"
    );
    write(client, b"d").wait().ok();
    assert_eq!(read(server, 1).wait().ok().bytes, b"d");
    assert_eq!(with_callback.calls(), 0, "and it is never called later");
    free(&[client, server]);
}

#[test]
fn a_probe_starts_nothing_and_loses_nothing() {
    let (client, server) = pair();
    for _ in 0..3 {
        assert!(probe(|out, cx, cb| unsafe { wn_stream_read(server, 8, out, cx, cb) }).is_none());
    }
    let pending = read(server, 8);
    assert!(pending.pending(), "the probes left the slot free");
    write(client, b"kept").wait().ok();
    assert_eq!(pending.wait().ok().bytes, b"kept");

    let (listener, port) = tcp_listener();
    assert!(probe(|out, cx, cb| unsafe { wn_listener_accept(listener, out, cx, cb) }).is_none());
    let connected = connect(port);
    let accepted = accept(listener).wait().ok().handle;
    unsafe { wn_listener_free(listener) };
    free(&[client, server, connected, accepted]);
}

#[test]
fn a_pending_operation_answers_once_through_its_callback() {
    let (client, server) = pair();
    let pending = read(server, 8);
    assert!(pending.pending());
    assert!(pending.unanswered());
    write(client, b"once").wait().ok();
    assert_eq!(
        pending
            .wait_for(Duration::from_secs(10))
            .unwrap()
            .ok()
            .bytes,
        b"once"
    );
    // Another round on the same handle: the first callback stays called once.
    write(client, b"twice").wait().ok();
    assert_eq!(read_exactly(server, 5), b"twice");
    assert_eq!(pending.calls(), 1);
    free(&[client, server]);
}

#[test]
fn an_occupied_slot_refuses_a_second_operation_and_the_other_slot_does_not_care() {
    let (client, server) = pair();
    let pending = read(server, 8);
    read(server, 8).wait().error(E_BUSY);
    call(|out, cx, cb| unsafe { wn_stream_opened(server, out, cx, cb) }).error(E_BUSY);
    assert!(
        probe(|out, cx, cb| unsafe { wn_stream_read(server, 8, out, cx, cb) })
            .unwrap()
            .code
            == E_BUSY
    );
    write(server, b"out").wait().ok();
    assert_eq!(read_exactly(client, 3), b"out");
    assert!(
        pending.unanswered(),
        "the refusals left the pending read alone"
    );
    write(client, b"in").wait().ok();
    assert_eq!(pending.wait().ok().bytes, b"in");
    opened(server).ok();
    free(&[client, server]);
}

#[test]
fn cancel_ends_the_pending_operation_and_leaves_the_handle_usable() {
    let (client, server) = pair();
    // Nothing pending: nothing happens, now or to the operation that starts next.
    unsafe {
        wn_cancel(server, IN);
        wn_cancel(server, OUT);
        wn_cancel(Handle::NULL, IN);
    }
    let pending = read(server, 8);
    unsafe { wn_cancel(server, OUT) };
    assert!(
        pending.wait_for(Duration::from_millis(20)).is_none(),
        "the other slot's cancel is not this one's"
    );
    unsafe { wn_cancel(server, IN) };
    assert_eq!(
        pending.wait_for(Duration::from_secs(10)).unwrap().status,
        CANCELLED
    );
    unsafe { wn_cancel(server, IN) };

    write(client, b"kept").wait().ok();
    assert_eq!(read_exactly(server, 4), b"kept", "the stream reads on");
    write(server, b"back").wait().ok();
    assert_eq!(read_exactly(client, 4), b"back");
    assert_eq!(pending.calls(), 1);
    free(&[client, server]);
}

#[test]
fn a_cancel_racing_the_answer_delivers_exactly_one_and_loses_no_byte() {
    let (client, server) = pair();
    let mut cancelled = 0;
    for round in 0..300u32 {
        let byte = [round as u8];
        let pending = read(server, 1);
        assert!(pending.pending());
        let writing = std::thread::scope(|scope| {
            let writing = scope.spawn(|| write(client, &byte));
            let cancelling = scope.spawn(|| unsafe { wn_cancel(server, IN) });
            cancelling.join().unwrap();
            writing.join().unwrap()
        });
        writing.wait().ok();
        let answer = pending
            .wait_for(Duration::from_secs(10))
            .expect("an answer either way");
        match answer.status {
            OK => assert_eq!(answer.bytes, byte),
            CANCELLED => {
                cancelled += 1;
                assert_eq!(
                    read_exactly(server, 1),
                    byte,
                    "the byte stayed in the stream"
                );
            }
            _ => panic!("{}", answer.describe()),
        }
        assert_eq!(pending.calls(), 1);
    }
    println!("{cancelled} of 300 reads were cancelled");
    free(&[client, server]);
}

#[test]
fn abort_ends_what_is_pending_and_everything_after_with_a_state_error() {
    let (client, server) = pair();
    let pending = read(server, 8);
    unsafe { wn_stream_abort(server) };
    pending
        .wait_for(Duration::from_secs(10))
        .unwrap()
        .error(E_STATE);
    read(server, 8).wait().error(E_STATE);
    write(server, b"x").wait().error(E_STATE);
    finish(server).error(E_STATE);
    opened(server).error(E_STATE);
    unsafe { wn_stream_abort(server) };
    assert_eq!(
        read(client, 8).wait().status,
        END,
        "the peer sees the stream end"
    );
    assert_eq!(pending.calls(), 1);
    free(&[client, server]);
}

#[test]
fn free_cancels_what_is_pending_exactly_once() {
    let (client, server) = pair();
    let reading = read(server, 8);
    let accepting = {
        let (listener, _) = tcp_listener();
        let accepting = accept(listener);
        unsafe { wn_listener_free(listener) };
        accepting
    };
    unsafe { wn_stream_free(server) };
    assert_eq!(
        reading.wait_for(Duration::from_secs(10)).unwrap().status,
        CANCELLED
    );
    assert_eq!(
        accepting.wait_for(Duration::from_secs(10)).unwrap().status,
        CANCELLED
    );
    assert_eq!(read(client, 8).wait().status, END);
    assert_eq!((reading.calls(), accepting.calls()), (1, 1));
    free(&[client]);
}

#[test]
fn a_write_stalls_until_the_reader_pulls() {
    let (client, server) = pair();
    assert!(
        !probe(|out, cx, cb| unsafe { wn_stream_write(client, b"x".as_ptr(), 1, out, cx, cb) })
            .expect("a write is never probed")
            .error(E_INVALID)
            .bytes
            .is_empty()
    );
    let chunk = vec![7u8; 256 * 1024];
    let mut written = 0;
    // A write may wait a moment for the kernel to move bytes along (macOS's loopback does that
    // later); the one that stalls is the one still waiting once both buffers are full.
    let stalled = loop {
        let writing = write(client, &chunk);
        written += chunk.len();
        match writing.wait_for(Duration::from_millis(300)) {
            Some(taken) => drop(taken.ok()),
            None => break writing,
        }
        assert!(written < (1 << 30), "the socket never pushed back");
    };
    write(client, b"second").wait().error(E_BUSY);
    assert!(stalled.unanswered(), "nobody reads: the write waits");
    let mut read_bytes = 0;
    while read_bytes < written {
        let got = read(server, 1 << 20).wait().ok();
        assert!(got.bytes.iter().all(|byte| *byte == 7));
        read_bytes += got.bytes.len();
    }
    stalled.wait().ok();
    assert!(
        probe(|out, cx, cb| unsafe { wn_stream_read(server, 1, out, cx, cb) }).is_none(),
        "every byte once"
    );
    free(&[client, server]);
}

#[test]
fn a_cancelled_write_leaves_the_stream_writing() {
    let (client, server) = pair();
    let chunk = vec![1u8; 256 * 1024];
    let stalled = loop {
        let writing = write(client, &chunk);
        if writing.pending() {
            break writing;
        }
        writing.wait().ok();
    };
    unsafe { wn_cancel(client, OUT) };
    assert_eq!(
        stalled.wait_for(Duration::from_secs(10)).unwrap().status,
        CANCELLED
    );
    let marker = write(client, &[2u8; 16]);
    finish_after(marker, client);
    let all = read_to_end(server);
    assert_eq!(
        all[all.len() - 16..],
        [2u8; 16],
        "the write after the cancelled one arrived whole"
    );
    assert!(all[..all.len() - 16].iter().all(|byte| *byte == 1));
    assert_eq!(stalled.calls(), 1);
    free(&[client, server]);
}

/// Finishes `stream` once `writing` is through, on another thread: the reader drains meanwhile.
fn finish_after(writing: Op, stream: Handle) {
    std::thread::spawn(move || {
        writing.wait().ok();
        finish(stream).ok();
    });
}

#[test]
fn a_buffer_outlives_its_handle_and_is_freed_on_any_thread() {
    let (client, server) = pair();
    write(client, b"-first-second").wait().ok();
    assert_eq!(read(server, 1).wait().ok().bytes, b"-");
    let raw = |max: usize| {
        let mut out = MaybeUninit::<WnResult>::uninit();
        let status =
            unsafe { wn_stream_read(server, max, out.as_mut_ptr(), ptr::null_mut(), None) };
        assert_eq!(status, OK);
        unsafe { out.assume_init() }
    };
    let (first, second) = (raw(5), raw(64));
    free(&[client, server]);
    let bytes = |result: &WnResult| unsafe {
        std::slice::from_raw_parts(result.buffer.bytes, result.buffer.len)
    };
    assert_eq!(bytes(&first), b"first");
    assert_eq!(bytes(&second), b"-second");
    struct Sendable(WnResult);
    unsafe impl Send for Sendable {}
    let mut first = Sendable(first);
    std::thread::spawn(move || {
        let first = &mut first;
        unsafe { wn_buffer_free(&mut first.0.buffer) }
    })
    .join()
    .unwrap();
    assert_eq!(
        bytes(&second),
        b"-second",
        "one buffer's release leaves the other's bytes alone"
    );
    let mut second = second;
    unsafe { wn_buffer_free(&mut second.buffer) };
}

#[test]
fn every_result_carries_a_buffer_to_free_also_an_empty_one() {
    let (client, server) = pair();
    finish(client).ok();
    let mut out = MaybeUninit::<WnResult>::uninit();
    let ended = read(server, 8).wait();
    assert_eq!((ended.status, ended.bytes.len()), (END, 0));
    let status = unsafe { wn_stream_read(server, 8, out.as_mut_ptr(), ptr::null_mut(), None) };
    let mut ended = unsafe { out.assume_init() };
    assert_eq!((status, ended.buffer.len), (END, 0));
    unsafe {
        wn_buffer_free(&mut ended.buffer);
        wn_buffer_free(ptr::null_mut());
    }
    free(&[client, server]);
}

#[test]
fn a_callback_may_free_the_handle_whose_operation_it_answers() {
    struct Freeing {
        stream: Handle,
        answered: mpsc::Sender<u32>,
    }
    unsafe extern "C" fn free_inside(context: *mut c_void, result: *const WnResult) {
        let freeing = unsafe { Box::from_raw(context as *mut Freeing) };
        let got = unsafe { take(*result) };
        unsafe { wn_stream_free(freeing.stream) };
        freeing.answered.send(got.status).unwrap();
    }
    let (client, server) = pair();
    let (answered, answer) = mpsc::channel();
    let context = Box::into_raw(Box::new(Freeing {
        stream: server,
        answered,
    }));
    let mut out = MaybeUninit::<WnResult>::uninit();
    let status = unsafe {
        wn_stream_read(
            server,
            8,
            out.as_mut_ptr(),
            context.cast(),
            Some(free_inside),
        )
    };
    assert_eq!(status, PENDING);
    write(client, b"go").wait().ok();
    assert_eq!(answer.recv_timeout(Duration::from_secs(10)).unwrap(), OK);
    assert_eq!(
        read(client, 8).wait().status,
        END,
        "the stream freed inside its callback is closed"
    );
    free(&[client]);
}

#[test]
fn the_runtime_answers_a_ping_through_the_callback_only() {
    let ping = start(|out, cx, cb| unsafe { wn_runtime_ping(out, cx, cb) });
    assert!(ping.pending(), "never in place");
    ping.wait().ok();
    probe(|out, cx, cb| unsafe { wn_runtime_ping(out, cx, cb) })
        .expect("no probe")
        .error(E_INVALID);
}
