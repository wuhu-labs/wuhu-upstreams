//! The parser against byte streams split at every point, and the session over a transport the
//! test holds, under a clock the test moves.

use std::{
    collections::VecDeque,
    sync::atomic::{AtomicBool, Ordering},
};

use tokio::sync::mpsc;

use super::*;
use crate::op::{WN_CANCELLED, WN_E_STATE, WN_ERROR, WN_OK};

// ---- Frames as a peer writes them -----------------------------------------------------------

const FIN: u8 = 0x80;
const CONTINUE: u8 = 0;

/// A frame with its length in the form of `extra` more length bytes (0, 2 or 8), masked or not.
fn raw_in_form(first: u8, masked: bool, extra: usize, payload: &[u8]) -> Vec<u8> {
    let mask_bit = if masked { 0x80 } else { 0 };
    let mut frame = vec![first];
    match extra {
        0 => frame.push(mask_bit | payload.len() as u8),
        2 => {
            frame.push(mask_bit | 126);
            frame.extend((payload.len() as u16).to_be_bytes());
        }
        _ => {
            frame.push(mask_bit | 127);
            frame.extend((payload.len() as u64).to_be_bytes());
        }
    }
    if masked {
        let mask = [0x37, 0xfa, 0x21, 0x3d];
        frame.extend(mask);
        let start = frame.len();
        frame.extend(payload);
        apply_mask(&mut frame[start..], mask);
    } else {
        frame.extend(payload);
    }
    frame
}

fn raw(first: u8, masked: bool, payload: &[u8]) -> Vec<u8> {
    let extra = match payload.len() {
        0..=125 => 0,
        126..=65535 => 2,
        _ => 8,
    };
    raw_in_form(first, masked, extra, payload)
}

/// A frame as the peer of `role` sends it: a client's is masked.
fn from_peer(role: Role, first: u8, payload: &[u8]) -> Vec<u8> {
    raw(first, role == Role::Server, payload)
}

fn close_payload(code: u16, reason: &[u8]) -> Vec<u8> {
    let mut payload = code.to_be_bytes().to_vec();
    payload.extend(reason);
    payload
}

fn limits(max_frame: u64, max_message: u64) -> Config {
    Config {
        max_frame,
        max_message,
        send_buffer: 1 << 20,
        close_timeout: Some(Duration::from_secs(5)),
    }
}

fn roomy() -> Config {
    limits(u64::MAX, u64::MAX)
}

// ---- The parser -----------------------------------------------------------------------------

#[derive(Debug, PartialEq, Clone)]
enum Seen {
    Message(u8, Vec<u8>),
    Ping(Vec<u8>),
    Close(u16, Vec<u8>),
    TooLarge(u64),
    Broken(u16),
}

/// What a parser makes of a stream arriving in `chunks`, as the session reads it: up to the
/// peer's close frame or the first breach.
fn parsed(role: Role, config: &Config, chunks: &[&[u8]]) -> Vec<Seen> {
    let mut parser = Parser::new(role, config);
    let mut seen = Vec::new();
    for chunk in chunks {
        parser.incoming.extend_from_slice(chunk);
        loop {
            match parser.next() {
                Ok(None) => break,
                Ok(Some(Event::Message(kind, payload))) => {
                    seen.push(Seen::Message(kind, payload.to_vec()))
                }
                Ok(Some(Event::Ping(payload))) => seen.push(Seen::Ping(payload.to_vec())),
                Ok(Some(Event::Close(code, reason))) => {
                    seen.push(Seen::Close(code, reason.to_vec()));
                    return seen;
                }
                Err(Problem::TooLarge(which)) => seen.push(Seen::TooLarge(which)),
                Err(Problem::Broken(code, _)) => {
                    seen.push(Seen::Broken(code));
                    return seen;
                }
            }
        }
    }
    seen
}

/// What the stream parses to, having checked that it parses to the same when it arrives in
/// two chunks split at each possible point, and byte by byte.
#[track_caller]
fn at_every_split(role: Role, config: &Config, stream: &[u8]) -> Vec<Seen> {
    let whole = parsed(role, config, &[stream]);
    // Long payloads are split around their ends and through their headers only.
    let dense = stream.len() <= 2048;
    for at in 0..=stream.len() {
        if dense || at <= 64 || stream.len() - at <= 64 {
            let halves = parsed(role, config, &[&stream[..at], &stream[at..]]);
            assert_eq!(halves, whole, "split at {at} of {}", stream.len());
        }
    }
    if dense {
        let bytes: Vec<&[u8]> = stream.chunks(1).collect();
        assert_eq!(parsed(role, config, &bytes), whole, "byte by byte");
    }
    whole
}

const ROLES: [Role; 2] = [Role::Client, Role::Server];

#[test]
fn messages_parse_at_every_length_form_and_boundary() {
    for role in ROLES {
        for len in [0usize, 1, 125, 126, 127, 65535, 65536, 70000] {
            let payload: Vec<u8> = (0..len).map(|n| (n % 251) as u8).collect();
            let stream = from_peer(role, FIN | BINARY, &payload);
            assert_eq!(
                at_every_split(role, &roomy(), &stream),
                [Seen::Message(BINARY, payload)],
                "{len} bytes to a {role:?}"
            );
        }
        let text = "grüße, 世界 🌍".as_bytes();
        let mut stream = from_peer(role, FIN | TEXT, text);
        stream.extend(from_peer(role, FIN | TEXT, b""));
        assert_eq!(
            at_every_split(role, &roomy(), &stream),
            [
                Seen::Message(TEXT, text.to_vec()),
                Seen::Message(TEXT, Vec::new())
            ]
        );
    }
}

#[test]
fn a_length_not_in_its_shortest_form_is_a_breach() {
    for role in ROLES {
        let masked = role == Role::Server;
        for (extra, len) in [(2, 0), (2, 125), (8, 0), (8, 126), (8, 65535)] {
            let stream = raw_in_form(FIN | BINARY, masked, extra, &vec![7; len]);
            assert_eq!(
                at_every_split(role, &roomy(), &stream),
                [Seen::Broken(1002)],
                "{len} bytes in the form of {extra} length bytes"
            );
        }
        // The shortest forms themselves, at their lower ends.
        for (extra, len) in [(2, 126), (8, 65536)] {
            let stream = raw_in_form(FIN | BINARY, masked, extra, &vec![7; len]);
            assert_eq!(
                at_every_split(role, &roomy(), &stream),
                [Seen::Message(BINARY, vec![7; len])]
            );
        }
        // A 64-bit length with its top bit set.
        let mut stream = vec![FIN | BINARY, if masked { 0xff } else { 0x7f }];
        stream.extend([0x80, 0, 0, 0, 0, 0, 0, 1]);
        stream.extend([0; 8]);
        assert_eq!(
            at_every_split(role, &roomy(), &stream),
            [Seen::Broken(1002)]
        );
    }
}

#[test]
fn fragments_join_with_control_frames_between_them() {
    for role in ROLES {
        let mut stream = from_peer(role, TEXT, "frag".as_bytes());
        stream.extend(from_peer(role, FIN | PING, b"one"));
        stream.extend(from_peer(role, CONTINUE, "ment".as_bytes()));
        stream.extend(from_peer(role, FIN | PONG, b"ignored"));
        stream.extend(from_peer(role, CONTINUE, b""));
        stream.extend(from_peer(role, FIN | PING, b""));
        stream.extend(from_peer(role, FIN | CONTINUE, "ed ✓".as_bytes()));
        stream.extend(from_peer(role, FIN | BINARY, b"next"));
        assert_eq!(
            at_every_split(role, &roomy(), &stream),
            [
                Seen::Ping(b"one".to_vec()),
                Seen::Ping(Vec::new()),
                Seen::Message(TEXT, "fragmented ✓".as_bytes().to_vec()),
                Seen::Message(BINARY, b"next".to_vec()),
            ]
        );
    }
}

#[test]
fn control_frames_are_short_and_whole() {
    for role in ROLES {
        for code in [PING, PONG, CLOSE] {
            let longest = from_peer(role, FIN | code, &close_payload(1000, &[b'r'; 123]));
            assert_ne!(
                at_every_split(role, &roomy(), &longest),
                [Seen::Broken(1002)],
                "125 bytes are allowed"
            );
            let long = from_peer(role, FIN | code, &close_payload(1000, &[b'r'; 124]));
            assert_eq!(at_every_split(role, &roomy(), &long), [Seen::Broken(1002)]);
            let fragmented = from_peer(role, code, b"");
            assert_eq!(
                at_every_split(role, &roomy(), &fragmented),
                [Seen::Broken(1002)]
            );
        }
    }
}

#[test]
fn reserved_bits_and_opcodes_nobody_defined_are_breaches() {
    for role in ROLES {
        for bit in [0x40, 0x20, 0x10] {
            for code in [TEXT, BINARY, PING, CLOSE] {
                let stream = from_peer(role, FIN | bit | code, b"x");
                assert_eq!(
                    at_every_split(role, &roomy(), &stream),
                    [Seen::Broken(1002)]
                );
            }
        }
        for code in (3..=7).chain(11..=15) {
            let stream = from_peer(role, FIN | code, b"");
            assert_eq!(
                at_every_split(role, &roomy(), &stream),
                [Seen::Broken(1002)],
                "opcode {code}"
            );
        }
    }
}

#[test]
fn fragments_come_in_order_or_not_at_all() {
    for role in ROLES {
        let orphan = from_peer(role, FIN | CONTINUE, b"x");
        assert_eq!(
            at_every_split(role, &roomy(), &orphan),
            [Seen::Broken(1002)]
        );
        let orphan = from_peer(role, CONTINUE, b"x");
        assert_eq!(
            at_every_split(role, &roomy(), &orphan),
            [Seen::Broken(1002)]
        );
        for second in [TEXT, BINARY, FIN | TEXT, FIN | BINARY] {
            let mut stream = from_peer(role, TEXT, b"a");
            stream.extend(from_peer(role, second, b"b"));
            assert_eq!(
                at_every_split(role, &roomy(), &stream),
                [Seen::Broken(1002)]
            );
        }
    }
}

#[test]
fn text_is_utf8_across_its_fragments() {
    for role in ROLES {
        for bad in [
            &[0xff][..],
            &[0xc3, 0x28],
            &[0xe2, 0x82],
            &[0xed, 0xa0, 0x80],
        ] {
            let stream = from_peer(role, FIN | TEXT, bad);
            assert_eq!(
                at_every_split(role, &roomy(), &stream),
                [Seen::Broken(1007)]
            );
            let binary = from_peer(role, FIN | BINARY, bad);
            assert_eq!(
                at_every_split(role, &roomy(), &binary),
                [Seen::Message(BINARY, bad.to_vec())]
            );
        }
        // A character cut by a fragment boundary is whole in the message.
        let euro = "€".as_bytes();
        let mut stream = from_peer(role, TEXT, &euro[..1]);
        stream.extend(from_peer(role, CONTINUE, &euro[1..2]));
        stream.extend(from_peer(role, FIN | CONTINUE, &euro[2..]));
        assert_eq!(
            at_every_split(role, &roomy(), &stream),
            [Seen::Message(TEXT, euro.to_vec())]
        );
        // Each fragment is valid alone up to its end, the message is not.
        let mut stream = from_peer(role, TEXT, &euro[..2]);
        stream.extend(from_peer(role, FIN | CONTINUE, b"x"));
        assert_eq!(
            at_every_split(role, &roomy(), &stream),
            [Seen::Broken(1007)]
        );
        let mut stream = from_peer(role, TEXT, b"fine");
        stream.extend(from_peer(role, FIN | CONTINUE, &euro[..2]));
        assert_eq!(
            at_every_split(role, &roomy(), &stream),
            [Seen::Broken(1007)]
        );
        // A text that cannot become UTF-8 fails at the fragment that shows it, before its end.
        let stream = from_peer(role, TEXT, &[b'a', 0xff]);
        assert_eq!(
            at_every_split(role, &roomy(), &stream),
            [Seen::Broken(1007)]
        );
        let mut stream = from_peer(role, TEXT, &euro[..1]);
        stream.extend(from_peer(role, CONTINUE, b"x"));
        assert_eq!(
            at_every_split(role, &roomy(), &stream),
            [Seen::Broken(1007)]
        );
    }
}

#[test]
fn a_frame_masked_the_wrong_way_is_a_breach() {
    let unmasked = raw(FIN | TEXT, false, b"x");
    let masked = raw(FIN | TEXT, true, b"x");
    assert_eq!(
        at_every_split(Role::Server, &roomy(), &unmasked),
        [Seen::Broken(1002)]
    );
    assert_eq!(
        at_every_split(Role::Client, &roomy(), &masked),
        [Seen::Broken(1002)]
    );
    assert_eq!(
        at_every_split(Role::Server, &roomy(), &masked),
        [Seen::Message(TEXT, b"x".to_vec())]
    );
    assert_eq!(
        at_every_split(Role::Client, &roomy(), &unmasked),
        [Seen::Message(TEXT, b"x".to_vec())]
    );
    for control in [PING, CLOSE] {
        assert_eq!(
            at_every_split(Role::Server, &roomy(), &raw(FIN | control, false, b"")),
            [Seen::Broken(1002)]
        );
        assert_eq!(
            at_every_split(Role::Client, &roomy(), &raw(FIN | control, true, b"")),
            [Seen::Broken(1002)]
        );
    }
}

#[test]
fn a_close_frame_has_no_code_or_one_for_the_wire_and_a_utf8_reason() {
    for role in ROLES {
        let close = |payload: &[u8]| {
            let mut stream = from_peer(role, FIN | CLOSE, payload);
            // Nothing after a close frame is looked at.
            stream.extend(from_peer(role, FIN | TEXT, b"after"));
            at_every_split(role, &roomy(), &stream)
        };
        assert_eq!(close(b""), [Seen::Close(1005, Vec::new())]);
        assert_eq!(close(&[3]), [Seen::Broken(1002)]);
        for code in [1000, 1001, 1002, 1003, 1007, 1011, 1014, 3000, 4999] {
            assert_eq!(
                close(&close_payload(code, "why ✓".as_bytes())),
                [Seen::Close(code, "why ✓".as_bytes().to_vec())]
            );
            assert_eq!(
                close(&close_payload(code, b"")),
                [Seen::Close(code, Vec::new())]
            );
        }
        for code in [0, 999, 1004, 1005, 1006, 1015, 1016, 2999, 5000, 65535] {
            assert_eq!(
                close(&close_payload(code, b"")),
                [Seen::Broken(1002)],
                "code {code}"
            );
        }
        assert_eq!(
            close(&close_payload(1000, &[0xc3, 0x28])),
            [Seen::Broken(1007)]
        );
    }
}

#[test]
fn a_frame_or_message_too_large_is_refused_once_and_the_close_frame_still_heard() {
    for role in ROLES {
        // One frame past the frame limit: nothing of it is kept.
        let mut stream = from_peer(role, FIN | BINARY, &[1; 11]);
        stream.extend(from_peer(role, FIN | BINARY, &[2; 11]));
        stream.extend(from_peer(role, FIN | TEXT, b"small"));
        stream.extend(from_peer(role, FIN | PING, b"p"));
        stream.extend(from_peer(role, FIN | CLOSE, &close_payload(1009, b"")));
        assert_eq!(
            at_every_split(role, &limits(10, 100), &stream),
            [
                Seen::TooLarge(0),
                Seen::Ping(b"p".to_vec()),
                Seen::Close(1009, Vec::new())
            ]
        );
        // At the limits exactly.
        let mut stream = from_peer(role, BINARY, &[1; 10]);
        stream.extend(from_peer(role, FIN | CONTINUE, &[1; 10]));
        assert_eq!(
            at_every_split(role, &limits(10, 20), &stream),
            [Seen::Message(BINARY, vec![1; 20])]
        );
        // Fragments that sum past the message limit, and one frame that is past it alone.
        let mut stream = from_peer(role, TEXT, &[b'a'; 8]);
        stream.extend(from_peer(role, CONTINUE, &[b'a'; 8]));
        stream.extend(from_peer(role, CONTINUE, &[b'a'; 8]));
        stream.extend(from_peer(role, FIN | PING, b"p"));
        stream.extend(from_peer(role, FIN | CONTINUE, &[b'a'; 8]));
        stream.extend(from_peer(role, FIN | CLOSE, b""));
        assert_eq!(
            at_every_split(role, &limits(10, 20), &stream),
            [
                Seen::TooLarge(1),
                Seen::Ping(b"p".to_vec()),
                Seen::Close(1005, Vec::new())
            ]
        );
        let stream = from_peer(role, FIN | BINARY, &[1; 9]);
        assert_eq!(
            at_every_split(role, &limits(10, 8), &stream),
            [Seen::TooLarge(1)]
        );
        // A breach is still one while data is dropped.
        let mut stream = from_peer(role, BINARY, &[1; 11]);
        stream.extend(from_peer(role, FIN | TEXT, b"x"));
        assert_eq!(
            at_every_split(role, &limits(10, 100), &stream),
            [Seen::TooLarge(0), Seen::Broken(1002)]
        );
    }
}

#[test]
fn outgoing_frames_are_masked_by_the_client_with_a_fresh_key_each() {
    let payload = b"the same payload every time";
    let mut keys = std::collections::HashSet::new();
    for _ in 0..64 {
        let frame = frame(Role::Client, TEXT, payload);
        assert_eq!(frame.len(), frame_len(Role::Client, payload.len()));
        assert_eq!(frame[1], 0x80 | payload.len() as u8);
        keys.insert(frame[2..6].to_vec());
        assert_eq!(
            parsed(Role::Server, &roomy(), &[&frame]),
            [Seen::Message(TEXT, payload.to_vec())]
        );
    }
    assert!(keys.len() > 60, "keys repeat: {}", keys.len());
    let plain = frame(Role::Server, BINARY, payload);
    assert_eq!(plain[..2], [FIN | BINARY, payload.len() as u8]);
    assert_eq!(&plain[2..], payload);
    for len in [0usize, 125, 126, 65535, 65536] {
        for role in ROLES {
            let payload = vec![9; len];
            let frame = super::frame(role, BINARY, &payload);
            assert_eq!(frame.len(), frame_len(role, len));
            let reader = if role == Role::Client {
                Role::Server
            } else {
                Role::Client
            };
            assert_eq!(
                parsed(reader, &roomy(), &[&frame]),
                [Seen::Message(BINARY, payload)]
            );
        }
    }
}

// ---- A transport the test holds ---------------------------------------------------------------

#[derive(Default)]
struct HeldState {
    /// How many bytes the write side still takes.
    taking: usize,
    written: Vec<u8>,
    writer: Option<Waker>,
    arriving: VecDeque<u8>,
    ended: bool,
    reader: Option<Waker>,
}

#[derive(Default)]
struct Held {
    state: Mutex<HeldState>,
    shut: AtomicBool,
    dropped: AtomicBool,
}

struct HeldWire(Arc<Held>);

impl AsyncRead for HeldWire {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut state = lock(&self.0.state);
        if state.arriving.is_empty() && !state.ended {
            state.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let count = buf.remaining().min(state.arriving.len());
        let bytes: Vec<u8> = state.arriving.drain(..count).collect();
        buf.put_slice(&bytes);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for HeldWire {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = lock(&self.0.state);
        if state.taking == 0 {
            state.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let count = buf.len().min(state.taking);
        state.taking -= count;
        state.written.extend(&buf[..count]);
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.shut.store(true, Ordering::SeqCst);
        Poll::Ready(Ok(()))
    }
}

impl Drop for HeldWire {
    fn drop(&mut self) {
        self.0.dropped.store(true, Ordering::SeqCst);
    }
}

type Note = (usize, wn_status, u32, Vec<u8>);

/// A session over a held transport, and what its callbacks said.
struct Rig {
    shared: Arc<Shared>,
    held: Arc<Held>,
    role: Role,
    notes: mpsc::UnboundedReceiver<Note>,
    noting: mpsc::UnboundedSender<Note>,
}

unsafe extern "C" fn note(context: *mut c_void, result: *const wn_result) {
    let (noting, id) =
        *unsafe { Box::from_raw(context as *mut (mpsc::UnboundedSender<Note>, usize)) };
    let (status, code, _, bytes) = unsafe { wn_result::taken(result) };
    let _ = noting.send((id, status, code, bytes));
}

fn rig(role: Role, config: Config) -> Rig {
    let shared = Shared::new(role, config, None);
    let held = Arc::new(Held::default());
    shared.with(|session| session.open(Box::new(HeldWire(held.clone())), None, Bytes::new()));
    tokio::spawn(shared.clone().driver());
    let (noting, notes) = mpsc::unbounded_channel();
    Rig {
        shared,
        held,
        role,
        notes,
        noting,
    }
}

/// Returns once every task has done what it could: the clock is paused, so a sleep ends only
/// when nothing else can run.
async fn settled() {
    tokio::time::sleep(Duration::from_nanos(1)).await;
}

impl Rig {
    fn context(&self, id: usize) -> *mut c_void {
        Box::into_raw(Box::new((self.noting.clone(), id))) as *mut c_void
    }

    /// A send whose callback notes `id`; `Some` when it was answered in place.
    fn send(&self, id: usize, payload: &[u8], until_written: bool) -> Option<Outcome> {
        let context = self.context(id);
        let answered = self
            .shared
            .with(|session| session.send(BINARY, payload, until_written, context, Some(note)));
        if answered.is_some() {
            // The callback was not taken: its context is the test's again.
            drop(unsafe { Box::from_raw(context as *mut (mpsc::UnboundedSender<Note>, usize)) });
        }
        answered
    }

    fn close(&self, id: usize, code: Option<u16>) -> Option<Outcome> {
        let context = self.context(id);
        let answered = self
            .shared
            .with(|session| session.close(code, b"", context, Some(note)));
        if answered.is_some() {
            drop(unsafe { Box::from_raw(context as *mut (mpsc::UnboundedSender<Note>, usize)) });
        }
        answered
    }

    /// Asks for a message as a pending receive does.
    fn want(&self) {
        self.shared.with(|session| {
            session.wanted = true;
            wake(&mut session.driver);
        });
    }

    /// What a receive answers now, if anything.
    fn received(&self) -> Option<Outcome> {
        let mut cx = Context::from_waker(Waker::noop());
        match self.shared.with(|session| session.poll_receive(&mut cx)) {
            Poll::Ready(outcome) => Some(outcome),
            Poll::Pending => None,
        }
    }

    fn take(&self, bytes: usize) {
        let mut state = lock(&self.held.state);
        state.taking = state.taking.saturating_add(bytes);
        wake(&mut state.writer);
    }

    /// Bytes from the peer.
    fn arrive(&self, bytes: &[u8]) {
        let mut state = lock(&self.held.state);
        state.arriving.extend(bytes);
        wake(&mut state.reader);
    }

    /// A frame from the peer.
    fn frame(&self, first: u8, payload: &[u8]) {
        self.arrive(&from_peer(self.role, first, payload));
    }

    fn end(&self) {
        let mut state = lock(&self.held.state);
        state.ended = true;
        wake(&mut state.reader);
    }

    fn written(&self) -> Vec<u8> {
        std::mem::take(&mut lock(&self.held.state).written)
    }

    /// The frames written since the last look, as their first bytes and payloads.
    fn frames(&self) -> Vec<(u8, Vec<u8>)> {
        let written = self.written();
        let mut rest = &written[..];
        let mut frames = Vec::new();
        while !rest.is_empty() {
            let mut cursor = Cursor::new(rest);
            let (header, len) = FrameHeader::parse(&mut cursor)
                .unwrap()
                .expect("a whole header");
            let start = cursor.position() as usize;
            let mut payload = rest[start..start + len as usize].to_vec();
            if let Some(mask) = header.mask {
                apply_mask(&mut payload, mask);
            }
            assert_eq!(header.mask.is_some(), self.role == Role::Client);
            frames.push((rest[0], payload));
            rest = &rest[start + len as usize..];
        }
        frames
    }

    fn dropped(&self) -> bool {
        self.held.dropped.load(Ordering::SeqCst)
    }

    fn shut(&self) -> bool {
        self.held.shut.load(Ordering::SeqCst)
    }

    /// The notes there are once everything settled.
    async fn noted(&mut self) -> Vec<(usize, wn_status, u32)> {
        settled().await;
        let mut noted = Vec::new();
        while let Ok((id, status, code, _)) = self.notes.try_recv() {
            noted.push((id, status, code));
        }
        noted
    }
}

fn ok(outcome: Option<Outcome>) -> bool {
    outcome.is_some_and(|outcome| outcome.status == WN_OK)
}

fn error(outcome: Option<Outcome>) -> Option<(u32, u64)> {
    outcome
        .filter(|outcome| outcome.status == WN_ERROR)
        .map(|outcome| (outcome.code, outcome.value))
}

fn end(outcome: Option<Outcome>) -> Option<(u32, Vec<u8>)> {
    outcome
        .filter(|outcome| outcome.status == WN_END)
        .map(|outcome| (outcome.code, outcome.buffer.to_vec()))
}

// ---- The session ----------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn sends_complete_at_once_within_the_send_buffer_and_then_when_written() {
    for (role, frame_bytes) in [(Role::Server, 12), (Role::Client, 16)] {
        let mut rig = rig(
            role,
            Config {
                send_buffer: 8 * frame_bytes,
                ..roomy()
            },
        );
        for id in 1..=8 {
            assert!(ok(rig.send(id, &[id as u8; 10], false)), "send {id}");
        }
        // One byte past the bound: this one waits, and so does the next.
        assert!(rig.send(9, &[9; 10], false).is_none());
        assert!(rig.send(10, &[10; 10], false).is_none());
        assert_eq!(rig.noted().await, []);
        rig.take(8 * frame_bytes);
        assert_eq!(
            rig.noted().await,
            [],
            "the bytes before its own are not its own"
        );
        rig.take(frame_bytes - 1);
        assert_eq!(rig.noted().await, []);
        rig.take(1);
        assert_eq!(rig.noted().await, [(9, WN_OK, 0)]);
        // One frame is unwritten: seven more fit, an eighth does not.
        for id in 11..=17 {
            assert!(ok(rig.send(id, &[id as u8; 10], false)), "send {id}");
        }
        assert!(rig.send(18, &[18; 10], false).is_none());
        rig.take(frame_bytes);
        assert_eq!(rig.noted().await, [(10, WN_OK, 0)]);
        rig.take(usize::MAX);
        assert_eq!(rig.noted().await, [(18, WN_OK, 0)]);
        let frames = rig.frames();
        let payloads: Vec<u8> = frames.iter().map(|(_, payload)| payload[0]).collect();
        assert_eq!(payloads, (1..=18).collect::<Vec<u8>>(), "in the order made");
        // Without a callback a send that would wait queues nothing.
        let rig = self::rig(
            role,
            Config {
                send_buffer: 0,
                ..roomy()
            },
        );
        let unqueued = rig
            .shared
            .with(|session| session.send(BINARY, b"x", false, std::ptr::null_mut(), None));
        assert!(unqueued.is_none());
        rig.take(usize::MAX);
        settled().await;
        assert_eq!(rig.frames(), []);
    }
}

#[tokio::test(start_paused = true)]
async fn a_send_until_written_completes_when_its_last_byte_is_written() {
    let mut rig = rig(Role::Server, roomy());
    assert!(rig.send(1, &[1; 10], true).is_none(), "never at once");
    assert_eq!(rig.noted().await, []);
    rig.take(11);
    assert_eq!(rig.noted().await, []);
    rig.take(1);
    assert_eq!(rig.noted().await, [(1, WN_OK, 0)]);
    // Behind buffered sends it waits for its own bytes, and they complete at once.
    assert!(ok(rig.send(2, &[2; 10], false)));
    assert!(rig.send(3, &[3; 10], true).is_none());
    assert!(ok(rig.send(4, &[4; 10], false)));
    rig.take(23);
    assert_eq!(rig.noted().await, []);
    rig.take(1);
    assert_eq!(rig.noted().await, [(3, WN_OK, 0)]);
    // A transport that takes everything still answers through the callback.
    rig.take(usize::MAX);
    assert!(rig.send(5, &[5; 10], true).is_none());
    assert_eq!(rig.noted().await, [(5, WN_OK, 0)]);
}

#[tokio::test(start_paused = true)]
async fn a_close_behind_a_held_write_closes_the_transport_at_the_close_timeout() {
    let mut rig = rig(Role::Server, roomy());
    assert!(ok(rig.send(1, b"held", false)));
    assert!(rig.send(2, b"held too", true).is_none());
    let started = Instant::now();
    assert!(rig.close(3, Some(1000)).is_none());
    assert!(error(rig.send(4, b"late", false)) == Some((WN_E_STATE, 0)));
    tokio::time::sleep(Duration::from_millis(4999)).await;
    assert!(!rig.dropped());
    assert_eq!(rig.noted().await, []);
    assert!(rig.received().is_none());
    let first = rig.notes.recv().await.unwrap();
    let second = rig.notes.recv().await.unwrap();
    assert_eq!(started.elapsed(), Duration::from_secs(5));
    // The send that was never written failed; the close is done.
    assert_eq!((first.0, first.1, first.2), (2, WN_ERROR, WN_E_CLOSED));
    assert_eq!((second.0, second.1), (3, WN_OK));
    assert!(rig.dropped() && !rig.shut(), "closed outright");
    assert_eq!(rig.written(), b"");
    assert_eq!(end(rig.received()), Some((0, Vec::new())));
    assert!(ok(rig.close(5, Some(1000))), "closed already");
}

#[tokio::test(start_paused = true)]
async fn a_message_too_large_behind_a_held_write_closes_the_transport_at_the_close_timeout() {
    let mut rig = rig(Role::Server, limits(u64::MAX, 16));
    assert!(ok(rig.send(1, b"held", false)));
    rig.want();
    let started = Instant::now();
    rig.frame(FIN | BINARY, &[7; 17]);
    settled().await;
    assert_eq!(error(rig.received()), Some((WN_E_MESSAGE_TOO_LARGE, 1)));
    assert_eq!(error(rig.send(2, b"late", false)), Some((WN_E_STATE, 0)));
    // A close now sends no second frame and waits for the transport to close.
    assert!(rig.close(3, Some(1000)).is_none());
    tokio::time::sleep(Duration::from_millis(4998)).await;
    assert!(!rig.dropped());
    let closed = rig.notes.recv().await.unwrap();
    assert_eq!((closed.0, closed.1), (3, WN_OK));
    assert_eq!(started.elapsed(), Duration::from_secs(5));
    assert!(rig.dropped() && !rig.shut(), "closed outright");
    assert_eq!(rig.written(), b"");
    assert_eq!(error(rig.received()), Some((WN_E_MESSAGE_TOO_LARGE, 1)));
}

#[tokio::test(start_paused = true)]
async fn after_a_message_too_large_the_peers_close_frame_is_waited_for() {
    for role in ROLES {
        let mut rig = rig(role, limits(32, 64));
        rig.take(usize::MAX);
        rig.want();
        rig.frame(FIN | BINARY, &[7; 33]);
        settled().await;
        assert_eq!(error(rig.received()), Some((WN_E_MESSAGE_TOO_LARGE, 0)));
        assert_eq!(rig.frames(), [(FIN | CLOSE, close_payload(1009, b""))]);
        // What the peer still sends is dropped; its close frame ends the wait.
        rig.frame(FIN | TEXT, b"more");
        rig.frame(FIN | PING, b"p");
        settled().await;
        assert!(!rig.dropped());
        assert_eq!(rig.frames(), []);
        rig.frame(FIN | CLOSE, &close_payload(1009, b""));
        rig.end();
        assert_eq!(rig.noted().await, []);
        assert!(rig.dropped() && rig.shut(), "shut, then closed");
        assert_eq!(error(rig.received()), Some((WN_E_MESSAGE_TOO_LARGE, 0)));
    }
}

#[tokio::test(start_paused = true)]
async fn one_pong_waits_while_the_transport_takes_nothing_and_it_is_the_latest_pings() {
    for role in ROLES {
        let rig = rig(role, roomy());
        // Five bytes of a long message are written, then the transport holds.
        rig.take(5);
        assert!(ok(rig.send(1, &[1; 1000], false)));
        rig.want();
        for ping in 0..=100u8 {
            rig.frame(FIN | PING, &[ping; 3]);
            if ping % 10 == 0 {
                settled().await;
            }
        }
        settled().await;
        assert!(rig.received().is_none(), "a ping is not delivered");
        rig.frame(FIN | PONG, b"unasked");
        rig.take(usize::MAX);
        settled().await;
        assert_eq!(
            rig.frames(),
            [(FIN | BINARY, vec![1; 1000]), (FIN | PONG, vec![100; 3])]
        );
        // With a transport that takes bytes every ping is answered.
        rig.frame(FIN | PING, b"a");
        settled().await;
        rig.frame(FIN | PING, b"b");
        settled().await;
        assert_eq!(
            rig.frames(),
            [(FIN | PONG, b"a".to_vec()), (FIN | PONG, b"b".to_vec())]
        );
        assert!(rig.received().is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn the_socket_is_read_only_for_a_receive() {
    let rig = rig(Role::Server, roomy());
    rig.take(usize::MAX);
    rig.frame(FIN | PING, b"unread");
    rig.frame(FIN | TEXT, b"one");
    rig.frame(FIN | TEXT, b"two");
    settled().await;
    assert_eq!(rig.frames(), [], "nobody asked, so nothing was read");
    assert!(rig.received().is_none());
    rig.want();
    settled().await;
    assert_eq!(rig.frames(), [(FIN | PONG, b"unread".to_vec())]);
    let one = rig.received().unwrap();
    assert_eq!((one.code, &one.buffer[..]), (TEXT.into(), &b"one"[..]));
    settled().await;
    assert!(rig.received().is_none(), "one receive, one message");
    // What arrives now stays in the transport until the next receive.
    rig.frame(FIN | TEXT, b"three");
    settled().await;
    assert_eq!(lock(&rig.held.state).arriving.len(), 6 + 5);
    rig.want();
    settled().await;
    assert_eq!(&rig.received().unwrap().buffer[..], b"two");
    assert_eq!(
        lock(&rig.held.state).arriving.len(),
        6 + 5,
        "it was at hand"
    );
    rig.want();
    settled().await;
    assert_eq!(&rig.received().unwrap().buffer[..], b"three");
    assert_eq!(lock(&rig.held.state).arriving.len(), 0);
}

#[tokio::test(start_paused = true)]
async fn the_peers_close_frame_is_answered_with_its_code_and_the_transport_closed() {
    for role in ROLES {
        // With a transport that takes the answer.
        let mut rig = rig(role, roomy());
        rig.take(usize::MAX);
        rig.want();
        rig.frame(FIN | CLOSE, &close_payload(1001, b"going away"));
        rig.end();
        settled().await;
        assert_eq!(end(rig.received()), Some((1001, b"going away".to_vec())));
        assert_eq!(rig.frames(), [(FIN | CLOSE, close_payload(1001, b""))]);
        assert!(rig.dropped() && rig.shut());
        assert_eq!(error(rig.send(1, b"late", false)), Some((WN_E_STATE, 0)));
        assert!(ok(rig.close(2, Some(1000))), "nothing more to do");
        assert_eq!(end(rig.received()), Some((1001, b"going away".to_vec())));
        assert_eq!(rig.noted().await, []);

        // A close frame without a code is answered without one.
        let rig = self::rig(role, roomy());
        rig.take(usize::MAX);
        rig.want();
        rig.frame(FIN | CLOSE, b"");
        settled().await;
        assert_eq!(end(rig.received()), Some((1005, Vec::new())));
        assert_eq!(rig.frames(), [(FIN | CLOSE, Vec::new())]);

        // With one that holds: the answer waits behind what is queued, until the timeout.
        let mut rig = self::rig(role, roomy());
        assert!(ok(rig.send(1, b"held", false)));
        rig.want();
        let started = Instant::now();
        rig.frame(FIN | CLOSE, &close_payload(1000, b""));
        settled().await;
        assert_eq!(end(rig.received()), Some((1000, Vec::new())));
        assert!(rig.close(2, Some(1001)).is_none());
        let closed = rig.notes.recv().await.unwrap();
        assert_eq!((closed.0, closed.1), (2, WN_OK));
        assert_eq!(started.elapsed(), Duration::from_secs(5));
        assert!(rig.dropped() && !rig.shut());

        // Or until it is written, in order.
        let mut rig = self::rig(role, roomy());
        assert!(ok(rig.send(1, b"first", false)));
        rig.want();
        rig.frame(FIN | CLOSE, &close_payload(4000, b""));
        rig.end();
        settled().await;
        assert!(rig.close(2, Some(1001)).is_none());
        assert!(!rig.dropped());
        rig.take(usize::MAX);
        assert_eq!(rig.noted().await, [(2, WN_OK, 0)]);
        assert_eq!(
            rig.frames(),
            [
                (FIN | BINARY, b"first".to_vec()),
                (FIN | CLOSE, close_payload(4000, b""))
            ]
        );
        assert!(rig.dropped() && rig.shut());
    }
}

#[tokio::test(start_paused = true)]
async fn a_close_waits_for_the_peers_frame_and_hands_what_arrives_to_a_receive() {
    for role in ROLES {
        let mut rig = rig(role, roomy());
        rig.take(usize::MAX);
        assert!(ok(rig.send(1, b"before", false)));
        assert!(rig.close(2, Some(1000)).is_none());
        assert!(
            rig.close(3, Some(1001)).is_none(),
            "a second close only waits"
        );
        assert_eq!(rig.noted().await, []);
        assert_eq!(
            rig.frames(),
            [
                (FIN | BINARY, b"before".to_vec()),
                (FIN | CLOSE, close_payload(1000, b""))
            ]
        );
        // Nobody receives: a message is dropped. Then one is asked for and gets the next.
        rig.frame(FIN | TEXT, b"dropped");
        rig.frame(FIN | PING, b"unanswered");
        settled().await;
        assert!(rig.received().is_none());
        rig.want();
        rig.frame(FIN | TEXT, b"kept");
        settled().await;
        assert_eq!(&rig.received().unwrap().buffer[..], b"kept");
        assert_eq!(rig.frames(), [], "no pong after a close frame");
        assert!(!rig.dropped());
        rig.frame(FIN | CLOSE, &close_payload(1000, b"done"));
        rig.end();
        assert_eq!(rig.noted().await, [(2, WN_OK, 0), (3, WN_OK, 0)]);
        assert!(rig.dropped() && rig.shut());
        assert_eq!(rig.frames(), [], "no second close frame");
        assert_eq!(end(rig.received()), Some((1000, b"done".to_vec())));

        // The peer answers nothing: the transport closes at the timeout, and the receive ends
        // without a code.
        let mut rig = self::rig(role, roomy());
        rig.take(usize::MAX);
        let started = Instant::now();
        assert!(rig.close(1, None).is_none());
        let closed = rig.notes.recv().await.unwrap();
        assert_eq!((closed.0, closed.1), (1, WN_OK));
        assert_eq!(started.elapsed(), Duration::from_secs(5));
        assert_eq!(rig.frames(), [(FIN | CLOSE, Vec::new())]);
        assert!(rig.dropped());
        assert_eq!(end(rig.received()), Some((0, Vec::new())));

        // The peer ends the stream instead: the same, at once.
        let mut rig = self::rig(role, roomy());
        rig.take(usize::MAX);
        assert!(rig.close(1, Some(1000)).is_none());
        settled().await;
        rig.end();
        assert_eq!(rig.noted().await, [(1, WN_OK, 0)]);
        assert_eq!(end(rig.received()), Some((0, Vec::new())));
    }
}

#[tokio::test(start_paused = true)]
async fn a_cancel_ends_the_waits_and_nothing_else() {
    let mut rig = rig(Role::Server, roomy());
    assert!(rig.send(1, b"one", true).is_none());
    assert!(rig.send(2, b"two", true).is_none());
    assert!(rig.close(3, Some(1000)).is_none());
    // What `wn_cancel` does with the slot.
    drop(
        rig.shared
            .with(|session| std::mem::take(&mut session.waiters)),
    );
    assert_eq!(
        rig.noted().await,
        [
            (1, WN_CANCELLED, 0),
            (2, WN_CANCELLED, 0),
            (3, WN_CANCELLED, 0)
        ]
    );
    rig.take(usize::MAX);
    settled().await;
    assert_eq!(
        rig.frames(),
        [
            (FIN | BINARY, b"one".to_vec()),
            (FIN | BINARY, b"two".to_vec()),
            (FIN | CLOSE, close_payload(1000, b""))
        ]
    );
    assert!(!rig.dropped(), "the close goes on");
    rig.frame(FIN | CLOSE, &close_payload(1000, b""));
    rig.end();
    settled().await;
    assert!(rig.dropped() && rig.shut());
}

#[tokio::test(start_paused = true)]
async fn a_breach_is_answered_with_a_close_frame_and_the_transport_closed() {
    for role in ROLES {
        for (first, payload, code) in [
            (FIN | 0x40 | TEXT, &b"x"[..], 1002),
            (FIN | TEXT, &[0xff][..], 1007),
            (FIN | CLOSE, &[3][..], 1002),
        ] {
            let mut rig = rig(role, roomy());
            rig.take(usize::MAX);
            assert!(rig.send(1, b"before", true).is_none());
            rig.want();
            rig.frame(first, payload);
            rig.frame(FIN | TEXT, b"not looked at");
            rig.end();
            assert_eq!(rig.noted().await, [(1, WN_OK, 0)]);
            assert_eq!(error(rig.received()), Some((WN_E_PROTOCOL, 0)));
            assert_eq!(
                rig.frames(),
                [
                    (FIN | BINARY, b"before".to_vec()),
                    (FIN | CLOSE, close_payload(code, b""))
                ]
            );
            assert!(rig.dropped() && rig.shut());
            assert_eq!(error(rig.received()), Some((WN_E_PROTOCOL, 0)));
            assert_eq!(error(rig.send(2, b"late", false)), Some((WN_E_STATE, 0)));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_close_that_ran_its_course_keeps_the_transport_until_the_peer_ends_it_or_is_quiet() {
    for role in ROLES {
        // The peer answers the close and then neither ends the stream nor says anything.
        let mut rig = rig(role, roomy());
        rig.take(usize::MAX);
        assert!(rig.close(1, Some(1000)).is_none());
        settled().await;
        let started = Instant::now();
        rig.frame(FIN | CLOSE, &close_payload(1000, b""));
        assert_eq!(rig.noted().await, [], "the transport is not closed yet");
        assert!(rig.shut() && !rig.dropped(), "its write side is");
        // What it still sends is dropped unparsed, and begins the second again.
        tokio::time::sleep(Duration::from_millis(400)).await;
        rig.arrive(&[0xff; 9]);
        tokio::time::sleep(Duration::from_millis(900)).await;
        assert!(!rig.dropped());
        let closed = rig.notes.recv().await.unwrap();
        assert_eq!((closed.0, closed.1), (1, WN_OK));
        assert!(rig.dropped());
        // A second after its last bytes, give or take the clock's millisecond.
        assert!((1400..=1401).contains(&started.elapsed().as_millis()));
        assert_eq!(rig.frames(), [(FIN | CLOSE, close_payload(1000, b""))]);

        // The peer's end closes it at once.
        let mut rig = self::rig(role, roomy());
        rig.take(usize::MAX);
        assert!(rig.close(1, Some(1000)).is_none());
        rig.frame(FIN | CLOSE, &close_payload(1000, b""));
        assert_eq!(rig.noted().await, []);
        let started = Instant::now();
        rig.end();
        assert_eq!(rig.noted().await, [(1, WN_OK, 0)]);
        assert!(rig.dropped() && started.elapsed() < Duration::from_millis(5));

        // So does an abort.
        let mut rig = self::rig(role, roomy());
        rig.take(usize::MAX);
        assert!(rig.close(1, Some(1000)).is_none());
        rig.frame(FIN | CLOSE, &close_payload(1000, b""));
        assert_eq!(rig.noted().await, []);
        rig.shared.with(|session| session.shut(Shut::Aborted));
        assert_eq!(rig.noted().await, [(1, WN_ERROR, WN_E_STATE)]);
        assert!(rig.dropped());

        // The close's own time bounds the whole of it.
        let hasty = Config {
            close_timeout: Some(Duration::from_millis(300)),
            ..roomy()
        };
        let mut rig = self::rig(role, hasty);
        rig.take(usize::MAX);
        let started = Instant::now();
        assert!(rig.close(1, Some(1000)).is_none());
        rig.frame(FIN | CLOSE, &close_payload(1000, b""));
        let closed = rig.notes.recv().await.unwrap();
        assert_eq!((closed.0, closed.1), (1, WN_OK));
        assert_eq!(started.elapsed(), Duration::from_millis(300));
        assert!(rig.dropped());

        // After a breach the peer is read no further, but heard out for the same second, so
        // that the close frame which says why is not lost to a reset.
        let rig = self::rig(role, roomy());
        rig.take(usize::MAX);
        rig.want();
        let started = Instant::now();
        rig.frame(FIN | 0x40 | TEXT, b"x");
        rig.frame(FIN | TEXT, b"not looked at");
        settled().await;
        assert_eq!(error(rig.received()), Some((WN_E_PROTOCOL, 0)));
        assert!(rig.shut() && !rig.dropped());
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(rig.dropped());
        assert!(started.elapsed() < Duration::from_millis(1005));
    }
}

#[tokio::test(start_paused = true)]
async fn a_transport_that_ends_without_a_close_frame_is_an_error() {
    let mut rig = rig(Role::Server, roomy());
    assert!(rig.send(1, b"unwritten", true).is_none());
    rig.want();
    rig.arrive(&from_peer(Role::Server, FIN | TEXT, b"cut off")[..4]);
    rig.end();
    assert_eq!(rig.noted().await, [(1, WN_ERROR, WN_E_CLOSED)]);
    assert_eq!(error(rig.received()), Some((WN_E_CLOSED, 0)));
    assert!(rig.dropped() && !rig.shut());
    assert_eq!(error(rig.send(2, b"late", false)), Some((WN_E_CLOSED, 0)));
    assert!(ok(rig.close(3, Some(1000))), "closed already");
}

#[tokio::test(start_paused = true)]
async fn an_abort_closes_the_transport_without_a_close_frame() {
    let mut rig = rig(Role::Client, roomy());
    assert!(rig.send(1, b"unwritten", true).is_none());
    assert!(rig.close(2, Some(1000)).is_none());
    rig.shared.with(|session| session.shut(Shut::Aborted));
    assert_eq!(
        rig.noted().await,
        [(1, WN_ERROR, WN_E_STATE), (2, WN_ERROR, WN_E_STATE)]
    );
    assert!(rig.dropped() && !rig.shut());
    assert_eq!(rig.written(), b"");
    assert_eq!(error(rig.send(3, b"late", false)), Some((WN_E_STATE, 0)));
    assert_eq!(error(rig.close(4, Some(1000))), Some((WN_E_STATE, 0)));
}
