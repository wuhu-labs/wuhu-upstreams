//! WebSockets: the session over any byte stream, the client's handshake and the server's
//! upgrade. tungstenite supplies the handshake's key and the frame header's codec; the session
//! is here, because the header promises what tungstenite's own cannot say: when a message's
//! bytes reached the transport, one copy of what is sent, one waiting pong, and a close that
//! is still heard after a frame too large to take.
#![allow(non_camel_case_types)]

use std::{
    collections::VecDeque,
    ffi::c_void,
    future::{Future, poll_fn},
    hash::{BuildHasher, RandomState},
    io::{self, Cursor},
    os::fd::{BorrowedFd, RawFd},
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    task::{Context, Poll, Waker},
    time::Duration,
};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::{
    HeaderValue, Method, Request, Response, StatusCode, Uri,
    header::{CONNECTION, HOST, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY, UPGRADE},
};
use http_body_util::BodyExt;
use hyper::ext::ReasonPhrase;
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    task::AbortHandle,
    time::{Instant, Sleep, sleep_until},
};
use tungstenite::{
    handshake::{client::generate_key, derive_accept_key},
    protocol::frame::{
        FrameHeader,
        coding::{Control, Data, OpCode},
    },
};

use crate::{
    connect::{Dial, Target, dial, timeout},
    http::{head_list, header_map, hyper_failure},
    linger::{Linger, Lingered, unacknowledged},
    op::{
        Handle, Head, Outcome, Reply, WN_E_CLOSED, WN_E_CONNECT_TIMEOUT, WN_E_MESSAGE_TOO_LARGE,
        WN_E_PROTOCOL, WN_E_UPGRADE_REFUSED, WN_END, WN_IN, WN_OUT, WN_PENDING, answer, borrow,
        guard, into_raw, lock, release, run, run_with, runtime, wn_callback, wn_result, wn_status,
    },
    pipe::Body,
    server::{Life, Request as Served},
    text::{Failure, StringList, errno, given, slice, strings},
    tls::{Trust, client_config, server_name, verifier},
};

#[repr(C)]
pub struct wn_websocket_config {
    max_frame_bytes: u64,
    max_message_bytes: u64,
    send_buffer_bytes: u32,
    close_timeout_ms: u32,
}

#[repr(C)]
pub struct wn_websocket_request {
    head: *const u8,
    head_len: usize,
    unix_path: *const u8,
    unix_path_len: usize,
    trust: *const Trust,
    connect_timeout_ms: u32,
    refusal_body_bytes: u32,
    config: wn_websocket_config,
}

pub const WN_SEND_UNTIL_WRITTEN: u32 = 1;

const TEXT: u8 = 1;
const BINARY: u8 = 2;
const CLOSE: u8 = 8;
const PING: u8 = 9;
const PONG: u8 = 10;

/// The close code that stands for a close frame without one.
const NO_CODE: u16 = 1005;
const PROTOCOL_ERROR: u16 = 1002;
const BAD_DATA: u16 = 1007;
const TOO_LARGE: u16 = 1009;

/// Whose frames are masked: the client's.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Client,
    Server,
}

/// A `wn_websocket_config`; 0 bounds nothing.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub max_frame: u64,
    pub max_message: u64,
    pub send_buffer: usize,
    pub close_timeout: Option<Duration>,
}

impl From<&wn_websocket_config> for Config {
    fn from(config: &wn_websocket_config) -> Self {
        let bound = |bytes: u64| if bytes == 0 { u64::MAX } else { bytes };
        Config {
            max_frame: bound(config.max_frame_bytes),
            max_message: bound(config.max_message_bytes),
            send_buffer: config.send_buffer_bytes as usize,
            close_timeout: timeout(config.close_timeout_ms),
        }
    }
}

// ---- Frames -------------------------------------------------------------------------------

/// A masking key nobody outside can foresee: the process's hash keys over a counter.
fn masking_key() -> [u8; 4] {
    thread_local! {
        static KEYS: (RandomState, std::cell::Cell<u64>) =
            (RandomState::new(), std::cell::Cell::new(0));
    }
    KEYS.with(|(state, counter)| {
        counter.set(counter.get().wrapping_add(1));
        (state.hash_one(counter.get()) as u32).to_ne_bytes()
    })
}

/// The least one read asks the transport for, whatever the frame in hand still misses: many
/// small frames then cost one system call, and a peer that sends in bulk is not left behind a
/// reader that takes its bytes in sips (which some kernels answer with a stalled sender).
const READ: u64 = 128 * 1024;

/// A payload as its receiver will hold it: a small one is copied out of the allocation it was
/// read into, so that keeping it keeps nothing else; a large one takes its part along.
fn detached(payload: BytesMut) -> Bytes {
    if (payload.len() as u64) < READ / 8 {
        Bytes::copy_from_slice(&payload)
    } else {
        payload.freeze()
    }
}

fn apply_mask(bytes: &mut [u8], mask: [u8; 4]) {
    let wide = u64::from_ne_bytes([
        mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3],
    ]);
    let (words, rest) = bytes.as_chunks_mut::<8>();
    for word in words {
        *word = (u64::from_ne_bytes(*word) ^ wide).to_ne_bytes();
    }
    for (at, byte) in rest.iter_mut().enumerate() {
        *byte ^= mask[at & 3];
    }
}

fn opcode(code: u8) -> OpCode {
    match code {
        TEXT => OpCode::Data(Data::Text),
        BINARY => OpCode::Data(Data::Binary),
        CLOSE => OpCode::Control(Control::Close),
        PING => OpCode::Control(Control::Ping),
        _ => OpCode::Control(Control::Pong),
    }
}

fn header(role: Role, code: u8) -> FrameHeader {
    FrameHeader {
        opcode: opcode(code),
        mask: (role == Role::Client).then(masking_key),
        ..FrameHeader::default()
    }
}

/// How long the one frame of a message with `payload` bytes is.
fn frame_len(role: Role, payload: usize) -> usize {
    let mask = if role == Role::Client { 4 } else { 0 };
    let length = match payload {
        0..=125 => 0,
        126..=65535 => 2,
        _ => 8,
    };
    2 + length + mask + payload
}

/// One whole frame: the header, then the payload, masked when a client sends it. This is the
/// one copy of what a caller sends.
fn frame(role: Role, code: u8, payload: &[u8]) -> Bytes {
    let header = header(role, code);
    let mut frame = BytesMut::with_capacity(frame_len(role, payload.len()));
    header
        .format(payload.len() as u64, &mut (&mut frame).writer())
        .expect("a buffer takes every byte");
    let start = frame.len();
    frame.put_slice(payload);
    if let Some(mask) = header.mask {
        apply_mask(&mut frame[start..], mask);
    }
    frame.freeze()
}

/// Whether a close frame may carry `code`.
fn close_code_allowed(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

fn close_frame(role: Role, code: Option<u16>, reason: &[u8]) -> Bytes {
    let mut payload = Vec::with_capacity(2 + reason.len());
    if let Some(code) = code {
        payload.extend(code.to_be_bytes());
        payload.extend(reason);
    }
    frame(role, CLOSE, &payload)
}

enum Event {
    /// A whole message: `TEXT` or `BINARY`, and its payload.
    Message(u8, Bytes),
    Ping(Bytes),
    /// The peer's close frame: its code (`NO_CODE` without one) and reason.
    Close(u16, Bytes),
}

#[derive(Debug)]
enum Problem {
    /// A frame (0) or a message (1) past its limit.
    TooLarge(u64),
    /// The peer broke the protocol: the close code that says how, and what it did.
    Broken(u16, &'static str),
}

fn broken<T>(what: &'static str) -> Result<T, Problem> {
    Err(Problem::Broken(PROTOCOL_ERROR, what))
}

/// A fragmented message as far as it arrived.
struct Partial {
    text: bool,
    data: BytesMut,
    /// How much of a text's `data` is known to be UTF-8.
    valid: usize,
}

impl Partial {
    /// Checks what arrived of a text since the last check, so that a text which cannot become
    /// UTF-8 fails at the fragment that shows it and not at the end of the message.
    fn check(&mut self, whole: bool) -> Result<(), Problem> {
        if !self.text {
            return Ok(());
        }
        match std::str::from_utf8(&self.data[self.valid..]) {
            Ok(_) => self.valid = self.data.len(),
            // Cut inside a character, which the next fragment may complete.
            Err(error) if error.error_len().is_none() && !whole => {
                self.valid += error.valid_up_to()
            }
            Err(_) => return Err(Problem::Broken(BAD_DATA, "a text message is not UTF-8")),
        }
        Ok(())
    }
}

/// The reading half of the protocol: bytes in, events out.
struct Parser {
    role: Role,
    max_frame: u64,
    max_message: u64,
    incoming: BytesMut,
    /// The header of the frame whose payload is arriving.
    header: Option<(FrameHeader, u64)>,
    /// Payload bytes still to drop: of a frame too large, or of a message already refused.
    skipping: u64,
    partial: Option<Partial>,
    /// A message was too large: from here on data is dropped and only a close frame is heard.
    deaf: bool,
}

impl Parser {
    fn new(role: Role, config: &Config) -> Self {
        Parser {
            role,
            max_frame: config.max_frame,
            max_message: config.max_message,
            incoming: BytesMut::new(),
            header: None,
            skipping: 0,
            partial: None,
            deaf: false,
        }
    }

    /// How many more bytes the frame in progress needs at least; 0 when that is not known.
    fn missing(&self) -> u64 {
        match &self.header {
            Some((_, len)) => len.saturating_sub(self.incoming.len() as u64),
            None => self.skipping,
        }
    }

    /// Checks a frame's header. `Ok(false)`: the frame is dropped and its payload skipped.
    fn admit(&mut self, header: &FrameHeader, len: u64, encoded: usize) -> Result<bool, Problem> {
        if header.rsv1 || header.rsv2 || header.rsv3 {
            return broken("a frame has reserved bits set");
        }
        if header.len(len) != encoded || len > i64::MAX as u64 {
            return broken("a frame's length is not in its shortest form");
        }
        match (self.role, header.mask.is_some()) {
            (Role::Server, false) => return broken("a client's frame is not masked"),
            (Role::Client, true) => return broken("a server's frame is masked"),
            _ => {}
        }
        let data = match header.opcode {
            OpCode::Control(_) if !header.is_final => {
                return broken("a control frame is fragmented");
            }
            OpCode::Control(_) if len > 125 => {
                return broken("a control frame is longer than 125 bytes");
            }
            OpCode::Control(_) => return Ok(true),
            OpCode::Data(data) => data,
        };
        let starts = data != Data::Continue;
        if starts && self.partial.is_some() {
            return broken("a new message began inside a fragmented one");
        }
        if !starts && self.partial.is_none() {
            return broken("a continuation frame continues nothing");
        }
        let held = self
            .partial
            .as_ref()
            .map_or(0, |partial| partial.data.len() as u64);
        let problem = if len > self.max_frame {
            Some(0)
        } else if held.saturating_add(len) > self.max_message {
            Some(1)
        } else {
            None
        };
        if problem.is_none() && !self.deaf {
            return Ok(true);
        }
        self.skipping = len;
        self.partial = (!header.is_final).then(|| Partial {
            text: false,
            data: BytesMut::new(),
            valid: 0,
        });
        match problem {
            Some(which) if !self.deaf => {
                self.deaf = true;
                Err(Problem::TooLarge(which))
            }
            _ => Ok(false),
        }
    }

    fn message(text: bool, payload: Bytes) -> Result<Event, Problem> {
        if text && std::str::from_utf8(&payload).is_err() {
            return Err(Problem::Broken(BAD_DATA, "a text message is not UTF-8"));
        }
        Ok(Event::Message(if text { TEXT } else { BINARY }, payload))
    }

    fn close(mut payload: Bytes) -> Result<Event, Problem> {
        if payload.is_empty() {
            return Ok(Event::Close(NO_CODE, payload));
        }
        if payload.len() == 1 {
            return broken("a close frame has half a code");
        }
        let code = payload.get_u16();
        if !close_code_allowed(code) {
            return broken("a close frame has a code that is not for the wire");
        }
        if std::str::from_utf8(&payload).is_err() {
            return Err(Problem::Broken(BAD_DATA, "a close reason is not UTF-8"));
        }
        Ok(Event::Close(code, payload))
    }

    /// The next event in the bytes at hand; `None` when more must arrive first. After a
    /// `Problem::Broken` the stream can no longer be parsed.
    fn next(&mut self) -> Result<Option<Event>, Problem> {
        loop {
            if self.skipping > 0 {
                let skipped = self.skipping.min(self.incoming.len() as u64);
                self.incoming.advance(skipped as usize);
                self.skipping -= skipped;
                if self.skipping > 0 {
                    return Ok(None);
                }
            }
            let (header, len) = match self.header.take() {
                Some(known) => known,
                None => {
                    let mut cursor = Cursor::new(&self.incoming[..]);
                    let parsed = FrameHeader::parse(&mut cursor)
                        .or_else(|_| broken("a frame has an opcode nobody defined"))?;
                    let Some((header, len)) = parsed else {
                        return Ok(None);
                    };
                    let encoded = cursor.position() as usize;
                    self.incoming.advance(encoded);
                    if !self.admit(&header, len, encoded)? {
                        continue;
                    }
                    (header, len)
                }
            };
            if (self.incoming.len() as u64) < len {
                self.header = Some((header, len));
                return Ok(None);
            }
            let mut payload = self.incoming.split_to(len as usize);
            if let Some(mask) = header.mask {
                apply_mask(&mut payload, mask);
            }
            match header.opcode {
                OpCode::Control(Control::Ping) => return Ok(Some(Event::Ping(detached(payload)))),
                OpCode::Control(Control::Close) => return Self::close(detached(payload)).map(Some),
                OpCode::Control(_) => {}
                OpCode::Data(Data::Continue) => {
                    let partial = self.partial.as_mut().expect("admitted");
                    partial.data.extend_from_slice(&payload);
                    partial.check(header.is_final)?;
                    if header.is_final {
                        let partial = self.partial.take().expect("admitted");
                        let kind = if partial.text { TEXT } else { BINARY };
                        return Ok(Some(Event::Message(kind, partial.data.freeze())));
                    }
                }
                OpCode::Data(data) => {
                    let text = data == Data::Text;
                    if header.is_final {
                        return Self::message(text, detached(payload)).map(Some);
                    }
                    let mut partial = Partial {
                        text,
                        data: payload,
                        valid: 0,
                    };
                    partial.check(false)?;
                    self.partial = Some(partial);
                }
            }
        }
    }
}

// ---- The session --------------------------------------------------------------------------

/// The byte stream under a session.
pub trait Wire: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Wire for T {}

enum Link {
    /// The handshake has not ended.
    Opening,
    Open(Box<dyn Wire>),
    /// Both close frames crossed and everything is written: the write side is being shut.
    Shutting(Box<dyn Wire>),
    /// The write side is shut: what the peer still sends is dropped until the stream may be
    /// closed without costing the peer the close frame it was sent.
    Lingering(Box<dyn Wire>, Linger),
    Closed,
}

/// A session's stream while its close lingers.
struct Closing<'a> {
    wire: &'a mut dyn Wire,
    socket: Option<RawFd>,
}

impl AsyncRead for Closing<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.wire).poll_read(cx, buffer)
    }
}

impl Lingered for Closing<'_> {
    fn unacknowledged(&self) -> Option<usize> {
        // SAFETY: `socket` is the descriptor of the socket under `wire` (`Session::socket`),
        // which the session holds for as long as this borrow of it lasts: it is open.
        self.socket
            .and_then(|socket| unacknowledged(unsafe { BorrowedFd::borrow_raw(socket) }))
    }
}

enum Opened {
    Waiting,
    /// The handshake's response headers.
    Open(Bytes),
    Failed(Outcome),
}

/// How receiving ended, which every later receive answers again.
enum Ended {
    /// The peer's close frame: its code and reason.
    Closed(u16, Bytes),
    /// The transport ended after our close frame without the peer's.
    Quiet,
    Failed(Failure),
}

struct Outgoing {
    /// What is left of the frame.
    bytes: Bytes,
    /// Its number among the caller's sends; `None` for a frame of the library's own.
    number: Option<u64>,
    close: bool,
}

enum Until {
    /// The send with this number was written.
    Written(u64),
    /// The transport closed.
    Closed,
}

/// A send or a close whose caller waits.
struct Waiter {
    until: Until,
    reply: Reply,
}

/// What a wait that the transport's end cuts short is answered.
type Says = fn() -> Outcome;

/// Why the transport closes.
enum Shut {
    /// The close ran its course, or its time.
    Done,
    /// The peer ended the stream.
    Ended,
    Failed(Failure),
    /// The handshake failed with this.
    Unopened(Outcome),
    Aborted,
    Freed,
}

struct Session {
    role: Role,
    config: Config,
    link: Link,
    /// The descriptor of the socket under the link's stream, open for as long as the link
    /// holds that stream; `None` when the stream is not over a socket.
    socket: Option<RawFd>,
    opened: Opened,
    /// The handshake's task, while it runs.
    opening: Option<AbortHandle>,
    opener: Option<Waker>,
    driver: Option<Waker>,

    parser: Parser,
    /// A message read for a receive that has not taken it yet.
    inbox: Option<(u8, Bytes)>,
    /// A receive is pending.
    wanted: bool,
    receiver: Option<Waker>,
    ended: Option<Ended>,
    /// Frames can still be parsed: not after the peer's close frame or a broken one.
    readable: bool,

    queue: VecDeque<Outgoing>,
    /// The frame being written.
    current: Option<Outgoing>,
    /// The payload of the latest ping not answered yet.
    pong: Option<Bytes>,
    /// Bytes of the caller's sends not written yet, frame headers included.
    unwritten: usize,
    /// How many sends were made, and how many of them are written.
    numbered: u64,
    written: u64,
    flushed: bool,
    waiters: Vec<Waiter>,
    /// Replies to send once the lock is released: a callback may call back in.
    done: Vec<(Reply, Outcome)>,

    /// A close frame is queued or sent: the caller's, the answer to the peer's, or a failure's.
    closing: bool,
    close_sent: bool,
    close_received: bool,
    /// The peer's close frame cannot be waited for: the transport closes once ours is written.
    hang_up: bool,
    deadline: Option<Instant>,
    timer: Option<Pin<Box<Sleep>>>,
    aborted: bool,
    /// The server's connection this socket took over, held until the transport is closed,
    /// and let go of outside the lock: its end is an event for the server's callback.
    life: Option<Arc<Life>>,
    released: Option<Arc<Life>>,
}

fn wake(waker: &mut Option<Waker>) {
    if let Some(waker) = waker.take() {
        waker.wake();
    }
}

fn closed(error: &io::Error) -> Failure {
    Failure::new(
        WN_E_CLOSED,
        errno(error),
        format!("the connection broke: {error}"),
    )
}

impl Session {
    fn new(role: Role, config: Config, life: Option<Arc<Life>>) -> Self {
        Session {
            role,
            config,
            link: Link::Opening,
            socket: None,
            opened: Opened::Waiting,
            opening: None,
            opener: None,
            driver: None,
            parser: Parser::new(role, &config),
            inbox: None,
            wanted: false,
            receiver: None,
            ended: None,
            readable: true,
            queue: VecDeque::new(),
            current: None,
            pong: None,
            unwritten: 0,
            numbered: 0,
            written: 0,
            flushed: true,
            waiters: Vec::new(),
            done: Vec::new(),
            closing: false,
            close_sent: false,
            close_received: false,
            hang_up: false,
            deadline: None,
            timer: None,
            aborted: false,
            life,
            released: None,
        }
    }

    /// `socket` is the descriptor of the socket under `wire`, which stays open until `wire`
    /// is dropped.
    fn open(&mut self, wire: Box<dyn Wire>, socket: Option<RawFd>, headers: Bytes) {
        self.opening = None;
        if matches!(self.link, Link::Opening) {
            self.link = Link::Open(wire);
            self.socket = socket;
            self.opened = Opened::Open(headers);
            wake(&mut self.opener);
            wake(&mut self.driver);
        }
    }

    /// Closes the transport, here and now, and ends everything that waits on it.
    fn shut(&mut self, why: Shut) {
        if matches!(self.link, Link::Closed) {
            return;
        }
        self.link = Link::Closed;
        self.socket = None;
        if let Some(opening) = self.opening.take() {
            opening.abort();
        }
        self.released = self.life.take();
        self.readable = false;
        self.queue.clear();
        self.current = None;
        self.pong = None;
        self.unwritten = 0;
        self.timer = None;
        let unopened = || Outcome::state("the WebSocket did not open");
        let lost = || {
            Outcome::error(
                WN_E_CLOSED,
                0,
                "the WebSocket closed before the message was written",
            )
        };
        let (ended, sends, closes): (Ended, Says, Says) = match why {
            Shut::Unopened(outcome) => {
                self.opened = Opened::Failed(outcome);
                (
                    Ended::Failed(Failure::new(
                        crate::op::WN_E_STATE,
                        0,
                        "the WebSocket did not open",
                    )),
                    unopened,
                    unopened,
                )
            }
            Shut::Aborted | Shut::Freed => {
                self.aborted = true;
                let aborted = || Outcome::state("the WebSocket was aborted");
                (Ended::Quiet, aborted, aborted)
            }
            Shut::Failed(failure) if !self.closing => (Ended::Failed(failure), lost, Outcome::ok),
            Shut::Ended if !self.closing => (
                Ended::Failed(Failure::new(
                    WN_E_CLOSED,
                    0,
                    "the peer closed the connection without a close frame",
                )),
                lost,
                Outcome::ok,
            ),
            _ => (Ended::Quiet, lost, Outcome::ok),
        };
        self.ended.get_or_insert(ended);
        for waiter in self.waiters.drain(..) {
            let outcome = match waiter.until {
                Until::Written(_) => sends(),
                Until::Closed => closes(),
            };
            self.done.push((waiter.reply, outcome));
        }
        wake(&mut self.receiver);
        wake(&mut self.opener);
        wake(&mut self.driver);
    }

    /// Queues the close frame behind what is queued and starts the wait for the close's end.
    fn begin_close(&mut self, code: Option<u16>, reason: &[u8]) {
        self.queue.push_back(Outgoing {
            bytes: close_frame(self.role, code, reason),
            number: None,
            close: true,
        });
        self.closing = true;
        self.pong = None;
        if let Some(limit) = self.config.close_timeout {
            self.deadline = Some(Instant::now() + limit);
        }
        wake(&mut self.driver);
    }

    fn handle(&mut self, event: Event) {
        match event {
            Event::Message(kind, payload) => {
                // Without a receive this is the wait of a close, which drops what nobody
                // asked for.
                if self.wanted && self.inbox.is_none() {
                    self.inbox = Some((kind, payload));
                    self.wanted = false;
                    wake(&mut self.receiver);
                }
            }
            Event::Ping(payload) => {
                if !self.closing {
                    self.pong = Some(payload);
                }
            }
            Event::Close(code, reason) => {
                self.close_received = true;
                self.readable = false;
                self.ended.get_or_insert(Ended::Closed(code, reason));
                wake(&mut self.receiver);
                if !self.closing {
                    self.begin_close((code != NO_CODE).then_some(code), b"");
                }
            }
        }
    }

    fn refuse(&mut self, problem: Problem) {
        let (failure, code) = match problem {
            Problem::TooLarge(which) => {
                let (what, limit) = match which {
                    0 => ("frame", self.config.max_frame),
                    _ => ("message", self.config.max_message),
                };
                let message = format!("a {what} is larger than {limit} bytes");
                (
                    Failure::new(WN_E_MESSAGE_TOO_LARGE, which, message),
                    TOO_LARGE,
                )
            }
            Problem::Broken(code, what) => {
                self.readable = false;
                self.hang_up = true;
                (Failure::new(WN_E_PROTOCOL, 0, what), code)
            }
        };
        self.ended.get_or_insert(Ended::Failed(failure));
        wake(&mut self.receiver);
        if !self.closing {
            self.begin_close(Some(code), b"");
        }
    }

    /// Whether the transport is read: for a pending receive with nowhere to put a message yet,
    /// and for the peer's close frame while a close waits for it.
    fn reading(&self) -> bool {
        self.readable && ((self.wanted && self.inbox.is_none()) || self.closing)
    }

    /// Ready when something was read and handled; pending when nothing is to be read now.
    fn read(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if !self.reading() {
            return Poll::Pending;
        }
        loop {
            match self.parser.next() {
                Ok(Some(event)) => {
                    self.handle(event);
                    return Poll::Ready(());
                }
                Ok(None) => {}
                Err(problem) => {
                    self.refuse(problem);
                    return Poll::Ready(());
                }
            }
            let Link::Open(wire) = &mut self.link else {
                return Poll::Pending;
            };
            let want = self.parser.missing().clamp(READ, 2 * READ) as usize;
            let incoming = &mut self.parser.incoming;
            incoming.reserve(want);
            let mut buffer = ReadBuf::uninit(&mut incoming.spare_capacity_mut()[..want]);
            let polled = Pin::new(&mut **wire).poll_read(cx, &mut buffer);
            let count = buffer.filled().len();
            // SAFETY: `poll_read` initialised the first `count` bytes of the buffer's spare
            // capacity, which is where `buffer` points.
            unsafe { incoming.advance_mut(count) };
            match polled {
                Poll::Ready(Ok(())) if count == 0 => {
                    self.shut(Shut::Ended);
                    return Poll::Ready(());
                }
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => {
                    self.shut(Shut::Failed(closed(&error)));
                    return Poll::Ready(());
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    /// Writes what is queued for as long as the transport takes it: the waiting pong goes
    /// between two frames, ahead of the queue.
    fn write(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        let Link::Open(wire) = &mut self.link else {
            return Ok(());
        };
        loop {
            if self.current.is_none() {
                self.current = match self.pong.take() {
                    Some(payload) => Some(Outgoing {
                        bytes: frame(self.role, PONG, &payload),
                        number: None,
                        close: false,
                    }),
                    None => self.queue.pop_front(),
                };
            }
            let Some(current) = &mut self.current else {
                break;
            };
            let count = match Pin::new(&mut **wire).poll_write(cx, &current.bytes) {
                Poll::Ready(Ok(0)) => return Err(io::ErrorKind::WriteZero.into()),
                Poll::Ready(Ok(count)) => count,
                Poll::Ready(Err(error)) => return Err(error),
                Poll::Pending => return Ok(()),
            };
            current.bytes.advance(count);
            self.flushed = false;
            if current.number.is_some() {
                self.unwritten -= count;
            }
            if current.bytes.is_empty() {
                let current = self.current.take().expect("matched above");
                self.close_sent |= current.close;
                if let Some(number) = current.number {
                    self.written = number;
                    // The waits of the sends that are written end.
                    let released = self.waiters.extract_if(
                        ..,
                        |waiter| matches!(waiter.until, Until::Written(to) if to <= number),
                    );
                    for waiter in released {
                        self.done.push((waiter.reply, Outcome::ok()));
                    }
                }
            }
        }
        if !self.flushed {
            match Pin::new(&mut **wire).poll_flush(cx) {
                Poll::Ready(Ok(())) => self.flushed = true,
                Poll::Ready(Err(error)) => return Err(error),
                Poll::Pending => {}
            }
        }
        Ok(())
    }

    fn expired(&mut self, cx: &mut Context<'_>) -> bool {
        let Some(deadline) = self.deadline else {
            return false;
        };
        let timer = self
            .timer
            .get_or_insert_with(|| Box::pin(sleep_until(deadline)));
        timer.as_mut().poll(cx).is_ready()
    }

    /// One turn of the driver, the only one who reads and writes the transport. Ready when the
    /// transport is closed.
    fn drive(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.driver = Some(cx.waker().clone());
        loop {
            if matches!(self.link, Link::Closed) {
                return Poll::Ready(());
            }
            if self.expired(cx) {
                self.shut(Shut::Done);
                continue;
            }
            match &mut self.link {
                Link::Opening => return Poll::Pending,
                Link::Shutting(wire) => {
                    if Pin::new(&mut **wire).poll_shutdown(cx).is_pending() {
                        return Poll::Pending;
                    }
                    let socket = self.socket;
                    if let Link::Shutting(mut wire) =
                        std::mem::replace(&mut self.link, Link::Closed)
                    {
                        let closing = Closing {
                            wire: &mut *wire,
                            socket,
                        };
                        let linger = Linger::new(&closing);
                        self.link = Link::Lingering(wire, linger);
                    }
                    continue;
                }
                Link::Lingering(wire, linger) => {
                    let mut closing = Closing {
                        wire: &mut **wire,
                        socket: self.socket,
                    };
                    if linger.poll(&mut closing, cx).is_pending() {
                        return Poll::Pending;
                    }
                    self.shut(Shut::Done);
                    continue;
                }
                Link::Open(_) | Link::Closed => {}
            }
            if let Err(error) = self.write(cx) {
                self.shut(Shut::Failed(closed(&error)));
                continue;
            }
            let over = self.close_sent && (self.close_received || self.hang_up);
            if over && self.current.is_none() && self.flushed {
                if let Link::Open(wire) = std::mem::replace(&mut self.link, Link::Closed) {
                    self.link = Link::Shutting(wire);
                }
                continue;
            }
            if self.read(cx).is_pending() {
                return Poll::Pending;
            }
        }
    }

    fn poll_opened(&mut self, cx: &mut Context<'_>) -> Poll<Outcome> {
        match &self.opened {
            Opened::Waiting => {
                self.opener = Some(cx.waker().clone());
                Poll::Pending
            }
            Opened::Open(headers) => Poll::Ready(Outcome::bytes(headers.clone())),
            Opened::Failed(outcome) => Poll::Ready(outcome.clone()),
        }
    }

    /// The message at hand, or how receiving ended.
    fn poll_receive(&mut self, cx: &mut Context<'_>) -> Poll<Outcome> {
        if let Some((kind, payload)) = self.inbox.take() {
            return Poll::Ready(Outcome {
                code: kind.into(),
                ..Outcome::bytes(payload)
            });
        }
        match &self.ended {
            Some(Ended::Closed(code, reason)) => Poll::Ready(Outcome {
                code: (*code).into(),
                buffer: reason.clone(),
                ..Outcome::status(WN_END)
            }),
            Some(Ended::Quiet) => Poll::Ready(Outcome::status(WN_END)),
            Some(Ended::Failed(failure)) => Poll::Ready(failure.clone().into()),
            None => {
                self.receiver = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }

    /// Why nothing more can be sent, when that is so.
    fn unwritable(&self) -> Option<Outcome> {
        if self.aborted {
            Some(Outcome::state("the WebSocket was aborted"))
        } else if matches!(self.opened, Opened::Failed(_)) {
            Some(Outcome::state("the WebSocket did not open"))
        } else if self.closing {
            Some(Outcome::state("the WebSocket is closing"))
        } else if matches!(self.link, Link::Closed) {
            Some(Outcome::error(WN_E_CLOSED, 0, "the WebSocket is closed"))
        } else {
            None
        }
    }

    /// Queues one message. `None`: the caller waits, or (without a callback) nothing was
    /// queued.
    fn send(
        &mut self,
        code: u8,
        payload: &[u8],
        until_written: bool,
        context: *mut c_void,
        callback: wn_callback,
    ) -> Option<Outcome> {
        if let Some(refused) = self.unwritable() {
            return Some(refused);
        }
        let size = frame_len(self.role, payload.len());
        let at_once = !until_written && self.unwritten + size <= self.config.send_buffer;
        if !at_once && callback.is_none() {
            return None;
        }
        self.numbered += 1;
        self.queue.push_back(Outgoing {
            bytes: frame(self.role, code, payload),
            number: Some(self.numbered),
            close: false,
        });
        self.unwritten += size;
        wake(&mut self.driver);
        match callback {
            Some(callback) if !at_once => {
                self.waiters.push(Waiter {
                    until: Until::Written(self.numbered),
                    reply: Reply::new(callback, context),
                });
                None
            }
            _ => Some(Outcome::ok()),
        }
    }

    /// Starts the close unless one is under way, and waits for the transport to close.
    fn close(
        &mut self,
        code: Option<u16>,
        reason: &[u8],
        context: *mut c_void,
        callback: wn_callback,
    ) -> Option<Outcome> {
        if self.aborted {
            return Some(Outcome::state("the WebSocket was aborted"));
        }
        if matches!(self.opened, Opened::Failed(_)) {
            return Some(Outcome::state("the WebSocket did not open"));
        }
        if matches!(self.link, Link::Closed) {
            return Some(Outcome::ok());
        }
        let callback = callback?;
        if !self.closing {
            self.begin_close(code, reason);
        }
        self.waiters.push(Waiter {
            until: Until::Closed,
            reply: Reply::new(callback, context),
        });
        None
    }
}

/// A session and its lock. Whatever a turn completes is replied to after the lock is released.
pub struct Shared(Mutex<Session>);

impl Shared {
    fn new(role: Role, config: Config, life: Option<Arc<Life>>) -> Arc<Self> {
        Arc::new(Shared(Mutex::new(Session::new(role, config, life))))
    }

    fn with<R>(&self, body: impl FnOnce(&mut Session) -> R) -> R {
        let (result, done, released) = {
            let mut session = lock(&self.0);
            let result = body(&mut session);
            let done = std::mem::take(&mut session.done);
            (result, done, session.released.take())
        };
        drop(released);
        for (reply, outcome) in done {
            reply.send(outcome);
        }
        result
    }

    /// The driver: runs until the transport is closed.
    fn driver(self: Arc<Self>) -> impl Future<Output = ()> + Send {
        poll_fn(move |cx| self.with(|session| session.drive(cx)))
    }
}

// ---- The handle ---------------------------------------------------------------------------

#[repr(C)]
pub struct WebSocket {
    head: Head,
    shared: Arc<Shared>,
}

// SAFETY: `WebSocket` is `#[repr(C)]` and `head` is its first field.
unsafe impl Handle for WebSocket {
    fn head(&self) -> &Head {
        &self.head
    }
}

/// What `wn_cancel` ends beside the slot's operation: the wait of every send and close, whose
/// frames stay queued, or the reading for a receive.
fn cancelled(head: &Head, slot: usize) {
    // SAFETY: only `WebSocket::new` makes a head with this function, and that head is the
    // first field of a `#[repr(C)]` `WebSocket`: a pointer to it is a pointer to the struct,
    // which lives as long as the borrow of its head.
    let socket = unsafe { &*(head as *const Head as *const WebSocket) };
    if slot == WN_OUT {
        // Dropped after the lock: each replies `WN_CANCELLED`.
        drop(
            socket
                .shared
                .with(|session| std::mem::take(&mut session.waiters)),
        );
    } else {
        socket.shared.with(|session| session.wanted = false);
    }
}

impl WebSocket {
    fn new(shared: Arc<Shared>) -> Arc<Self> {
        Arc::new(WebSocket {
            head: Head::cancelling(cancelled),
            shared,
        })
    }
}

// ---- The client's handshake ---------------------------------------------------------------

/// The refusal as `WN_E_UPGRADE_REFUSED` carries it.
async fn refusal(response: Response<hyper::body::Incoming>, limit: usize) -> Outcome {
    let (head, mut body) = response.into_parts();
    let mut read = BytesMut::new();
    while read.len() < limit {
        match body.frame().await {
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    let taken = data.len().min(limit - read.len());
                    read.extend_from_slice(&data[..taken]);
                }
            }
            _ => break,
        }
    }
    let reason = match head.extensions.get::<ReasonPhrase>() {
        Some(reason) => reason.as_bytes(),
        None => head
            .status
            .canonical_reason()
            .unwrap_or_default()
            .as_bytes(),
    };
    let mut list = StringList::with_capacity(256 + read.len());
    list.push(reason);
    for (name, value) in &head.headers {
        list.push(name.as_str()).push(value.as_bytes());
    }
    list.push(&read);
    Outcome {
        value: head.status.as_u16().into(),
        buffer: list.finish(),
        ..Outcome::error(WN_E_UPGRADE_REFUSED, 0, "")
    }
}

/// Connects and asks for the upgrade: the stream and the response's header list.
async fn handshake(
    dialling: Dial,
    request: Request<Body>,
    key: String,
    refusal_limit: usize,
) -> Result<(Box<dyn Wire>, RawFd, Bytes), Outcome> {
    let io = dial(dialling).await?;
    let socket = io.transport().descriptor();
    let failed = |error: hyper::Error| Outcome::from(hyper_failure(&error));
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(failed)?;
    // The connection hands its stream over at the upgrade and ends with the sender otherwise.
    tokio::spawn(connection.with_upgrades());
    let response = sender.send_request(request).await.map_err(failed)?;
    if response.status() != StatusCode::SWITCHING_PROTOCOLS {
        return Err(refusal(response, refusal_limit).await);
    }
    let headers = response.headers();
    let says = |name, token: &str| {
        headers.get_all(name).iter().any(|value| {
            value
                .to_str()
                .is_ok_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
        })
    };
    let accepted = headers
        .get(SEC_WEBSOCKET_ACCEPT)
        .is_some_and(|accept| accept.as_bytes() == derive_accept_key(key.as_bytes()).as_bytes());
    if !says(UPGRADE, "websocket") || !says(CONNECTION, "upgrade") || !accepted {
        let broken = Failure::new(WN_E_PROTOCOL, 0, "the 101 response is not a WebSocket's");
        return Err(broken.into());
    }
    let headers = head_list(&[], None, headers);
    let upgraded = hyper::upgrade::on(response).await.map_err(failed)?;
    Ok((Box::new(TokioIo::new(upgraded)), socket, headers))
}

/// # Safety
/// As `wn_websocket_connect`.
unsafe fn connect(request: *const wn_websocket_request) -> Result<Arc<WebSocket>, Failure> {
    let request = unsafe { given(request) }?;
    let head = strings(unsafe { slice(request.head, request.head_len) })?;
    let [url, headers @ ..] = &head[..] else {
        return Err(Failure::invalid("a WebSocket request is a URL and headers"));
    };
    let url = Uri::try_from(*url).map_err(|e| Failure::invalid(format!("the URL: {e}")))?;
    let secure = match url.scheme_str().map(str::to_ascii_lowercase).as_deref() {
        Some("ws" | "http") => false,
        Some("wss" | "https") => true,
        _ => {
            return Err(Failure::invalid(
                "the URL is not a ws, wss, http or https URL",
            ));
        }
    };
    let Some(authority) = url.authority().filter(|a| !a.host().is_empty()) else {
        return Err(Failure::invalid("the URL has no host"));
    };
    let port = authority.port_u16();
    let unix_path = unsafe { slice(request.unix_path, request.unix_path_len) };
    let target = if unix_path.is_empty() {
        let port = port.unwrap_or(if secure { 443 } else { 80 });
        Target::Host(authority.host().to_owned(), port)
    } else if secure {
        return Err(Failure::invalid("a WebSocket to a Unix socket is plain ws"));
    } else {
        use std::os::unix::ffi::OsStrExt;
        Target::Unix(PathBuf::from(std::ffi::OsStr::from_bytes(unix_path)))
    };
    let tls = if secure {
        let (verifier, anyone) = unsafe { verifier(request.trust) }?;
        let config = client_config(verifier, vec![b"http/1.1".to_vec()])?;
        Some((server_name(authority.host(), anyone)?, Arc::new(config)))
    } else {
        None
    };

    let mut asking = Request::new(Body::Empty);
    *asking.method_mut() = Method::GET;
    *asking.uri_mut() = match url.path_and_query() {
        Some(target) => Uri::from(target.clone()),
        None => Uri::from_static("/"),
    };
    let headers_given = header_map(headers)?;
    let key = generate_key();
    let own = asking.headers_mut();
    if !headers_given.contains_key(HOST) {
        let host = authority.as_str().rsplit('@').next().unwrap_or_default();
        let host = HeaderValue::from_str(host)
            .map_err(|_| Failure::invalid("the URL's host is not a header value"))?;
        own.insert(HOST, host);
    }
    own.extend(headers_given);
    own.insert(UPGRADE, HeaderValue::from_static("websocket"));
    own.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    own.insert("sec-websocket-version", HeaderValue::from_static("13"));
    own.insert(
        SEC_WEBSOCKET_KEY,
        HeaderValue::from_str(&key).expect("base64 is a header value"),
    );

    let dialling = Dial {
        target,
        timeout: None,
        no_delay: true,
        tls,
    };
    let limit = timeout(request.connect_timeout_ms);
    let refusal_limit = request.refusal_body_bytes as usize;
    let shared = Shared::new(Role::Client, Config::from(&request.config), None);
    let opening = tokio::spawn({
        let shared = shared.clone();
        async move {
            let shaking = handshake(dialling, asking, key, refusal_limit);
            let shaken = match limit {
                Some(limit) => tokio::time::timeout(limit, shaking)
                    .await
                    .unwrap_or_else(|_| {
                        let late = format!("no WebSocket within {} ms", limit.as_millis());
                        Err(Failure::new(WN_E_CONNECT_TIMEOUT, 0, late).into())
                    }),
                None => shaking.await,
            };
            shared.with(|session| match shaken {
                Ok((wire, socket, headers)) => session.open(wire, Some(socket), headers),
                Err(outcome) => {
                    session.opening = None;
                    session.shut(Shut::Unopened(outcome))
                }
            });
        }
    });
    shared.with(|session| {
        if matches!(session.link, Link::Opening) {
            session.opening = Some(opening.abort_handle());
        }
    });
    tokio::spawn(shared.clone().driver());
    Ok(WebSocket::new(shared))
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_websocket_connect(
    request: *const wn_websocket_request,
    out: *mut wn_result,
) -> wn_status {
    unsafe {
        answer(out, || match connect(request) {
            Ok(socket) => Outcome::handle(into_raw(socket), Bytes::new()),
            Err(failure) => failure.into(),
        })
    }
}

// ---- The server's upgrade -----------------------------------------------------------------

/// # Safety
/// As `wn_request_upgrade`.
unsafe fn upgrade(
    request: &Served,
    headers: &[u8],
    config: *const wn_websocket_config,
) -> Result<Arc<WebSocket>, Outcome> {
    let config = Config::from(unsafe { given(config) }?);
    let mut response = Response::new(Body::Empty);
    *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    *response.headers_mut() = header_map(&strings(headers)?)?;
    let Some(handshake) = lock(&request.handshake).take() else {
        return Err(Outcome::state(
            "the request is not a WebSocket handshake over HTTP/1.1, or was answered",
        ));
    };
    let own = response.headers_mut();
    own.insert(UPGRADE, HeaderValue::from_static("websocket"));
    own.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    let accept = derive_accept_key(handshake.key.as_bytes());
    own.insert(
        SEC_WEBSOCKET_ACCEPT,
        HeaderValue::from_str(&accept).expect("base64 is a header value"),
    );
    // Taken before the answer: once that is written the connection's own task lets go of it.
    let life = request.life.upgrade();
    request.respond(response, None)?;

    let shared = Shared::new(Role::Server, config, life.clone());
    if let Some(life) = &life {
        let socket: Weak<Shared> = Arc::downgrade(&shared);
        life.control.upgraded(Arc::new(move || {
            if let Some(shared) = socket.upgrade() {
                let closed = Failure::new(WN_E_CLOSED, 0, "the server closed the connection");
                shared.with(|session| session.shut(Shut::Failed(closed)));
            }
        }));
    }
    let socket = life.as_ref().map(|life| life.socket);
    let opening = tokio::spawn({
        let shared = shared.clone();
        async move {
            let upgraded = handshake.upgrade.await;
            shared.with(|session| match upgraded {
                Ok(upgraded) => session.open(
                    Box::new(TokioIo::new(upgraded)),
                    socket,
                    head_list(&[], None, &Default::default()),
                ),
                Err(error) => {
                    session.opening = None;
                    let gone = Failure::new(WN_E_CLOSED, 0, format!("the upgrade: {error}"));
                    session.shut(Shut::Unopened(gone.into()))
                }
            });
        }
    });
    shared.with(|session| {
        if matches!(session.link, Link::Opening) {
            session.opening = Some(opening.abort_handle());
        }
    });
    tokio::spawn(shared.clone().driver());
    Ok(WebSocket::new(shared))
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_request_upgrade(
    request: *const Served,
    headers: *const u8,
    headers_len: usize,
    config: *const wn_websocket_config,
    out: *mut wn_result,
) -> wn_status {
    unsafe {
        answer(out, || {
            match upgrade(&*request, slice(headers, headers_len), config) {
                Ok(socket) => Outcome::handle(into_raw(socket), Bytes::new()),
                Err(refused) => refused,
            }
        })
    }
}

// ---- Operations ---------------------------------------------------------------------------

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_websocket_opened(
    websocket: *const WebSocket,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    let socket = unsafe { borrow(websocket) };
    let shared = socket.shared.clone();
    unsafe {
        run(&socket, WN_IN, out, context, callback, move |cx| {
            shared.with(|session| session.poll_opened(cx))
        })
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_websocket_receive(
    websocket: *const WebSocket,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    let socket = unsafe { borrow(websocket) };
    let shared = &socket.shared;
    unsafe {
        run_with(
            &socket,
            WN_IN,
            out,
            context,
            callback,
            (),
            |_, cx| shared.with(|session| session.poll_receive(cx)),
            |_| {
                // Asked for here, inside the call, so that nothing which arrives from now on
                // finds no receive.
                shared.with(|session| {
                    session.wanted = true;
                    wake(&mut session.driver);
                });
                let shared = shared.clone();
                move |cx: &mut Context<'_>| shared.with(|session| session.poll_receive(cx))
            },
        )
    }
}

/// Runs a send or a close: its answer in place, or `WN_PENDING` when a waiter was left (or,
/// without a callback, nothing was).
///
/// # Safety
/// As `Outcome::fill`.
unsafe fn waited(
    websocket: *const WebSocket,
    out: *mut wn_result,
    body: impl FnOnce(&mut Session) -> Option<Outcome>,
) -> wn_status {
    let outcome = match runtime() {
        Ok(_) => guard(Some(Outcome::error(0, 0, "panic in wuhu_net")), || {
            // SAFETY: the caller keeps its handle alive across the call.
            unsafe { &*websocket }.shared.with(body)
        }),
        Err(e) => Some(e),
    };
    match outcome {
        Some(outcome) => unsafe { outcome.fill(out) },
        None => WN_PENDING,
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_websocket_send(
    websocket: *const WebSocket,
    kind: u32,
    bytes: *const u8,
    len: usize,
    flags: u32,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    let payload = unsafe { slice(bytes, len) };
    let refused = match kind as u8 {
        TEXT if kind == TEXT as u32 && std::str::from_utf8(payload).is_err() => {
            Some("a text message is UTF-8")
        }
        TEXT | BINARY if kind < 256 => None,
        PING | PONG if kind < 256 && payload.len() > 125 => {
            Some("a ping or pong carries at most 125 bytes")
        }
        PING | PONG if kind < 256 => None,
        _ => Some("not a wn_message_kind"),
    };
    if let Some(refused) = refused {
        return unsafe { Outcome::invalid(refused).fill(out) };
    }
    let until_written = flags & WN_SEND_UNTIL_WRITTEN != 0;
    unsafe {
        waited(websocket, out, |session| {
            session.send(kind as u8, payload, until_written, context, callback)
        })
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_websocket_close(
    websocket: *const WebSocket,
    code: u16,
    reason: *const u8,
    reason_len: usize,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    let reason = unsafe { slice(reason, reason_len) };
    let refused = if code == 0 && !reason.is_empty() {
        Some("a close frame without a code has no reason")
    } else if code != 0 && !close_code_allowed(code) {
        Some("not a close code to send")
    } else if reason.len() > 123 || std::str::from_utf8(reason).is_err() {
        Some("a close reason is UTF-8 of at most 123 bytes")
    } else {
        None
    };
    if let Some(refused) = refused {
        return unsafe { Outcome::invalid(refused).fill(out) };
    }
    unsafe {
        waited(websocket, out, |session| {
            session.close((code != 0).then_some(code), reason, context, callback)
        })
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_websocket_abort(websocket: *const WebSocket) {
    guard((), || {
        let socket = unsafe { &*websocket };
        socket.head.abort();
        socket.shared.with(|session| session.shut(Shut::Aborted));
    })
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_websocket_free(websocket: *const WebSocket) {
    guard((), || {
        let socket = unsafe { release(websocket) };
        socket.head.free();
        // Dropped after the lock: each replies `WN_CANCELLED`.
        drop(socket.shared.with(|session| {
            let waiters = std::mem::take(&mut session.waiters);
            // A close under way with a bound goes on to its end without the handle.
            if !(session.closing && session.deadline.is_some()) {
                session.shut(Shut::Freed);
            }
            waiters
        }));
    })
}

#[cfg(test)]
mod tests;
