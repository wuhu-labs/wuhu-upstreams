//! A streamed HTTP body between the caller, who writes it chunk by chunk, and hyper, which
//! reads it: one chunk of room, which is the backpressure.

use std::{
    fmt,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

use bytes::Bytes;
use http_body::{Frame, SizeHint};

use crate::op::{Outcome, WN_E_CLOSED, lock};

/// The writer aborted the body: hyper closes the HTTP/1.1 connection or resets the HTTP/2
/// stream over it.
#[derive(Debug)]
pub struct Aborted;

impl fmt::Display for Aborted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the body was aborted")
    }
}

impl std::error::Error for Aborted {}

#[derive(PartialEq)]
enum End {
    Open,
    Finished,
    /// Ended as failed: what was written is read first, then the error.
    Failed,
    Aborted,
}

struct State {
    chunk: Option<Bytes>,
    end: End,
    /// The reading side (hyper's body) is gone.
    unread: bool,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

pub struct Pipe(Mutex<State>);

impl Pipe {
    pub fn new() -> Arc<Self> {
        Arc::new(Pipe(Mutex::new(State {
            chunk: None,
            end: End::Open,
            unread: false,
            reader: None,
            writer: None,
        })))
    }

    /// Puts `chunk()` in once there is room, which is when the chunk before it was taken.
    /// `chunk` is called at most once, and only when its result goes in.
    pub fn poll_write(&self, cx: &mut Context<'_>, chunk: impl FnOnce() -> Bytes) -> Poll<Outcome> {
        let mut state = lock(&self.0);
        if state.unread {
            return Poll::Ready(Outcome::error(WN_E_CLOSED, 0, "the peer is gone"));
        }
        if state.end != End::Open {
            return Poll::Ready(Outcome::state("the body was finished"));
        }
        if state.chunk.is_some() {
            state.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let chunk = chunk();
        // An empty chunk would end an HTTP/1.1 chunked body.
        if !chunk.is_empty() {
            state.chunk = Some(chunk);
            if let Some(reader) = state.reader.take() {
                reader.wake();
            }
        }
        Poll::Ready(Outcome::ok())
    }

    /// Ends the body unless it was ended; whether it did.
    fn end(&self, end: End) -> bool {
        let mut state = lock(&self.0);
        let open = state.end == End::Open;
        if open {
            state.end = end;
            if let Some(reader) = state.reader.take() {
                reader.wake();
            }
        }
        open
    }

    pub fn finish(&self) {
        self.end(End::Finished);
    }

    /// Whether this ended the body: an abort after its end changes nothing.
    pub fn abort(&self) -> bool {
        self.end(End::Aborted)
    }

    pub fn fail(&self) {
        self.end(End::Failed);
    }

    /// Whether the writer ended the body as failed.
    pub fn failed(&self) -> bool {
        lock(&self.0).end == End::Failed
    }

    /// Whether the writer ended the body, either way.
    pub fn ended(&self) -> bool {
        lock(&self.0).end != End::Open
    }

    fn poll_take(&self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Aborted>>> {
        let mut state = lock(&self.0);
        if state.end == End::Aborted {
            return Poll::Ready(Some(Err(Aborted)));
        }
        if let Some(chunk) = state.chunk.take() {
            if let Some(writer) = state.writer.take() {
                writer.wake();
            }
            return Poll::Ready(Some(Ok(chunk)));
        }
        match state.end {
            End::Finished => return Poll::Ready(None),
            End::Failed => return Poll::Ready(Some(Err(Aborted))),
            End::Open | End::Aborted => {}
        }
        state.reader = Some(cx.waker().clone());
        Poll::Pending
    }

    fn unread(&self) {
        let mut state = lock(&self.0);
        state.unread = true;
        state.chunk = None;
        if let Some(writer) = state.writer.take() {
            writer.wake();
        }
    }
}

/// The body hyper sends: nothing, bytes at hand, or what a pipe's writer writes.
pub enum Body {
    Empty,
    Full(Bytes),
    Stream {
        pipe: Arc<Pipe>,
        /// What is left of the length the writer declared.
        left: Option<u64>,
    },
}

impl Body {
    pub fn full(bytes: Bytes) -> Self {
        if bytes.is_empty() {
            Body::Empty
        } else {
            Body::Full(bytes)
        }
    }

    pub fn stream(length: i64) -> (Self, Arc<Pipe>) {
        let pipe = Pipe::new();
        let body = Body::Stream {
            pipe: pipe.clone(),
            left: u64::try_from(length).ok(),
        };
        (body, pipe)
    }
}

impl http_body::Body for Body {
    type Data = Bytes;
    type Error = Aborted;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Aborted>>> {
        let body = self.get_mut();
        match body {
            Body::Empty => Poll::Ready(None),
            Body::Full(bytes) => {
                let bytes = std::mem::take(bytes);
                *body = Body::Empty;
                Poll::Ready(Some(Ok(Frame::data(bytes))))
            }
            Body::Stream { pipe, left } => {
                let chunk = std::task::ready!(pipe.poll_take(cx));
                if let (Some(Ok(chunk)), Some(left)) = (&chunk, left) {
                    *left = left.saturating_sub(chunk.len() as u64);
                }
                Poll::Ready(chunk.map(|chunk| chunk.map(Frame::data)))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        // hyper stops reading a body of a declared length once it has that many bytes.
        matches!(self, Body::Empty | Body::Stream { left: Some(0), .. })
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Body::Empty => SizeHint::with_exact(0),
            Body::Full(bytes) => SizeHint::with_exact(bytes.len() as u64),
            Body::Stream {
                left: Some(left), ..
            } => SizeHint::with_exact(*left),
            Body::Stream { left: None, .. } => SizeHint::default(),
        }
    }
}

impl Drop for Body {
    fn drop(&mut self) {
        if let Body::Stream { pipe, .. } = self {
            pipe.unread();
        }
    }
}
