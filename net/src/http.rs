//! What the HTTP client and server share: heads as string lists, hyper's errors as failures,
//! and the bound on a pending read.

use std::{
    error::Error,
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Version};
use tokio::time::{Instant, Sleep, sleep_until};

use crate::{
    op::{WN_E_CLOSED, WN_E_OTHER, WN_E_PROTOCOL},
    text::{Failure, StringList, errno},
};

/// The header list in `strings`: name, value, name, value.
pub fn header_map(strings: &[&[u8]]) -> Result<HeaderMap, Failure> {
    if !strings.len().is_multiple_of(2) {
        return Err(Failure::invalid("a header list has a name without a value"));
    }
    let mut headers = HeaderMap::with_capacity(strings.len() / 2);
    for pair in strings.as_chunks::<2>().0 {
        let name = HeaderName::from_bytes(pair[0]).map_err(|_| {
            Failure::invalid(format!(
                "{:?} is not a header name",
                String::from_utf8_lossy(pair[0])
            ))
        })?;
        let value = HeaderValue::from_bytes(pair[1])
            .map_err(|_| Failure::invalid(format!("the value of header {name} is not valid")))?;
        headers.append(name, value);
    }
    Ok(headers)
}

/// A head as it crosses: `first`, then the header list, `host` leading it when given.
pub fn head_list(first: &[&[u8]], host: Option<&[u8]>, headers: &HeaderMap) -> Bytes {
    let bytes = headers
        .iter()
        .map(|(name, value)| name.as_str().len() + value.len() + 8)
        .sum::<usize>();
    let mut list = StringList::with_capacity(bytes + 64);
    for string in first {
        list.push(string);
    }
    if let Some(host) = host {
        list.push("host").push(host);
    }
    for (name, value) in headers {
        list.push(name.as_str()).push(value.as_bytes());
    }
    list.finish()
}

pub fn version_text(version: Version) -> &'static str {
    match version {
        Version::HTTP_09 => "HTTP/0.9",
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_11 => "HTTP/1.1",
        Version::HTTP_2 => "HTTP/2.0",
        _ => "HTTP/3.0",
    }
}

/// What ended an exchange under hyper, from its error and what caused it.
pub fn hyper_failure(error: &hyper::Error) -> Failure {
    let message = match error.source() {
        Some(cause) => format!("{error}: {cause}"),
        None => error.to_string(),
    };
    let mut cause: Option<&(dyn Error + 'static)> = error.source();
    while let Some(inner) = cause {
        if let Some(io) = inner.downcast_ref::<io::Error>() {
            return Failure::new(WN_E_CLOSED, errno(io), message);
        }
        if let Some(h2) = inner.downcast_ref::<h2::Error>() {
            if let Some(io) = h2.get_io() {
                return Failure::new(WN_E_CLOSED, errno(io), message);
            }
            // The peer's reset or GOAWAY ends the stream; what this side found wrong in the
            // peer's frames is the peer breaking the protocol.
            let code = if h2.is_remote() || !h2.is_library() {
                WN_E_CLOSED
            } else {
                WN_E_PROTOCOL
            };
            return Failure::new(code, 0, message);
        }
        cause = inner.source();
    }
    let code = if error.is_parse() {
        WN_E_PROTOCOL
    } else if error.is_incomplete_message()
        || error.is_canceled()
        || error.is_closed()
        || error.is_body_write_aborted()
        || error.is_shutdown()
        // An HTTP/2 connection that acknowledged no keep-alive ping.
        || error.is_timeout()
    {
        WN_E_CLOSED
    } else {
        WN_E_OTHER
    };
    Failure::new(code, 0, message)
}

/// How long a pending read waits for its bytes. The timer lives in the handle and is armed
/// by an operation's first poll on the runtime, never by the one made in place.
pub struct Patience {
    limit: Option<Duration>,
    timer: Option<Pin<Box<Sleep>>>,
}

impl Patience {
    pub fn new(limit: Option<Duration>) -> Self {
        Patience { limit, timer: None }
    }

    pub fn limit(&self) -> Option<Duration> {
        self.limit
    }

    /// Ready once the operation has been pending for the limit; `armed` is the operation's own
    /// note of having started the timer.
    pub fn poll_expired(&mut self, armed: &mut bool, cx: &mut Context<'_>) -> Poll<()> {
        let Some(limit) = self.limit else {
            return Poll::Pending;
        };
        if !*armed {
            let deadline = Instant::now() + limit;
            match &mut self.timer {
                Some(timer) => timer.as_mut().reset(deadline),
                None => self.timer = Some(Box::pin(sleep_until(deadline))),
            }
            *armed = true;
        }
        self.timer.as_mut().expect("armed above").as_mut().poll(cx)
    }
}
