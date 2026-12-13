//! The second step of a close the library makes by itself. A socket closed with bytes unread,
//! or sent more before all it wrote was acknowledged, resets its connection, and the peer loses
//! the end of what was written: an HTTP/2 peer goes on sending WINDOW_UPDATEs while it takes a
//! response in. So the write side is ended first, and the stream is then read, and what comes
//! dropped, until the peer ends it too, until the peer has sent nothing for a second after
//! acknowledging all that was written, or for thirty seconds in all.

use std::{
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, ReadBuf},
    time::{Instant, Sleep, sleep_until},
};

use crate::io::RawSocket;

const QUIET: Duration = Duration::from_secs(1);
const LONGEST: Duration = Duration::from_secs(30);
/// How often a stream is asked again whether all it wrote was acknowledged.
const ASKING: Duration = Duration::from_millis(100);

/// A stream whose write side was ended.
pub trait Lingered: AsyncRead + Unpin {
    /// The bytes written that the peer has not acknowledged; `None` where nobody can say.
    fn unacknowledged(&self) -> Option<usize>;
}

/// What a socket wrote that its peer has not acknowledged (TCP) or, on Linux, not read (a Unix
/// socket); `None` where the system does not say, as on Windows.
///
/// # Safety
/// `socket` is open.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub unsafe fn unacknowledged(socket: RawSocket) -> Option<usize> {
    let mut bytes: libc::c_int = 0;
    // SAFETY: SIOCOUTQ, which is TIOCOUTQ's number, writes one int through its argument, and
    // that points to a live int; the descriptor is open, by the caller's contract.
    let answered = unsafe { libc::ioctl(socket, libc::TIOCOUTQ, &raw mut bytes) };
    (answered == 0).then_some(bytes.max(0) as usize)
}

/// # Safety
/// `socket` is open.
#[cfg(target_vendor = "apple")]
pub unsafe fn unacknowledged(socket: RawSocket) -> Option<usize> {
    let mut bytes: libc::c_int = 0;
    let mut size = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: SO_NWRITE writes at most `size` bytes, an int's, through a pointer to a live
    // int, and the size through a pointer to a live socklen_t; the descriptor is open, by the
    // caller's contract.
    let answered = unsafe {
        libc::getsockopt(
            socket,
            libc::SOL_SOCKET,
            libc::SO_NWRITE,
            (&raw mut bytes).cast(),
            &raw mut size,
        )
    };
    (answered == 0).then_some(bytes.max(0) as usize)
}

/// # Safety
/// None: nothing is asked of the socket.
#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
pub unsafe fn unacknowledged(_: RawSocket) -> Option<usize> {
    None
}

/// The wait for a stream to be closable.
pub struct Linger {
    /// The quiet second when everything written was acknowledged as it began; else the time
    /// until the stream is asked again.
    quiet: Pin<Box<Sleep>>,
    longest: Instant,
    acknowledged: bool,
}

impl Linger {
    /// Begins the wait; the stream's write side is ended.
    pub fn new(stream: &(impl Lingered + ?Sized)) -> Self {
        let now = Instant::now();
        let mut linger = Linger {
            quiet: Box::pin(sleep_until(now)),
            longest: now + LONGEST,
            acknowledged: false,
        };
        linger.begin(stream);
        linger
    }

    /// Begins the quiet second, or the wait to ask again.
    fn begin(&mut self, stream: &(impl Lingered + ?Sized)) {
        self.acknowledged = stream.unacknowledged().is_none_or(|bytes| bytes == 0);
        let wait = if self.acknowledged { QUIET } else { ASKING };
        let ends = (Instant::now() + wait).min(self.longest);
        self.quiet.as_mut().reset(ends);
    }

    /// Reads and drops what the peer sends; ready when the stream may be closed.
    pub fn poll(
        &mut self,
        stream: &mut (impl Lingered + ?Sized),
        cx: &mut Context<'_>,
    ) -> Poll<()> {
        let mut dropped = [0u8; 4096];
        loop {
            if Instant::now() >= self.longest {
                return Poll::Ready(());
            }
            let mut buffer = ReadBuf::new(&mut dropped);
            match Pin::new(&mut *stream).poll_read(cx, &mut buffer) {
                Poll::Ready(Ok(())) if !buffer.filled().is_empty() => {
                    self.begin(stream);
                    continue;
                }
                // The peer's end, or a stream that broke.
                Poll::Ready(_) => return Poll::Ready(()),
                Poll::Pending => {}
            }
            if self.quiet.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            if self.acknowledged {
                return Poll::Ready(());
            }
            self.begin(stream);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::VecDeque, future::poll_fn, io};

    use super::*;

    /// A peer by the clock: when its bytes arrive, when it ends the stream, and until when it
    /// has not acknowledged what was written.
    struct Peer {
        began: Instant,
        arrivals: VecDeque<Duration>,
        ends: Option<Duration>,
        breaks: bool,
        acknowledges: Option<Duration>,
        asked: bool,
        next: Pin<Box<Sleep>>,
    }

    impl Peer {
        fn silent() -> Self {
            Peer {
                began: Instant::now(),
                arrivals: VecDeque::new(),
                ends: None,
                breaks: false,
                acknowledges: Some(Duration::ZERO),
                asked: true,
                next: Box::pin(sleep_until(Instant::now())),
            }
        }

        fn sending(mut self, at: impl IntoIterator<Item = u64>) -> Self {
            self.arrivals = at.into_iter().map(Duration::from_millis).collect();
            self
        }

        async fn lingered(mut self) -> Duration {
            let mut linger = Linger::new(&self);
            poll_fn(|cx| linger.poll(&mut self, cx)).await;
            self.began.elapsed()
        }
    }

    impl AsyncRead for Peer {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let passed = self.began.elapsed();
            let arrival = self.arrivals.front().copied();
            if arrival.is_some_and(|at| at <= passed) {
                self.arrivals.pop_front();
                buffer.put_slice(b"x");
                return Poll::Ready(Ok(()));
            }
            if self.ends.is_some_and(|at| at <= passed) {
                return Poll::Ready(match self.breaks {
                    true => Err(io::ErrorKind::ConnectionReset.into()),
                    false => Ok(()),
                });
            }
            let Some(next) = [arrival, self.ends].into_iter().flatten().min() else {
                return Poll::Pending;
            };
            let at = self.began + next;
            self.next.as_mut().reset(at);
            let _ = self.next.as_mut().poll(cx);
            Poll::Pending
        }
    }

    impl Lingered for Peer {
        fn unacknowledged(&self) -> Option<usize> {
            if !self.asked {
                return None;
            }
            let acknowledged = self
                .acknowledges
                .is_some_and(|at| at <= self.began.elapsed());
            Some(if acknowledged { 0 } else { 17 })
        }
    }

    fn seconds(seconds: f64) -> Duration {
        Duration::from_secs_f64(seconds)
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_that_acknowledged_everything_and_says_nothing_is_waited_for_one_second() {
        assert_eq!(Peer::silent().lingered().await, seconds(1.0));
        let unasked = Peer {
            asked: false,
            ..Peer::silent()
        };
        assert_eq!(unasked.lingered().await, seconds(1.0), "nobody can say");
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_that_stops_acknowledging_is_waited_for_thirty_seconds() {
        let dead = Peer {
            acknowledges: None,
            ..Peer::silent()
        };
        assert_eq!(dead.lingered().await, seconds(30.0));
    }

    #[tokio::test(start_paused = true)]
    async fn the_quiet_second_counts_from_when_everything_was_acknowledged() {
        let slow = Peer {
            acknowledges: Some(seconds(4.5)),
            ..Peer::silent()
        };
        assert_eq!(slow.lingered().await, seconds(5.5));
        // Asked ten times a second: seen at most a tenth late.
        let slow = Peer {
            acknowledges: Some(seconds(0.25)),
            ..Peer::silent()
        };
        assert_eq!(slow.lingered().await, seconds(1.3));
    }

    #[tokio::test(start_paused = true)]
    async fn what_the_peer_sends_is_dropped_and_begins_the_second_again() {
        let chatty = Peer::silent().sending([400, 900, 1700, 2600]);
        assert_eq!(chatty.lingered().await, seconds(3.6));
        let endless = Peer::silent().sending((1..100).map(|n| n * 500));
        assert_eq!(
            endless.lingered().await,
            seconds(30.0),
            "thirty seconds in all"
        );
        // Acknowledged late and still sending: the second begins with the last byte.
        let slow = Peer {
            acknowledges: Some(seconds(2.2)),
            ..Peer::silent().sending([2500])
        };
        assert_eq!(slow.lingered().await, seconds(3.5));
    }

    #[tokio::test(start_paused = true)]
    async fn the_peers_end_or_a_broken_stream_ends_the_wait_at_once() {
        let leaving = Peer {
            ends: Some(seconds(0.3)),
            ..Peer::silent().sending([100])
        };
        assert_eq!(leaving.lingered().await, seconds(0.3));
        let gone = Peer {
            ends: Some(Duration::ZERO),
            acknowledges: None,
            ..Peer::silent()
        };
        assert_eq!(gone.lingered().await, Duration::ZERO);
        let broken = Peer {
            ends: Some(seconds(0.7)),
            breaks: true,
            acknowledges: None,
            ..Peer::silent()
        };
        assert_eq!(broken.lingered().await, seconds(0.7));
    }
}
