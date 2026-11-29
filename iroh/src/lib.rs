//! Wuhu's C ABI over iroh: the whole contract is `include/wuhu_iroh.h`.

mod endpoint;
mod hub;
mod op;
mod relay;
mod stream;
mod watch;

/// For the crate's own tests (the `test-hooks` feature, which the release build leaves out),
/// never part of the C ABI: how many net reports `endpoint` (a `wi_endpoint`) has started.
#[cfg(feature = "test-hooks")]
pub use endpoint::net_reports;

/// For the crate's own tests (the `test-hooks` feature): how many `MAX_STREAMS` frames for
/// bidirectional streams `connection` (a `wi_connection`) has received from its peer.
#[cfg(feature = "test-hooks")]
pub use endpoint::bidi_credit_frames_received;

/// For the crate's own tests (the `test-hooks` feature): how many times a write of `send` (a
/// `wi_send`) found the stream unable to take more and parked.
#[cfg(feature = "test-hooks")]
pub use stream::parked_writes;

/// For the crate's own tests (the `test-hooks` feature): runs a full net report, as a relay map
/// change does, and returns once a full report that started after the call has completed.
/// Reads and writes no relay entry.
#[cfg(feature = "test-hooks")]
pub use endpoint::run_net_report;

/// For the crate's own tests (the `test-hooks` feature): how many pongs `relay` (a `wi_relay`)
/// has sent its clients. A client's relay connection is established at its first pong.
#[cfg(feature = "test-hooks")]
pub use relay::pongs_sent;

/// For the crate's own tests (the `test-hooks` feature): the next `wi_hub_disconnect` of `hub`
/// (a `wi_hub`) runs `hook` once, after it has chosen the sessions it ends and before it returns.
#[cfg(feature = "test-hooks")]
pub use hub::while_disconnecting;

/// For the crate's own tests (the `test-hooks` feature): how long a later session of `hub` (a
/// `wi_hub`) has to finish its relay handshake and admission, 30 s otherwise.
#[cfg(feature = "test-hooks")]
pub use hub::set_establish_timeout;

/// For the crate's own tests (the `test-hooks` feature): how long the relay waits on one write to
/// a later session of `hub` (a `wi_hub`) before it ends the session, 2 s otherwise.
#[cfg(feature = "test-hooks")]
pub use hub::set_write_timeout;

/// For the crate's own tests (the `test-hooks` feature): the next refusal of `hub` (a `wi_hub`)
/// runs `hook` once, on the session's task, after the refusal is queued for the caller to pull
/// and before the hub notes which frame it is.
#[cfg(feature = "test-hooks")]
pub use hub::while_refusing;

/// For the crate's own tests (the `test-hooks` feature): `session` (a `wi_hub_session`) runs
/// `hook` once, on its task, as the relay writes its refusal and before the refusal is queued;
/// once its end is published, before the relay's side of it is dropped; and once a pull without
/// waiting found its queue empty, on the caller's thread, before the pull returns.
#[cfg(feature = "test-hooks")]
pub use hub::{after_empty_pull, after_session_ends, as_refusal_writes, before_refusal_timer};

/// For the crate's own tests (the `test-hooks` feature): what a `wi_hub_session` holds and did.
#[cfg(feature = "test-hooks")]
pub use hub::{HubSessionProbe, probe_hub_session};

/// For the crate's own tests (the `test-hooks` feature): every later `wi_endpoint_set_auth_token`
/// of `endpoint` (a `wi_endpoint`) runs `hook` after it read the token installed and before it
/// decides; how many retries those calls asked of the relay actors; and how many calls found
/// another call between reading the token and replacing it when they came to wait for it.
#[cfg(feature = "test-hooks")]
pub use endpoint::{token_retries, token_setters_contended, while_setting_token};
