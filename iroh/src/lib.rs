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
