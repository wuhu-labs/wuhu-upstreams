//! Wuhu's C ABI over hyper, rustls and tungstenite: the whole contract is `include/wuhu_net.h`.

// Until every function is implemented, parts of the machinery have no user.
#[allow(dead_code)]
mod op;
mod stub;
