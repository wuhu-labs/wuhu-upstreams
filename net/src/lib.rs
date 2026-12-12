//! Wuhu's C ABI over hyper, rustls and tungstenite: the whole contract is `include/wuhu_net.h`.

mod client;
mod connect;
mod http;
mod io;
mod linger;
mod op;
mod pipe;
mod server;
mod stream;
mod text;
mod tls;
mod udp;
mod websocket;
