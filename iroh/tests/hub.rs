//! The relay hub behind a localhost WebSocket acceptor: iroh endpoints and raw relay clients use it
//! as their relay.

mod common;

use std::{
    ffi::{CStr, CString, c_char, c_void},
    ptr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use common::*;
use futures_util::{SinkExt, StreamExt};
use iroh::{SecretKey, dns::DnsResolver};
use iroh_relay::{
    client::{Client, ClientBuilder},
    protos::relay::{ClientToRelayMsg, Datagrams, RelayToClientMsg},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    runtime::Runtime,
    sync::{oneshot, watch},
};

unsafe extern "C" {
    fn wi_hub_new(access: Access) -> *mut c_void;
    fn wi_hub_accept(
        hub: *const c_void,
        version: u32,
        client_auth: *const c_char,
        authorization: *const c_char,
        query: *const c_char,
    ) -> *mut c_void;
    fn wi_hub_session_push(
        session: *const c_void,
        bytes: *const u8,
        len: usize,
        callback: Callback,
        context: *mut c_void,
    ) -> u64;
    fn wi_hub_session_try_push(session: *const c_void, bytes: *const u8, len: usize) -> bool;
    fn wi_hub_session_pull(session: *const c_void, callback: Callback, context: *mut c_void)
    -> u64;
    fn wi_hub_session_try_pull(session: *const c_void) -> *mut c_void;
    fn wi_bytes_data(bytes: *const c_void, len: *mut usize) -> *const u8;
    fn wi_bytes_free(bytes: *mut c_void);
    fn wi_hub_session_close(session: *const c_void);
    fn wi_hub_session_ended(
        session: *const c_void,
        callback: Callback,
        context: *mut c_void,
    ) -> u64;
    fn wi_hub_session_free(session: *mut c_void);
    fn wi_hub_disconnect(hub: *const c_void, key: *const u8) -> bool;
    fn wi_hub_shutdown(hub: *const c_void, callback: Callback, context: *mut c_void) -> u64;
    fn wi_hub_free(hub: *mut c_void);
}

const CLIENT_CLOSED: u64 = 0;
const REFUSED: u64 = 1;
const DISCONNECTED: u64 = 2;
const SHUTDOWN: u64 = 3;
const FAILED: u64 = 4;
/// Unread frames a session holds each way.
const INBOUND_FRAMES: usize = 4;
const OUTBOUND_FRAMES: usize = 4;

unsafe extern "C" fn answer(context: *mut c_void, result: *const WiResult) {
    let sender = unsafe { Box::from_raw(context as *mut oneshot::Sender<Done>) };
    let result = unsafe { &*result };
    let bytes = if result.len == 0 {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(result.bytes, result.len) }.to_vec()
    };
    let message = if result.message.is_null() {
        String::new()
    } else {
        unsafe { CStr::from_ptr(result.message) }
            .to_string_lossy()
            .into_owned()
    };
    let _ = sender.send(Done {
        status: result.status,
        code: result.code,
        handles: [result.handles[0] as usize, result.handles[1] as usize],
        bytes,
        message,
    });
}

/// The bytes of a frame the hub handed out, which this frees.
fn taken(frame: *mut c_void) -> Vec<u8> {
    assert!(!frame.is_null(), "a frame");
    let mut len = 0;
    let data = unsafe { wi_bytes_data(frame, &mut len) };
    let bytes = unsafe { std::slice::from_raw_parts(data, len) }.to_vec();
    unsafe { wi_bytes_free(frame) };
    bytes
}

/// An operation of the ABI as a future.
async fn op(start: impl FnOnce(Callback, *mut c_void) -> u64) -> Done {
    let (sender, receiver) = oneshot::channel();
    start(answer, Box::into_raw(Box::new(sender)) as *mut c_void);
    receiver.await.expect("every operation calls back")
}

/// What one session of the acceptor saw and how it ended.
#[derive(Default, Clone, Debug)]
struct Seen {
    authorization: Option<String>,
    ending: Option<(u64, String)>,
}

/// One session the acceptor handed to the hub, in the order clients connected.
struct Accepted {
    /// The `wi_hub_session`, live until the session has ended.
    session: usize,
    seen: Mutex<Seen>,
    /// While false the acceptor pulls nothing from the session.
    draining: watch::Sender<bool>,
    /// While false the acceptor writes nothing it pulled, and so pulls nothing more: its write
    /// holds.
    writing: watch::Sender<bool>,
    /// Frames the acceptor handed over and took without waiting, and those it waited for.
    pushed: [AtomicUsize; 2],
    pulled: [AtomicUsize; 2],
}

impl Accepted {
    fn ending(&self) -> Option<(u64, String)> {
        self.seen.lock().unwrap().ending.clone()
    }
}

/// What admission decided and saw, for the hub's `on_connect`.
#[derive(Default)]
struct Admission {
    refused: Mutex<Vec<[u8; 32]>>,
    tokens: Mutex<Vec<([u8; 32], Option<String>)>>,
    gone: Mutex<Vec<[u8; 32]>>,
    /// Admissions held undecided, while `holding`, by connection.
    holding: Mutex<bool>,
    held: Mutex<Vec<(u64, usize)>>,
    /// Connections whose admission the hub abandoned.
    abandoned: Mutex<Vec<u64>>,
}

unsafe extern "C" fn decide(
    context: *mut c_void,
    key: *const u8,
    connection: u64,
    token: *const c_char,
    admission: *mut c_void,
) {
    let this = unsafe { &*(context as *const Admission) };
    let key = unsafe { *(key as *const [u8; 32]) };
    let token = (!token.is_null()).then(|| {
        unsafe { CStr::from_ptr(token) }
            .to_string_lossy()
            .into_owned()
    });
    this.tokens.lock().unwrap().push((key, token));
    if *this.holding.lock().unwrap() {
        this.held
            .lock()
            .unwrap()
            .push((connection, admission as usize));
        return;
    }
    let admit = !this.refused.lock().unwrap().contains(&key);
    unsafe { wi_admission_complete(admission, admit) };
}

/// Completes an abandoned admission still held, as the contract asks.
unsafe extern "C" fn abandon(context: *mut c_void, connection: u64) {
    let this = unsafe { &*(context as *const Admission) };
    this.abandoned.lock().unwrap().push(connection);
    let mut held = this.held.lock().unwrap();
    if let Some(index) = held.iter().position(|(c, _)| *c == connection) {
        let (_, admission) = held.remove(index);
        unsafe { wi_admission_complete(admission as *mut c_void, false) };
    }
}

unsafe extern "C" fn gone(context: *mut c_void, key: *const u8, _: u64) {
    let this = unsafe { &*(context as *const Admission) };
    this.gone
        .lock()
        .unwrap()
        .push(unsafe { *(key as *const [u8; 32]) });
}

/// A hub behind a localhost acceptor that answers iroh's latency probe and upgrades `/relay` to a
/// WebSocket whose binary messages are the hub session's frames.
struct Bridge {
    runtime: Runtime,
    hub: usize,
    url: CString,
    admission: Arc<Admission>,
    accepted: Arc<Mutex<Vec<Arc<Accepted>>>>,
}

impl Bridge {
    fn new() -> Bridge {
        let admission = Arc::new(Admission::default());
        let hub = unsafe {
            wi_hub_new(Access {
                context: Arc::as_ptr(&admission) as *mut c_void,
                on_connect: Some(decide),
                on_abandon: Some(abandon),
                on_disconnect: Some(gone),
                release: None,
            })
        } as usize;
        assert_ne!(hub, 0);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let listener = runtime.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let accepted: Arc<Mutex<Vec<Arc<Accepted>>>> = Default::default();
        let sessions = accepted.clone();
        runtime.spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, hub, sessions.clone()));
            }
        });
        Bridge {
            runtime,
            hub,
            url: CString::new(url).unwrap(),
            admission,
            accepted,
        }
    }

    fn hub(&self) -> *const c_void {
        self.hub as *const c_void
    }

    /// The `index`th session the acceptor handed to the hub, once there is one.
    fn session(&self, index: usize) -> Arc<Accepted> {
        assert!(
            eventually(Duration::from_secs(5), || self
                .accepted
                .lock()
                .unwrap()
                .len()
                > index),
            "session {index} accepted"
        );
        self.accepted.lock().unwrap()[index].clone()
    }

    fn sessions(&self) -> usize {
        self.accepted.lock().unwrap().len()
    }

    /// A raw relay client of the hub, connected once the handshake and admission are done.
    fn client(&self, seed: u8) -> Client {
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        let url = self
            .url
            .to_str()
            .unwrap()
            .parse::<iroh::RelayUrl>()
            .unwrap();
        self.runtime.block_on(async {
            ClientBuilder::new(url, SecretKey::from_bytes(&[seed; 32]), DnsResolver::new())
                .tls_client_config(tls)
                .connect()
                .await
                .expect("the hub admits the client")
        })
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        unsafe { wi_hub_free(self.hub as *mut c_void) };
    }
}

async fn read_head(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).await.ok()? == 0 {
            return None;
        }
        head.push(byte[0]);
    }
    Some(head)
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

fn accept_key(key: &str) -> String {
    let mut sha = sha1_smol::Sha1::new();
    sha.update(key.as_bytes());
    sha.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    data_encoding::BASE64.encode(&sha.digest().bytes())
}

async fn serve(mut stream: TcpStream, hub: usize, sessions: Arc<Mutex<Vec<Arc<Accepted>>>>) {
    let head = loop {
        let Some(head) = read_head(&mut stream).await else {
            return;
        };
        let head = String::from_utf8_lossy(&head).into_owned();
        if header(&head, "upgrade").is_some() {
            break head;
        }
        let status = if head.starts_with("GET /ping") {
            "200 OK"
        } else {
            "404 Not Found"
        };
        let response = format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\n\r\n");
        if stream.write_all(response.as_bytes()).await.is_err() {
            return;
        }
    };
    let target = head.split(' ').nth(1).unwrap_or("/").to_owned();
    let offered = header(&head, "sec-websocket-protocol").unwrap_or("");
    let (version, protocol) = if offered.contains("iroh-relay-v2") {
        (2, "iroh-relay-v2")
    } else {
        (1, "iroh-relay-v1")
    };
    let key = header(&head, "sec-websocket-key").unwrap_or("");
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: {}\r\nsec-websocket-protocol: {protocol}\r\n\r\n",
        accept_key(key)
    );
    if stream.write_all(response.as_bytes()).await.is_err() {
        return;
    }
    let text = |value: Option<&str>| value.map(|v| CString::new(v).unwrap());
    let client_auth = text(header(&head, "x-iroh-relay-client-auth-v1"));
    let authorization = text(header(&head, "authorization"));
    let query = text(target.split_once('?').map(|(_, q)| q));
    let pointer = |v: &Option<CString>| v.as_ref().map_or(ptr::null(), |v| v.as_ptr());
    let session = unsafe {
        wi_hub_accept(
            hub as *const c_void,
            version,
            pointer(&client_auth),
            pointer(&authorization),
            pointer(&query),
        )
    } as usize;
    assert_ne!(session, 0);
    let accepted = Arc::new(Accepted {
        session,
        seen: Mutex::new(Seen {
            authorization: header(&head, "authorization").map(str::to_owned),
            ending: None,
        }),
        draining: watch::Sender::new(true),
        writing: watch::Sender::new(true),
        pushed: Default::default(),
        pulled: Default::default(),
    });
    sessions.lock().unwrap().push(accepted.clone());

    let socket = tokio_websockets::ServerBuilder::new().serve(stream);
    let (mut outgoing, mut incoming) = socket.split();
    let reader = accepted.clone();
    let reading = tokio::spawn(async move {
        while let Some(Ok(message)) = incoming.next().await {
            if !message.is_binary() {
                continue;
            }
            let frame = message.into_payload();
            let raw = session as *const c_void;
            if unsafe { wi_hub_session_try_push(raw, frame.as_ptr(), frame.len()) } {
                reader.pushed[0].fetch_add(1, Ordering::Relaxed);
                continue;
            }
            reader.pushed[1].fetch_add(1, Ordering::Relaxed);
            let pushed = op(|cb, cx| unsafe {
                wi_hub_session_push(
                    session as *const c_void,
                    frame.as_ptr(),
                    frame.len(),
                    cb,
                    cx,
                )
            })
            .await;
            if pushed.status != 0 {
                return;
            }
        }
        unsafe { wi_hub_session_close(session as *const c_void) };
    });
    let mut draining = accepted.draining.subscribe();
    let mut writes = accepted.writing.subscribe();
    let writer = accepted.clone();
    let writing = tokio::spawn(async move {
        loop {
            if draining.wait_for(|on| *on).await.is_err() {
                return;
            }
            let mut frame = unsafe { wi_hub_session_try_pull(session as *const c_void) } as usize;
            writer.pulled[usize::from(frame == 0)].fetch_add(1, Ordering::Relaxed);
            if frame == 0 {
                let pulled =
                    op(|cb, cx| unsafe { wi_hub_session_pull(session as *const c_void, cb, cx) })
                        .await;
                if pulled.status != 0 {
                    let _ = outgoing.close().await;
                    return;
                }
                frame = pulled.handles[0];
            }
            let frame = taken(frame as *mut c_void);
            if writes.wait_for(|on| *on).await.is_err() {
                return;
            }
            let message = tokio_websockets::Message::binary(Bytes::from(frame));
            if outgoing.send(message).await.is_err() {
                unsafe { wi_hub_session_close(session as *const c_void) };
                return;
            }
        }
    });
    let ended =
        op(|cb, cx| unsafe { wi_hub_session_ended(session as *const c_void, cb, cx) }).await;
    assert_eq!(ended.status, 4, "{ended:?}");
    accepted.seen.lock().unwrap().ending = Some((ended.code, ended.message));
    let _ = writing.await;
    reading.abort();
    let _ = reading.await;
    unsafe { wi_hub_session_free(session as *mut c_void) };
}

fn key_of(seed: u8) -> [u8; 32] {
    let mut key = [0u8; 32];
    unsafe { wi_secret_key_public([seed; 32].as_ptr(), key.as_mut_ptr()) };
    key
}

fn send(bridge: &Bridge, client: &mut Client, to: [u8; 32], contents: &[u8]) {
    let message = ClientToRelayMsg::Datagrams {
        dst_endpoint_id: iroh::PublicKey::from_bytes(&to).unwrap(),
        datagrams: Datagrams::from(contents.to_vec()),
    };
    bridge
        .runtime
        .block_on(client.send(message))
        .expect("the client sends");
}

/// Datagrams `client` receives within `limit`, skipping every other message.
fn received(bridge: &Bridge, client: &mut Client, limit: Duration) -> Vec<Vec<u8>> {
    bridge.runtime.block_on(async {
        let mut got = Vec::new();
        let deadline = tokio::time::Instant::now() + limit;
        while let Ok(Some(message)) = tokio::time::timeout_at(deadline, client.next()).await {
            if let Ok(RelayToClientMsg::Datagrams { datagrams, .. }) = message {
                got.push(datagrams.contents.to_vec());
            }
        }
        got
    })
}

/// Sends a ping and waits for its pong: the relay has read every frame the client sent before.
fn round_trip(bridge: &Bridge, client: &mut Client) {
    bridge.runtime.block_on(async {
        client
            .send(ClientToRelayMsg::Ping(*b"wuhu-hub"))
            .await
            .unwrap();
        loop {
            match tokio::time::timeout(Duration::from_secs(5), client.next()).await {
                Ok(Some(Ok(RelayToClientMsg::Pong(data)))) if &data == b"wuhu-hub" => return,
                Ok(Some(Ok(_))) => continue,
                other => panic!("no pong: {other:?}"),
            }
        }
    })
}

#[test]
fn two_endpoints_whose_only_relay_is_the_hub_exchange_a_stream() {
    let bridge = Bridge::new();
    let server = bind(61, &bridge.url);
    let client = bind(62, &bridge.url);
    let mut server_key = [0u8; 32];
    unsafe { wi_endpoint_key(server, server_key.as_mut_ptr()) };
    let accepted = call(|cb, cx| unsafe { wi_endpoint_accept(server, cb, cx) });
    let outgoing = ok(dial(client, &server_key, &bridge.url)).handles[0] as *mut c_void;
    let incoming = ok(accepted).handles[0] as *mut c_void;
    let opened = ok(call(|cb, cx| unsafe {
        wi_connection_open(outgoing, cb, cx)
    }));
    let (send, _) = (opened.handles[0] as *mut c_void, opened.handles[1]);
    ok(call(|cb, cx| unsafe {
        wi_send_write(send, b"through the hub".as_ptr(), 15, cb, cx)
    }));
    let streams = ok(call(|cb, cx| unsafe {
        wi_connection_accept(incoming, cb, cx)
    }));
    let read = ok(call(|cb, cx| unsafe {
        wi_recv_read(streams.handles[1] as *mut c_void, 64, cb, cx)
    }));
    assert_eq!(read.bytes, b"through the hub");
    assert_eq!(
        path(outgoing).map(|(relay, _)| relay),
        Some(true),
        "the connection runs through the hub"
    );
    for endpoint in [client, server] {
        ok(call(|cb, cx| unsafe {
            wi_endpoint_close(endpoint, cb, cx)
        }));
        unsafe { wi_endpoint_free(endpoint) };
    }
}

#[test]
fn admission_sees_the_bearer_token_and_a_refused_key_ends_its_session_refused() {
    let bridge = Bridge::new();
    bridge.admission.refused.lock().unwrap().push(key_of(64));
    let token = CString::new("hub-token").unwrap();
    let refused = bind_to(64, &[(&bridge.url, Some(&token))]);
    let session = bridge.session(0);
    assert!(
        eventually(Duration::from_secs(5), || session.ending().is_some()),
        "the refused session ended"
    );
    assert_eq!(
        session.ending().unwrap().0,
        REFUSED,
        "{:?}",
        session.ending()
    );
    assert_eq!(
        session.seen.lock().unwrap().authorization.as_deref(),
        Some("Bearer hub-token")
    );
    assert_eq!(
        bridge.admission.tokens.lock().unwrap()[0],
        (key_of(64), Some("hub-token".into()))
    );
    assert!(
        bridge.admission.gone.lock().unwrap().is_empty(),
        "a refused client was never admitted, so it never disconnects"
    );
    assert_eq!(connected_home(refused), None);
    ok(call(|cb, cx| unsafe { wi_endpoint_close(refused, cb, cx) }));
    unsafe { wi_endpoint_free(refused) };
}

#[test]
fn a_refusal_whose_write_holds_ends_failed_at_the_two_second_write_timeout() {
    let bridge = Bridge::new();
    bridge.admission.refused.lock().unwrap().push(key_of(76));
    *bridge.admission.holding.lock().unwrap() = true;
    let binding = std::thread::spawn({
        let url = bridge.url.clone();
        move || bind(76, &url) as usize
    });
    let session = bridge.session(0);
    assert!(
        eventually(Duration::from_secs(5), || !bridge
            .admission
            .held
            .lock()
            .unwrap()
            .is_empty()),
        "the client waits in admission"
    );
    // The acceptor's pull in flight takes the refusal, and its write of it holds.
    session.writing.send_replace(false);
    let started = Instant::now();
    for (_, admission) in bridge.admission.held.lock().unwrap().drain(..) {
        unsafe { wi_admission_complete(admission as *mut c_void, false) };
    }
    assert!(
        eventually(Duration::from_secs(4), || session.ending().is_some()),
        "the refused session ended"
    );
    let elapsed = started.elapsed();
    let (code, message) = session.ending().unwrap();
    assert_eq!(
        code, FAILED,
        "a refusal nobody pulled after ended {code}: {message}"
    );
    assert!(message.contains("2 s"), "{message}");
    assert!(
        elapsed >= Duration::from_secs(2) && elapsed < Duration::from_secs(4),
        "ended after {elapsed:?}"
    );
    *bridge.admission.holding.lock().unwrap() = false;
    let endpoint = binding.join().unwrap() as *mut c_void;
    ok(call(|cb, cx| unsafe {
        wi_endpoint_close(endpoint, cb, cx)
    }));
    unsafe { wi_endpoint_free(endpoint) };
}

#[test]
fn disconnect_ends_a_live_session_disconnected_and_the_endpoint_redials() {
    let bridge = Bridge::new();
    let endpoint = bind(65, &bridge.url);
    assert!(
        eventually(Duration::from_secs(10), || connected_home(endpoint)
            .is_some()),
        "the endpoint's home is the hub"
    );
    let before = bridge.sessions();
    let first = bridge.session(before - 1);
    assert!(unsafe { wi_hub_disconnect(bridge.hub(), key_of(65).as_ptr()) });
    assert!(
        eventually(Duration::from_secs(5), || first.ending().is_some()),
        "the session ended"
    );
    assert_eq!(
        first.ending().unwrap().0,
        DISCONNECTED,
        "{:?}",
        first.ending()
    );
    assert!(bridge.admission.gone.lock().unwrap().contains(&key_of(65)));
    assert!(
        eventually(Duration::from_secs(5), || bridge.sessions() > before
            && bridge.session(bridge.sessions() - 1).ending().is_none()
            && connected_home(endpoint).is_some()),
        "the endpoint dialled the hub again and is home there"
    );
    assert!(!unsafe { wi_hub_disconnect(bridge.hub(), key_of(66).as_ptr()) });
    ok(call(|cb, cx| unsafe {
        wi_endpoint_close(endpoint, cb, cx)
    }));
    unsafe { wi_endpoint_free(endpoint) };
}

#[test]
fn a_reconnect_admitted_while_disconnect_runs_never_ends_failed() {
    let bridge = Bridge::new();
    let _first = bridge.client(73);
    let first = bridge.session(0);
    let reconnect: Arc<Mutex<Option<Client>>> = Default::default();
    let address = &bridge as *const Bridge as usize;
    let hook = {
        let reconnect = reconnect.clone();
        move || {
            // The test thread is inside wi_hub_disconnect, so the bridge outlives this.
            let bridge = unsafe { &*(address as *const Bridge) };
            let mut client = bridge.client(73);
            round_trip(bridge, &mut client);
            *reconnect.lock().unwrap() = Some(client);
        }
    };
    unsafe { wuhu_iroh::while_disconnecting(bridge.hub(), Box::new(hook)) };
    assert!(unsafe { wi_hub_disconnect(bridge.hub(), key_of(73).as_ptr()) });
    assert!(
        eventually(Duration::from_secs(5), || first.ending().is_some()),
        "the first session ended"
    );
    assert_eq!(
        first.ending().unwrap().0,
        DISCONNECTED,
        "{:?}",
        first.ending()
    );
    let mut client = reconnect
        .lock()
        .unwrap()
        .take()
        .expect("the hook reconnected");
    let second = bridge.session(1);
    let served = bridge.runtime.block_on(async {
        client
            .send(ClientToRelayMsg::Ping(*b"after-dc"))
            .await
            .is_ok()
            && loop {
                match tokio::time::timeout(Duration::from_secs(2), client.next()).await {
                    Ok(Some(Ok(RelayToClientMsg::Pong(data)))) if &data == b"after-dc" => {
                        break true;
                    }
                    Ok(Some(Ok(_))) => continue,
                    _ => break false,
                }
            }
    });
    assert!(
        served,
        "the reconnect, never marked disconnected, is still served: {:?}",
        second.ending()
    );
    assert_eq!(second.ending(), None);
    drop(client);
    assert!(
        eventually(Duration::from_secs(5), || second.ending().is_some()),
        "the reconnect's session ended"
    );
    assert_eq!(
        second.ending().unwrap().0,
        CLIENT_CLOSED,
        "{:?}",
        second.ending()
    );
}

#[test]
fn shutdown_ends_every_session_admitted_or_in_admission_and_every_later_one() {
    let bridge = Bridge::new();
    let _admitted = bridge.client(67);
    *bridge.admission.holding.lock().unwrap() = true;
    let admitting = std::thread::spawn({
        let url = bridge.url.clone();
        move || {
            let endpoint = bind(68, &url);
            endpoint as usize
        }
    });
    assert!(
        eventually(Duration::from_secs(5), || !bridge
            .admission
            .held
            .lock()
            .unwrap()
            .is_empty()),
        "a second client waits in admission"
    );
    let started = Instant::now();
    ok(call(|cb, cx| unsafe {
        wi_hub_shutdown(bridge.hub(), cb, cx)
    }));
    assert!(started.elapsed() < Duration::from_secs(2));
    for index in 0..2 {
        let session = bridge.session(index);
        assert!(
            eventually(Duration::from_secs(1), || session.ending().is_some()),
            "session {index} ended"
        );
        assert_eq!(
            session.ending().unwrap().0,
            SHUTDOWN,
            "{:?}",
            session.ending()
        );
    }
    let later = unsafe { wi_hub_accept(bridge.hub(), 2, ptr::null(), ptr::null(), ptr::null()) };
    let ended = ok_or_closed(call(|cb, cx| unsafe {
        wi_hub_session_ended(later, cb, cx)
    }));
    assert_eq!(ended.code, SHUTDOWN, "{ended:?}");
    let pushed = wait(call(|cb, cx| unsafe {
        wi_hub_session_push(later, b"x".as_ptr(), 1, cb, cx)
    }));
    assert_eq!(
        pushed.status, 4,
        "a push to an ended session is CLOSED: {pushed:?}"
    );
    unsafe { wi_hub_session_free(later) };
    assert!(
        bridge.admission.held.lock().unwrap().is_empty(),
        "the admission undecided at shutdown was abandoned, and the abandon completed it"
    );
    assert_eq!(bridge.admission.abandoned.lock().unwrap().len(), 1);
    let endpoint = admitting.join().unwrap() as *mut c_void;
    ok(call(|cb, cx| unsafe {
        wi_endpoint_close(endpoint, cb, cx)
    }));
    unsafe { wi_endpoint_free(endpoint) };
}

#[test]
fn a_session_that_never_answers_the_challenge_ends_failed_at_the_establishment_deadline() {
    let bridge = Bridge::new();
    unsafe { wuhu_iroh::set_establish_timeout(bridge.hub(), Duration::from_millis(300)) };
    let started = Instant::now();
    let raw = unsafe { wi_hub_accept(bridge.hub(), 2, ptr::null(), ptr::null(), ptr::null()) };
    let challenge = ok(call(|cb, cx| unsafe { wi_hub_session_pull(raw, cb, cx) }));
    assert!(
        !taken(challenge.handles[0] as *mut c_void).is_empty(),
        "the relay sent its challenge"
    );
    let ended = call(|cb, cx| unsafe { wi_hub_session_ended(raw, cb, cx) });
    let ended = ended
        .recv_timeout(Duration::from_secs(2))
        .expect("the unanswered session ended at its deadline");
    assert_eq!(ended.status, 4, "{ended:?}");
    assert_eq!(ended.code, FAILED, "{ended:?}");
    assert!(ended.message.contains("within 300ms"), "{ended:?}");
    assert!(started.elapsed() >= Duration::from_millis(300));
    unsafe { wi_hub_session_free(raw) };
}

#[test]
fn an_admission_undecided_at_the_establishment_deadline_is_abandoned_and_its_session_ends_failed() {
    let bridge = Bridge::new();
    unsafe { wuhu_iroh::set_establish_timeout(bridge.hub(), Duration::from_millis(500)) };
    *bridge.admission.holding.lock().unwrap() = true;
    let binding = std::thread::spawn({
        let url = bridge.url.clone();
        move || bind(74, &url) as usize
    });
    let session = bridge.session(0);
    assert!(
        eventually(Duration::from_secs(5), || !bridge
            .admission
            .held
            .lock()
            .unwrap()
            .is_empty()),
        "the client waits in admission"
    );
    let connection = bridge.admission.held.lock().unwrap()[0].0;
    assert!(
        eventually(Duration::from_secs(2), || session.ending().is_some()),
        "the session ended at its deadline"
    );
    let (code, message) = session.ending().unwrap();
    assert_eq!(code, FAILED, "{message}");
    assert!(message.contains("within 500ms"), "{message}");
    assert!(
        bridge
            .admission
            .abandoned
            .lock()
            .unwrap()
            .contains(&connection)
    );
    assert!(
        !bridge
            .admission
            .held
            .lock()
            .unwrap()
            .iter()
            .any(|(c, _)| *c == connection),
        "the abandon completed the admission"
    );
    assert!(
        bridge.admission.gone.lock().unwrap().is_empty(),
        "a client never admitted never disconnects"
    );
    *bridge.admission.holding.lock().unwrap() = false;
    for (_, admission) in bridge.admission.held.lock().unwrap().drain(..) {
        unsafe { wi_admission_complete(admission as *mut c_void, true) };
    }
    let endpoint = binding.join().unwrap() as *mut c_void;
    ok(call(|cb, cx| unsafe {
        wi_endpoint_close(endpoint, cb, cx)
    }));
    unsafe { wi_endpoint_free(endpoint) };
}

fn ok_or_closed(receiver: std::sync::mpsc::Receiver<Done>) -> Done {
    let done = wait(receiver);
    assert_eq!(done.status, 4, "{done:?}");
    done
}

#[test]
fn a_session_whose_frames_are_not_pulled_ends_failed_at_the_two_second_write_timeout() {
    let bridge = Bridge::new();
    let held = bridge.client(69);
    let mut sender = bridge.client(70);
    let session = bridge.session(0);
    session.draining.send_replace(false);
    let started = Instant::now();
    for n in 0..8u8 {
        send(&bridge, &mut sender, key_of(69), &[n; 32]);
    }
    round_trip(&bridge, &mut sender);
    // The relay reads the held session between its writes until it reaches the one past
    // OUTBOUND_FRAMES that nobody pulls; from then on it reads nothing pushed to it.
    std::thread::sleep(Duration::from_millis(300));
    let raw = session.session as *const c_void;
    for _ in 0..INBOUND_FRAMES {
        assert!(
            unsafe { wi_hub_session_try_push(raw, b"one".as_ptr(), 3) },
            "the session holds {INBOUND_FRAMES} unread frames"
        );
    }
    assert!(
        !unsafe { wi_hub_session_try_push(raw, b"one".as_ptr(), 3) },
        "and no more"
    );
    let second = call(|cb, cx| unsafe { wi_hub_session_push(raw, b"two".as_ptr(), 3, cb, cx) });
    assert!(
        second.recv_timeout(Duration::from_millis(200)).is_err(),
        "a push waits while the session is full"
    );
    assert!(
        !unsafe { wi_hub_session_try_push(raw, b"three".as_ptr(), 5) },
        "a frame handed over without waiting never overtakes the waiting one"
    );
    let second = wait(second);
    assert_eq!(
        second.status, 4,
        "the waiting push ends CLOSED with the session: {second:?}"
    );
    assert!(
        eventually(Duration::from_secs(4), || session.ending().is_some()),
        "the session ended"
    );
    let elapsed = started.elapsed();
    let (code, message) = session.ending().unwrap();
    assert_eq!(code, FAILED, "{message}");
    assert!(message.contains("took no frame for 2 s"), "{message}");
    assert!(
        elapsed >= Duration::from_secs(2) && elapsed < Duration::from_secs(4),
        "ended after {elapsed:?}"
    );
    round_trip(&bridge, &mut sender);
    assert!(
        bridge.session(1).ending().is_none(),
        "the sender's session is untouched"
    );
    drop(held);
}

#[test]
fn packets_past_the_512_deep_queue_of_a_client_that_does_not_pull_are_dropped() {
    let bridge = Bridge::new();
    let mut held = bridge.client(71);
    let mut sender = bridge.client(72);
    let session = bridge.session(0);
    session.draining.send_replace(false);
    for n in 0..600u16 {
        send(&bridge, &mut sender, key_of(71), &n.to_be_bytes());
    }
    round_trip(&bridge, &mut sender);
    session.draining.send_replace(true);
    let got = received(&bridge, &mut held, Duration::from_millis(500));
    assert!(
        session.ending().is_none(),
        "pulled again within 2 s, the session lives"
    );
    assert!(
        (512..=514 + OUTBOUND_FRAMES).contains(&got.len()),
        "the queue's 512, plus what the relay, the session and the acceptor already held: got {}",
        got.len()
    );
    let first: Vec<Vec<u8>> = (0..512u16).map(|n| n.to_be_bytes().to_vec()).collect();
    assert_eq!(
        got[..512],
        first[..],
        "the first packets arrive in order, the rest dropped"
    );
}

#[test]
fn a_closed_session_ends_client_closed_and_its_pull_and_push_end_at_once() {
    let bridge = Bridge::new();
    let raw = unsafe { wi_hub_accept(bridge.hub(), 2, ptr::null(), ptr::null(), ptr::null()) };
    let challenge = ok(call(|cb, cx| unsafe { wi_hub_session_pull(raw, cb, cx) }));
    assert!(
        !taken(challenge.handles[0] as *mut c_void).is_empty(),
        "the relay handshake starts with its challenge"
    );
    assert!(
        unsafe { wi_hub_session_try_pull(raw) }.is_null(),
        "nothing more is queued"
    );
    let pending = call(|cb, cx| unsafe { wi_hub_session_pull(raw, cb, cx) });
    unsafe { wi_hub_session_close(raw) };
    assert_eq!(
        wait(pending).status,
        1,
        "a pending pull is FINISHED by the close"
    );
    let ended = ok_or_closed(call(|cb, cx| unsafe { wi_hub_session_ended(raw, cb, cx) }));
    assert_eq!(ended.code, CLIENT_CLOSED, "{ended:?}");
    let pushed = wait(call(|cb, cx| unsafe {
        wi_hub_session_push(raw, b"late".as_ptr(), 4, cb, cx)
    }));
    assert_eq!(pushed.status, 4, "{pushed:?}");
    unsafe { wi_hub_session_free(raw) };
}

#[test]
fn frames_keep_their_order_whether_handed_over_at_once_or_after_a_wait() {
    let bridge = Bridge::new();
    let mut receiver = bridge.client(73);
    let mut sender = bridge.client(74);
    let (receiving, sending) = (bridge.session(0), bridge.session(1));
    receiving.draining.send_replace(false);
    sending.draining.send_replace(false);
    bridge.runtime.block_on(async {
        for _ in 0..OUTBOUND_FRAMES + 2 {
            sender
                .send(ClientToRelayMsg::Ping(*b"blocking"))
                .await
                .unwrap();
        }
    });
    // Stuck writing a pong, the relay reads no frame of the sender's: past the session's room, the
    // acceptor's pushes wait.
    let sent: Vec<Vec<u8>> = (0..300u16).map(|n| n.to_be_bytes().to_vec()).collect();
    for datagram in &sent {
        send(&bridge, &mut sender, key_of(73), datagram);
    }
    assert!(
        eventually(Duration::from_secs(1), || sending.pushed[1]
            .load(Ordering::Relaxed)
            > 0),
        "a push waited"
    );
    sending.draining.send_replace(true);
    round_trip(&bridge, &mut sender);
    receiving.draining.send_replace(true);
    let got = received(&bridge, &mut receiver, Duration::from_millis(500));
    assert_eq!(got, sent);
    let pulled = [0, 1].map(|path| receiving.pulled[path].load(Ordering::Relaxed));
    assert!(
        pulled[0] > 0 && pulled[1] > 0,
        "pulls took frames at once and after a wait: {pulled:?}"
    );
    assert!(sending.pushed[0].load(Ordering::Relaxed) > 0);
}

#[test]
fn a_frame_the_hub_handed_out_outlives_its_session_and_hub() {
    let bridge = Bridge::new();
    let raw = unsafe { wi_hub_accept(bridge.hub(), 2, ptr::null(), ptr::null(), ptr::null()) };
    let challenge = ok(call(|cb, cx| unsafe { wi_hub_session_pull(raw, cb, cx) })).handles[0];
    let mut len = 0;
    let data = unsafe { wi_bytes_data(challenge as *const c_void, &mut len) };
    let seen = unsafe { std::slice::from_raw_parts(data, len) }.to_vec();
    assert!(!seen.is_empty(), "the relay sent its challenge");
    unsafe { wi_hub_session_free(raw) };
    ok(call(|cb, cx| unsafe {
        wi_hub_shutdown(bridge.hub(), cb, cx)
    }));
    drop(bridge);
    assert_eq!(taken(challenge as *mut c_void), seen);
}

#[test]
fn a_version_other_than_one_or_two_is_no_session() {
    let bridge = Bridge::new();
    for version in [0, 3] {
        let session =
            unsafe { wi_hub_accept(bridge.hub(), version, ptr::null(), ptr::null(), ptr::null()) };
        assert!(session.is_null());
    }
}
