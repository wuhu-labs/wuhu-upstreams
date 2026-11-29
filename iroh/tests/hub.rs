//! The relay hub behind a localhost WebSocket acceptor: iroh endpoints and raw relay clients use it
//! as their relay.

mod common;

use std::{
    ffi::{CStr, CString, c_char, c_void},
    ptr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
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
    fn wi_hub_session_pull(
        session: *const c_void,
        callback: Option<Callback>,
        context: *mut c_void,
    ) -> u64;
    fn wi_hub_session_try_pull(session: *const c_void) -> *mut c_void;
    fn wi_bytes_data(bytes: *const c_void, len: *mut usize) -> *const u8;
    fn wi_bytes_is_refusal(bytes: *const c_void) -> bool;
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

const OK: i32 = 0;
const FINISHED: i32 = 1;
const CLOSED: i32 = 4;
const CANCELLED: i32 = 5;

unsafe extern "C" fn answer(context: *mut c_void, result: *const WiResult) {
    let sender = unsafe { Box::from_raw(context as *mut oneshot::Sender<Done>) };
    let result = unsafe { &*result };
    let bytes = if result.len == 0 {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(result.bytes, result.len) }.to_vec()
    };
    let _ = sender.send(Done {
        status: result.status,
        code: result.code,
        handles: [result.handles[0] as usize, result.handles[1] as usize],
        bytes,
        message: message_of(result),
    });
}

fn message_of(result: &WiResult) -> String {
    if result.message.is_null() {
        String::new()
    } else {
        unsafe { CStr::from_ptr(result.message) }
            .to_string_lossy()
            .into_owned()
    }
}

/// A frame the hub handed out, freed as it drops.
struct Frame(usize);

// SAFETY: a `wi_bytes` is the caller's alone until it frees it, on whichever thread.
unsafe impl Send for Frame {}

impl Frame {
    fn bytes(&self) -> &[u8] {
        let mut len = 0;
        let data = unsafe { wi_bytes_data(self.0 as *const c_void, &mut len) };
        unsafe { std::slice::from_raw_parts(data, len) }
    }

    fn is_refusal(&self) -> bool {
        unsafe { wi_bytes_is_refusal(self.0 as *const c_void) }
    }
}

impl Drop for Frame {
    fn drop(&mut self) {
        unsafe { wi_bytes_free(self.0 as *mut c_void) };
    }
}

impl std::fmt::Debug for Frame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Frame({} bytes)", self.bytes().len())
    }
}

/// What a pull answered: OK with its frame, or the status that ended it.
#[derive(Debug)]
struct Pulled {
    status: i32,
    frame: Option<Frame>,
}

/// Where a pull's reply goes, and the flag it sets once it ran.
struct Reply {
    sender: oneshot::Sender<Pulled>,
    replied: Arc<AtomicBool>,
}

/// The reply to a pull: a frame whose answer nobody waits for any more drops, so is freed, with
/// the answer, before the reply is noted.
unsafe extern "C" fn pulled(context: *mut c_void, result: *const WiResult) {
    let Reply { sender, replied } = *unsafe { Box::from_raw(context as *mut Reply) };
    let result = unsafe { &*result };
    let _ = sender.send(Pulled {
        status: result.status,
        frame: (result.status == OK).then(|| Frame(result.handles[0] as usize)),
    });
    replied.store(true, Ordering::SeqCst);
}

/// Starts a pull of `session`: the operation and its answer.
fn pull(session: usize) -> (u64, oneshot::Receiver<Pulled>) {
    let (id, answer, _) = pull_replied(session);
    (id, answer)
}

/// `pull`, and a flag set once its reply ran.
fn pull_replied(session: usize) -> (u64, oneshot::Receiver<Pulled>, Arc<AtomicBool>) {
    let (sender, answer) = oneshot::channel();
    let replied = Arc::new(AtomicBool::new(false));
    let reply = Reply {
        sender,
        replied: replied.clone(),
    };
    let id = unsafe {
        wi_hub_session_pull(
            session as *const c_void,
            Some(pulled),
            Box::into_raw(Box::new(reply)) as *mut c_void,
        )
    };
    (id, answer, replied)
}

/// The next frame of `session`, if the hub hands one over without waiting.
fn try_pull(session: usize) -> Option<Frame> {
    let frame = unsafe { wi_hub_session_try_pull(session as *const c_void) } as usize;
    (frame != 0).then(|| Frame(frame))
}

fn try_push(session: usize, frame: &[u8]) -> bool {
    unsafe { wi_hub_session_try_push(session as *const c_void, frame.as_ptr(), frame.len()) }
}

/// What `answer` gets within `limit`, waited for outside any runtime.
fn within<T>(limit: Duration, mut answer: oneshot::Receiver<T>) -> Option<T> {
    let deadline = Instant::now() + limit;
    loop {
        match answer.try_recv() {
            Ok(value) => return Some(value),
            Err(oneshot::error::TryRecvError::Closed) => panic!("the answer was dropped"),
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            Err(_) => return None,
        }
    }
}

fn probe(session: usize) -> wuhu_iroh::HubSessionProbe {
    unsafe { wuhu_iroh::probe_hub_session(session as *const c_void) }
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

/// An acceptor's pull budget without limit.
const DRAINING: usize = usize::MAX;

/// One session the acceptor handed to the hub, in the order clients connected. The acceptor is
/// one caller that never overlaps its own calls: one reader hands the client's frames over one
/// at a time, one writer takes the client's frames one at a time.
struct Accepted {
    /// The `wi_hub_session`, freed with the last holder of this, never by the acceptor's tasks.
    session: usize,
    seen: Mutex<Seen>,
    /// How many more frames the acceptor takes from the session before it waits; `DRAINING`
    /// without limit.
    budget: watch::Sender<usize>,
    /// While false the acceptor hands the session nothing the client sent, not even its close.
    reading: watch::Sender<bool>,
    /// While false the acceptor writes nothing it pulled, and so pulls nothing more: its write
    /// holds.
    writing: watch::Sender<bool>,
    /// Frames the acceptor handed over without waiting, and handovers that fell back to a push
    /// that may wait; frames it took without waiting, and takes that fell back to a pull.
    pushed: [AtomicUsize; 2],
    pulled: [AtomicUsize; 2],
    /// Frames the acceptor took, and how many of them were refusals.
    took: AtomicUsize,
    refusals: AtomicUsize,
    /// The acceptor pulled again once it had written a refusal.
    pulled_after_refusal: AtomicBool,
    /// The push (0) and the pull (1) the acceptor waits for, each with how many of the session's
    /// operations that way had waited when it started.
    pending: Mutex<[Option<(u64, usize)>; 2]>,
    /// Pushes and pulls cancelled, each of which the acceptor started again.
    cancelled: [AtomicUsize; 2],
}

impl Drop for Accepted {
    fn drop(&mut self) {
        unsafe { wi_hub_session_free(self.session as *mut c_void) };
    }
}

impl Accepted {
    fn ending(&self) -> Option<(u64, String)> {
        self.seen.lock().unwrap().ending.clone()
    }

    fn probe(&self) -> wuhu_iroh::HubSessionProbe {
        probe(self.session)
    }

    /// The acceptor takes no more frames until `drain` or `allow`.
    fn pause(&self) {
        self.budget.send_replace(0);
    }

    fn drain(&self) {
        self.budget.send_replace(DRAINING);
    }

    fn allow(&self, frames: usize) {
        self.budget.send_replace(frames);
    }

    /// Cancels the push (`way` 0) or pull (1) the acceptor waits for, once the hub parked it, and
    /// waits until the acceptor saw it cancelled: how many of the session's operations that way
    /// had waited by then.
    fn cancel_waiting(&self, way: usize) -> usize {
        let before = self.cancelled[way].load(Ordering::SeqCst);
        let parked = std::cell::Cell::new(None);
        assert!(
            eventually(Duration::from_secs(5), || {
                let pending = self.pending.lock().unwrap()[way];
                let waited = self.probe().waited[way];
                parked.set(
                    pending
                        .filter(|&(_, at_start)| waited > at_start)
                        .map(|(id, _)| (id, waited)),
                );
                parked.get().is_some()
            }),
            "the acceptor's {} waits",
            ["push", "pull"][way]
        );
        let (id, waited) = parked.get().unwrap();
        unsafe { wi_cancel(id) };
        assert!(
            eventually(Duration::from_secs(5), || self.cancelled[way]
                .load(Ordering::SeqCst)
                > before),
            "the acceptor saw its {} cancelled",
            ["push", "pull"][way]
        );
        waited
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

unsafe extern "C" fn release_admission(context: *mut c_void) {
    drop(unsafe { Arc::from_raw(context as *const Admission) });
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
    /// The pull budget each later session's acceptor starts with.
    budget: Arc<AtomicUsize>,
}

impl Bridge {
    fn new() -> Bridge {
        let admission = Arc::new(Admission::default());
        let hub = unsafe {
            wi_hub_new(Access {
                // The hub owns one reference until it calls release, so a late callback never
                // outlives the state it reads.
                context: Arc::into_raw(admission.clone()) as *mut c_void,
                on_connect: Some(decide),
                on_abandon: Some(abandon),
                on_disconnect: Some(gone),
                release: Some(release_admission),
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
        let budget = Arc::new(AtomicUsize::new(DRAINING));
        let budgets = budget.clone();
        runtime.spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, hub, sessions.clone(), budgets.clone()));
            }
        });
        Bridge {
            runtime,
            hub,
            url: CString::new(url).unwrap(),
            admission,
            accepted,
            budget,
        }
    }

    fn hub(&self) -> *const c_void {
        self.hub as *const c_void
    }

    /// The `index`th session the acceptor handed to the hub, once there is one.
    fn session(&self, index: usize) -> Arc<Accepted> {
        accepted_session(&self.accepted, index)
    }

    fn sessions(&self) -> usize {
        self.accepted.lock().unwrap().len()
    }

    /// A raw relay client of the hub, connected once the handshake and admission are done.
    fn client(&self, seed: u8) -> Client {
        self.runtime
            .block_on(connect(&self.url, seed))
            .expect("the hub admits the client")
    }

    /// A raw relay client the hub refuses, connecting on a thread of its own until it hears so.
    fn refused_client(&self, seed: u8) -> std::thread::JoinHandle<()> {
        let url = self.url.clone();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let connected = runtime.block_on(async {
                tokio::time::timeout(Duration::from_secs(10), connect(&url, seed)).await
            });
            assert!(
                !matches!(connected, Ok(Some(_))),
                "the hub admitted a refused client"
            );
        })
    }
}

/// A raw relay client of the hub at `url`, once the handshake and admission are done.
async fn connect(url: &CString, seed: u8) -> Option<Client> {
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    let url = url.to_str().unwrap().parse::<iroh::RelayUrl>().unwrap();
    ClientBuilder::new(url, SecretKey::from_bytes(&[seed; 32]), DnsResolver::new())
        .tls_client_config(tls)
        .connect()
        .await
        .ok()
}

/// Session `index` of `accepted`, once accepted.
fn accepted_session(accepted: &Mutex<Vec<Arc<Accepted>>>, index: usize) -> Arc<Accepted> {
    assert!(
        eventually(Duration::from_secs(5), || accepted.lock().unwrap().len()
            > index),
        "session {index} accepted"
    );
    accepted.lock().unwrap()[index].clone()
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

async fn serve(
    mut stream: TcpStream,
    hub: usize,
    sessions: Arc<Mutex<Vec<Arc<Accepted>>>>,
    budget: Arc<AtomicUsize>,
) {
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
        budget: watch::Sender::new(budget.load(Ordering::SeqCst)),
        reading: watch::Sender::new(true),
        writing: watch::Sender::new(true),
        pushed: Default::default(),
        pulled: Default::default(),
        took: Default::default(),
        refusals: Default::default(),
        pulled_after_refusal: Default::default(),
        pending: Default::default(),
        cancelled: Default::default(),
    });
    sessions.lock().unwrap().push(accepted.clone());

    let socket = tokio_websockets::ServerBuilder::new().serve(stream);
    let (mut outgoing, mut incoming) = socket.split();
    let reader = accepted.clone();
    let mut reads = accepted.reading.subscribe();
    let reading = tokio::spawn(async move {
        loop {
            let next = incoming.next().await;
            if reads.wait_for(|on| *on).await.is_err() {
                return;
            }
            let Some(Ok(message)) = next else { break };
            if !message.is_binary() {
                continue;
            }
            if !hand_over(&reader, &message.into_payload()).await {
                return;
            }
        }
        unsafe { wi_hub_session_close(session as *const c_void) };
    });
    let mut budget = accepted.budget.subscribe();
    let mut writes = accepted.writing.subscribe();
    let writer = accepted.clone();
    let writing = tokio::spawn(async move {
        loop {
            if !spend(&writer.budget, &mut budget).await {
                return;
            }
            let refused = writer.refusals.load(Ordering::SeqCst) > 0;
            let fast = try_pull(session);
            if refused {
                writer.pulled_after_refusal.store(true, Ordering::SeqCst);
            }
            let frame = match fast {
                Some(frame) => {
                    writer.pulled[0].fetch_add(1, Ordering::SeqCst);
                    frame
                }
                None => {
                    writer.pulled[1].fetch_add(1, Ordering::SeqCst);
                    let Some(frame) = take(&writer).await else {
                        let _ = outgoing.close().await;
                        return;
                    };
                    frame
                }
            };
            writer.took.fetch_add(1, Ordering::SeqCst);
            if frame.is_refusal() {
                writer.refusals.fetch_add(1, Ordering::SeqCst);
            }
            if writes.wait_for(|on| *on).await.is_err() {
                return;
            }
            let message = tokio_websockets::Message::binary(Bytes::copy_from_slice(frame.bytes()));
            drop(frame);
            if outgoing.send(message).await.is_err() {
                unsafe { wi_hub_session_close(session as *const c_void) };
                return;
            }
        }
    });
    let ended =
        op(|cb, cx| unsafe { wi_hub_session_ended(session as *const c_void, cb, cx) }).await;
    assert_eq!(ended.status, CLOSED, "{ended:?}");
    accepted.seen.lock().unwrap().ending = Some((ended.code, ended.message));
    let _ = writing.await;
    reading.abort();
    let _ = reading.await;
}

/// Takes one frame of `budget` once there is one, checked and taken in one step so that a `pause`
/// cannot land between the two: false once the budget is gone.
async fn spend(budget: &watch::Sender<usize>, seen: &mut watch::Receiver<usize>) -> bool {
    loop {
        seen.borrow_and_update();
        let mut spent = false;
        budget.send_if_modified(|left| {
            spent = *left > 0;
            if !spent || *left == DRAINING {
                return false;
            }
            *left -= 1;
            true
        });
        if spent {
            return true;
        }
        if seen.changed().await.is_err() {
            return false;
        }
    }
}

/// Hands `frame` to the session at once or by a push that may wait, pushed again when cancelled:
/// false once the session takes no more.
async fn hand_over(accepted: &Accepted, frame: &[u8]) -> bool {
    loop {
        if try_push(accepted.session, frame) {
            accepted.pushed[0].fetch_add(1, Ordering::SeqCst);
            return true;
        }
        accepted.pushed[1].fetch_add(1, Ordering::SeqCst);
        let waited = accepted.probe().waited[0];
        let (sender, answered) = oneshot::channel::<Done>();
        let id = unsafe {
            wi_hub_session_push(
                accepted.session as *const c_void,
                frame.as_ptr(),
                frame.len(),
                answer,
                Box::into_raw(Box::new(sender)) as *mut c_void,
            )
        };
        accepted.pending.lock().unwrap()[0] = Some((id, waited));
        let pushed = answered.await.expect("every push calls back");
        accepted.pending.lock().unwrap()[0] = None;
        match pushed.status {
            OK => return true,
            CANCELLED => accepted.cancelled[0].fetch_add(1, Ordering::SeqCst),
            _ => return false,
        };
    }
}

/// The session's next frame by a pull that may wait, pulled again when cancelled: None once the
/// session finished.
async fn take(accepted: &Accepted) -> Option<Frame> {
    loop {
        let waited = accepted.probe().waited[1];
        let (id, answered) = pull(accepted.session);
        accepted.pending.lock().unwrap()[1] = Some((id, waited));
        let pulled = answered.await.expect("every pull calls back");
        accepted.pending.lock().unwrap()[1] = None;
        match pulled.status {
            OK => return pulled.frame,
            CANCELLED => accepted.cancelled[1].fetch_add(1, Ordering::SeqCst),
            _ => return None,
        };
    }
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
    assert_eq!(
        session.refusals.load(Ordering::SeqCst),
        1,
        "the pull in flight took the refusal"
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
    let raw = raw_session(&bridge);
    assert!(
        !challenge(raw).bytes().is_empty(),
        "the relay sent its challenge"
    );
    let ended = call(|cb, cx| unsafe { wi_hub_session_ended(raw as *const c_void, cb, cx) });
    let ended = ended
        .recv_timeout(Duration::from_secs(2))
        .expect("the unanswered session ended at its deadline");
    assert_eq!(ended.status, CLOSED, "{ended:?}");
    assert_eq!(ended.code, FAILED, "{ended:?}");
    assert!(ended.message.contains("within 300ms"), "{ended:?}");
    assert!(started.elapsed() >= Duration::from_millis(300));
    unsafe { wi_hub_session_free(raw as *mut c_void) };
}

/// The end is published only once no push can be taken any more: a push the caller starts once it
/// sees the end is refused, even while the relay's side of the session still stands.
#[test]
fn a_push_once_the_end_is_published_is_refused_while_the_relay_side_still_stands() {
    let bridge = Bridge::new();
    let raw = raw_session(&bridge);
    assert!(
        !challenge(raw).bytes().is_empty(),
        "the relay sent its challenge"
    );
    // Armed before the shutdown, an ending that cancels no push: the relay's side, its inbound
    // queue included, stays until the test lets it go.
    let (entered, parked) = std::sync::mpsc::channel::<()>();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let gone = Arc::new(AtomicBool::new(false));
    let left = gone.clone();
    let hold = move || {
        let _ = entered.send(());
        let _ = tokio::task::block_in_place(|| released.recv_timeout(Duration::from_secs(30)));
        left.store(true, Ordering::SeqCst);
    };
    unsafe { wuhu_iroh::after_session_ends(raw as *const c_void, Box::new(hold)) };
    let _shut = call(|cb, cx| unsafe { wi_hub_shutdown(bridge.hub(), cb, cx) });
    let ended = call(|cb, cx| unsafe { wi_hub_session_ended(raw as *const c_void, cb, cx) });
    let ended = ended
        .recv_timeout(Duration::from_secs(5))
        .expect("the session ended at the shutdown");
    assert_eq!(ended.status, CLOSED, "{ended:?}");
    assert_eq!(ended.code, SHUTDOWN, "{ended:?}");
    parked
        .recv_timeout(Duration::from_secs(5))
        .expect("the relay's side is held once the end is published");
    assert!(
        !try_push(raw, b"late"),
        "a session that ended takes no frame without waiting"
    );
    let pushed = call(|cb, cx| unsafe {
        wi_hub_session_push(raw as *const c_void, b"late".as_ptr(), 4, cb, cx)
    })
    .recv_timeout(Duration::from_secs(2))
    .expect("a push once the end is published answers at once");
    assert_eq!(pushed.status, CLOSED, "{pushed:?}");
    assert!(
        !gone.load(Ordering::SeqCst),
        "the relay's side stood through the pushes"
    );
    let _ = release.send(());
    assert!(eventually(Duration::from_secs(5), || gone.load(Ordering::SeqCst)));
    unsafe { wi_hub_session_free(raw as *mut c_void) };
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

/// Pauses the held client's acceptor, sends it 8 frames and waits until the relay waits to write
/// past the frames its session holds unpulled.
fn stall(bridge: &Bridge, sender: &mut Client) -> Arc<Accepted> {
    let session = bridge.session(0);
    session.pause();
    for n in 0..8u8 {
        send(bridge, sender, key_of(69), &[n; 32]);
    }
    round_trip(bridge, sender);
    // The relay reads the held session between its writes until it waits to write past the
    // frames the session holds unpulled; from then on it reads nothing pushed to it.
    assert!(
        eventually(Duration::from_secs(5), || {
            let probe = session.probe();
            probe.stalled && probe.unpulled == OUTBOUND_FRAMES as u64
        }),
        "the relay waits to write past {OUTBOUND_FRAMES} unpulled frames: {} unpulled",
        session.probe().unpulled
    );
    session
}

#[test]
fn a_session_whose_relay_waits_to_write_holds_four_frames_each_way() {
    let bridge = Bridge::new();
    // Long enough that the relay's own write timeout never ends the session under the checks.
    unsafe { wuhu_iroh::set_write_timeout(bridge.hub as *const c_void, Duration::from_secs(60)) };
    let held = bridge.client(69);
    let mut sender = bridge.client(70);
    let session = stall(&bridge, &mut sender);
    let raw = session.session;
    for _ in 0..INBOUND_FRAMES {
        assert!(
            try_push(raw, b"one"),
            "the session holds {INBOUND_FRAMES} unread frames"
        );
    }
    assert!(!try_push(raw, b"one"), "and no more");
    let waited = session.probe().waited[0];
    let parked = call(|cb, cx| unsafe {
        wi_hub_session_push(raw as *const c_void, b"two".as_ptr(), 3, cb, cx)
    });
    assert!(
        eventually(Duration::from_secs(5), || session.probe().waited[0]
            > waited),
        "a push waits while the session is full"
    );
    assert!(session.ending().is_none(), "the session still stands");
    unsafe { wi_hub_session_close(raw as *const c_void) };
    let parked = wait(parked);
    assert_eq!(
        parked.status, CLOSED,
        "the waiting push ends CLOSED with the session: {parked:?}"
    );
    assert!(
        eventually(Duration::from_secs(5), || session.ending().is_some()),
        "the session ended"
    );
    let (code, message) = session.ending().unwrap();
    assert_eq!(code, CLIENT_CLOSED, "{message}");
    round_trip(&bridge, &mut sender);
    assert!(
        bridge.session(1).ending().is_none(),
        "the sender's session is untouched"
    );
    drop(held);
}

#[test]
fn a_session_whose_frames_are_not_pulled_ends_failed_at_the_two_second_write_timeout() {
    let bridge = Bridge::new();
    let held = bridge.client(69);
    let mut sender = bridge.client(70);
    let started = Instant::now();
    let session = stall(&bridge, &mut sender);
    // The write the relay waits on began before the stall was seen.
    let stalled = Instant::now();
    assert!(
        eventually(Duration::from_secs(5), || session.ending().is_some()),
        "the session ended"
    );
    let (code, message) = session.ending().unwrap();
    assert_eq!(code, FAILED, "{message}");
    assert!(message.contains("took no frame for 2 s"), "{message}");
    assert!(
        started.elapsed() >= Duration::from_secs(2),
        "ended {:?} after the first frame was sent",
        started.elapsed()
    );
    assert!(
        stalled.elapsed() < Duration::from_secs(4),
        "ended {:?} after the stall was seen",
        stalled.elapsed()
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
    session.pause();
    for n in 0..600u16 {
        send(&bridge, &mut sender, key_of(71), &n.to_be_bytes());
    }
    round_trip(&bridge, &mut sender);
    session.drain();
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
    let raw = raw_session(&bridge);
    assert!(
        !challenge(raw).bytes().is_empty(),
        "the relay handshake starts with its challenge"
    );
    assert!(try_pull(raw).is_none(), "nothing more is queued");
    let (_, pending) = pull(raw);
    unsafe { wi_hub_session_close(raw as *const c_void) };
    let pending = within(Duration::from_secs(5), pending).expect("the pull answered");
    assert_eq!(
        pending.status, FINISHED,
        "a pending pull is FINISHED by the close: {pending:?}"
    );
    let ended = ok_or_closed(call(|cb, cx| unsafe {
        wi_hub_session_ended(raw as *const c_void, cb, cx)
    }));
    assert_eq!(ended.code, CLIENT_CLOSED, "{ended:?}");
    let pushed = wait(call(|cb, cx| unsafe {
        wi_hub_session_push(raw as *const c_void, b"late".as_ptr(), 4, cb, cx)
    }));
    assert_eq!(pushed.status, CLOSED, "{pushed:?}");
    assert!(!try_push(raw, b"late"));
    unsafe { wi_hub_session_free(raw as *mut c_void) };
}

#[test]
fn frames_keep_their_order_whether_handed_over_at_once_after_a_wait_or_after_a_cancel() {
    let bridge = Bridge::new();
    let mut receiver = bridge.client(73);
    let mut sender = bridge.client(74);
    let (receiving, sending) = (bridge.session(0), bridge.session(1));
    let count = |counters: &[AtomicUsize; 2]| counters.each_ref().map(|n| n.load(Ordering::SeqCst));
    let (handshake_pulled, handshake_pushed) = (count(&receiving.pulled), count(&sending.pushed));
    let sent: Vec<Vec<u8>> = (0..300u16).map(|n| n.to_be_bytes().to_vec()).collect();
    for datagram in &sent[..100] {
        send(&bridge, &mut sender, key_of(73), datagram);
    }
    let mut got = receive(&bridge, &mut receiver, 100);
    // Idle, the receiver's acceptor waits in a pull; cancelled, it pulls again.
    let _ = receiving.cancel_waiting(1);
    sending.pause();
    bridge.runtime.block_on(async {
        for _ in 0..OUTBOUND_FRAMES + 2 {
            sender
                .send(ClientToRelayMsg::Ping(*b"blocking"))
                .await
                .unwrap();
        }
    });
    // Stuck writing a pong, the relay reads no frame of the sender's: past the session's room the
    // acceptor's push waits, and cancelled, it hands the same frame over again.
    for datagram in &sent[100..] {
        send(&bridge, &mut sender, key_of(73), datagram);
    }
    let waited = sending.cancel_waiting(0);
    assert!(
        eventually(Duration::from_secs(5), || sending.probe().waited[0]
            > waited),
        "the acceptor's push of the same frame waits again"
    );
    // Room opens for the push that waits.
    sending.drain();
    round_trip(&bridge, &mut sender);
    got.extend(receive(&bridge, &mut receiver, 200));
    assert_eq!(got, sent);
    assert_eq!(receiving.cancelled[1].load(Ordering::SeqCst), 1);
    assert_eq!(sending.cancelled[0].load(Ordering::SeqCst), 1);
    let pulled = count(&receiving.pulled)[0] - handshake_pulled[0];
    assert!(pulled > 0, "the receiver took frames without waiting");
    assert!(receiving.probe().waited[1] > 0, "and by a pull that waited");
    let pushed = count(&sending.pushed)[0] - handshake_pushed[0];
    assert!(pushed > 0, "the sender handed frames over without waiting");
}

#[test]
fn a_frame_the_hub_handed_out_outlives_its_session_and_hub_and_is_freed_once() {
    let bridge = Bridge::new();
    let raw = raw_session(&bridge);
    let out = probe(raw).frames_out;
    let challenge = challenge(raw);
    let seen = challenge.bytes().to_vec();
    assert!(!seen.is_empty(), "the relay sent its challenge");
    assert_eq!(out.load(Ordering::SeqCst), 1);
    unsafe { wi_hub_session_free(raw as *mut c_void) };
    ok(call(|cb, cx| unsafe {
        wi_hub_shutdown(bridge.hub(), cb, cx)
    }));
    drop(bridge);
    assert_eq!(challenge.bytes(), seen);
    assert!(!challenge.is_refusal());
    drop(challenge);
    assert_eq!(out.load(Ordering::SeqCst), 0);
}

#[test]
fn a_pull_cancelled_before_a_frame_came_takes_none() {
    let bridge = Bridge::new();
    let raw = raw_session(&bridge);
    let out = probe(raw).frames_out;
    drop(challenge(raw));
    let waited = probe(raw).waited[1];
    let (id, answer) = pull(raw);
    assert!(
        eventually(Duration::from_secs(5), || probe(raw).waited[1] > waited),
        "the pull waits"
    );
    unsafe { wi_cancel(id) };
    let answer = within(Duration::from_secs(5), answer).expect("the pull answered");
    assert_eq!(answer.status, CANCELLED, "{answer:?}");
    assert!(answer.frame.is_none());
    assert_eq!(probe(raw).taken, 1, "only the challenge was taken");
    assert_eq!(out.load(Ordering::SeqCst), 0);
    unsafe { wi_hub_session_free(raw as *mut c_void) };
}

#[test]
fn a_frame_pulled_for_an_answer_nobody_waits_for_is_freed() {
    let bridge = Bridge::new();
    let raw = raw_session(&bridge);
    let out = probe(raw).frames_out;
    let (_, answer, replied) = pull_replied(raw);
    drop(answer);
    assert!(
        eventually(Duration::from_secs(5), || replied.load(Ordering::SeqCst)),
        "the pull replied"
    );
    assert_eq!(probe(raw).taken, 1, "the pull took the challenge");
    assert_eq!(out.load(Ordering::SeqCst), 0, "and its frame was freed");
    unsafe { wi_hub_session_free(raw as *mut c_void) };
}

#[test]
fn a_pull_cancelled_as_its_frame_comes_hands_the_frame_over_or_leaves_it_queued() {
    let bridge = Bridge::new();
    let mut outcomes = [0usize; 2];
    for attempt in 0..400u32 {
        let raw = raw_session(&bridge);
        let out = probe(raw).frames_out;
        let (id, answer) = pull(raw);
        // The relay writes the challenge as soon as the session starts: the cancel lands before,
        // during or after its handoff.
        let spin = Instant::now();
        while spin.elapsed() < Duration::from_micros(u64::from(attempt % 40) * 5) {
            std::hint::spin_loop();
        }
        unsafe { wi_cancel(id) };
        let answer = within(Duration::from_secs(5), answer).expect("the pull answered");
        match answer.status {
            OK => {
                outcomes[0] += 1;
                assert!(!answer.frame.expect("a frame").bytes().is_empty());
            }
            CANCELLED => {
                outcomes[1] += 1;
                assert!(answer.frame.is_none());
                assert!(
                    !challenge(raw).bytes().is_empty(),
                    "the challenge stayed queued"
                );
            }
            other => panic!("the pull ended {other}"),
        }
        assert_eq!(probe(raw).taken, 1, "the challenge was taken once");
        assert_eq!(out.load(Ordering::SeqCst), 0, "and freed once");
        unsafe { wi_hub_session_free(raw as *mut c_void) };
    }
    eprintln!("handed over {}, cancelled {}", outcomes[0], outcomes[1]);
}

#[test]
fn a_close_drops_the_frames_queued_and_no_pull_hands_them_out() {
    let bridge = Bridge::new();
    let raw = raw_session(&bridge);
    let out = probe(raw).frames_out;
    assert!(
        eventually(Duration::from_secs(5), || probe(raw).unpulled == 1),
        "the challenge is queued"
    );
    unsafe { wi_hub_session_close(raw as *const c_void) };
    assert!(
        try_pull(raw).is_none(),
        "a closed session hands nothing out"
    );
    let (_, answer) = pull(raw);
    let answer = within(Duration::from_secs(5), answer).expect("the pull answered");
    assert_eq!(answer.status, FINISHED, "{answer:?}");
    assert_eq!(probe(raw).taken, 0);
    assert_eq!(out.load(Ordering::SeqCst), 0);
    unsafe { wi_hub_session_free(raw as *mut c_void) };
}

#[test]
fn a_pull_without_a_callback_takes_no_frame() {
    let bridge = Bridge::new();
    let raw = raw_session(&bridge);
    assert!(
        eventually(Duration::from_secs(5), || probe(raw).unpulled == 1),
        "the challenge is queued"
    );
    let started = probe(raw).started;
    unsafe { wi_hub_session_pull(raw as *const c_void, None, ptr::null_mut()) };
    // A pull that starts counts itself before the call returns.
    assert_eq!(probe(raw).started, started, "no pull started");
    assert_eq!(probe(raw).taken, 0);
    assert!(
        !challenge(raw).bytes().is_empty(),
        "the next pull takes the challenge"
    );
    unsafe { wi_hub_session_free(raw as *mut c_void) };
}

#[test]
fn a_refusal_taken_by_a_pull_begun_after_it_was_queued_ends_failed_while_its_write_holds() {
    let bridge = Bridge::new();
    bridge.admission.refused.lock().unwrap().push(key_of(77));
    // The acceptor takes the challenge, then nothing until the refusal is queued.
    bridge.budget.store(1, Ordering::SeqCst);
    let accepted = bridge.accepted.clone();
    let (hooked, ran) = std::sync::mpsc::channel();
    let hook = move || {
        let session = accepted_session(&accepted, 0);
        session.writing.send_replace(false);
        session.allow(1);
        // Off the hub's worker, whose tasks the session's task would otherwise hold up.
        let took = tokio::task::block_in_place(|| {
            eventually(Duration::from_secs(5), || {
                session.took.load(Ordering::SeqCst) == 2
                    && session.refusals.load(Ordering::SeqCst) == 1
            })
        });
        let _ = hooked.send(took);
    };
    unsafe { wuhu_iroh::while_refusing(bridge.hub(), Box::new(hook)) };
    let client = bridge.refused_client(77);
    assert!(
        ran.recv_timeout(Duration::from_secs(10)).unwrap(),
        "a pull begun once the refusal was queued took it"
    );
    let session = bridge.session(0);
    assert!(
        eventually(Duration::from_secs(4), || session.ending().is_some()),
        "the refused session ended"
    );
    let (code, message) = session.ending().unwrap();
    assert_eq!(
        code, FAILED,
        "a refusal whose write holds ended {code}: {message}"
    );
    assert!(message.contains("2 s"), "{message}");
    session.writing.send_replace(true);
    client.join().unwrap();
}

#[test]
fn a_refusal_ends_refused_once_the_caller_pulls_again_after_the_pull_that_took_it() {
    let bridge = Bridge::new();
    bridge.admission.refused.lock().unwrap().push(key_of(78));
    // The acceptor takes the challenge, then nothing until the refusal is queued.
    bridge.budget.store(1, Ordering::SeqCst);
    let accepted = bridge.accepted.clone();
    let (hooked, ran) = std::sync::mpsc::channel();
    let hook = move || {
        let session = accepted_session(&accepted, 0);
        // Queued but not yet noted as the refusal, it is taken by a pull begun after, written, and
        // the acceptor pulls again; the client's close that follows waits.
        session.reading.send_replace(false);
        session.drain();
        // Off the hub's worker, whose tasks the session's task would otherwise hold up.
        let again = tokio::task::block_in_place(|| {
            eventually(Duration::from_secs(5), || {
                session.pulled_after_refusal.load(Ordering::SeqCst)
            })
        });
        let _ = hooked.send(again);
    };
    unsafe { wuhu_iroh::while_refusing(bridge.hub(), Box::new(hook)) };
    let client = bridge.refused_client(78);
    assert!(
        ran.recv_timeout(Duration::from_secs(10)).unwrap(),
        "the acceptor took the refusal and pulled again"
    );
    let noted = Instant::now();
    let session = bridge.session(0);
    assert!(
        eventually(Duration::from_secs(4), || session.ending().is_some()),
        "the refused session ended"
    );
    let (code, message) = session.ending().unwrap();
    assert_eq!(code, REFUSED, "{message}");
    session.reading.send_replace(true);
    assert!(
        noted.elapsed() < Duration::from_secs(1),
        "at once, not at the write timeout: {:?}",
        noted.elapsed()
    );
    client.join().unwrap();
}

#[test]
fn a_pull_that_found_nothing_before_the_refusal_was_queued_acknowledges_no_refusal() {
    let bridge = Bridge::new();
    bridge.admission.refused.lock().unwrap().push(key_of(80));
    *bridge.admission.holding.lock().unwrap() = true;
    // The acceptor takes the challenge, then nothing more.
    bridge.budget.store(1, Ordering::SeqCst);
    let client = bridge.refused_client(80);
    assert!(
        eventually(Duration::from_secs(5), || bridge
            .admission
            .held
            .lock()
            .unwrap()
            .len()
            == 1),
        "admission waits"
    );
    let session = bridge.session(0);
    assert!(
        eventually(Duration::from_secs(5), || session
            .took
            .load(Ordering::SeqCst)
            == 1),
        "the challenge went out"
    );
    // The pull finds the queue empty and, before it returns, waits until admission has queued
    // the refusal and noted which frame it is; admission writes it only once the pull found
    // nothing, and starts its timer only once the pull has returned, so the pull's decision on
    // the acknowledgment is made before the timer can end the session. Neither hook owns the
    // session, so one that never runs keeps nothing alive; a wait that runs out is the
    // fixture's failure, not an interleaving.
    let missed = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let (entered, empty) = std::sync::mpsc::channel::<()>();
    let (returned, decided) = std::sync::mpsc::channel::<()>();
    let weak = Arc::downgrade(&session);
    let miss = missed.clone();
    let after_empty = move || {
        let _ = entered.send(());
        let queued = eventually(Duration::from_secs(5), || {
            weak.upgrade()
                .is_none_or(|session| session.probe().refusal.is_some())
        });
        if !queued {
            miss.lock()
                .unwrap()
                .push("the pull waiting for the refusal to be queued");
        }
    };
    unsafe { wuhu_iroh::after_empty_pull(session.session as *const c_void, Box::new(after_empty)) };
    let miss = missed.clone();
    let as_written = move || {
        // On the session's task: off its worker, whose tasks it would otherwise hold up.
        let found = tokio::task::block_in_place(|| empty.recv_timeout(Duration::from_secs(5)));
        if found.is_err() {
            miss.lock()
                .unwrap()
                .push("the refusal waiting for the pull to find nothing");
        }
    };
    unsafe { wuhu_iroh::as_refusal_writes(session.session as *const c_void, Box::new(as_written)) };
    let miss = missed.clone();
    let before_timer = move || {
        let pulled = tokio::task::block_in_place(|| decided.recv_timeout(Duration::from_secs(5)));
        if pulled.is_err() {
            miss.lock()
                .unwrap()
                .push("the refusal timer waiting for the pull to return");
        }
    };
    unsafe {
        wuhu_iroh::before_refusal_timer(session.session as *const c_void, Box::new(before_timer))
    };
    // The pull's thread owns the session too, whatever becomes of this one.
    let pulling = {
        let session = session.clone();
        std::thread::spawn(move || {
            let found = try_pull(session.session).is_none();
            let _ = returned.send(());
            found
        })
    };
    let (_, admission) = bridge.admission.held.lock().unwrap().remove(0);
    unsafe { wi_admission_complete(admission as *mut c_void, false) };
    assert!(pulling.join().unwrap(), "the pull found nothing");
    assert!(
        session.probe().refusal.is_some(),
        "the refusal was queued while the pull was on its way out"
    );
    assert!(
        eventually(Duration::from_secs(4), || session.ending().is_some()),
        "the refused session ended"
    );
    assert_eq!(
        *missed.lock().unwrap(),
        Vec::<&str>::new(),
        "every rendezvous met"
    );
    let (code, message) = session.ending().unwrap();
    assert_eq!(
        code, FAILED,
        "a refusal nobody pulled ended {code}: {message}"
    );
    assert!(message.contains("2 s"), "{message}");
    session.drain();
    client.join().unwrap();
}

/// A session the test drives itself through the ABI, no client behind it.
fn raw_session(bridge: &Bridge) -> usize {
    let raw = unsafe { wi_hub_accept(bridge.hub(), 2, ptr::null(), ptr::null(), ptr::null()) };
    assert!(!raw.is_null());
    raw as usize
}

/// The relay's challenge, the first frame of a session.
fn challenge(session: usize) -> Frame {
    let (_, answer) = pull(session);
    let pulled = within(Duration::from_secs(5), answer).expect("the pull answered");
    assert_eq!(pulled.status, OK, "{pulled:?}");
    pulled.frame.expect("a frame")
}

/// The first `count` datagrams `client` receives, within 5 s.
fn receive(bridge: &Bridge, client: &mut Client, count: usize) -> Vec<Vec<u8>> {
    bridge.runtime.block_on(async {
        let mut got = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while got.len() < count {
            match tokio::time::timeout_at(deadline, client.next()).await {
                Ok(Some(Ok(RelayToClientMsg::Datagrams { datagrams, .. }))) => {
                    got.push(datagrams.contents.to_vec())
                }
                Ok(Some(Ok(_))) => {}
                _ => break,
            }
        }
        got
    })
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
