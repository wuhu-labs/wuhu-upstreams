//! The header as a C caller sees it, and the plumbing every test binary shares.
#![allow(dead_code)]

use std::{
    ffi::{c_int, c_void},
    mem::MaybeUninit,
    path::PathBuf,
    ptr,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use wuhu_net as _;

pub const OK: u32 = 0;
pub const PENDING: u32 = 1;
pub const END: u32 = 2;
pub const CANCELLED: u32 = 3;
pub const ERROR: u32 = 4;

pub const E_OTHER: u32 = 0;
pub const E_IO: u32 = 1;
pub const E_CONNECT: u32 = 2;
pub const E_CONNECT_TIMEOUT: u32 = 3;
pub const E_RESOLVE: u32 = 4;
pub const E_TLS: u32 = 5;
pub const E_CERTIFICATE: u32 = 6;
pub const E_CLOSED: u32 = 7;
pub const E_UNCLEAN_CLOSE: u32 = 8;
pub const E_DEADLINE: u32 = 9;
pub const E_READ_TIMEOUT: u32 = 10;
pub const E_PROTOCOL: u32 = 11;
pub const E_INVALID: u32 = 12;
pub const E_BODY_TOO_LARGE: u32 = 13;
pub const E_MESSAGE_TOO_LARGE: u32 = 14;
pub const E_UPGRADE_REFUSED: u32 = 15;
pub const E_BUSY: u32 = 16;
pub const E_STATE: u32 = 17;

pub const IN: u32 = 0;
pub const OUT: u32 = 1;

pub const TRUST_SYSTEM: u32 = 0;
pub const TRUST_ROOTS: u32 = 1;
pub const TRUST_SYSTEM_AND_ROOTS: u32 = 2;
pub const TRUST_ANYONE: u32 = 3;

/// A handle of the library; any thread may use it.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handle(pub *mut c_void);

unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Handle {
    pub const NULL: Handle = Handle(ptr::null_mut());
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WnBuffer {
    pub bytes: *const u8,
    pub len: usize,
    pub owner: [*mut c_void; 4],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WnResult {
    pub status: u32,
    pub code: u32,
    pub value: u64,
    pub handle: Handle,
    pub buffer: WnBuffer,
}

pub type Callback = unsafe extern "C" fn(*mut c_void, *const WnResult);

#[repr(C)]
pub struct ConnectOptions {
    pub host: *const u8,
    pub host_len: usize,
    pub port: u16,
    pub unix_path: *const u8,
    pub unix_path_len: usize,
    pub connected_socket: c_int,
    pub connect_timeout_ms: u32,
    pub no_delay: bool,
    pub tls: bool,
    pub server_name: *const u8,
    pub server_name_len: usize,
    pub trust: Handle,
    pub alpn: *const u8,
    pub alpn_len: usize,
}

#[repr(C)]
pub struct ListenOptions {
    pub host: *const u8,
    pub host_len: usize,
    pub port: u16,
    pub unix_path: *const u8,
    pub unix_path_len: usize,
    pub listening_socket: c_int,
    pub reuse_port: bool,
    pub no_delay: bool,
}

unsafe extern "C" {
    pub fn wn_abi() -> u32;
    pub fn wn_buffer_free(buffer: *mut WnBuffer);
    pub fn wn_cancel(handle: Handle, slot: u32);
    pub fn wn_runtime_ping(out: *mut WnResult, cx: *mut c_void, cb: Option<Callback>) -> u32;

    pub fn wn_trust_new(kind: u32, pem: *const u8, pem_len: usize, out: *mut WnResult) -> u32;
    pub fn wn_trust_free(trust: Handle);

    pub fn wn_stream_connect(options: *const ConnectOptions, out: *mut WnResult) -> u32;
    pub fn wn_stream_opened(
        s: Handle,
        out: *mut WnResult,
        cx: *mut c_void,
        cb: Option<Callback>,
    ) -> u32;
    pub fn wn_stream_read(
        s: Handle,
        max: usize,
        out: *mut WnResult,
        cx: *mut c_void,
        cb: Option<Callback>,
    ) -> u32;
    pub fn wn_stream_write(
        s: Handle,
        bytes: *const u8,
        len: usize,
        out: *mut WnResult,
        cx: *mut c_void,
        cb: Option<Callback>,
    ) -> u32;
    pub fn wn_stream_finish(
        s: Handle,
        out: *mut WnResult,
        cx: *mut c_void,
        cb: Option<Callback>,
    ) -> u32;
    pub fn wn_stream_abort(s: Handle);
    pub fn wn_stream_free(s: Handle);

    pub fn wn_listener_bind(options: *const ListenOptions, out: *mut WnResult) -> u32;
    pub fn wn_listener_accept(
        l: Handle,
        out: *mut WnResult,
        cx: *mut c_void,
        cb: Option<Callback>,
    ) -> u32;
    pub fn wn_listener_abort(l: Handle);
    pub fn wn_listener_free(l: Handle);

    pub fn wn_udp_connect(host: *const u8, host_len: usize, port: u16, out: *mut WnResult) -> u32;
    pub fn wn_udp_send(
        u: Handle,
        bytes: *const u8,
        len: usize,
        out: *mut WnResult,
        cx: *mut c_void,
        cb: Option<Callback>,
    ) -> u32;
    pub fn wn_udp_receive(
        u: Handle,
        max: usize,
        out: *mut WnResult,
        cx: *mut c_void,
        cb: Option<Callback>,
    ) -> u32;
    pub fn wn_udp_abort(u: Handle);
    pub fn wn_udp_free(u: Handle);
}

/// A delivered result, its buffer copied out and released.
#[derive(Debug, Clone)]
pub struct Got {
    pub status: u32,
    pub code: u32,
    pub value: u64,
    pub handle: Handle,
    pub bytes: Vec<u8>,
}

impl Got {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.bytes).into_owned()
    }

    pub fn strings(&self) -> Vec<String> {
        strings(&self.bytes)
    }

    /// The result, which must be `WN_OK`.
    #[track_caller]
    pub fn ok(self) -> Got {
        assert_eq!(self.status, OK, "{}", self.describe());
        self
    }

    /// The result, which must be `WN_ERROR` with `code`.
    #[track_caller]
    pub fn error(self, code: u32) -> Got {
        assert_eq!(
            (self.status, self.code),
            (ERROR, code),
            "{}",
            self.describe()
        );
        self
    }

    #[track_caller]
    pub fn status(self, status: u32) -> Got {
        assert_eq!(self.status, status, "{}", self.describe());
        self
    }

    pub fn describe(&self) -> String {
        format!(
            "status {} code {} value {} bytes {:?}",
            self.status,
            self.code,
            self.value,
            self.text()
        )
    }
}

/// Takes a delivered result: copies its bytes and frees its buffer, exactly once.
///
/// # Safety
/// `result` is a result this library delivered whose buffer was not freed.
pub unsafe fn take(mut result: WnResult) -> Got {
    assert!(!result.buffer.bytes.is_null() || result.buffer.len == 0);
    let bytes = if result.buffer.len == 0 {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(result.buffer.bytes, result.buffer.len) }.to_vec()
    };
    unsafe { wn_buffer_free(&mut result.buffer) };
    Got {
        status: result.status,
        code: result.code,
        value: result.value,
        handle: result.handle,
        bytes,
    }
}

/// A call that answers through `*out` alone.
#[track_caller]
pub fn now(call: impl FnOnce(*mut WnResult) -> u32) -> Got {
    let mut out = MaybeUninit::<WnResult>::uninit();
    let status = call(out.as_mut_ptr());
    assert_ne!(
        status, PENDING,
        "a call without a callback parameter never pends"
    );
    let got = unsafe { take(out.assume_init()) };
    assert_eq!(status, got.status, "the status returned is the result's");
    got
}

struct Shared {
    calls: AtomicUsize,
    got: Mutex<Option<Got>>,
    arrived: Condvar,
}

unsafe extern "C" fn deliver(context: *mut c_void, result: *const WnResult) {
    // The context is never released (see `start`), so a second call is counted, not undefined.
    let shared = unsafe { &*(context as *const Shared) };
    shared.calls.fetch_add(1, Ordering::SeqCst);
    let got = unsafe { take(*result) };
    assert_ne!(got.status, PENDING, "WN_PENDING is never delivered");
    *shared.got.lock().unwrap() = Some(got);
    shared.arrived.notify_all();
}

/// An asynchronous call made with a callback.
pub struct Op {
    shared: Arc<Shared>,
    /// The answer when the call gave it in place.
    answered: Option<Got>,
}

/// Makes an asynchronous call with a callback and a context.
#[track_caller]
pub fn start(call: impl FnOnce(*mut WnResult, *mut c_void, Option<Callback>) -> u32) -> Op {
    let shared = Arc::new(Shared {
        calls: AtomicUsize::new(0),
        got: Mutex::new(None),
        arrived: Condvar::new(),
    });
    // One reference is leaked on purpose: the library may call back at any time.
    let context = Arc::into_raw(shared.clone()) as *mut c_void;
    let mut out = MaybeUninit::<[u8; size_of::<WnResult>()]>::new([0xA5; size_of::<WnResult>()]);
    let status = call(out.as_mut_ptr().cast(), context, Some(deliver));
    let answered = if status == PENDING {
        let untouched = unsafe { out.assume_init() };
        assert!(
            untouched.iter().all(|byte| *byte == 0xA5),
            "WN_PENDING leaves *out alone"
        );
        None
    } else {
        let got = unsafe { take(out.as_ptr().cast::<WnResult>().read()) };
        assert_eq!(status, got.status, "the status returned is the result's");
        Some(got)
    };
    Op { shared, answered }
}

impl Op {
    /// Whether the call returned `WN_PENDING`.
    pub fn pending(&self) -> bool {
        self.answered.is_none()
    }

    /// How many times the callback ran.
    pub fn calls(&self) -> usize {
        self.shared.calls.load(Ordering::SeqCst)
    }

    /// The answer, in place or through the callback; panics when none comes.
    #[track_caller]
    pub fn wait(self) -> Got {
        self.wait_for(Duration::from_secs(10))
            .expect("the operation never answered")
    }

    /// The answer if it comes within `limit`.
    pub fn wait_for(&self, limit: Duration) -> Option<Got> {
        if let Some(got) = &self.answered {
            assert_eq!(self.calls(), 0, "an answer in place is not delivered again");
            return Some(got.clone());
        }
        let deadline = Instant::now() + limit;
        let mut got = self.shared.got.lock().unwrap();
        while got.is_none() {
            let left = deadline.checked_duration_since(Instant::now())?;
            got = self.shared.arrived.wait_timeout(got, left).unwrap().0;
        }
        got.clone()
    }

    /// Whether the callback has not run yet.
    pub fn unanswered(&self) -> bool {
        self.answered.is_none() && self.calls() == 0
    }
}

/// Makes an asynchronous call and waits for its answer.
#[track_caller]
pub fn call(call: impl FnOnce(*mut WnResult, *mut c_void, Option<Callback>) -> u32) -> Got {
    start(call).wait()
}

/// Makes an asynchronous call without a callback: its answer when it had one at hand.
#[track_caller]
pub fn probe(
    call: impl FnOnce(*mut WnResult, *mut c_void, Option<Callback>) -> u32,
) -> Option<Got> {
    let mut out = MaybeUninit::<[u8; size_of::<WnResult>()]>::new([0xA5; size_of::<WnResult>()]);
    let status = call(out.as_mut_ptr().cast(), ptr::null_mut(), None);
    if status == PENDING {
        let untouched = unsafe { out.assume_init() };
        assert!(
            untouched.iter().all(|byte| *byte == 0xA5),
            "WN_PENDING leaves *out alone"
        );
        return None;
    }
    let got = unsafe { take(out.as_ptr().cast::<WnResult>().read()) };
    assert_eq!(status, got.status, "the status returned is the result's");
    Some(got)
}

/// Waits until `condition` holds; false when it does not within `limit`.
pub fn eventually(limit: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + limit;
    loop {
        if condition() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// A string list.
pub fn list<S: AsRef<[u8]>>(strings: &[S]) -> Vec<u8> {
    let mut bytes = (strings.len() as u32).to_le_bytes().to_vec();
    for string in strings {
        bytes.extend((string.as_ref().len() as u32).to_le_bytes());
        bytes.extend(string.as_ref());
    }
    bytes
}

/// The strings of a string list.
#[track_caller]
pub fn strings(mut bytes: &[u8]) -> Vec<String> {
    fn number(bytes: &mut &[u8]) -> usize {
        let (head, rest) = bytes.split_first_chunk::<4>().expect("a length");
        *bytes = rest;
        u32::from_le_bytes(*head) as usize
    }
    let count = number(&mut bytes);
    let strings = (0..count)
        .map(|_| {
            let len = number(&mut bytes);
            let (string, rest) = bytes.split_at(len);
            bytes = rest;
            String::from_utf8_lossy(string).into_owned()
        })
        .collect();
    assert!(bytes.is_empty(), "nothing follows the last string");
    strings
}

/// A port of 127.0.0.1 that refuses connections while what is returned lives: the port of a
/// socket bound by name and connected elsewhere, so that no other socket is given the port in
/// the meantime and nothing listens on it. (A socket only bound refuses on Linux, but the BSDs
/// drop what arrives for it in silence.)
pub fn refusing_port() -> (impl Sized, u16) {
    use socket2::{Domain, Socket, Type};
    let elsewhere = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    let anywhere: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
    socket.bind(&anywhere.into()).unwrap();
    socket
        .connect(&elsewhere.local_addr().unwrap().into())
        .unwrap();
    let port = socket.local_addr().unwrap().as_socket().unwrap().port();
    ((socket, elsewhere), port)
}

/// The system's errors as a result's value names them: errno, or on Windows the Winsock code.
#[cfg(unix)]
pub mod errno {
    pub const REFUSED: u64 = libc::ECONNREFUSED as u64;
    pub const RESET: u64 = libc::ECONNRESET as u64;
    pub const IN_USE: u64 = libc::EADDRINUSE as u64;
}

#[cfg(windows)]
pub mod errno {
    pub const REFUSED: u64 = 10061;
    pub const RESET: u64 = 10054;
    pub const IN_USE: u64 = 10048;
}

/// Gives a socket up as the descriptor the ABI takes.
#[cfg(unix)]
pub fn descriptor(socket: impl std::os::fd::IntoRawFd) -> c_int {
    socket.into_raw_fd()
}

#[cfg(windows)]
pub fn descriptor(socket: impl std::os::windows::io::IntoRawSocket) -> c_int {
    socket.into_raw_socket().try_into().unwrap()
}

/// A pair of connected sockets: the descriptor to hand over, and the other end with a bound
/// on its reads (set now: macOS refuses the option on a socket whose peer left).
pub fn handed_over() -> (c_int, std::net::TcpStream) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let ours = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (theirs, _) = listener.accept().unwrap();
    theirs
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    (descriptor(ours), theirs)
}

/// Whether the other end of `theirs` was closed: a read ends at once.
pub fn closed_by_its_owner(mut theirs: std::net::TcpStream) -> bool {
    matches!(std::io::Read::read(&mut theirs, &mut [0; 1]), Ok(0))
}

/// A path for a Unix socket that no other test uses.
pub fn socket_path(name: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "wn-{}-{}-{name}.sock",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&path);
    path
}

// ---- Servers ------------------------------------------------------------------------------

pub const ACCEPTED: u32 = 1;
pub const CONNECTION_ERROR: u32 = 2;
pub const CONNECTION_CLOSED: u32 = 3;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ServerCallbacks {
    pub context: *mut c_void,
    pub on_request:
        Option<unsafe extern "C" fn(*mut c_void, Handle, u64, WnBuffer, bool) -> *mut c_void>,
    pub on_cancelled: Option<unsafe extern "C" fn(*mut c_void)>,
    pub on_event: Option<unsafe extern "C" fn(*mut c_void, u32, u64, *const u8, usize)>,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ServerConfig {
    pub host: *const u8,
    pub host_len: usize,
    pub port: u16,
    pub unix_path: *const u8,
    pub unix_path_len: usize,
    pub listening_socket: c_int,
    pub reuse_port: bool,
    pub tls: *const u8,
    pub tls_len: usize,
    pub max_head_bytes: u32,
    pub max_headers: u32,
    pub max_body_bytes: u64,
    pub keep_alive_idle_timeout_ms: u32,
    pub read_inactivity_timeout_ms: u32,
    pub callbacks: ServerCallbacks,
}

impl ServerConfig {
    /// A server on a free port of 127.0.0.1, without limits or callbacks yet.
    pub fn local() -> Self {
        ServerConfig {
            host: b"127.0.0.1".as_ptr(),
            host_len: 9,
            port: 0,
            unix_path: ptr::null(),
            unix_path_len: 0,
            listening_socket: -1,
            reuse_port: false,
            tls: ptr::null(),
            tls_len: 0,
            max_head_bytes: 0,
            max_headers: 0,
            max_body_bytes: 0,
            keep_alive_idle_timeout_ms: 0,
            read_inactivity_timeout_ms: 0,
            callbacks: ServerCallbacks {
                context: ptr::null_mut(),
                on_request: None,
                on_cancelled: None,
                on_event: None,
            },
        }
    }

    pub fn tls(mut self, identities: &'static [u8]) -> Self {
        self.tls = identities.as_ptr();
        self.tls_len = identities.len();
        self
    }
}

unsafe extern "C" {
    pub fn wn_server_bind(config: *const ServerConfig, out: *mut WnResult) -> u32;
    pub fn wn_server_set_tls(
        server: Handle,
        tls: *const u8,
        tls_len: usize,
        out: *mut WnResult,
    ) -> u32;
    pub fn wn_server_stop_accepting(
        s: Handle,
        out: *mut WnResult,
        cx: *mut c_void,
        cb: Option<Callback>,
    ) -> u32;
    pub fn wn_server_drain(server: Handle);
    pub fn wn_server_close_connections(server: Handle);
    pub fn wn_server_closed(
        s: Handle,
        out: *mut WnResult,
        cx: *mut c_void,
        cb: Option<Callback>,
    ) -> u32;
    pub fn wn_server_connections(server: Handle) -> u64;
    pub fn wn_server_free(server: Handle);

    pub fn wn_request_read(
        r: Handle,
        out: *mut WnResult,
        cx: *mut c_void,
        cb: Option<Callback>,
    ) -> u32;
    pub fn wn_request_respond(
        r: Handle,
        status: u16,
        head: *const u8,
        head_len: usize,
        body: *const u8,
        body_len: usize,
        out: *mut WnResult,
    ) -> u32;
    pub fn wn_request_respond_stream(
        r: Handle,
        status: u16,
        head: *const u8,
        head_len: usize,
        body_length: i64,
        out: *mut WnResult,
    ) -> u32;
    pub fn wn_request_write(
        r: Handle,
        bytes: *const u8,
        len: usize,
        out: *mut WnResult,
        cx: *mut c_void,
        cb: Option<Callback>,
    ) -> u32;
    pub fn wn_request_finish(request: Handle);
    pub fn wn_request_fail(request: Handle);
    pub fn wn_request_abort(request: Handle);
    pub fn wn_request_free(request: Handle);
}

/// A request as `on_request` handed it over.
#[derive(Debug, Clone)]
pub struct Arrived {
    pub request: Handle,
    pub connection: u64,
    /// The method, the target, the version, then the header list.
    pub head: Vec<String>,
    pub has_body: bool,
    /// The number `on_request` returned as the request's context, which `on_cancelled` names.
    pub number: usize,
}

impl Arrived {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.head[3..]
            .chunks(2)
            .find(|pair| pair[0].eq_ignore_ascii_case(name))
            .map(|pair| pair[1].as_str())
    }

    /// Answers with a whole response.
    pub fn respond(&self, status: u16, headers: &[&str], body: &[u8]) -> Got {
        let mut head = vec![""];
        head.extend(headers);
        let head = list(&head);
        now(|out| unsafe {
            wn_request_respond(
                self.request,
                status,
                head.as_ptr(),
                head.len(),
                body.as_ptr(),
                body.len(),
                out,
            )
        })
    }

    pub fn respond_stream(&self, status: u16, headers: &[&str], length: i64) -> Got {
        let mut head = vec![""];
        head.extend(headers);
        let head = list(&head);
        now(|out| unsafe {
            wn_request_respond_stream(self.request, status, head.as_ptr(), head.len(), length, out)
        })
    }

    pub fn write(&self, bytes: &[u8]) -> Op {
        start(|out, cx, cb| unsafe {
            wn_request_write(self.request, bytes.as_ptr(), bytes.len(), out, cx, cb)
        })
    }

    pub fn read(&self) -> Op {
        start(|out, cx, cb| unsafe { wn_request_read(self.request, out, cx, cb) })
    }

    /// The whole request body.
    #[track_caller]
    pub fn body(&self) -> Vec<u8> {
        let mut body = Vec::new();
        loop {
            let chunk = self.read().wait();
            match chunk.status {
                OK => {
                    assert!(!chunk.bytes.is_empty(), "WN_OK carries bytes");
                    body.extend(chunk.bytes)
                }
                END => return body,
                _ => panic!("{}", chunk.describe()),
            }
        }
    }

    pub fn finish(&self) {
        unsafe { wn_request_finish(self.request) }
    }

    pub fn fail(&self) {
        unsafe { wn_request_fail(self.request) }
    }

    pub fn abort(&self) {
        unsafe { wn_request_abort(self.request) }
    }

    pub fn free(&self) {
        unsafe { wn_request_free(self.request) }
    }
}

/// What a test server's callbacks recorded.
#[derive(Default)]
pub struct Recorded {
    requests: Mutex<(Vec<Arrived>, usize)>,
    cancelled: Mutex<Vec<usize>>,
    events: Mutex<Vec<(u32, u64, Vec<String>)>>,
    changed: Condvar,
}

unsafe extern "C" fn on_request(
    context: *mut c_void,
    request: Handle,
    connection: u64,
    mut head: WnBuffer,
    has_body: bool,
) -> *mut c_void {
    let recorded = unsafe { &*(context as *const Recorded) };
    let strings = strings(unsafe { std::slice::from_raw_parts(head.bytes, head.len) });
    unsafe { wn_buffer_free(&mut head) };
    let mut requests = recorded.requests.lock().unwrap();
    requests.1 += 1;
    let number = requests.1;
    requests.0.push(Arrived {
        request,
        connection,
        head: strings,
        has_body,
        number,
    });
    recorded.changed.notify_all();
    // What `on_cancelled` is handed back; never released, as a cancellation may come at any time.
    let recorded = unsafe {
        Arc::increment_strong_count(context as *const Recorded);
        Arc::from_raw(context as *const Recorded)
    };
    Box::into_raw(Box::new((recorded, number))) as *mut c_void
}

unsafe extern "C" fn on_cancelled(request_context: *mut c_void) {
    let (recorded, number) = unsafe { &*(request_context as *const (Arc<Recorded>, usize)) };
    recorded.cancelled.lock().unwrap().push(*number);
    recorded.changed.notify_all();
}

unsafe extern "C" fn on_event(
    context: *mut c_void,
    kind: u32,
    connection: u64,
    text: *const u8,
    len: usize,
) {
    let recorded = unsafe { &*(context as *const Recorded) };
    let text = if len == 0 {
        Vec::new()
    } else {
        strings(unsafe { std::slice::from_raw_parts(text, len) })
    };
    recorded
        .events
        .lock()
        .unwrap()
        .push((kind, connection, text));
    recorded.changed.notify_all();
}

/// A server whose callbacks record what happens.
pub struct TestServer {
    pub server: Handle,
    pub address: String,
    pub port: u16,
    pub recorded: Arc<Recorded>,
}

/// Binds a server with recording callbacks.
#[track_caller]
pub fn serve(mut config: ServerConfig) -> TestServer {
    let recorded = Arc::new(Recorded::default());
    config.callbacks = ServerCallbacks {
        // Leaked on purpose: callbacks may run for as long as the process lives.
        context: Arc::into_raw(recorded.clone()) as *mut c_void,
        on_request: Some(on_request),
        on_cancelled: Some(on_cancelled),
        on_event: Some(on_event),
    };
    let bound = now(|out| unsafe { wn_server_bind(&config, out) }).ok();
    let address = bound.text();
    let port = if address.starts_with("unix:") {
        0
    } else {
        port_of(&address)
    };
    TestServer {
        server: bound.handle,
        address,
        port,
        recorded,
    }
}

impl TestServer {
    fn wait<T>(&self, what: &str, mut ready: impl FnMut() -> Option<T>) -> T {
        let deadline = Instant::now() + Duration::from_secs(10);
        // Any of the three records may be the one waited for, so the wait polls: the condition
        // variable only shortens it.
        let mut guard = self.recorded.cancelled.lock().unwrap();
        loop {
            drop(guard);
            if let Some(value) = ready() {
                return value;
            }
            assert!(Instant::now() < deadline, "{what} never happened");
            guard = self.recorded.cancelled.lock().unwrap();
            guard = self
                .recorded
                .changed
                .wait_timeout(guard, Duration::from_millis(5))
                .unwrap()
                .0;
        }
    }

    /// The next request `on_request` handed over.
    #[track_caller]
    pub fn request(&self) -> Arrived {
        self.wait("a request", || {
            let mut requests = self.recorded.requests.lock().unwrap();
            (!requests.0.is_empty()).then(|| requests.0.remove(0))
        })
    }

    /// Whether no request is waiting to be taken.
    pub fn no_request(&self) -> bool {
        self.recorded.requests.lock().unwrap().0.is_empty()
    }

    /// Waits until `on_cancelled` ran for the request numbered `number`.
    #[track_caller]
    pub fn cancelled(&self, number: usize) {
        self.wait("on_cancelled", || {
            self.recorded
                .cancelled
                .lock()
                .unwrap()
                .contains(&number)
                .then_some(())
        })
    }

    /// How many times `on_cancelled` ran for the request numbered `number`.
    pub fn cancellations(&self, number: usize) -> usize {
        self.recorded
            .cancelled
            .lock()
            .unwrap()
            .iter()
            .filter(|n| **n == number)
            .count()
    }

    /// Waits for an event of `kind` and takes it out of the record.
    #[track_caller]
    pub fn event(&self, kind: u32) -> (u64, Vec<String>) {
        self.wait("the event", || {
            let mut events = self.recorded.events.lock().unwrap();
            let at = events.iter().position(|event| event.0 == kind)?;
            let (_, connection, text) = events.remove(at);
            Some((connection, text))
        })
    }

    /// The kinds of the events recorded for `connection`, in order.
    pub fn events_of(&self, connection: u64) -> Vec<u32> {
        self.recorded
            .events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.1 == connection)
            .map(|e| e.0)
            .collect()
    }

    /// Every event recorded and not taken, as its kind and text.
    pub fn events(&self) -> Vec<(u32, Vec<String>)> {
        let events = self.recorded.events.lock().unwrap();
        events.iter().map(|e| (e.0, e.2.clone())).collect()
    }

    pub fn connections(&self) -> u64 {
        unsafe { wn_server_connections(self.server) }
    }

    pub fn free(&self) {
        unsafe { wn_server_free(self.server) }
    }
}

/// A plain HTTP/1.1 client on a blocking socket, for what the wire shows.
pub struct Wire<S = std::net::TcpStream> {
    pub stream: S,
    buffered: Vec<u8>,
}

/// One response as it came over the wire.
#[derive(Debug)]
pub struct WireResponse {
    pub status_line: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl WireResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn status(&self) -> u16 {
        self.status_line.split(' ').nth(1).unwrap().parse().unwrap()
    }
}

impl Wire {
    #[track_caller]
    pub fn connect(port: u16) -> Self {
        let stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("the server accepts");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        Wire::over(stream)
    }
}

impl<S: std::io::Read + std::io::Write> Wire<S> {
    pub fn over(stream: S) -> Self {
        Wire {
            stream,
            buffered: Vec::new(),
        }
    }

    #[track_caller]
    pub fn send(&mut self, bytes: impl AsRef<[u8]>) {
        self.stream
            .write_all(bytes.as_ref())
            .expect("the socket takes the request");
        self.stream.flush().unwrap();
    }

    /// Reads more; false at the end of the stream (or its reset).
    fn fill(&mut self) -> bool {
        let mut chunk = [0u8; 16384];
        match self.stream.read(&mut chunk) {
            Ok(0) => false,
            Ok(read) => {
                self.buffered.extend(&chunk[..read]);
                true
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                panic!("the server sent nothing for 10 s")
            }
            Err(_) => false,
        }
    }

    fn line(&mut self) -> Option<String> {
        loop {
            if let Some(at) = self.buffered.windows(2).position(|w| w == b"\r\n") {
                let line = String::from_utf8_lossy(&self.buffered[..at]).into_owned();
                self.buffered.drain(..at + 2);
                return Some(line);
            }
            if !self.fill() {
                return None;
            }
        }
    }

    fn exactly(&mut self, count: usize) -> Option<Vec<u8>> {
        while self.buffered.len() < count {
            if !self.fill() {
                return None;
            }
        }
        Some(self.buffered.drain(..count).collect())
    }

    /// The next response's status line and headers; `None` when the connection ended first.
    pub fn head(&mut self) -> Option<WireResponse> {
        let status_line = self.line()?;
        let mut headers = Vec::new();
        loop {
            let line = self.line()?;
            if line.is_empty() {
                break;
            }
            let (name, value) = line.split_once(':').expect("a header line");
            headers.push((name.to_owned(), value.trim().to_owned()));
        }
        Some(WireResponse {
            status_line,
            headers,
            body: Vec::new(),
        })
    }

    /// One chunk of a chunked body: empty at its end, `None` when the connection ended first.
    pub fn chunk(&mut self) -> Option<Vec<u8>> {
        let size = usize::from_str_radix(self.line()?.trim(), 16).expect("a chunk size");
        let chunk = self.exactly(size)?;
        self.line()?;
        Some(chunk)
    }

    /// The next response, whole; `None` when the connection ended before its end.
    pub fn response(&mut self) -> Option<WireResponse> {
        let mut response = self.head()?;
        if response
            .header("transfer-encoding")
            .is_some_and(|coding| coding.contains("chunked"))
        {
            loop {
                let chunk = self.chunk()?;
                if chunk.is_empty() {
                    break;
                }
                response.body.extend(chunk);
            }
        } else if let Some(length) = response.header("content-length") {
            response.body = self.exactly(length.parse().unwrap())?;
        }
        Some(response)
    }

    /// Whether the connection ended with nothing more to read.
    pub fn ended(&mut self) -> bool {
        self.buffered.is_empty() && !self.fill()
    }

    /// Everything up to the connection's end.
    pub fn rest(&mut self) -> Vec<u8> {
        while self.fill() {}
        std::mem::take(&mut self.buffered)
    }
}

// ---- Streams ------------------------------------------------------------------------------

impl ListenOptions {
    pub fn tcp(host: &'static str, port: u16) -> Self {
        ListenOptions {
            host: host.as_ptr(),
            host_len: host.len(),
            port,
            unix_path: ptr::null(),
            unix_path_len: 0,
            listening_socket: -1,
            reuse_port: false,
            no_delay: true,
        }
    }

    pub fn unix(path: &[u8]) -> Self {
        ListenOptions {
            host: ptr::null(),
            host_len: 0,
            unix_path: path.as_ptr(),
            unix_path_len: path.len(),
            ..Self::tcp("", 0)
        }
    }

    pub fn adopted(socket: c_int) -> Self {
        ListenOptions {
            host_len: 0,
            listening_socket: socket,
            ..Self::tcp("", 0)
        }
    }
}

/// A listener, and the address it bound.
#[track_caller]
pub fn listener(options: ListenOptions) -> (Handle, String) {
    let bound = now(|out| unsafe { wn_listener_bind(&options, out) }).ok();
    (bound.handle, bound.text())
}

/// A listener on a free port of 127.0.0.1, and that port.
#[track_caller]
pub fn tcp_listener() -> (Handle, u16) {
    let (listener, address) = listener(ListenOptions::tcp("127.0.0.1", 0));
    (listener, port_of(&address))
}

#[track_caller]
pub fn port_of(address: &str) -> u16 {
    address.rsplit(':').next().unwrap().parse().expect("a port")
}

impl ConnectOptions {
    pub fn tcp(host: &[u8], port: u16) -> Self {
        ConnectOptions {
            host: host.as_ptr(),
            host_len: host.len(),
            port,
            unix_path: ptr::null(),
            unix_path_len: 0,
            connected_socket: -1,
            connect_timeout_ms: 0,
            no_delay: true,
            tls: false,
            server_name: ptr::null(),
            server_name_len: 0,
            trust: Handle::NULL,
            alpn: ptr::null(),
            alpn_len: 0,
        }
    }

    pub fn unix(path: &[u8]) -> Self {
        ConnectOptions {
            host_len: 0,
            unix_path: path.as_ptr(),
            unix_path_len: path.len(),
            ..Self::tcp(b"", 0)
        }
    }

    /// Over a descriptor the caller connected, which the library owns from the call on.
    pub fn connected(socket: c_int) -> Self {
        ConnectOptions {
            host_len: 0,
            connected_socket: socket,
            ..Self::tcp(b"", 0)
        }
    }

    pub fn tls(mut self, name: &[u8], trust: Handle, alpn: &[u8]) -> Self {
        self.tls = true;
        self.server_name = name.as_ptr();
        self.server_name_len = name.len();
        self.trust = trust;
        self.alpn = alpn.as_ptr();
        self.alpn_len = alpn.len();
        self
    }
}

/// Starts a stream; `opened` says how it went.
#[track_caller]
pub fn connecting(options: &ConnectOptions) -> Handle {
    now(|out| unsafe { wn_stream_connect(options, out) })
        .ok()
        .handle
}

pub fn opened(stream: Handle) -> Got {
    call(|out, cx, cb| unsafe { wn_stream_opened(stream, out, cx, cb) })
}

/// A stream connected to 127.0.0.1 at `port`.
#[track_caller]
pub fn connect(port: u16) -> Handle {
    let stream = connecting(&ConnectOptions::tcp(b"127.0.0.1", port));
    opened(stream).ok();
    stream
}

pub fn accept(listener: Handle) -> Op {
    start(|out, cx, cb| unsafe { wn_listener_accept(listener, out, cx, cb) })
}

/// Two ends of one TCP connection: the connecting one, then the accepted one.
#[track_caller]
pub fn pair() -> (Handle, Handle) {
    let (listener, port) = tcp_listener();
    let accepting = accept(listener);
    let client = connect(port);
    let server = accepting.wait().ok().handle;
    unsafe { wn_listener_free(listener) };
    (client, server)
}

pub fn read(stream: Handle, max: usize) -> Op {
    start(|out, cx, cb| unsafe { wn_stream_read(stream, max, out, cx, cb) })
}

pub fn write(stream: Handle, bytes: &[u8]) -> Op {
    start(|out, cx, cb| unsafe {
        wn_stream_write(stream, bytes.as_ptr(), bytes.len(), out, cx, cb)
    })
}

pub fn finish(stream: Handle) -> Got {
    call(|out, cx, cb| unsafe { wn_stream_finish(stream, out, cx, cb) })
}

/// Reads until `count` bytes arrived.
#[track_caller]
pub fn read_exactly(stream: Handle, count: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    while bytes.len() < count {
        let chunk = read(stream, count - bytes.len()).wait().ok();
        assert!(!chunk.bytes.is_empty(), "WN_OK carries bytes");
        bytes.extend(chunk.bytes);
    }
    bytes
}

/// Reads to the end of the stream.
#[track_caller]
pub fn read_to_end(stream: Handle) -> Vec<u8> {
    let mut bytes = Vec::new();
    loop {
        let chunk = read(stream, 65536).wait();
        match chunk.status {
            OK => bytes.extend(chunk.bytes),
            END => return bytes,
            _ => panic!("{}", chunk.describe()),
        }
    }
}

// ---- TLS ----------------------------------------------------------------------------------

/// A self-signed certificate for `names` and its key, both PEM.
pub fn identity(names: &[&str]) -> (String, String) {
    let names = names
        .iter()
        .map(|name| name.to_string())
        .collect::<Vec<_>>();
    let certified = rcgen::generate_simple_self_signed(names).expect("a certificate");
    (certified.cert.pem(), certified.signing_key.serialize_pem())
}

#[track_caller]
pub fn trust(kind: u32, pem: &str) -> Handle {
    now(|out| unsafe { wn_trust_new(kind, pem.as_ptr(), pem.len(), out) })
        .ok()
        .handle
}

/// A server's `tls` list for one identity, kept for the life of the process.
pub fn identities(parts: &[&str]) -> &'static [u8] {
    Box::leak(list(parts).into_boxed_slice())
}

// ---- The HTTP client ----------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ClientConfig {
    pub trust: Handle,
    pub connect_timeout_ms: u32,
    pub pool_idle_timeout_ms: u32,
    pub pool_max_idle_per_origin: u32,
    pub http2_keepalive_interval_ms: u32,
    pub http2_keepalive_timeout_ms: u32,
    pub http1_only: bool,
    pub pinned: *const u8,
    pub pinned_len: usize,
}

impl ClientConfig {
    /// A client that keeps its connections, trusting `trust` (NULL: the system).
    pub fn new(trust: Handle) -> Self {
        ClientConfig {
            trust,
            connect_timeout_ms: 0,
            pool_idle_timeout_ms: 60_000,
            pool_max_idle_per_origin: 8,
            http2_keepalive_interval_ms: 0,
            http2_keepalive_timeout_ms: 0,
            http1_only: false,
            pinned: ptr::null(),
            pinned_len: 0,
        }
    }

    pub fn pinned(mut self, pairs: &[&str]) -> Self {
        let pinned = Box::leak(list(pairs).into_boxed_slice());
        self.pinned = pinned.as_ptr();
        self.pinned_len = pinned.len();
        self
    }

    #[track_caller]
    pub fn client(&self) -> Handle {
        now(|out| unsafe { wn_client_new(self, out) }).ok().handle
    }
}

pub const BODY_NONE: u32 = 0;
pub const BODY_BYTES: u32 = 1;
pub const BODY_STREAM: u32 = 2;

#[repr(C)]
pub struct RequestOptions {
    pub head: *const u8,
    pub head_len: usize,
    pub unix_path: *const u8,
    pub unix_path_len: usize,
    pub head_timeout_ms: u32,
    pub read_timeout_ms: u32,
    pub body_kind: u32,
    pub body: *const u8,
    pub body_len: usize,
    pub body_length: i64,
}

unsafe extern "C" {
    pub fn wn_client_new(config: *const ClientConfig, out: *mut WnResult) -> u32;
    pub fn wn_client_free(client: Handle);
    pub fn wn_client_send(
        client: Handle,
        request: *const RequestOptions,
        out: *mut WnResult,
    ) -> u32;
    pub fn wn_exchange_write(
        e: Handle,
        bytes: *const u8,
        len: usize,
        out: *mut WnResult,
        cx: *mut c_void,
        cb: Option<Callback>,
    ) -> u32;
    pub fn wn_exchange_finish(exchange: Handle);
    pub fn wn_exchange_head(
        e: Handle,
        out: *mut WnResult,
        cx: *mut c_void,
        cb: Option<Callback>,
    ) -> u32;
    pub fn wn_exchange_read(
        e: Handle,
        out: *mut WnResult,
        cx: *mut c_void,
        cb: Option<Callback>,
    ) -> u32;
    pub fn wn_exchange_abort(exchange: Handle);
    pub fn wn_exchange_free(exchange: Handle);
}

/// A request to send.
#[derive(Clone, Default)]
pub struct Ask {
    pub head: Vec<u8>,
    pub unix_path: Vec<u8>,
    pub head_timeout_ms: u32,
    pub read_timeout_ms: u32,
    pub body: Option<Vec<u8>>,
    /// The declared length of a streamed body.
    pub stream: Option<i64>,
}

impl Ask {
    pub fn new(method: &str, url: &str, headers: &[&str]) -> Self {
        let mut head = vec![method, url];
        head.extend(headers);
        Ask {
            head: list(&head),
            ..Ask::default()
        }
    }

    pub fn get(url: &str) -> Self {
        Ask::new("GET", url, &[])
    }

    pub fn body(mut self, body: &[u8]) -> Self {
        self.body = Some(body.to_vec());
        self
    }

    pub fn stream(mut self, length: i64) -> Self {
        self.stream = Some(length);
        self
    }

    pub fn unix(mut self, path: &[u8]) -> Self {
        self.unix_path = path.to_vec();
        self
    }

    pub fn timeouts(mut self, head_ms: u32, read_ms: u32) -> Self {
        self.head_timeout_ms = head_ms;
        self.read_timeout_ms = read_ms;
        self
    }

    /// What `wn_client_send` answers.
    pub fn try_send(&self, client: Handle) -> Got {
        let body = self.body.as_deref().unwrap_or_default();
        let options = RequestOptions {
            head: self.head.as_ptr(),
            head_len: self.head.len(),
            unix_path: self.unix_path.as_ptr(),
            unix_path_len: self.unix_path.len(),
            head_timeout_ms: self.head_timeout_ms,
            read_timeout_ms: self.read_timeout_ms,
            body_kind: match (&self.body, self.stream) {
                (_, Some(_)) => BODY_STREAM,
                (Some(_), None) => BODY_BYTES,
                (None, None) => BODY_NONE,
            },
            body: body.as_ptr(),
            body_len: body.len(),
            body_length: self.stream.unwrap_or(0),
        };
        now(|out| unsafe { wn_client_send(client, &options, out) })
    }

    #[track_caller]
    pub fn send(&self, client: Handle) -> Exchange {
        Exchange(self.try_send(client).ok().handle)
    }
}

/// A response head: the status, the version, the reason phrase and the header list.
#[derive(Debug)]
pub struct Answered {
    pub status: u32,
    pub version: u64,
    pub reason: String,
    pub headers: Vec<String>,
}

impl Answered {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .chunks(2)
            .find(|pair| pair[0].eq_ignore_ascii_case(name))
            .map(|pair| pair[1].as_str())
    }
}

#[derive(Clone, Copy)]
pub struct Exchange(pub Handle);

impl Exchange {
    pub fn head(&self) -> Op {
        start(|out, cx, cb| unsafe { wn_exchange_head(self.0, out, cx, cb) })
    }

    /// The response head, which must arrive.
    #[track_caller]
    pub fn answered(&self) -> Answered {
        let head = self.head().wait().ok();
        let mut strings = head.strings();
        Answered {
            status: head.code,
            version: head.value,
            reason: strings.remove(0),
            headers: strings,
        }
    }

    pub fn read(&self) -> Op {
        start(|out, cx, cb| unsafe { wn_exchange_read(self.0, out, cx, cb) })
    }

    /// The rest of the response body.
    #[track_caller]
    pub fn body(&self) -> Vec<u8> {
        let mut body = Vec::new();
        loop {
            let chunk = self.read().wait();
            match chunk.status {
                OK => {
                    assert!(!chunk.bytes.is_empty(), "WN_OK carries bytes");
                    body.extend(chunk.bytes)
                }
                END => return body,
                _ => panic!("{}", chunk.describe()),
            }
        }
    }

    pub fn write(&self, bytes: &[u8]) -> Op {
        start(|out, cx, cb| unsafe {
            wn_exchange_write(self.0, bytes.as_ptr(), bytes.len(), out, cx, cb)
        })
    }

    pub fn finish(&self) {
        unsafe { wn_exchange_finish(self.0) }
    }

    pub fn abort(&self) {
        unsafe { wn_exchange_abort(self.0) }
    }

    pub fn free(&self) {
        unsafe { wn_exchange_free(self.0) }
    }
}

/// A TLS server whose certificate is for "localhost", and a trust of exactly that certificate.
pub fn secure() -> (TestServer, Handle) {
    let (chain, key) = identity(&["localhost"]);
    let server = serve(ServerConfig::local().tls(identities(&[&chain, &key])));
    (server, trust(TRUST_ROOTS, &chain))
}

pub fn secure_url(server: &TestServer, target: &str) -> String {
    format!("https://localhost:{}{target}", server.port)
}

/// One exchange without bodies, answered 204; the server's connection it came on.
#[track_caller]
pub fn round_trip(client: Handle, server: &TestServer, url: &str) -> u64 {
    let exchange = Ask::get(url).send(client);
    let request = server.request();
    request.respond(204, &[], b"").ok();
    request.free();
    assert_eq!(exchange.answered().status, 204);
    exchange.read().wait().status(END);
    exchange.free();
    request.connection
}

// ---- WebSockets ---------------------------------------------------------------------------

pub const TEXT: u32 = 1;
pub const BINARY: u32 = 2;
pub const PING: u32 = 9;
pub const PONG: u32 = 10;
pub const SEND_UNTIL_WRITTEN: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WebSocketConfig {
    pub max_frame_bytes: u64,
    pub max_message_bytes: u64,
    pub send_buffer_bytes: u32,
    pub close_timeout_ms: u32,
}

impl WebSocketConfig {
    /// Roomy limits and a close that gives up after ten seconds.
    pub fn roomy() -> Self {
        WebSocketConfig {
            max_frame_bytes: 64 << 20,
            max_message_bytes: 64 << 20,
            send_buffer_bytes: 1 << 20,
            close_timeout_ms: 10_000,
        }
    }
}

#[repr(C)]
pub struct WebSocketRequest {
    pub head: *const u8,
    pub head_len: usize,
    pub unix_path: *const u8,
    pub unix_path_len: usize,
    pub trust: Handle,
    pub connect_timeout_ms: u32,
    pub refusal_body_bytes: u32,
    pub config: WebSocketConfig,
}

unsafe extern "C" {
    pub fn wn_websocket_connect(request: *const WebSocketRequest, out: *mut WnResult) -> u32;
    pub fn wn_websocket_opened(
        w: Handle,
        out: *mut WnResult,
        cx: *mut c_void,
        cb: Option<Callback>,
    ) -> u32;
    pub fn wn_websocket_receive(
        w: Handle,
        out: *mut WnResult,
        cx: *mut c_void,
        cb: Option<Callback>,
    ) -> u32;
    pub fn wn_websocket_send(
        w: Handle,
        kind: u32,
        bytes: *const u8,
        len: usize,
        flags: u32,
        out: *mut WnResult,
        cx: *mut c_void,
        cb: Option<Callback>,
    ) -> u32;
    pub fn wn_websocket_close(
        w: Handle,
        code: u16,
        reason: *const u8,
        reason_len: usize,
        out: *mut WnResult,
        cx: *mut c_void,
        cb: Option<Callback>,
    ) -> u32;
    pub fn wn_websocket_abort(websocket: Handle);
    pub fn wn_websocket_free(websocket: Handle);
    pub fn wn_request_upgrade(
        request: Handle,
        headers: *const u8,
        headers_len: usize,
        config: *const WebSocketConfig,
        out: *mut WnResult,
    ) -> u32;
}

/// A WebSocket to open.
pub struct Dialing {
    pub head: Vec<u8>,
    pub unix_path: Vec<u8>,
    pub trust: Handle,
    pub connect_timeout_ms: u32,
    pub refusal_body_bytes: u32,
    pub config: WebSocketConfig,
}

impl Dialing {
    pub fn new(url: &str, headers: &[&str]) -> Self {
        let mut head = vec![url];
        head.extend(headers);
        Dialing {
            head: list(&head),
            unix_path: Vec::new(),
            trust: Handle::NULL,
            connect_timeout_ms: 0,
            refusal_body_bytes: 1024,
            config: WebSocketConfig::roomy(),
        }
    }

    pub fn try_connect(&self) -> Got {
        let request = WebSocketRequest {
            head: self.head.as_ptr(),
            head_len: self.head.len(),
            unix_path: self.unix_path.as_ptr(),
            unix_path_len: self.unix_path.len(),
            trust: self.trust,
            connect_timeout_ms: self.connect_timeout_ms,
            refusal_body_bytes: self.refusal_body_bytes,
            config: self.config,
        };
        now(|out| unsafe { wn_websocket_connect(&request, out) })
    }

    #[track_caller]
    pub fn connect(&self) -> Socket {
        Socket(self.try_connect().ok().handle)
    }
}

#[derive(Clone, Copy)]
pub struct Socket(pub Handle);

impl Socket {
    pub fn opened(&self) -> Op {
        start(|out, cx, cb| unsafe { wn_websocket_opened(self.0, out, cx, cb) })
    }

    pub fn receive(&self) -> Op {
        start(|out, cx, cb| unsafe { wn_websocket_receive(self.0, out, cx, cb) })
    }

    /// The next message, which must come: its kind and payload.
    #[track_caller]
    pub fn message(&self) -> (u32, Vec<u8>) {
        let got = self.receive().wait().ok();
        (got.code, got.bytes)
    }

    pub fn send_with(&self, kind: u32, bytes: &[u8], flags: u32) -> Op {
        start(|out, cx, cb| unsafe {
            wn_websocket_send(
                self.0,
                kind,
                bytes.as_ptr(),
                bytes.len(),
                flags,
                out,
                cx,
                cb,
            )
        })
    }

    pub fn send(&self, kind: u32, bytes: &[u8]) -> Op {
        self.send_with(kind, bytes, 0)
    }

    pub fn close(&self, code: u16, reason: &str) -> Op {
        start(|out, cx, cb| unsafe {
            wn_websocket_close(self.0, code, reason.as_ptr(), reason.len(), out, cx, cb)
        })
    }

    pub fn abort(&self) {
        unsafe { wn_websocket_abort(self.0) }
    }

    pub fn free(&self) {
        unsafe { wn_websocket_free(self.0) }
    }
}

impl Arrived {
    /// Answers 101 with `headers` added.
    pub fn try_upgrade(&self, headers: &[&str], config: WebSocketConfig) -> Got {
        let headers = list(headers);
        now(|out| unsafe {
            wn_request_upgrade(self.request, headers.as_ptr(), headers.len(), &config, out)
        })
    }

    #[track_caller]
    pub fn upgrade(&self, headers: &[&str], config: WebSocketConfig) -> Socket {
        Socket(self.try_upgrade(headers, config).ok().handle)
    }
}
