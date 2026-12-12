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
