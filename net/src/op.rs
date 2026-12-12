//! Results, buffers, the runtime and the calling convention behind every asynchronous call of
//! `wuhu_net.h`.
#![allow(non_camel_case_types)]

use std::{
    ffi::c_void,
    future::poll_fn,
    mem::MaybeUninit,
    panic::{AssertUnwindSafe, catch_unwind},
    ptr,
    sync::{Arc, Mutex, MutexGuard, OnceLock},
    task::{Context, Poll, Waker},
};

use bytes::Bytes;
use futures_util::FutureExt;
use tokio::{runtime::Runtime, task::AbortHandle};

pub const WN_ABI: u32 = 1;

pub type wn_status = u32;
pub const WN_OK: wn_status = 0;
pub const WN_PENDING: wn_status = 1;
pub const WN_END: wn_status = 2;
pub const WN_CANCELLED: wn_status = 3;
pub const WN_ERROR: wn_status = 4;

pub const WN_E_OTHER: u32 = 0;
pub const WN_E_IO: u32 = 1;
pub const WN_E_CONNECT: u32 = 2;
pub const WN_E_CONNECT_TIMEOUT: u32 = 3;
pub const WN_E_RESOLVE: u32 = 4;
pub const WN_E_TLS: u32 = 5;
pub const WN_E_CERTIFICATE: u32 = 6;
pub const WN_E_CLOSED: u32 = 7;
pub const WN_E_UNCLEAN_CLOSE: u32 = 8;
pub const WN_E_DEADLINE: u32 = 9;
pub const WN_E_READ_TIMEOUT: u32 = 10;
pub const WN_E_PROTOCOL: u32 = 11;
pub const WN_E_INVALID: u32 = 12;
pub const WN_E_BODY_TOO_LARGE: u32 = 13;
pub const WN_E_MESSAGE_TOO_LARGE: u32 = 14;
pub const WN_E_UPGRADE_REFUSED: u32 = 15;
pub const WN_E_BUSY: u32 = 16;
pub const WN_E_STATE: u32 = 17;
pub const WN_E_RUNTIME: u32 = 18;

/// A `Bytes` moved across the boundary by value: `owner` is the `Bytes` itself, `bytes` and
/// `len` what it derefs to.
#[repr(C)]
pub struct wn_buffer {
    bytes: *const u8,
    len: usize,
    owner: MaybeUninit<Bytes>,
}

// The header declares `owner` as `void *[4]`.
const _: () = assert!(
    size_of::<Bytes>() == 4 * size_of::<*const c_void>()
        && align_of::<Bytes>() == align_of::<*const c_void>()
);

impl wn_buffer {
    pub fn new(bytes: Bytes) -> Self {
        wn_buffer {
            bytes: bytes.as_ptr(),
            len: bytes.len(),
            owner: MaybeUninit::new(bytes),
        }
    }
}

#[repr(C)]
pub struct wn_result {
    status: wn_status,
    code: u32,
    value: u64,
    handle: *mut c_void,
    buffer: wn_buffer,
}

pub type wn_callback = Option<unsafe extern "C" fn(*mut c_void, *const wn_result)>;

#[cfg(test)]
impl wn_result {
    /// What a test's callback reads of the result it was handed: the status, the code, the
    /// value and the buffer's bytes, the buffer released.
    ///
    /// # Safety
    /// `result` is a delivered result whose buffer was not freed.
    pub unsafe fn taken(result: *const wn_result) -> (wn_status, u32, u64, Vec<u8>) {
        // SAFETY: a delivered result is valid for the call, and its buffer holds an
        // initialised `Bytes` that this, its receiver, moves out exactly once.
        unsafe {
            let buffer = (*result).buffer.owner.assume_init_read();
            (
                (*result).status,
                (*result).code,
                (*result).value,
                buffer.to_vec(),
            )
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn wn_abi() -> u32 {
    WN_ABI
}

/// # Safety
/// `buffer` is NULL or a buffer of a delivered result that was not freed yet.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_buffer_free(buffer: *mut wn_buffer) {
    if buffer.is_null() {
        return;
    }
    guard((), || {
        // SAFETY: a delivered result's `owner` holds an initialised `Bytes` that the receiver
        // owns and, by contract, frees exactly once: this read is that one move out of it.
        let owner = unsafe { (*buffer).owner.assume_init_read() };
        unsafe {
            (*buffer).bytes = ptr::null();
            (*buffer).len = 0;
        }
        drop(owner);
    })
}

/// What an operation ends with; a handle is a raw pointer the receiver comes to own.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub status: wn_status,
    pub code: u32,
    pub value: u64,
    pub handle: usize,
    pub buffer: Bytes,
}

impl Outcome {
    pub fn status(status: wn_status) -> Self {
        Outcome {
            status,
            code: 0,
            value: 0,
            handle: 0,
            buffer: Bytes::new(),
        }
    }

    pub fn ok() -> Self {
        Self::status(WN_OK)
    }

    pub fn end() -> Self {
        Self::status(WN_END)
    }

    pub fn cancelled() -> Self {
        Self::status(WN_CANCELLED)
    }

    pub fn bytes(buffer: Bytes) -> Self {
        Outcome {
            buffer,
            ..Self::ok()
        }
    }

    pub fn handle<T>(handle: *const T, buffer: Bytes) -> Self {
        Outcome {
            handle: handle as usize,
            buffer,
            ..Self::ok()
        }
    }

    pub fn error(code: u32, value: u64, message: impl Into<String>) -> Self {
        Outcome {
            status: WN_ERROR,
            code,
            value,
            handle: 0,
            buffer: Bytes::from(message.into()),
        }
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::error(WN_E_INVALID, 0, message)
    }

    pub fn state(message: impl Into<String>) -> Self {
        Self::error(WN_E_STATE, 0, message)
    }

    fn into_result(self) -> wn_result {
        wn_result {
            status: self.status,
            code: self.code,
            value: self.value,
            handle: self.handle as *mut c_void,
            buffer: wn_buffer::new(self.buffer),
        }
    }

    /// Delivers the outcome by returning it: fills `*out` and gives the status to return.
    ///
    /// # Safety
    /// `out` is NULL or valid for a write of one `wn_result`.
    pub unsafe fn fill(self, out: *mut wn_result) -> wn_status {
        let status = self.status;
        if !out.is_null() {
            // SAFETY: the caller passed storage for one result; `write` drops nothing there.
            unsafe { out.write(self.into_result()) };
        }
        status
    }
}

/// The one delivery a callback is owed: `send`, or `WN_CANCELLED` when dropped unsent.
pub struct Reply {
    callback: unsafe extern "C" fn(*mut c_void, *const wn_result),
    context: usize,
    done: bool,
}

impl Reply {
    pub fn new(
        callback: unsafe extern "C" fn(*mut c_void, *const wn_result),
        context: *mut c_void,
    ) -> Self {
        Reply {
            callback,
            context: context as usize,
            done: false,
        }
    }

    pub fn send(mut self, outcome: Outcome) {
        self.done = true;
        self.deliver(outcome);
    }

    fn deliver(&self, outcome: Outcome) {
        let result = outcome.into_result();
        // SAFETY: the caller of the operation gave this callback and context for exactly one
        // call, and `done` (set by `send`, checked by `drop`) makes this that call. The result
        // is borrowed for the call; its buffer is the receiver's from here, so it is not dropped.
        unsafe { (self.callback)(self.context as *mut c_void, &result) };
    }
}

impl Drop for Reply {
    fn drop(&mut self) {
        if !self.done {
            self.deliver(Outcome::cancelled());
        }
    }
}

/// The process's runtime, started on first use; an error when the host cannot start it, in
/// which case the next call tries again.
pub fn runtime() -> Result<&'static Runtime, Outcome> {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    static STARTING: Mutex<()> = Mutex::new(());
    if let Some(runtime) = RUNTIME.get() {
        return Ok(runtime);
    }
    let _starting = STARTING.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(runtime) = RUNTIME.get() {
        return Ok(runtime);
    }
    let built = catch_unwind(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("wuhu-net")
            .build()
    });
    match built {
        Ok(Ok(runtime)) => Ok(RUNTIME.get_or_init(|| runtime)),
        Ok(Err(e)) => Err(Outcome::error(WN_E_RUNTIME, 0, format!("runtime: {e}"))),
        Err(_) => Err(Outcome::error(
            WN_E_RUNTIME,
            0,
            "runtime: panicked while starting",
        )),
    }
}

/// # Safety
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_runtime_ping(
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
) -> wn_status {
    let Some(callback) = callback else {
        return unsafe { Outcome::invalid("wn_runtime_ping needs a callback").fill(out) };
    };
    match runtime() {
        Ok(runtime) => {
            let reply = Reply::new(callback, context);
            runtime.spawn(async move { reply.send(Outcome::ok()) });
            WN_PENDING
        }
        Err(e) => unsafe { e.fill(out) },
    }
}

/// Runs a synchronous entry point, turning a panic into `fallback`.
pub fn guard<T>(fallback: T, body: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(body)).unwrap_or(fallback)
}

/// Runs an entry point that returns its outcome, inside the runtime's context; a panic is an
/// error.
///
/// # Safety
/// As `Outcome::fill`.
pub unsafe fn answer(out: *mut wn_result, body: impl FnOnce() -> Outcome) -> wn_status {
    let outcome = match runtime() {
        Ok(runtime) => {
            let _context = runtime.enter();
            catch_unwind(AssertUnwindSafe(body)).unwrap_or_else(|_| panicked())
        }
        Err(e) => e,
    };
    unsafe { outcome.fill(out) }
}

fn panicked() -> Outcome {
    Outcome::error(WN_E_OTHER, 0, "panic in wuhu_net")
}

pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

pub const WN_IN: usize = 0;
pub const WN_OUT: usize = 1;

enum SlotState {
    Idle,
    /// An operation is pending; its task once that is spawned.
    Busy(Option<AbortHandle>),
    /// The handle was aborted: what was pending and every later operation is `WN_E_STATE`.
    Aborted,
    /// The handle was freed: what was pending under it is `WN_CANCELLED`.
    Freed,
}

/// The two slots of a handle. Every handle struct is `#[repr(C)]` with this as its first field,
/// which is what lets `wn_cancel` take any handle.
#[repr(C)]
pub struct Head {
    slots: [Mutex<SlotState>; 2],
    /// What a cancel of a slot ends beside the slot's one operation.
    cancel: Option<fn(&Head, usize)>,
}

impl Head {
    pub fn new() -> Self {
        Head {
            slots: [Mutex::new(SlotState::Idle), Mutex::new(SlotState::Idle)],
            cancel: None,
        }
    }

    /// A head whose cancel also runs `cancel(head, slot)`; `head` is then the first field of the
    /// handle the function expects.
    pub fn cancelling(cancel: fn(&Head, usize)) -> Self {
        Head {
            cancel: Some(cancel),
            ..Head::new()
        }
    }

    pub fn cancel(&self, slot: usize) {
        if let SlotState::Busy(Some(task)) = &*lock(&self.slots[slot]) {
            task.abort();
        }
        if let Some(cancel) = self.cancel {
            cancel(self, slot);
        }
    }

    /// Ends both slots' pending operations, and every later one, with `WN_E_STATE`.
    pub fn abort(&self) {
        self.end(false);
    }

    /// Ends both slots' pending operations with `WN_CANCELLED`: the handle's free.
    pub fn free(&self) {
        self.end(true);
    }

    fn end(&self, freed: bool) {
        for slot in [WN_IN, WN_OUT] {
            let mut state = lock(&self.slots[slot]);
            let ended = if freed {
                SlotState::Freed
            } else {
                SlotState::Aborted
            };
            if let SlotState::Busy(Some(task)) = std::mem::replace(&mut *state, ended) {
                task.abort();
            }
        }
    }
}

fn aborted() -> Outcome {
    Outcome::state("the handle was aborted")
}

/// A handle struct.
///
/// # Safety
/// The type is `#[repr(C)]` and the `Head` this returns is its first field.
pub unsafe trait Handle: Send + Sync + 'static {
    fn head(&self) -> &Head;
}

/// Gives a handle to the caller.
pub fn into_raw<H: Handle>(handle: Arc<H>) -> *const H {
    Arc::into_raw(handle)
}

/// Another reference to the handle behind a pointer the caller holds.
///
/// # Safety
/// `pointer` came from `into_raw` and was not released.
pub unsafe fn borrow<H: Handle>(pointer: *const H) -> Arc<H> {
    // SAFETY: the caller's reference keeps the count above zero during this call, so adding
    // one and taking it as an `Arc` leaves the caller's own in place.
    unsafe {
        Arc::increment_strong_count(pointer);
        Arc::from_raw(pointer)
    }
}

/// Takes back the caller's reference: the handle's free.
///
/// # Safety
/// `pointer` came from `into_raw`, was not released, and is not used again.
pub unsafe fn release<H: Handle>(pointer: *const H) -> Arc<H> {
    // SAFETY: this is the one reference `into_raw` gave away.
    unsafe { Arc::from_raw(pointer) }
}

/// # Safety
/// `handle` is NULL or a live handle of this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wn_cancel(handle: *mut c_void, slot: u32) {
    if handle.is_null() || slot > 1 {
        return;
    }
    // SAFETY: every handle this library gives out points at a `#[repr(C)]` struct whose first
    // field is a `Head` (`Handle`), and the caller keeps it alive across this call.
    let head = unsafe { &*(handle as *const Head) };
    guard((), || head.cancel(slot as usize))
}

/// A pending operation's hold on its slot and the reply it owes, sent when this is dropped:
/// by the task at its end, or with the task when a cancel, an abort or a free drops it. The
/// slot is free and this reference to the handle is gone before the callback runs, which may
/// start the next operation or free the handle.
struct Pending<H: Handle> {
    owner: Option<Arc<H>>,
    slot: usize,
    reply: Option<Reply>,
    /// What the operation came to, when its task ran to its end.
    outcome: Option<Outcome>,
}

impl<H: Handle> Drop for Pending<H> {
    fn drop(&mut self) {
        let outcome = self.outcome.take();
        let outcome = match self.owner.take() {
            Some(owner) => {
                let mut state = lock(&owner.head().slots[self.slot]);
                match &*state {
                    SlotState::Aborted => outcome.unwrap_or_else(aborted),
                    SlotState::Freed => match outcome {
                        // What the operation won before the free is still the caller's.
                        Some(outcome) if outcome.status != WN_ERROR => outcome,
                        _ => Outcome::cancelled(),
                    },
                    SlotState::Idle | SlotState::Busy(_) => {
                        *state = SlotState::Idle;
                        outcome.unwrap_or_else(Outcome::cancelled)
                    }
                }
            }
            None => outcome.unwrap_or_else(Outcome::cancelled),
        };
        if let Some(reply) = self.reply.take() {
            reply.send(outcome);
        }
    }
}

/// The calling convention of the header for one operation in `slot` of `owner`. `first` polls
/// once, on this thread, with a waker nobody hears: ready, its outcome is returned through
/// `*out`. Pending without a callback is `WN_PENDING` with nothing started, so whatever `first`
/// took must stay in the handle. Pending with a callback hands `rest(state)` to the runtime,
/// which polls it to its end and replies exactly once; the slot is busy meanwhile, and a cancel
/// or an abort drops the function between two polls.
///
/// # Safety
/// As `Outcome::fill`; `callback` and `context` are the caller's for exactly one call.
#[allow(clippy::too_many_arguments)]
pub unsafe fn run_with<H, S, P>(
    owner: &Arc<H>,
    slot: usize,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
    mut state: S,
    first: impl FnOnce(&mut S, &mut Context<'_>) -> Poll<Outcome>,
    rest: impl FnOnce(S) -> P,
) -> wn_status
where
    H: Handle,
    P: FnMut(&mut Context<'_>) -> Poll<Outcome> + Send + 'static,
{
    let runtime = match runtime() {
        Ok(runtime) => runtime,
        Err(e) => return unsafe { e.fill(out) },
    };
    let _context = runtime.enter();
    let mut guard = lock(&owner.head().slots[slot]);
    match &*guard {
        SlotState::Idle => {}
        SlotState::Busy(_) => {
            drop(guard);
            let busy = Outcome::error(WN_E_BUSY, 0, "an operation is pending in this slot");
            return unsafe { busy.fill(out) };
        }
        SlotState::Aborted => {
            drop(guard);
            return unsafe { aborted().fill(out) };
        }
        SlotState::Freed => {
            drop(guard);
            return unsafe { Outcome::cancelled().fill(out) };
        }
    }
    let mut cx = Context::from_waker(Waker::noop());
    let polled = catch_unwind(AssertUnwindSafe(|| match first(&mut state, &mut cx) {
        Poll::Ready(outcome) => Ok(outcome),
        // Without a callback nothing more is made of the operation.
        Poll::Pending => Err(callback.map(|callback| (callback, rest(state)))),
    }));
    let (callback, mut poll) = match polled {
        Ok(Ok(outcome)) => {
            drop(guard);
            return unsafe { outcome.fill(out) };
        }
        Ok(Err(Some(pending))) => pending,
        Ok(Err(None)) => return WN_PENDING,
        Err(_) => {
            drop(guard);
            return unsafe { panicked().fill(out) };
        }
    };
    let mut pending = Pending {
        owner: Some(owner.clone()),
        slot,
        reply: Some(Reply::new(callback, context)),
        outcome: None,
    };
    // The slot is busy before the task can free it: the lock is held across the spawn.
    *guard = SlotState::Busy(None);
    let task = runtime.spawn(async move {
        let outcome = AssertUnwindSafe(poll_fn(|cx| poll(cx)))
            .catch_unwind()
            .await;
        drop(poll);
        pending.outcome = Some(outcome.unwrap_or_else(|_| panicked()));
        // Its drop replies, here as when the task is dropped at the await above.
        drop(pending);
    });
    *guard = SlotState::Busy(Some(task.abort_handle()));
    WN_PENDING
}

/// `run_with` for an operation whose every poll is the same function.
///
/// # Safety
/// As `run_with`.
pub unsafe fn run<H, P>(
    owner: &Arc<H>,
    slot: usize,
    out: *mut wn_result,
    context: *mut c_void,
    callback: wn_callback,
    poll: P,
) -> wn_status
where
    H: Handle,
    P: FnMut(&mut Context<'_>) -> Poll<Outcome> + Send + 'static,
{
    unsafe {
        run_with(
            owner,
            slot,
            out,
            context,
            callback,
            poll,
            |poll, cx| poll(cx),
            |poll| poll,
        )
    }
}
