use foundationdb_sys::{
    FDB_future, fdb_future_block_until_ready, fdb_future_cancel, fdb_future_get_error,
    fdb_future_get_value, fdb_future_is_ready, fdb_future_release_memory,
};
use std::os::raw::c_int;
use std::ptr::{self, NonNull};

#[cfg(any(feature = "rt-tokio", feature = "rt-glommio", feature = "rt-may"))]
use std::sync::{Arc, OnceLock};

/// An exclusively owned FoundationDB future.
///
/// Raw handles cannot be adopted in safe code:
/// ```compile_fail
/// use sib::database::fdb::future::FDBFuture;
/// let future = FDBFuture::new(std::ptr::null_mut());
/// ```
pub struct FDBFuture {
    fut: NonNull<FDB_future>,
    /// The readiness callback registered with FDB, created on the first
    /// cooperative wait (`ready()`, or `wait()` in a `may` coroutine). FDB is
    /// given at most one callback per future; every later waiter reuses this
    /// signal. `None` means FDB refused the registration.
    #[cfg(any(feature = "rt-tokio", feature = "rt-glommio", feature = "rt-may"))]
    signal: OnceLock<Option<Arc<signal::ReadySignal>>>,
}

// SAFETY: FoundationDB futures are reference-counted client objects whose C API
// supports waiting, cancellation, and destruction from arbitrary client threads.
// The wrapper owns exactly one future pointer and only exposes operations that
// delegate to the FoundationDB C API. The readiness signal is an `Arc` of
// `Send + Sync` state (a mutex of wakers and a `may` flag).
unsafe impl Send for FDBFuture {}
// SAFETY: Shared references only allow C API operations that FoundationDB
// documents as safe on a future handle; mutation-like operations require
// `&mut self`. The callback is registered at most once, under a `OnceLock`, so
// concurrent waiters never race to register it.
unsafe impl Sync for FDBFuture {}

impl FDBFuture {
    /// Adopt ownership of a FoundationDB future, rejecting null handles.
    ///
    /// # Safety
    /// A non-null pointer must be a live FDB future exclusively transferred to
    /// this wrapper. No other owner may destroy it, release its memory, or set
    /// its callback.
    pub unsafe fn new(fut: *mut FDB_future) -> std::io::Result<Self> {
        NonNull::new(fut)
            .map(|fut| Self {
                fut,
                #[cfg(any(feature = "rt-tokio", feature = "rt-glommio", feature = "rt-may"))]
                signal: OnceLock::new(),
            })
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "null FDB future"))
    }

    /// Borrow the C handle. This does not transfer ownership.
    pub fn as_ptr(&self) -> *mut FDB_future {
        self.fut.as_ptr()
    }

    /// Transfer ownership to the caller, who must eventually destroy the handle.
    /// A callback registered by an earlier wait stays registered and owns its
    /// own reference to the readiness signal.
    pub fn into_raw(self) -> *mut FDB_future {
        #[allow(unused_mut)]
        let mut this = std::mem::ManuallyDrop::new(self);
        #[cfg(any(feature = "rt-tokio", feature = "rt-glommio", feature = "rt-may"))]
        drop(this.signal.take());
        this.fut.as_ptr()
    }

    pub fn is_ready(&self) -> bool {
        unsafe { fdb_future_is_ready(self.as_ptr()) != 0 }
    }

    /// Block the calling OS thread until the future is ready, in
    /// `fdb_future_block_until_ready`. Prefer `wait`, which parks only the
    /// coroutine when called from a `may` coroutine, and which returns when
    /// the network stops.
    ///
    /// This never returns if the FDB network stops before the future is ready:
    /// the C call waits for a completion only the network thread can deliver.
    pub fn block_until_ready(&self) {
        unsafe {
            fdb_future_block_until_ready(self.as_ptr());
        }
    }

    /// Wait until the future is ready, or until the FDB network stops.
    ///
    /// Inside a `may` coroutine (feature `rt-may`) this parks only the coroutine
    /// and FoundationDB's network thread wakes it, so the worker thread keeps
    /// running other coroutines. Elsewhere it blocks the calling thread.
    ///
    /// Returns with the future still not ready once the FDB network has been
    /// stopped (see `FDBNetwork::stop`), whether the wait began before or
    /// after the stop: such a future may never complete. Check `is_ready()`;
    /// the transaction helpers do and return `ErrorKind::NotConnected`.
    ///
    /// With a runtime feature enabled, the wait goes through the future's one
    /// readiness callback, which `FDBNetwork::stop` also fires. Without one
    /// (or if FDB refuses the callback) it falls back to `block_until_ready`,
    /// which a stop does not interrupt.
    pub fn wait(&self) {
        if self.is_ready() || super::network::is_network_stopped() {
            return;
        }
        #[cfg(any(feature = "rt-tokio", feature = "rt-glommio", feature = "rt-may"))]
        if let Some(signal) = self.signal() {
            // `signal()` put the signal in the registry `stop` fires. A stop
            // that ran before that missed it, but set the flag first: see
            // `signal::fire_all_on_network_stop`.
            if !super::network::is_network_stopped() {
                signal.wait_blocking();
            }
            return;
        }
        self.block_until_ready();
    }

    pub fn get_error_code(&self) -> i32 {
        unsafe { fdb_future_get_error(self.as_ptr()) }
    }

    pub fn get_value(&self) -> std::io::Result<&[u8]> {
        let mut present = 0;
        let mut val_ptr: *const u8 = ptr::null();
        let mut len: c_int = 0;

        let err =
            unsafe { fdb_future_get_value(self.as_ptr(), &mut present, &mut val_ptr, &mut len) };
        if err != 0 {
            return Err(super::trans::fdb_err(err));
        }

        if present == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "Value not present",
            ));
        }

        let len = usize::try_from(len).unwrap_or(0);
        if len == 0 || val_ptr.is_null() {
            return Ok(&[]);
        }
        Ok(unsafe { std::slice::from_raw_parts(val_ptr, len) })
    }

    pub fn cancel(&mut self) {
        unsafe {
            fdb_future_cancel(self.as_ptr());
        }
    }

    pub fn release_memory(&mut self) {
        unsafe {
            fdb_future_release_memory(self.as_ptr());
        }
    }

    /// The readiness signal, registering the FDB callback on first use. Every
    /// later call returns the same signal, so FDB sees exactly one
    /// `fdb_future_set_callback` per future however often it is awaited.
    /// `None` when FDB refused the registration.
    #[cfg(any(feature = "rt-tokio", feature = "rt-glommio", feature = "rt-may"))]
    fn signal(&self) -> Option<&Arc<signal::ReadySignal>> {
        self.signal
            .get_or_init(|| signal::register(self.as_ptr()))
            .as_ref()
    }
}

impl Drop for FDBFuture {
    fn drop(&mut self) {
        unsafe {
            foundationdb_sys::fdb_future_destroy(self.as_ptr());
        }
    }
}

/// Wake every wait in progress (`wait`, `ready`) with its future still not
/// ready. Called once by `FDBNetwork::stop`, after `fdb_stop_network`
/// succeeded and the stopped flag was set.
pub(crate) fn wake_waiters_on_network_stop() {
    #[cfg(any(feature = "rt-tokio", feature = "rt-glommio", feature = "rt-may"))]
    signal::fire_all_on_network_stop();
}

// --- The single FDB readiness callback --------------------------------------------
//
// Instead of parking a thread in `block_until_ready`, register one completion
// callback with FoundationDB (`fdb_future_set_callback`) and wake the waiters when
// the future resolves: async tasks (tokio, glommio) through their `Waker`s,
// blocked threads through a `Condvar`, and `may` coroutines and threads through
// a `SyncFlag`.
//
// Stopping the network. FDB delivers callbacks on its network thread, so once
// that thread stops, a callback that has not fired never will, and a waiter
// would sleep forever. `FDBNetwork::stop` therefore also fires every signal
// still registered (`fire_all_on_network_stop`); the woken waiters find their
// future not ready and report `NotConnected`. This only touches our own
// `ReadySignal`s, never an FDB object, so the soundness rules are:
//
// - The callback can still fire after `stop` returns: `fdb_stop_network` only
//   asks the network thread to exit, and it keeps running callbacks until it
//   does. Firing a signal is idempotent (a flag set under a lock, or a
//   `SyncFlag`), so a signal fired by both `stop` and the callback, in either
//   order or at once, is fine.
// - The C side owns one strong `Arc` of the signal (its callback context),
//   which only the callback reclaims, exactly once. `stop` never touches that
//   ref: it reaches signals through `Weak`s in a registry and upgrades them.
//   So the callback context is never freed while FDB may still call back, and
//   never freed twice. If the callback never fires (the network stopped
//   first), that ref and its signal leak, a few bytes per future pending at
//   shutdown.
// - The `FDBFuture` owns the C future and destroys it exactly once, in `Drop`,
//   usually right after a waiter woken by `stop` returns. FDB allows
//   destroying a future at any time, ready or not and with a callback set:
//   destruction cancels it, which (while the network thread still runs)
//   fires the callback with `operation_cancelled`, and the callback ignores
//   the future pointer it is given. After the network thread exited, the
//   cancellation is queued for a thread that never runs again, so the C future
//   and the callback context leak instead of being freed. Neither path frees
//   memory that FDB may still use.
#[cfg(any(feature = "rt-tokio", feature = "rt-glommio", feature = "rt-may"))]
mod signal {
    use foundationdb_sys::{FDB_future, FDBFuture as FDBFutureRaw, fdb_future_set_callback};
    use std::os::raw::c_void;
    use std::sync::{Arc, Mutex, Weak};

    /// Every signal FDB accepted a callback for, so `FDBNetwork::stop` can wake
    /// their waiters. `Weak`, so the registry never keeps a signal alive; dead
    /// entries are dropped whenever the vector would otherwise grow.
    static REGISTRY: Mutex<Vec<Weak<ReadySignal>>> = Mutex::new(Vec::new());

    /// Fire every registered signal, once the network has stopped.
    ///
    /// A waiter checks the stopped flag, takes its signal (registering it if it
    /// is the first), parks, and checks the flag again after registering and
    /// before parking. `stop` sets the flag before it takes the registry lock
    /// here. So either this sweep sees the signal and fires it (a waiter that
    /// parks later finds it fired), or the signal was registered after the
    /// sweep took the lock, in which case the flag store happened before the
    /// registration and the waiter's second check sees it.
    pub(super) fn fire_all_on_network_stop() {
        let signals = std::mem::take(&mut *REGISTRY.lock().unwrap_or_else(|e| e.into_inner()));
        for signal in signals.iter().filter_map(Weak::upgrade) {
            signal.fire();
        }
    }

    fn remember(signal: &Arc<ReadySignal>) {
        let mut registry = REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
        // Prune only when full, so the vector's doubling keeps this amortized
        // O(1) and its length within twice the live signals.
        if registry.len() == registry.capacity() {
            registry.retain(|weak| weak.strong_count() > 0);
        }
        registry.push(Arc::downgrade(signal));
    }

    /// The state the C callback fires. Held behind an `Arc`: one strong ref
    /// lives in the `FDBFuture` and one is handed to the C side, reclaimed
    /// exactly once when the callback fires. Because the callback only touches
    /// this signal (never the FDB future pointer), it is memory-safe whether or
    /// not the `FDBFuture` and its waiters were already dropped.
    #[derive(Default)]
    pub(super) struct ReadySignal {
        #[cfg(any(feature = "rt-tokio", feature = "rt-glommio"))]
        pub(super) wakers: std::sync::Mutex<Wakers>,
        /// Wakes threads blocked in `wait_blocking`; paired with `wakers`.
        #[cfg(any(feature = "rt-tokio", feature = "rt-glommio"))]
        blocked: std::sync::Condvar,
        #[cfg(feature = "rt-may")]
        flag: may::sync::SyncFlag,
    }

    /// The wakers of the async waiters, one slot per live `Ready` future.
    #[cfg(any(feature = "rt-tokio", feature = "rt-glommio"))]
    #[derive(Default)]
    pub(super) struct Wakers {
        pub(super) fired: bool,
        pub(super) slots: Vec<Option<std::task::Waker>>,
    }

    impl ReadySignal {
        /// Wake every waiter. Idempotent: the callback and a network stop may
        /// both fire the same signal.
        fn fire(&self) {
            #[cfg(any(feature = "rt-tokio", feature = "rt-glommio"))]
            {
                let wakers = {
                    let mut state = self.wakers.lock().unwrap_or_else(|e| e.into_inner());
                    state.fired = true;
                    std::mem::take(&mut state.slots)
                };
                self.blocked.notify_all();
                for waker in wakers.into_iter().flatten() {
                    waker.wake();
                }
            }
            #[cfg(feature = "rt-may")]
            self.flag.fire();
        }

        /// Block until the signal fires: the current `may` coroutine parks
        /// (its worker keeps running others), a plain thread blocks.
        #[cfg(feature = "rt-may")]
        pub(super) fn wait_blocking(&self) {
            self.flag.wait();
        }

        /// Block the calling thread until the signal fires.
        #[cfg(not(feature = "rt-may"))]
        pub(super) fn wait_blocking(&self) {
            let state = self.wakers.lock().unwrap_or_else(|e| e.into_inner());
            drop(
                self.blocked
                    .wait_while(state, |state| !state.fired)
                    .unwrap_or_else(|e| e.into_inner()),
            );
        }
    }

    /// Register the one callback of `fut`. Called once per future, from
    /// `FDBFuture::signal` under its `OnceLock`.
    pub(super) fn register(fut: *mut FDB_future) -> Option<Arc<ReadySignal>> {
        let signal = Arc::new(ReadySignal::default());
        // Hand one strong ref to FDB; `on_ready` reclaims it when it fires.
        let raw = Arc::into_raw(Arc::clone(&signal));
        // SAFETY: `fut` is the live future owned by the calling `FDBFuture`,
        // and no other callback was ever set on it (`OnceLock` runs this once).
        // The callback may run before this returns; it only touches `raw`.
        let rc = unsafe { fdb_future_set_callback(fut, Some(on_ready), raw as *mut c_void) };
        if rc != 0 {
            // Registration failed, so the callback never runs: reclaim its ref.
            // SAFETY: `raw` came from `Arc::into_raw` above and was not consumed.
            drop(unsafe { Arc::from_raw(raw) });
            return None;
        }
        // Registered even if the callback already fired: firing is idempotent,
        // and the entry dies with the `FDBFuture`.
        remember(&signal);
        Some(signal)
    }

    /// FoundationDB guarantees a registered callback fires at most once.
    /// Reclaim the strong ref handed to C in `register` and wake every waiter.
    /// Never unwind across the FFI boundary.
    unsafe extern "C" fn on_ready(_f: *mut FDBFutureRaw, param: *mut c_void) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // SAFETY: `param` is the pointer produced by `Arc::into_raw` in
            // `register`, handed to exactly this callback, which runs once.
            let signal = unsafe { Arc::from_raw(param as *const ReadySignal) };
            signal.fire();
        }));
    }
}

// --- Native async readiness (tokio + glommio) -----------------------------------
//
// This drives both the tokio and glommio executors because it only relies on the
// standard `Waker` contract. `may` coroutines use `wait` instead.
#[cfg(any(feature = "rt-tokio", feature = "rt-glommio"))]
mod ready {
    use super::FDBFuture;
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    /// Future that resolves once the underlying `FDBFuture` is ready. It borrows the
    /// future, so the handle always outlives this waiter.
    ///
    /// Creating and dropping many `Ready`s for one future (for example in a
    /// `select!` loop) is cheap: the FDB callback is registered once per
    /// `FDBFuture`, and each `Ready` holds one waker slot, freed on drop.
    pub struct Ready<'a> {
        fut: &'a FDBFuture,
        slot: Option<usize>,
    }

    impl FDBFuture {
        /// Await readiness without blocking a thread. Use on the tokio/glommio paths;
        /// `may` uses `wait`.
        ///
        /// Resolves with the future still not ready if FDB refuses the callback
        /// or the FDB network stops, before or during the wait; the
        /// transaction helpers then return an error (`NotConnected` after a
        /// stop).
        #[inline]
        pub fn ready(&self) -> Ready<'_> {
            Ready {
                fut: self,
                slot: None,
            }
        }
    }

    impl<'a> Future for Ready<'a> {
        type Output = ();

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            let this = self.get_mut();
            if this.fut.is_ready() || super::super::network::is_network_stopped() {
                return Poll::Ready(());
            }
            let Some(signal) = this.fut.signal() else {
                // Registration failed: report ready so the caller observes the
                // error via `get_error_code()`.
                return Poll::Ready(());
            };
            {
                let mut state = signal.wakers.lock().unwrap_or_else(|e| e.into_inner());
                if state.fired {
                    return Poll::Ready(());
                }
                let waker = cx.waker();
                match this.slot.and_then(|i| state.slots.get_mut(i)) {
                    // Already registered with an equivalent waker.
                    Some(Some(existing)) if existing.will_wake(waker) => {}
                    // Refresh this waiter's waker in place.
                    Some(slot) => *slot = Some(waker.clone()),
                    None => {
                        let index = match state.slots.iter().position(Option::is_none) {
                            Some(index) => index,
                            None => {
                                state.slots.push(None);
                                state.slots.len() - 1
                            }
                        };
                        if let Some(slot) = state.slots.get_mut(index) {
                            *slot = Some(waker.clone());
                        }
                        this.slot = Some(index);
                    }
                }
            }
            // The callback fires only after the future is ready; re-check in
            // case the future completed while the waker was being stored. Also
            // re-check the stopped flag: a network stop whose sweep ran before
            // this signal was registered does not fire it, but set the flag
            // first (see `signal::fire_all_on_network_stop`).
            if this.fut.is_ready() || super::super::network::is_network_stopped() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }
    }

    impl Drop for Ready<'_> {
        fn drop(&mut self) {
            let Some(index) = self.slot else {
                return;
            };
            if let Some(Some(signal)) = self.fut.signal.get() {
                let mut state = signal.wakers.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(slot) = state.slots.get_mut(index) {
                    *slot = None;
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/database/fdb/future_tests.rs"]
mod tests;
