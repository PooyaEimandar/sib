use foundationdb_sys::{
    FDB_future, fdb_future_block_until_ready, fdb_future_cancel, fdb_future_get_error,
    fdb_future_get_value, fdb_future_is_ready, fdb_future_release_memory,
};
use std::os::raw::c_int;
use std::ptr::{self, NonNull};

/// An exclusively owned FoundationDB future.
///
/// Raw handles cannot be adopted in safe code:
/// ```compile_fail
/// use sib::database::fdb::future::FDBFuture;
/// let future = FDBFuture::new(std::ptr::null_mut());
/// ```
pub struct FDBFuture {
    fut: NonNull<FDB_future>,
}

// SAFETY: FoundationDB futures are reference-counted client objects whose C API
// supports waiting, cancellation, and destruction from arbitrary client threads.
// The wrapper owns exactly one future pointer and only exposes operations that
// delegate to the FoundationDB C API.
unsafe impl Send for FDBFuture {}
// SAFETY: Shared references only allow C API operations that FoundationDB
// documents as safe on a future handle; mutation-like operations require
// `&mut self`.
unsafe impl Sync for FDBFuture {}

impl FDBFuture {
    /// Adopt ownership of a FoundationDB future, rejecting null handles.
    ///
    /// # Safety
    /// A non-null pointer must be a live FDB future exclusively transferred to
    /// this wrapper. No other owner may destroy it or release its memory.
    pub unsafe fn new(fut: *mut FDB_future) -> std::io::Result<Self> {
        NonNull::new(fut)
            .map(|fut| Self { fut })
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "null FDB future"))
    }

    /// Borrow the C handle. This does not transfer ownership.
    pub fn as_ptr(&self) -> *mut FDB_future {
        self.fut.as_ptr()
    }

    /// Transfer ownership to the caller, who must eventually destroy the handle.
    pub fn into_raw(self) -> *mut FDB_future {
        let raw = self.as_ptr();
        std::mem::forget(self);
        raw
    }

    pub fn is_ready(&self) -> bool {
        unsafe { fdb_future_is_ready(self.as_ptr()) != 0 }
    }

    /// Block the calling OS thread until the future is ready. Prefer `wait`,
    /// which parks only the coroutine when called from a `may` coroutine.
    pub fn block_until_ready(&self) {
        unsafe {
            fdb_future_block_until_ready(self.as_ptr());
        }
    }

    /// Wait until the future is ready.
    ///
    /// Inside a `may` coroutine (feature `rt-may`) this parks only the coroutine
    /// and FoundationDB's network thread wakes it, so the worker thread keeps
    /// running other coroutines. Elsewhere it blocks the calling thread.
    pub fn wait(&self) {
        #[cfg(feature = "rt-may")]
        if may::coroutine::is_coroutine() {
            may_wait::park_until_ready(self);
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

        if len == 0 {
            return Ok(&[]);
        }
        Ok(unsafe { std::slice::from_raw_parts(val_ptr, len as usize) })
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
}

impl Drop for FDBFuture {
    fn drop(&mut self) {
        unsafe {
            foundationdb_sys::fdb_future_destroy(self.as_ptr());
        }
    }
}

// --- Cooperative readiness for `may` coroutines -----------------------------------
#[cfg(feature = "rt-may")]
mod may_wait {
    use super::FDBFuture;
    use foundationdb_sys::{FDBFuture as FDBFutureRaw, fdb_future_set_callback};
    use std::os::raw::c_void;

    type Wake = may::sync::mpsc::Sender<()>;

    /// Park the current coroutine until `fut` is ready.
    pub(super) fn park_until_ready(fut: &FDBFuture) {
        if fut.is_ready() {
            return;
        }
        let (tx, rx) = may::sync::mpsc::channel::<()>();
        // One boxed sender goes to FDB; `on_ready` reclaims it when it fires.
        let raw = Box::into_raw(Box::new(tx));
        let rc = unsafe { fdb_future_set_callback(fut.as_ptr(), Some(on_ready), raw.cast()) };
        if rc != 0 {
            // Registration failed, so the callback never runs: reclaim the sender
            // and fall back to blocking the thread.
            drop(unsafe { Box::from_raw(raw) });
            fut.block_until_ready();
            return;
        }
        // The callback fires exactly once, possibly already inside
        // `set_callback`; the channel keeps that signal until we receive it.
        let _ = rx.recv();
    }

    /// Reclaim the sender handed to FDB and wake the parked coroutine. A send
    /// to a coroutine that stopped waiting fails harmlessly. Never unwind
    /// across the FFI boundary.
    unsafe extern "C" fn on_ready(_f: *mut FDBFutureRaw, param: *mut c_void) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // SAFETY: `param` is the pointer produced by `Box::into_raw` in
            // `park_until_ready`, handed to exactly this callback, which runs once.
            let tx = unsafe { Box::from_raw(param.cast::<Wake>()) };
            let _ = tx.send(());
        }));
    }
}

// --- Native async readiness (tokio + glommio) -----------------------------------
//
// Instead of parking a thread in `block_until_ready`, register a completion callback
// with FoundationDB (`fdb_future_set_callback`) and wake the async task when the
// future resolves. This drives both the tokio and glommio executors because it only
// relies on the standard `Waker` contract. The `may` (coroutine) runtime keeps using
// the blocking path above.
#[cfg(any(feature = "rt-tokio", feature = "rt-glommio"))]
mod ready {
    use super::FDBFuture;
    use foundationdb_sys::{FDBFuture as FDBFutureRaw, fdb_future_set_callback};
    use std::future::Future;
    use std::os::raw::c_void;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};

    /// The slot the C callback wakes. Held behind an `Arc`: one strong ref lives in
    /// the `Ready` future and one is handed to the C side, reclaimed exactly once when
    /// the callback fires. Because the callback only touches this cell (never the FDB
    /// future pointer), it is memory-safe regardless of whether the `Ready` future or
    /// the underlying `FDBFuture` was already dropped.
    struct WakerCell(Mutex<Option<Waker>>);

    impl WakerCell {
        fn register(&self, w: &Waker) {
            let mut slot = self.0.lock().unwrap_or_else(|e| e.into_inner());
            match &*slot {
                Some(existing) if existing.will_wake(w) => {}
                _ => *slot = Some(w.clone()),
            }
        }

        fn wake(&self) {
            let waker = self.0.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(w) = waker {
                w.wake();
            }
        }
    }

    /// Future that resolves once the underlying `FDBFuture` is ready. It borrows the
    /// future, so the handle always outlives this waiter.
    pub struct Ready<'a> {
        fut: &'a FDBFuture,
        cell: Option<Arc<WakerCell>>,
    }

    impl FDBFuture {
        /// Await readiness without blocking a thread. Use on the tokio/glommio paths;
        /// `may` uses `block_until_ready`.
        #[inline]
        pub fn ready(&self) -> Ready<'_> {
            Ready {
                fut: self,
                cell: None,
            }
        }
    }

    impl<'a> Future for Ready<'a> {
        type Output = ();

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            let this = self.get_mut();
            if this.fut.is_ready() {
                return Poll::Ready(());
            }

            match &this.cell {
                // Callback already registered — just refresh the stored waker, then
                // re-check readiness to close the register/wake race.
                Some(cell) => {
                    cell.register(cx.waker());
                    if this.fut.is_ready() {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                }
                None => {
                    let cell = Arc::new(WakerCell(Mutex::new(Some(cx.waker().clone()))));
                    // Hand one strong ref to FDB; `on_ready` reclaims it when it fires.
                    let raw = Arc::into_raw(Arc::clone(&cell));
                    let rc = unsafe {
                        fdb_future_set_callback(
                            this.fut.as_ptr(),
                            Some(on_ready),
                            raw as *mut c_void,
                        )
                    };
                    if rc != 0 {
                        // Registration failed: reclaim our ref and report ready so the
                        // caller observes the error via `get_error_code()`.
                        drop(unsafe { Arc::from_raw(raw) });
                        return Poll::Ready(());
                    }
                    this.cell = Some(cell);
                    // The callback may have fired between set_callback and here.
                    if this.fut.is_ready() {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                }
            }
        }
    }

    /// FoundationDB guarantees this fires exactly once for a registered callback.
    /// Reclaim the strong ref handed to C in `poll` and wake the task. Never unwind
    /// across the FFI boundary.
    unsafe extern "C" fn on_ready(_f: *mut FDBFutureRaw, param: *mut c_void) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // SAFETY: `param` is the pointer produced by `Arc::into_raw` in `poll`,
            // handed to exactly this callback, which runs exactly once.
            let cell = unsafe { Arc::from_raw(param as *const WakerCell) };
            cell.wake();
        }));
    }
}
